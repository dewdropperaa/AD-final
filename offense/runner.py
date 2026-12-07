#!/usr/bin/env python3
"""Exploit farm: every tick, run every exploit in EXPLOITS_DIR against every team, store new flags.

An exploit is any executable (or .py) taking the target host as argv[1] and printing whatever it
got to stdout. Flags are pulled out of stdout with FLAG_REGEX, so exploits need no flag parsing.

  runner.py                       # loop forever, one pass per TICK_SECONDS
  runner.py --once                # single pass
  runner.py --only svc1_          # only exploits whose filename starts with svc1_
  runner.py --test 10.0.0.5 --only svc1_bug   # one exploit, one host, output shown, nothing stored
                                              # (use it against your OWN box first)

Flag ids: if FLAG_IDS_URL is set, its JSON is fetched once per tick and handed to each exploit:
  $FLAG_IDS       the part of the JSON for this target (looked up by the team's key), as JSON
  $FLAG_IDS_FILE  path to the whole JSON
teams.txt lines are "host" or "host key" when the JSON is keyed by team id rather than by IP.

Traffic stays polite by construction: at most --per-team concurrent exploit runs per target and
--workers in total. Keep it that way; flooding gets teams disconnected.
"""
import argparse, json, os, re, sqlite3, subprocess, sys, threading, time, urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

E = os.environ.get
ap = argparse.ArgumentParser()
ap.add_argument("--teams", default=E("TEAMS_FILE", "offense/teams.txt"))
ap.add_argument("--exploits", default=E("EXPLOITS_DIR", "offense/exploits"))
ap.add_argument("--db", default=E("FLAGS_DB", "offense/flags.db"))
ap.add_argument("--regex", default=E("FLAG_REGEX"))
ap.add_argument("--own", default=E("VULNBOX_IP", ""))
ap.add_argument("--flag-ids-url", default=E("FLAG_IDS_URL", ""))
ap.add_argument("--tick", type=float, default=float(E("TICK_SECONDS", 120)))
ap.add_argument("--timeout", type=float, default=15)
ap.add_argument("--workers", type=int, default=32)
ap.add_argument("--per-team", type=int, default=2)
ap.add_argument("--only", default="")
ap.add_argument("--once", action="store_true")
ap.add_argument("--test", metavar="HOST")
args = ap.parse_args()
if not args.regex or "{{" in args.regex:
    ap.error("set FLAG_REGEX (source config.env) or pass --regex")
flag_re = re.compile(args.regex)
if "{{" in args.flag_ids_url:
    args.flag_ids_url = ""
ids_file = str(Path(args.db).with_name("flag_ids.json"))
host_locks = defaultdict(lambda: threading.Semaphore(args.per_team))


def pick(o, key, path=()):
    """Yield (path, subtree) for every place `key` appears as a dict key, whatever the JSON shape."""
    if isinstance(o, dict):
        for k, v in o.items():
            if str(k) == key:
                yield "/".join(path), v
            else:
                yield from pick(v, key, path + (str(k),))
    elif isinstance(o, list):
        for v in o:
            yield from pick(v, key, path)


def ids_for(all_ids, key):
    found = dict(pick(all_ids, key))
    return json.dumps(found[""] if list(found) == [""] else found)


def fetch_ids():
    if not args.flag_ids_url:
        return None
    try:
        data = urllib.request.urlopen(args.flag_ids_url, timeout=8).read()
        Path(ids_file).write_bytes(data)
        return json.loads(data)
    except Exception as e:  # keep last tick's file: stale ids still beat none
        print(f"flag ids fetch failed: {e}", flush=True)
        try:
            return json.loads(Path(ids_file).read_text())
        except Exception:
            return None


def run(exp, host, ids):
    cmd = [sys.executable, str(exp), host] if exp.suffix == ".py" else [str(exp), host]
    env = dict(os.environ, TARGET_HOST=host, FLAG_IDS=ids, FLAG_IDS_FILE=ids_file)
    with host_locks[host]:
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, errors="ignore", timeout=args.timeout, env=env)
            out, err = p.stdout, (p.stderr.strip().splitlines() or [""])[-1] if p.returncode else None
        except subprocess.TimeoutExpired as e:
            out = e.stdout.decode(errors="ignore") if isinstance(e.stdout, bytes) else (e.stdout or "")
            err = "timeout"
        except OSError as e:
            return exp.name, host, set(), str(e), ""
    return exp.name, host, set(flag_re.findall(out)), err, out


def load():
    teams = []
    for line in open(args.teams):
        parts = line.split("#")[0].split()
        if parts and parts[0] != args.own:
            teams.append((parts[0], parts[1] if len(parts) > 1 else parts[0]))
    exps = sorted(p for p in Path(args.exploits).iterdir()
                  if p.is_file() and p.name.startswith(args.only) and not p.name.startswith(("_", ".")))
    return teams, exps


if args.test:
    teams, exps = load()
    all_ids = fetch_ids()
    key = next((k for h, k in teams if h == args.test), args.test)
    for exp in exps:
        name, host, flags, err, out = run(exp, args.test, ids_for(all_ids, key) if all_ids else "{}")
        print(f"--- {name} vs {host}: {len(flags)} flags, error={err}\n{out}")
    raise SystemExit

db = sqlite3.connect(args.db)
db.execute("""CREATE TABLE IF NOT EXISTS flags(
    flag TEXT PRIMARY KEY, team TEXT, exploit TEXT, ts REAL,
    status TEXT DEFAULT 'pending', response TEXT)""")

while True:
    t0 = time.time()
    teams, exps = load()  # re-read every tick: new exploits and teams need no restart
    all_ids = fetch_ids()
    ids = {h: ids_for(all_ids, k) if all_ids else "{}" for h, k in teams}
    stats, last_err = {}, {}
    with ThreadPoolExecutor(args.workers) as pool:
        for fut in as_completed([pool.submit(run, e, h, ids[h]) for e in exps for h, _ in teams]):
            name, host, flags, err, _ = fut.result()
            new = sum(db.execute("INSERT OR IGNORE INTO flags(flag,team,exploit,ts) VALUES(?,?,?,?)",
                                 (f, host, name, time.time())).rowcount for f in flags)
            s = stats.setdefault(name, [0, 0, 0])  # teams hit, new flags, errors
            s[0] += bool(flags); s[1] += new; s[2] += bool(err)
            if err:
                last_err[name] = err
            db.commit()  # per result, so the submitter sees flags before the sweep ends
    for name, (hit, new, err) in sorted(stats.items()):
        print(f"{time.strftime('%H:%M:%S')} {name}: {hit}/{len(teams)} teams, {new} new flags, {err} errors"
              + (f" (last: {last_err[name][:80]})" if err else ""), flush=True)
    if not exps:
        print(f"no exploits in {args.exploits}", flush=True)
    took = time.time() - t0
    if took > args.tick:
        print(f"WARNING sweep took {took:.0f}s > tick {args.tick:.0f}s: shorten --timeout or fix slow exploits", flush=True)
    if args.once:
        break
    time.sleep(max(0, args.tick - took))
