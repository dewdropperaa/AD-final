#!/usr/bin/env python3
"""Flag submitter: drains pending flags from the runner's sqlite db to the gameserver.

  submitter.py            # loop
  submitter.py --once
  submitter.py --stats    # counts per exploit and status: which exploits still work?
  submitter.py --add FLAG [FLAG...]   # queue flags found by hand

SUBMIT_MODE=http : <SUBMIT_HTTP_METHOD> SUBMIT_URL, JSON list of flags, header X-Team-Token.
SUBMIT_MODE=tcp  : one flag per line to SUBMIT_HOST:SUBMIT_PORT, one response line per flag.
Every gameserver differs: adjust submit_http / submit_tcp / classify below to the event's docs.

Limits honoured: SUBMIT_BATCH flags per request, SUBMIT_MIN_INTERVAL seconds between requests,
FLAG_LIFETIME_SECONDS after which a pending flag is dropped as expired instead of wasting quota.
Batches are filled round-robin across exploits so one noisy exploit cannot starve the others.
"""
import argparse, json, os, socket, sqlite3, time, urllib.request

E = os.environ.get
ap = argparse.ArgumentParser()
ap.add_argument("--db", default=E("FLAGS_DB", "offense/flags.db"))
ap.add_argument("--mode", default=E("SUBMIT_MODE", "http"), choices=["http", "tcp"])
ap.add_argument("--url", default=E("SUBMIT_URL"))
ap.add_argument("--token", default=E("SUBMIT_TOKEN", ""))
ap.add_argument("--method", default=E("SUBMIT_HTTP_METHOD", "PUT"))
ap.add_argument("--host", default=E("SUBMIT_HOST"))
ap.add_argument("--port", default=E("SUBMIT_PORT"))
ap.add_argument("--batch", type=int, default=int(E("SUBMIT_BATCH", 100)))
ap.add_argument("--min-interval", type=float, default=float(E("SUBMIT_MIN_INTERVAL", 2)))
ap.add_argument("--lifetime", type=float, default=float(E("FLAG_LIFETIME_SECONDS", 0)), help="0 = never expire")
ap.add_argument("--once", action="store_true")
ap.add_argument("--stats", action="store_true")
ap.add_argument("--add", nargs="+")
ap.add_argument("--priority", default=E("EXPLOIT_PRIORITY", "offense/exploit_priority.json"),
                help="farm_monitor's pause list: paused exploits are skipped so the budget goes to earners")
ap.add_argument("--no-priority", action="store_true", help="ignore the pause list; submit every exploit's flags")
args = ap.parse_args()


def paused_exploits():
    """Exploits farm_monitor flagged as patched/dead. Their pending flags are kept (never dropped),
    just not submitted, so the limited quota is spent on exploits that still score."""
    if args.no_priority:
        return []
    try:
        return [str(x) for x in json.loads(open(args.priority).read()).get("paused", [])]
    except (OSError, ValueError):
        return []


def submit_http(flags):
    req = urllib.request.Request(args.url, data=json.dumps(flags).encode(), method=args.method,
                                 headers={"Content-Type": "application/json", "X-Team-Token": args.token})
    with urllib.request.urlopen(req, timeout=10) as r:
        data = json.loads(r.read())
    # shortcut: expects [{"flag": ..., "msg": ...}] ; change here if the gameserver answers differently
    if isinstance(data, list) and all(isinstance(d, dict) for d in data):
        return {d.get("flag"): str(d.get("msg", d)) for d in data}
    return {f: str(data) for f in flags}


def submit_tcp(flags):
    out = {}
    with socket.create_connection((args.host, int(args.port)), timeout=10) as s:
        f = s.makefile("rw", newline="\n")
        for _ in range(int(E("SUBMIT_BANNER_LINES", 0))):
            f.readline()
        for flag in flags:
            f.write(flag + "\n"); f.flush()
            out[flag] = f.readline().strip()
    return out


def classify(resp):
    r = resp.lower()
    # Rules §4.6 lists three failure responses from ForcAD: "Flag is your own",
    # "Flag is too old", "Wrong flag". Keep the loose word matches so any gameserver works.
    for status, words in (("old", ("old", "expire", "too late")), ("own", ("own", "your")),
                          ("dup", ("dup", "already")), ("invalid", ("wrong", "inv", "denied", "unknown", "no such")),
                          ("accepted", ("accept", "ok", "ack", "success", "valid", "points"))):
        if any(w in r for w in words):
            return status
    return "unknown"


db = sqlite3.connect(args.db, timeout=30)
db.execute("""CREATE TABLE IF NOT EXISTS flags(
    flag TEXT PRIMARY KEY, team TEXT, exploit TEXT, ts REAL,
    status TEXT DEFAULT 'pending', response TEXT)""")
if args.add:
    n = sum(db.execute("INSERT OR IGNORE INTO flags(flag,team,exploit,ts) VALUES(?,?,?,?)",
                       (f, "manual", "manual", time.time())).rowcount for f in args.add)
    db.commit()
    print(f"queued {n} new flags")
    raise SystemExit
if args.stats:
    for row in db.execute("SELECT exploit, status, COUNT(*) FROM flags GROUP BY 1,2 ORDER BY 1,2"):
        print(*row, sep="\t")
    raise SystemExit

own = E("VULNBOX_IP", "")
if own and "{{" in own:
    own = ""

while True:
    if args.lifetime:
        db.execute("UPDATE flags SET status='expired' WHERE status='pending' AND ts < ?", (time.time() - args.lifetime,))
        db.commit()
    if own:
        # Our own flags can't score and the gameserver would reject them with "Flag is your own".
        # Marking them locally keeps them out of every batch so they don't eat SUBMIT_BATCH quota.
        db.execute("UPDATE flags SET status='own' WHERE status='pending' AND team=?", (own,))
        db.commit()
    paused = paused_exploits()
    skip = (" AND exploit NOT IN (%s)" % ",".join("?" * len(paused))) if paused else ""
    flags = [r[0] for r in db.execute(
        f"""SELECT flag FROM flags WHERE status='pending'{skip}
           ORDER BY ROW_NUMBER() OVER (PARTITION BY exploit ORDER BY ts DESC), ts DESC LIMIT ?""",
        (*paused, args.batch))]
    if flags:
        try:
            res = (submit_http if args.mode == "http" else submit_tcp)(flags)
        except Exception as e:  # network trouble: flags stay pending and are retried
            print(f"{time.strftime('%H:%M:%S')} submit failed, will retry: {e}", flush=True)
            res = {}
        tally = {}
        for flag, resp in res.items():
            st = classify(resp)
            db.execute("UPDATE flags SET status=?, response=? WHERE flag=?", (st, resp[:200], flag))
            tally[st] = tally.get(st, 0) + 1
        db.commit()
        if tally:
            print(time.strftime("%H:%M:%S"), tally, flush=True)
    if args.once:
        break
    time.sleep(args.min_interval if len(flags) >= args.batch else max(args.min_interval, 5))
