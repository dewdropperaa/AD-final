#!/usr/bin/env python3
"""
scoreboard_scraper.py  --  poll the gameserver scoreboard, rank teams by score and by weakness,
                           and emit a target-priority file the runner can obey.

WHY THIS EXISTS
---------------
During the game, the scoreboard is the only honest source of truth for:
  - who is winning (and where WE are);
  - who is being attacked successfully right now (= easy targets);
  - who has STOPPED gaining points (= their exploit was patched by the field);
  - when OUR SLA drops (we see it faster than a player staring at the dashboard).

Humans can watch a scoreboard, but 20 teams × 5 services over 6 hours is a lot to follow. This
polls the scoreboard each tick, keeps snapshots, computes per-tick deltas, and writes a priority
file the farm can use to spend its submit budget on the weakest teams first.

ATTRIBUTION CAVEAT (deliberate, read this)
------------------------------------------
A scoreboard that shows only per-team aggregates (attack / flags_lost / SLA) CANNOT say "team X
stole flag F from us". It can only say "team X gained N points this tick" and "we lost M flags".
True per-flow attribution lives in the pcaps we take on our own box -- see offense/attack_watch.py
for that. This scraper does the COARSE signal: top attackers by rate, our bleed rate, patched
teams. It defers to the pcap tool for the fine signal.

PARSERS
-------
The gameserver format is defined in the rulebook (published ~Dec 11 2026). Until then we have:
  parse_lab()   plain text the local lab emits (used by tests + practice)
  parse_json()  common JSON shape: {"tick": N, "teams":[{"team":..,"attack":..,"lost":..,"sla":..}]}
  parse_gcc()   placeholder -- fill in once the rulebook lands. THIS is the only thing that needs
                editing to swap formats.

USAGE
-----
  scoreboard_scraper.py --url http://scoreboard/scoreboard --once             # print one board
  scoreboard_scraper.py --url ... --interval 30 --db defense/scoreboard.db    # loop + persist
  scoreboard_scraper.py --url ... --write --out offense/target_priority.json  # emit priority
  scoreboard_scraper.py --us 127.0.1.1 ...                                    # which team is us
  scoreboard_scraper.py --parser lab|json|gcc                                 # pick parser
  scoreboard_scraper.py --selftest                                            # no network needed

Stdlib only. Writes nothing except the priority file (and its own sqlite db).
"""
from __future__ import annotations
import argparse, io, json, os, re, sqlite3, sys, time, urllib.request
from pathlib import Path


# ---------- parsers (SWAP parse_gcc WHEN THE RULEBOOK LANDS) ----------

def parse_lab(text):
    """Parse the lab's scoreboard, e.g.
        tick 42
        team        attack  flags_lost  sla
        127.0.1.1        5          3   80%
        127.0.1.2        3          7   90%  (patched)
    Returns a dict: {"tick": int, "teams": [{team, attack, lost, sla, flags[]}, ...]}.
    """
    tick = 0
    teams = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"tick\s+(\d+)", line)
        if m:
            tick = int(m.group(1)); continue
        if line.startswith("team"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        name = parts[0]
        try:
            attack = int(parts[1]); lost = int(parts[2]); sla = int(parts[3].rstrip("%"))
        except ValueError:
            continue
        flags = [p.strip("()") for p in parts[4:] if p.startswith("(")]
        teams.append({"team": name, "attack": attack, "lost": lost, "sla": sla, "flags": flags})
    return {"tick": tick, "teams": teams}


def parse_json(text):
    """Common JSON shape (iCTF / FAUST-ish):
         {"tick": N, "teams": [{"team": "<name>", "attack": N, "lost": N, "sla": N, "flags": [..]}]}
    Everything but team is optional. Extra keys are ignored.
    """
    d = json.loads(text)
    out_teams = []
    for t in d.get("teams", []):
        out_teams.append({
            "team": str(t.get("team") or t.get("name") or t.get("id") or "").strip(),
            "attack": int(t.get("attack") or t.get("score") or 0),
            "lost": int(t.get("lost") or t.get("flags_lost") or 0),
            "sla": int(float(t.get("sla") or t.get("availability") or 0)),
            "flags": list(t.get("flags") or []),
        })
    return {"tick": int(d.get("tick") or d.get("round") or 0), "teams": out_teams}


def parse_gcc(text):
    """Placeholder for the GCC Dubai 2026 scoreboard, due in the rulebook ~Dec 11 2026.

    When the rulebook lands, replace this body so it returns the same shape parse_lab() does:
        {"tick": int, "teams": [{"team": str, "attack": int, "lost": int, "sla": int, "flags": [str]}]}

    Until then it tries json first, then lab, so the pipeline keeps working on either format.
    """
    try:
        return parse_json(text)
    except (json.JSONDecodeError, ValueError):
        return parse_lab(text)


PARSERS = {"lab": parse_lab, "json": parse_json, "gcc": parse_gcc}


# ---------- fetch ----------

def fetch(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "scoreboard-scraper/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


# ---------- storage ----------

def db_open(path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(p), timeout=30, isolation_level=None)
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript("""
    CREATE TABLE IF NOT EXISTS snapshots(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      tick INTEGER NOT NULL, ts REAL NOT NULL, team TEXT NOT NULL,
      attack INTEGER NOT NULL, lost INTEGER NOT NULL, sla INTEGER NOT NULL,
      flags TEXT);
    CREATE INDEX IF NOT EXISTS i_snap_team_tick ON snapshots(team, tick);
    CREATE INDEX IF NOT EXISTS i_snap_tick ON snapshots(tick);
    """)
    return con


def save(con, snap, ts=None):
    ts = ts if ts is not None else time.time()
    tick = snap["tick"]
    # don't double-store the same (team, tick) -- re-polling within a tick is normal
    for t in snap["teams"]:
        row = con.execute("SELECT id FROM snapshots WHERE team=? AND tick=?", (t["team"], tick)).fetchone()
        flags = ",".join(t["flags"]) if t.get("flags") else None
        if row:
            con.execute("UPDATE snapshots SET attack=?, lost=?, sla=?, flags=? WHERE id=?",
                        (t["attack"], t["lost"], t["sla"], flags, row[0]))
        else:
            con.execute("INSERT INTO snapshots(tick,ts,team,attack,lost,sla,flags) VALUES(?,?,?,?,?,?,?)",
                        (tick, ts, t["team"], t["attack"], t["lost"], t["sla"], flags))


# ---------- analysis ----------

def analyze(con, us=None, window=5):
    """Window = number of most-recent distinct ticks to consider for deltas.

    Returns a dict:
      tick:        latest tick seen
      teams:       per-team totals and per-window deltas, sorted by attack desc
      targets:     teams ranked best-to-worst as attack targets (high recent bleed, low sla)
      top_attackers: teams ranked by recent attack delta desc
      likely_patched: teams whose attack delta is 0 across the window AND had a positive total
                      before the window (they used to gain, now stopped -- a service of theirs
                      was likely patched by the field)
      our_status:  if --us was set: {rank, attack, lost, sla, lost_delta, attack_delta, bleeding}
    """
    ticks = [r[0] for r in con.execute(
        "SELECT DISTINCT tick FROM snapshots ORDER BY tick DESC LIMIT ?", (window,)).fetchall()]
    if not ticks:
        return {"tick": 0, "teams": [], "targets": [], "top_attackers": [],
                "likely_patched": [], "our_status": None}
    latest = max(ticks)
    oldest_in_window = min(ticks)
    # latest totals per team
    latest_rows = con.execute(
        "SELECT team, attack, lost, sla FROM snapshots WHERE tick=?", (latest,)).fetchall()
    # window-start totals per team (fallback to 0 if a team was absent that tick)
    base_rows = {t: (a, l) for t, a, l in con.execute(
        "SELECT team, attack, lost FROM snapshots WHERE tick=?", (oldest_in_window,)).fetchall()}
    teams = []
    for team, attack, lost, sla in latest_rows:
        ba, bl = base_rows.get(team, (0, 0))
        teams.append({
            "team": team, "attack": attack, "lost": lost, "sla": sla,
            "attack_delta": attack - ba, "lost_delta": lost - bl,
            "window_ticks": len(ticks),
        })
    # overall ranking: by attack total desc, break ties by sla desc
    teams.sort(key=lambda x: (-x["attack"], -x["sla"], x["team"]))
    for i, t in enumerate(teams):
        t["rank"] = i + 1
    # targets: who to hit next -- high recent bleed (lost_delta), then low sla, exclude us
    targets = [t for t in teams if t["team"] != us]
    targets_sorted = sorted(targets, key=lambda x: (-x["lost_delta"], x["sla"], -x["lost"], x["team"]))
    top_attackers = sorted(targets, key=lambda x: (-x["attack_delta"], -x["attack"], x["team"]))
    # likely patched: scored before, NOT scoring in this window
    likely_patched = [t["team"] for t in teams
                      if t["team"] != us and t["attack"] > 0 and t["attack_delta"] == 0
                      and len(ticks) >= 2]
    our_status = None
    if us is not None:
        me = next((t for t in teams if t["team"] == us), None)
        if me:
            our_status = {
                "rank": me["rank"], "attack": me["attack"], "lost": me["lost"], "sla": me["sla"],
                "attack_delta": me["attack_delta"], "lost_delta": me["lost_delta"],
                "bleeding": me["lost_delta"] > 0, "sla_hurting": me["sla"] < 100,
            }
    return {"tick": latest, "window_ticks": len(ticks), "teams": teams, "targets": targets_sorted,
            "top_attackers": top_attackers, "likely_patched": likely_patched,
            "our_status": our_status}


# ---------- priority file ----------

def write_priority(path, report, max_targets=10):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "generated": time.time(),
        "tick": report["tick"], "window_ticks": report.get("window_ticks", 0),
        # ordered list: hit these first
        "targets": [t["team"] for t in report["targets"][:max_targets]],
        # just the names, for display
        "top_attackers": [t["team"] for t in report["top_attackers"][:max_targets]],
        "likely_patched": report["likely_patched"],
        "our_status": report["our_status"],
    }
    p.write_text(json.dumps(data, indent=2))
    return data


# ---------- rendering ----------

def board(report, us=None):
    out = []
    out.append(f"scoreboard  tick={report['tick']}  window={report.get('window_ticks', 0)} ticks")
    out.append(f"{'rank':>4} {'team':16} {'attack':>8} {'Δ':>5} {'lost':>6} {'Δ':>5} {'sla':>4}  flags")
    out.append("-" * 70)
    for t in report["teams"]:
        marker = "*" if t["team"] == us else " "
        flags = ",".join(t.get("flags") or []) if isinstance(t.get("flags"), list) else (t.get("flags") or "")
        out.append(f"{marker}{t['rank']:>3} {t['team'][:16]:16} {t['attack']:>8} "
                   f"{t['attack_delta']:>+5} {t['lost']:>6} {t['lost_delta']:>+5} {t['sla']:>3}%  {flags}")
    out.append("")
    if report["our_status"]:
        us_s = report["our_status"]
        tag = []
        if us_s["bleeding"]:
            tag.append(f"BLEEDING (+{us_s['lost_delta']} lost in window)")
        if us_s["sla_hurting"]:
            tag.append(f"SLA {us_s['sla']}% -- not OK every round")
        out.append(f"US ({us}): rank {us_s['rank']}  attack {us_s['attack']} (+{us_s['attack_delta']})  "
                   f"lost {us_s['lost']} (+{us_s['lost_delta']})  sla {us_s['sla']}%"
                   + ("  ::  " + " · ".join(tag) if tag else ""))
    if report["targets"]:
        out.append("targets (easiest first): " + ", ".join(
            f"{t['team']}(+{t['lost_delta']}/{t['sla']}%)" for t in report["targets"][:5]))
    if report["top_attackers"]:
        out.append("top attackers right now:  " + ", ".join(
            f"{t['team']}(+{t['attack_delta']})" for t in report["top_attackers"][:5]))
    if report["likely_patched"]:
        out.append(f"likely patched by the field: {', '.join(report['likely_patched'][:5])}")
    return "\n".join(out)


# ---------- selftest ----------

def selftest():
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="sbscr-"))
    checks = []
    def ok(name, cond):
        checks.append((name, bool(cond)))

    # 1. lab parser handles the exact lab format, including "(patched)" tags
    lab_text = (
        "tick 42\n"
        "team        attack  flags_lost  sla\n"
        "127.0.1.1        5          3   80%\n"
        "127.0.1.2        3          7   90%\n"
        "127.0.1.3        0          0  100%  (patched)\n"
        "127.0.1.4       12          1  100%\n"
    )
    p = parse_lab(lab_text)
    ok("lab: tick parsed", p["tick"] == 42)
    ok("lab: team count", len(p["teams"]) == 4)
    ok("lab: numeric fields", p["teams"][0] == {"team": "127.0.1.1", "attack": 5, "lost": 3, "sla": 80, "flags": []})
    ok("lab: (patched) kept", "patched" in p["teams"][2]["flags"])

    # 2. json parser accepts the common shape and tolerates missing keys
    j = parse_json(json.dumps({"tick": 7, "teams": [
        {"team": "A", "attack": 2, "lost": 1, "sla": 100},
        {"team": "B", "score": 9, "flags_lost": 3},        # alt key names, missing sla
    ]}))
    ok("json: tick parsed", j["tick"] == 7)
    ok("json: alt keys", j["teams"][1] == {"team": "B", "attack": 9, "lost": 3, "sla": 0, "flags": []})

    # 3. gcc placeholder falls back to lab text and to json
    ok("gcc: falls back to lab", parse_gcc(lab_text)["teams"][0]["team"] == "127.0.1.1")
    ok("gcc: parses json too", parse_gcc('{"tick":3,"teams":[]}')["tick"] == 3)

    # 4. storage + analysis across three ticks: deltas, targets, attribution
    con = db_open(tmp / "s.db")
    save(con, parse_lab(
        "tick 1\nt_a 0 0 100%\nt_b 0 0 100%\nt_c 0 0 100%\nt_d 0 0 100%\n"), ts=1000.0)
    save(con, parse_lab(
        "tick 2\nt_a 2 1 100%\nt_b 1 4 100%\nt_c 5 0 100%\nt_d 0 0 100%\n"), ts=1010.0)
    save(con, parse_lab(
        "tick 3\nt_a 2 3 80%\nt_b 1 9 100%\nt_c 9 0 100%\nt_d 0 0 100%\n"), ts=1020.0)
    r = analyze(con, us="t_a", window=3)
    ok("analysis: tick is latest", r["tick"] == 3)
    # ranking: t_c (9) > t_a (2) >= t_b (1) > t_d (0)
    ok("ranking by attack", [t["team"] for t in r["teams"]] == ["t_c", "t_a", "t_b", "t_d"])
    # our_status (t_a): rank 2, sla 80, lost 3 (from 0 -> 3 across window = bleeding)
    me = r["our_status"]
    ok("us: rank", me["rank"] == 2)
    ok("us: bleeding", me["bleeding"] and me["lost_delta"] == 3)
    ok("us: sla hurting", me["sla_hurting"] and me["sla"] == 80)
    ok("targets exclude us", "t_a" not in [t["team"] for t in r["targets"]])
    ok("top target is t_b", r["targets"][0]["team"] == "t_b")
    ok("top attackers exclude us", "t_a" not in [t["team"] for t in r["top_attackers"]])
    ok("t_c leads attackers", r["top_attackers"][0]["team"] == "t_c" and r["top_attackers"][0]["attack_delta"] == 9)
    # likely_patched: in this 3-tick toy example no team has attack>0 AND attack_delta==0 (we need
    # stop-after-earning for that to trip; see the dedicated case below).
    ok("likely_patched: none here (correct)", r["likely_patched"] == [])

    # 5. patched-detection positive case: team e scored earlier, then flatlined for 2 ticks
    save(con, parse_lab("tick 10\nt_a 2 3 100%\nt_e 50 0 100%\n"), ts=2000.0)
    save(con, parse_lab("tick 11\nt_a 2 3 100%\nt_e 50 0 100%\n"), ts=2010.0)
    save(con, parse_lab("tick 12\nt_a 2 3 100%\nt_e 50 0 100%\n"), ts=2020.0)
    r2 = analyze(con, us="t_a", window=3)
    ok("patched detected", "t_e" in r2["likely_patched"])

    # 6. priority file round-trip
    data = write_priority(tmp / "prio.json", r, max_targets=2)
    ok("priority file has targets", data["targets"][:1] == ["t_b"])
    ok("priority file capped", len(data["targets"]) == 2)
    ok("priority file has us", data["our_status"]["rank"] == 2)
    reread = json.loads((tmp / "prio.json").read_text())
    ok("priority file re-reads", reread["tick"] == 3)

    # 7. rendering is non-empty and references us
    txt = board(r, us="t_a")
    ok("board has our marker", "US (t_a)" in txt and "*  2" in txt)
    ok("board has targets line", "targets (easiest first)" in txt)

    # 8. tolerance: garbage lines ignored; empty response = empty report
    garbage = parse_lab("hello\nworld\ntick abc\n   \n")
    ok("garbage: no crash", garbage["teams"] == [])
    empty = analyze(db_open(tmp / "empty.db"), us="t_a")
    ok("empty db: no crash", empty["tick"] == 0 and empty["teams"] == [])

    # 9. re-storing the same tick updates instead of duplicating
    snaps_before = con.execute("SELECT COUNT(*) FROM snapshots WHERE tick=3").fetchone()[0]
    save(con, parse_lab("tick 3\nt_a 99 99 10%\nt_b 1 9 100%\nt_c 9 0 100%\nt_d 0 0 100%\n"),
         ts=1030.0)
    snaps_after = con.execute("SELECT COUNT(*) FROM snapshots WHERE tick=3").fetchone()[0]
    ok("same tick re-save is UPDATE", snaps_before == snaps_after)
    a_row = con.execute("SELECT attack FROM snapshots WHERE tick=3 AND team='t_a'").fetchone()
    ok("same tick re-save updated values", a_row[0] == 99)

    good = sum(1 for _, p in checks if p)
    for name, p in checks:
        print(f"{'ok ' if p else 'FAIL'} {name}")
    print(f"{good}/{len(checks)} passed")
    return 0 if good == len(checks) else 1


# ---------- main ----------

def main(argv=None):
    E = os.environ.get
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description="poll the gameserver scoreboard and rank targets")
    ap.add_argument("--url", default=E("SCOREBOARD_URL"),
                    help="scoreboard URL (env SCOREBOARD_URL)")
    ap.add_argument("--parser", default=E("SCOREBOARD_PARSER", "gcc"), choices=sorted(PARSERS),
                    help="which parser to use: lab | json | gcc (default gcc, falls back lab/json)")
    ap.add_argument("--db", default=E("SCOREBOARD_DB", str(here / "scoreboard.db")))
    ap.add_argument("--us", default=E("TEAM_IP"),
                    help="our team (ip or name) -- highlight us and compute our_status")
    ap.add_argument("--window", type=int, default=int(E("SCOREBOARD_WINDOW", "5") or 5),
                    help="recent ticks to consider for deltas (default 5)")
    ap.add_argument("--once", action="store_true", help="one fetch, print, optional --write, exit")
    ap.add_argument("--interval", type=float, default=float(E("SCOREBOARD_INTERVAL", "30") or 30))
    ap.add_argument("--write", action="store_true", help="also emit the target-priority JSON")
    ap.add_argument("--out", default=str(here.parent / "offense" / "target_priority.json"))
    ap.add_argument("--max-targets", type=int, default=10)
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        raise SystemExit(selftest())
    if not args.url:
        print("--url (or SCOREBOARD_URL) required", file=sys.stderr); return 2

    parser = PARSERS[args.parser]
    con = db_open(args.db)

    while True:
        try:
            raw = fetch(args.url, timeout=args.timeout)
            snap = parser(raw)
            save(con, snap)
        except Exception as e:
            print(f"warn: fetch/parse failed: {e}", file=sys.stderr)
        report = analyze(con, us=args.us, window=args.window)
        print(board(report, us=args.us), flush=True)
        if args.write:
            data = write_priority(args.out, report, max_targets=args.max_targets)
            print(f"wrote {args.out}: {len(data['targets'])} targets", flush=True)
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
