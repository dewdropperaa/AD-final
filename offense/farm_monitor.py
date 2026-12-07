#!/usr/bin/env python3
"""
farm_monitor.py  --  watch which exploits are still EARNING, and stop wasting the submit budget
                     on the ones other teams have patched.

WHY THIS EXISTS
---------------
The submit rate is capped (SUBMIT_BATCH flags per SUBMIT_MIN_INTERVAL). Early in the game every
exploit works; as teams patch, some of yours quietly die -- but the runner keeps collecting their
(now worthless) flags and the submitter keeps spending quota submitting them, where they come back
"old"/"invalid". That quota should go to the exploits still scoring. Normally a human stares at
`submitter.py --stats` to notice. This does it for you.

WHAT IT DOES
------------
Reads the flags db (what the runner collected + how the submitter classified each flag) and, per
exploit over a recent window, works out a state:

  EARNING   accepted flags in the window              -> keep, ranked by accept rate
  PATCHED   used to score, but lately only rejections -> others patched it: PAUSE it
  DEAD      only ever got rejections                  -> never worked here: PAUSE it
  NEW       collecting, nothing classified back yet   -> leave it, too early to judge
  IDLE      not collecting anything right now         -> leave it (target down? flag-ids stale?)

It prints a board (best earners first) and, with --write, saves offense/exploit_priority.json with
a `paused` list. submitter.py reads that file and SKIPS paused exploits -- their flags stay pending
(never dropped), so the whole budget goes to what still works. Unpause simply by the exploit earning
again (next --write clears it) or by deleting the file.

  python3 offense/farm_monitor.py                 # one board, from offense/flags.db
  python3 offense/farm_monitor.py --write         # also write the pause list the submitter obeys
  python3 offense/farm_monitor.py --loop          # refresh; bell when an exploit newly dies
  python3 offense/farm_monitor.py --window 600    # "recent" = last 600s (tune to ~3 ticks)
  python3 offense/farm_monitor.py --selftest      # no db/network needed

Read-only against the db except for the priority file it writes. Stdlib only.
"""
import argparse, json, os, sqlite3, time
from pathlib import Path

REJECT = ("old", "dup", "invalid", "own")  # submitter.classify() statuses that mean "did not score"


def health(db, now, window):
    """Return {exploit: dict(state, acc, rej, pend, total_acc, rate, last_acc)} from the flags db."""
    rows = db.execute("SELECT exploit, status, ts FROM flags").fetchall()
    ex = {}
    for name, status, ts in rows:
        e = ex.setdefault(name, {"acc": 0, "rej": 0, "pend": 0, "total_acc": 0, "coll": 0,
                                 "last_acc": 0.0, "recent_coll": 0})
        recent = ts is not None and (now - ts) <= window
        e["coll"] += 1
        if recent:
            e["recent_coll"] += 1
        if status == "accepted":
            e["total_acc"] += 1
            e["last_acc"] = max(e["last_acc"], ts or 0.0)
            if recent:
                e["acc"] += 1
        elif status in REJECT:
            if recent:
                e["rej"] += 1
        elif status == "pending":
            if recent:
                e["pend"] += 1
    mins = max(window / 60.0, 1e-9)
    for name, e in ex.items():
        if e["acc"] > 0:
            e["state"] = "EARNING"
        elif e["recent_coll"] == 0:
            e["state"] = "IDLE"
        elif e["total_acc"] > 0 and e["rej"] > 0:
            e["state"] = "PATCHED"      # scored before, now only rejections in the window
        elif e["total_acc"] == 0 and e["rej"] > 0:
            e["state"] = "DEAD"         # never scored, only rejections
        else:
            e["state"] = "NEW"          # collecting, not classified back yet
        e["rate"] = e["acc"] / mins
    return ex


def rank(ex):
    order = {"EARNING": 0, "NEW": 1, "IDLE": 2, "PATCHED": 3, "DEAD": 4}
    return sorted(ex.items(), key=lambda kv: (order[kv[1]["state"]], -kv[1]["rate"], kv[0]))


def paused_of(ex):
    return sorted(n for n, e in ex.items() if e["state"] in ("PATCHED", "DEAD"))


def board(ex, window):
    out = [f"exploit                        state     acc/rej/pend  total  acc/min   note",
           f"-" * 78]
    for name, e in rank(ex):
        note = {"EARNING": "keep", "PATCHED": "others patched -> PAUSE", "DEAD": "never scored -> PAUSE",
                "NEW": "too early", "IDLE": "not collecting"}[e["state"]]
        out.append(f"{name[:30]:30.30} {e['state']:8} {e['acc']:4}/{e['rej']:3}/{e['pend']:4}"
                   f"   {e['total_acc']:5}  {e['rate']:6.2f}   {note}")
    paused = paused_of(ex)
    out.append("")
    out.append(f"window {int(window)}s · earning {sum(e['state']=='EARNING' for e in ex.values())}"
               f" · paused {len(paused)}" + (": " + ", ".join(paused) if paused else ""))
    return "\n".join(out)


def write_priority(path, ex, window, now):
    data = {"generated": now, "window_sec": window,
            "paused": paused_of(ex),
            "weights": {n: round(e["rate"], 3) for n, e in ex.items()}}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=2))
    return data


def selftest():
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="farmmon-"))
    db = sqlite3.connect(tmp / "f.db")
    db.execute("CREATE TABLE flags(flag TEXT PRIMARY KEY, team TEXT, exploit TEXT, ts REAL, status TEXT, response TEXT)")
    now = time.time()
    rows = []
    # earner: recent accepts
    rows += [(f"A{i}", "t", "svc1_good", now - 30, "accepted", "ok") for i in range(5)]
    # patched: scored earlier (old ts, accepted) but recent ones only rejected
    rows += [(f"B{i}", "t", "svc2_patched", now - 5000, "accepted", "ok") for i in range(3)]
    rows += [(f"C{i}", "t", "svc2_patched", now - 20, "old", "too old") for i in range(4)]
    # dead: only rejections, never scored
    rows += [(f"D{i}", "t", "svc3_dead", now - 20, "invalid", "unknown flag") for i in range(3)]
    # new: collected recently, nothing classified yet
    rows += [(f"E{i}", "t", "svc4_new", now - 10, "pending", None) for i in range(2)]
    # idle: only old collection, nothing recent
    rows += [(f"F{i}", "t", "svc5_idle", now - 9000, "accepted", "ok") for i in range(2)]
    db.executemany("INSERT INTO flags VALUES(?,?,?,?,?,?)", rows)
    db.commit()
    ex = health(db, now, window=600)
    checks = [
        ("earner is EARNING", ex["svc1_good"]["state"] == "EARNING"),
        ("earner rate > 0", ex["svc1_good"]["rate"] > 0),
        ("patched detected", ex["svc2_patched"]["state"] == "PATCHED"),
        ("dead detected", ex["svc3_dead"]["state"] == "DEAD"),
        ("new not paused", ex["svc4_new"]["state"] == "NEW"),
        ("idle detected", ex["svc5_idle"]["state"] == "IDLE"),
        ("paused = patched+dead only", paused_of(ex) == ["svc2_patched", "svc3_dead"]),
        ("ranking puts earner first", rank(ex)[0][0] == "svc1_good"),
    ]
    data = write_priority(tmp / "prio.json", ex, 600, now)
    reread = json.loads((tmp / "prio.json").read_text())
    checks.append(("priority file round-trips", reread["paused"] == ["svc2_patched", "svc3_dead"]))
    checks.append(("earner has a weight", reread["weights"]["svc1_good"] > 0))
    ok = True
    for name, passed in checks:
        print(f"{'ok ' if passed else 'FAIL'} {name}")
        ok = ok and passed
    return 0 if ok else 1


def main():
    E = os.environ.get
    ap = argparse.ArgumentParser(description="exploit-health monitor and submit-budget guard")
    ap.add_argument("--db", default=E("FLAGS_DB", "offense/flags.db"))
    ap.add_argument("--priority", default=E("EXPLOIT_PRIORITY", "offense/exploit_priority.json"))
    ap.add_argument("--window", type=float, default=float(E("FARM_WINDOW", "600") or 600),
                    help="seconds counted as 'recent' (tune to ~3 ticks)")
    ap.add_argument("--write", action="store_true", help="write the pause list the submitter obeys")
    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--interval", type=float, default=30)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        raise SystemExit(selftest())

    if not Path(args.db).exists():
        raise SystemExit(f"no flags db yet: {args.db} (the runner makes it once it collects a flag)")
    db = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True, timeout=30)

    last_bad = set()
    while True:
        now = time.time()
        ex = health(db, now, args.window)
        print(board(ex, args.window) + "\n", flush=True)
        if args.write:
            data = write_priority(args.priority, ex, args.window, now)
            print(f"wrote {args.priority}: paused {data['paused'] or '(none)'}", flush=True)
        bad = {n for n, e in ex.items() if e["state"] in ("PATCHED", "DEAD")}
        for n in sorted(bad - last_bad):
            print(f"\a{time.strftime('%H:%M:%S')} exploit {n} stopped scoring ({ex[n]['state']})", flush=True)
        last_bad = bad
        if not args.loop:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
