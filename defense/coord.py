#!/usr/bin/env python3
"""
coord.py  --  team coordination: patch-ticket queue + per-service deploy lock + service status.

WHY THIS EXISTS
---------------
Five players, five services, 6 hours. The two things that go wrong in attack-defense are:
  (a) two players patching the same service at the same time (one overwrites the other's work,
      or restart races leave the port CORRUPT for a round);
  (b) Traffic spots a leak but nobody acts on it because the message got lost in chat.

This is the single shared place both go through:
  - TICKETS      a short queue of "this service has a bug" / "this attack worked on us",
                 written by Traffic/owners, picked up by Ops.
  - LOCKS        before anyone restarts or deploys a patch on a service, they take the lock
                 for that service. deploy_patch.sh checks it when LOCK=1 is set; the lock has
                 a TTL so a crashed holder never permanently blocks the service.
  - STATUS       one line per service: current health (OK/MUMBLE/CORRUPT/DOWN), owner, note.
                 Coach keeps this open; everyone glances at it between rounds.

Stdlib only. One SQLite file (the "board") that lives on the vulnbox and that the whole team
reads/writes from. Not a decision maker: real patches still need a human keypress -- this just
stops two humans pressing at the same time.

USAGE
-----
  coord.py ticket open --svc svc1 --title "idor in /note" [--prio hi] [--body ...] [--pcap p.pcap]
  coord.py ticket list [--svc svc1] [--status open] [--json]
  coord.py ticket take <id> [--as NAME]
  coord.py ticket done <id> [--note ...] | fail <id> [--note ...]
  coord.py lock acquire <svc> --holder NAME [--ttl 300] [--note ...]
  coord.py lock release <svc> --holder NAME
  coord.py lock status [<svc>] [--json]
  coord.py svc set <svc> [--port N] [--owner NAME] [--status OK|MUMBLE|CORRUPT|DOWN] [--note ...]
  coord.py svc list [--json]
  coord.py board                                   # one screen, everything
  coord.py serve --port 9001 [--bind 127.0.0.1]    # tiny read-only HTML dashboard, auto-refresh
  coord.py --selftest

A fresh board lives at defense/coord.db (override with --db or COORD_DB).
"""
from __future__ import annotations
import argparse, html, http.server, json, os, socket, sqlite3, sys, threading, time, urllib.parse
from pathlib import Path

VALID_STATUS = ("OK", "MUMBLE", "CORRUPT", "DOWN", "UNKNOWN")
VALID_PRIO = ("hi", "med", "lo")
TICKET_STATES = ("open", "claimed", "done", "failed")


# ---------- storage ----------

def db_open(path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(p), timeout=30, isolation_level=None)   # autocommit
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=5000")
    con.executescript("""
    CREATE TABLE IF NOT EXISTS tickets(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      svc TEXT NOT NULL, title TEXT NOT NULL, body TEXT, prio TEXT NOT NULL DEFAULT 'med',
      status TEXT NOT NULL DEFAULT 'open', assignee TEXT, pcap TEXT,
      created REAL NOT NULL, updated REAL NOT NULL, note TEXT);
    CREATE INDEX IF NOT EXISTS i_tickets_status ON tickets(status, prio, id);
    CREATE TABLE IF NOT EXISTS locks(
      svc TEXT PRIMARY KEY, holder TEXT NOT NULL, acquired REAL NOT NULL,
      ttl REAL NOT NULL, note TEXT);
    CREATE TABLE IF NOT EXISTS services(
      name TEXT PRIMARY KEY, port INTEGER, owner TEXT,
      status TEXT NOT NULL DEFAULT 'UNKNOWN', last_check REAL, note TEXT);
    """)
    return con


def now():
    return time.time()


# ---------- tickets ----------

def ticket_open(con, svc, title, body=None, prio="med", pcap=None):
    prio = (prio or "med").lower()
    if prio not in VALID_PRIO:
        raise ValueError(f"bad prio {prio!r}, want one of {VALID_PRIO}")
    if not svc or not title:
        raise ValueError("svc and title required")
    t = now()
    cur = con.execute(
        "INSERT INTO tickets(svc,title,body,prio,created,updated,pcap) VALUES(?,?,?,?,?,?,?)",
        (svc, title, body, prio, t, t, pcap))
    return cur.lastrowid


def _ticket_row(con, tid):
    r = con.execute("SELECT id,svc,title,body,prio,status,assignee,pcap,created,updated,note "
                    "FROM tickets WHERE id=?", (tid,)).fetchone()
    if not r:
        raise LookupError(f"no ticket #{tid}")
    k = ("id", "svc", "title", "body", "prio", "status", "assignee", "pcap", "created", "updated", "note")
    return dict(zip(k, r))


def ticket_take(con, tid, holder):
    r = _ticket_row(con, tid)
    if r["status"] in ("done", "failed"):
        raise ValueError(f"#{tid} is already {r['status']}")
    con.execute("UPDATE tickets SET status='claimed', assignee=?, updated=? WHERE id=?",
                (holder, now(), tid))


def ticket_close(con, tid, final, note=None):
    if final not in ("done", "failed"):
        raise ValueError("final must be 'done' or 'failed'")
    _ticket_row(con, tid)
    con.execute("UPDATE tickets SET status=?, updated=?, note=COALESCE(?,note) WHERE id=?",
                (final, now(), note, tid))


def ticket_list(con, svc=None, status=None):
    sql = ("SELECT id,svc,title,prio,status,assignee,created,updated,pcap FROM tickets "
           "WHERE 1=1")
    args = []
    if svc:
        sql += " AND svc=?"; args.append(svc)
    if status:
        sql += " AND status=?"; args.append(status)
    # open items first, then by prio weight then by id
    prio_weight = {"hi": 0, "med": 1, "lo": 2}
    rows = con.execute(sql, args).fetchall()
    def key(r):
        st, pr = r[4], r[3]
        return (0 if st in ("open", "claimed") else 1, prio_weight.get(pr, 3), r[0])
    rows = sorted(rows, key=key)
    k = ("id", "svc", "title", "prio", "status", "assignee", "created", "updated", "pcap")
    return [dict(zip(k, r)) for r in rows]


# ---------- locks ----------

def _lock_row(con, svc):
    r = con.execute("SELECT svc,holder,acquired,ttl,note FROM locks WHERE svc=?", (svc,)).fetchone()
    if not r:
        return None
    return {"svc": r[0], "holder": r[1], "acquired": r[2], "ttl": r[3], "note": r[4],
            "expires": r[2] + r[3], "expired": now() > r[2] + r[3]}


def lock_acquire(con, svc, holder, ttl=300.0, note=None):
    """Return (True, info) on success, (False, info) if someone else holds a live lock.

    Re-taking your own lock extends it (same holder = idempotent refresh).
    An expired lock is taken over silently.
    """
    if not svc or not holder:
        raise ValueError("svc and holder required")
    cur = _lock_row(con, svc)
    t = now()
    if cur and cur["holder"] != holder and not cur["expired"]:
        return False, cur
    con.execute("INSERT INTO locks(svc,holder,acquired,ttl,note) VALUES(?,?,?,?,?) "
                "ON CONFLICT(svc) DO UPDATE SET holder=excluded.holder, acquired=excluded.acquired, "
                "ttl=excluded.ttl, note=excluded.note", (svc, holder, t, ttl, note))
    return True, _lock_row(con, svc)


def lock_release(con, svc, holder):
    """Release only if we hold it (or it has expired). Returns True if a lock was removed."""
    cur = _lock_row(con, svc)
    if not cur:
        return False
    if cur["holder"] != holder and not cur["expired"]:
        raise PermissionError(f"lock on {svc} is held by {cur['holder']!r}, not {holder!r}")
    con.execute("DELETE FROM locks WHERE svc=?", (svc,))
    return True


def lock_list(con):
    rows = con.execute("SELECT svc FROM locks ORDER BY svc").fetchall()
    return [_lock_row(con, r[0]) for r in rows]


# ---------- services ----------

def svc_set(con, name, port=None, owner=None, status=None, note=None):
    if not name:
        raise ValueError("name required")
    if status is not None and status not in VALID_STATUS:
        raise ValueError(f"status must be one of {VALID_STATUS}")
    cur = con.execute("SELECT port,owner,status,note FROM services WHERE name=?", (name,)).fetchone()
    if cur:
        p, o, s, n = cur
        con.execute("UPDATE services SET port=?, owner=?, status=?, last_check=?, note=? WHERE name=?",
                    (port if port is not None else p, owner if owner is not None else o,
                     status if status is not None else s, now() if status is not None else None,
                     note if note is not None else n, name))
    else:
        con.execute("INSERT INTO services(name,port,owner,status,last_check,note) VALUES(?,?,?,?,?,?)",
                    (name, port, owner, status or "UNKNOWN",
                     now() if status else None, note))


def svc_list(con):
    rows = con.execute("SELECT name,port,owner,status,last_check,note FROM services ORDER BY name").fetchall()
    k = ("name", "port", "owner", "status", "last_check", "note")
    return [dict(zip(k, r)) for r in rows]


# ---------- rendering ----------

def _fmt_age(t):
    if not t:
        return "-"
    s = max(0, int(now() - t))
    if s < 90:
        return f"{s}s"
    if s < 90 * 60:
        return f"{s // 60}m"
    return f"{s // 3600}h"


def board_text(con):
    out = []
    svcs = svc_list(con)
    locks = {l["svc"]: l for l in lock_list(con)}
    open_tix = ticket_list(con, status=None)
    open_count = {}
    for t in open_tix:
        if t["status"] in ("open", "claimed"):
            open_count[t["svc"]] = open_count.get(t["svc"], 0) + 1
    out.append("SERVICES")
    out.append(f"{'name':12} {'port':>5} {'owner':10} {'status':8} {'age':>4} {'lock':24} tix")
    out.append("-" * 78)
    if not svcs:
        out.append("(no services registered -- use `coord.py svc set ...`)")
    for s in svcs:
        lk = locks.get(s["name"])
        lk_s = "-"
        if lk:
            tag = "EXPIRED" if lk["expired"] else "held"
            lk_s = f"{lk['holder']} ({tag}, {_fmt_age(lk['acquired'])} ago)"
        out.append(f"{s['name'][:12]:12} {str(s['port'] or '-'):>5} {(s['owner'] or '-')[:10]:10} "
                   f"{s['status']:8} {_fmt_age(s['last_check']):>4} {lk_s[:24]:24} "
                   f"{open_count.get(s['name'], 0)}")
    out.append("")
    out.append("TICKETS (open + claimed)")
    out.append(f"{'id':>3} {'svc':10} {'prio':4} {'status':8} {'assignee':10} {'age':>4}  title")
    out.append("-" * 78)
    shown = [t for t in open_tix if t["status"] in ("open", "claimed")]
    if not shown:
        out.append("(nothing in the queue)")
    for t in shown:
        out.append(f"{t['id']:>3} {t['svc'][:10]:10} {t['prio']:4} {t['status']:8} "
                   f"{(t['assignee'] or '-')[:10]:10} {_fmt_age(t['created']):>4}  {t['title'][:40]}")
    out.append("")
    out.append("LOCKS")
    for lk in lock_list(con):
        tag = "EXPIRED" if lk["expired"] else "held"
        out.append(f"  {lk['svc']:12} {lk['holder']:10} {tag:8} ttl={int(lk['ttl'])}s "
                   f"acq={_fmt_age(lk['acquired'])} ago · {lk['note'] or ''}")
    if not lock_list(con):
        out.append("  (no locks held)")
    return "\n".join(out)


# ---------- HTTP (read-only dashboard) ----------

def _html_page(con, token):
    esc = html.escape
    svcs = svc_list(con)
    locks = {l["svc"]: l for l in lock_list(con)}
    tix = ticket_list(con)
    open_count = {}
    for t in tix:
        if t["status"] in ("open", "claimed"):
            open_count[t["svc"]] = open_count.get(t["svc"], 0) + 1
    rows_s = []
    for s in svcs:
        lk = locks.get(s["name"])
        cls = {"OK": "ok", "MUMBLE": "warn", "CORRUPT": "bad", "DOWN": "bad"}.get(s["status"], "")
        lk_s = "-"
        if lk:
            tag = "EXPIRED" if lk["expired"] else "held"
            lk_s = f"{esc(lk['holder'])} ({tag}, {_fmt_age(lk['acquired'])} ago)"
        rows_s.append(
            f"<tr><td>{esc(s['name'])}</td><td>{s['port'] or ''}</td>"
            f"<td>{esc(s['owner'] or '')}</td>"
            f"<td class='{cls}'>{esc(s['status'])}</td>"
            f"<td>{_fmt_age(s['last_check'])}</td>"
            f"<td>{lk_s}</td><td>{open_count.get(s['name'], 0)}</td></tr>")
    rows_t = []
    shown = [t for t in tix if t["status"] in ("open", "claimed")]
    for t in shown:
        rows_t.append(
            f"<tr><td>#{t['id']}</td><td>{esc(t['svc'])}</td>"
            f"<td class='p-{esc(t['prio'])}'>{esc(t['prio'])}</td>"
            f"<td>{esc(t['status'])}</td>"
            f"<td>{esc(t['assignee'] or '')}</td>"
            f"<td>{_fmt_age(t['created'])}</td>"
            f"<td>{esc(t['title'])}</td></tr>")
    css = ("body{font:14px/1.4 system-ui,sans-serif;margin:16px;max-width:1000px}"
           "h1{font-size:16px;margin:12px 0 4px}"
           "table{border-collapse:collapse;width:100%;margin-bottom:12px}"
           "th,td{border:1px solid #ccc;padding:3px 6px;text-align:left;font-size:13px}"
           "th{background:#eee}.ok{color:#080;font-weight:bold}"
           ".warn{color:#a60;font-weight:bold}.bad{color:#c00;font-weight:bold}"
           ".p-hi{color:#c00;font-weight:bold}.p-med{color:#a60}.p-lo{color:#888}"
           ".foot{color:#888;font-size:12px}")
    body = (
        f"<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=5>"
        f"<title>coord board</title><style>{css}</style>"
        f"<h1>services</h1>"
        f"<table><tr><th>name</th><th>port</th><th>owner</th><th>status</th>"
        f"<th>age</th><th>lock</th><th>open tix</th></tr>"
        + ("".join(rows_s) or "<tr><td colspan=7><i>no services registered</i></td></tr>")
        + "</table>"
        f"<h1>tickets (open + claimed)</h1>"
        f"<table><tr><th>id</th><th>svc</th><th>prio</th><th>status</th>"
        f"<th>assignee</th><th>age</th><th>title</th></tr>"
        + ("".join(rows_t) or "<tr><td colspan=7><i>queue empty</i></td></tr>")
        + "</table>"
        f"<p class=foot>read-only; auto-refresh 5s; use coord.py CLI to change. "
        f"token path = /{esc(token)}/</p>")
    return body.encode()


def _run_server(con, bind, port, token):
    page_lock = threading.Lock()

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def do_GET(self):
            parts = [p for p in self.path.split("?")[0].split("/") if p]
            if not parts or parts[0] != token:
                self.send_response(404); self.end_headers(); return
            with page_lock:
                try:
                    body = _html_page(con, token)
                except Exception as e:
                    body = f"<pre>board error: {html.escape(str(e))}</pre>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer((bind, port), H)
    host = bind if bind != "0.0.0.0" else "127.0.0.1"
    print(f"coord board: http://{host}:{srv.server_address[1]}/{token}/ (ctrl-c to stop)",
          flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


# ---------- selftest ----------

def selftest():
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="coord-"))
    con = db_open(tmp / "c.db")
    checks = []
    def ok(name, cond):
        checks.append((name, bool(cond)))

    # tickets
    tid = ticket_open(con, "svc1", "idor in /note", prio="hi", body="GET /note/<id>", pcap="p.pcap")
    ok("ticket id returned", isinstance(tid, int) and tid > 0)
    rows = ticket_list(con, status="open")
    ok("open ticket listed", len(rows) == 1 and rows[0]["title"].startswith("idor"))
    ticket_take(con, tid, "ops")
    ok("ticket claimed", ticket_list(con, status="claimed")[0]["assignee"] == "ops")
    ticket_close(con, tid, "done", note="patched + deployed")
    ok("ticket closed", ticket_list(con, status="done")[0]["id"] == tid)
    ok("open queue now empty", ticket_list(con, status="open") == [])
    # bad inputs
    bad = 0
    for args in (("", "x"), ("svc", ""), ("svc", "x", None, "WRONG")):
        try:
            ticket_open(con, *args)
        except ValueError:
            bad += 1
    ok("ticket_open validates inputs", bad == 3)
    # ordering: hi before med before lo
    a = ticket_open(con, "svc2", "a", prio="lo")
    b = ticket_open(con, "svc2", "b", prio="hi")
    c = ticket_open(con, "svc2", "c", prio="med")
    ordered = [t["id"] for t in ticket_list(con, svc="svc2")]
    ok("priority ordering", ordered == [b, c, a])

    # locks
    ok1, _ = lock_acquire(con, "svc1", "alice", ttl=5)
    ok("alice takes lock", ok1)
    ok2, cur = lock_acquire(con, "svc1", "bob", ttl=5)
    ok("bob refused while alice holds", not ok2 and cur["holder"] == "alice")
    ok3, _ = lock_acquire(con, "svc1", "alice", ttl=10, note="refresh")
    ok("same holder re-acquires (refresh)", ok3)
    try:
        lock_release(con, "svc1", "bob"); released_by_bob = True
    except PermissionError:
        released_by_bob = False
    ok("release refuses non-holder", not released_by_bob)
    ok("alice releases", lock_release(con, "svc1", "alice"))
    ok("lock gone", _lock_row(con, "svc1") is None)
    # expiry: short ttl, then takeover
    lock_acquire(con, "svc3", "alice", ttl=0.01)
    time.sleep(0.05)
    row = _lock_row(con, "svc3")
    ok("expiry visible", row and row["expired"])
    ok4, _ = lock_acquire(con, "svc3", "carol", ttl=5)
    ok("expired lock taken over", ok4 and _lock_row(con, "svc3")["holder"] == "carol")
    # release of expired lock by other person allowed (housekeeping)
    time.sleep(0.01)
    lock_acquire(con, "svc4", "alice", ttl=0.01)
    time.sleep(0.05)
    ok("expired lock released by anyone", lock_release(con, "svc4", "zoe"))

    # services
    svc_set(con, "svc1", port=8080, owner="ops", status="OK")
    svc_set(con, "svc1", status="MUMBLE", note="checker fails /note")
    s = svc_list(con)
    ok("svc list has one entry", len(s) == 1 and s[0]["status"] == "MUMBLE" and s[0]["note"].startswith("checker"))
    try:
        svc_set(con, "svc1", status="BOGUS"); bad_status = False
    except ValueError:
        bad_status = True
    ok("svc rejects bad status", bad_status)

    # board text renders
    text = board_text(con)
    ok("board mentions svc1", "svc1" in text)
    ok("board mentions tickets header", "TICKETS" in text)

    # HTML page renders without script injection
    svc_set(con, "evil<svc>", status="OK")
    ticket_open(con, "evil<svc>", "<script>alert(1)</script>", prio="hi")
    body = _html_page(con, token="tok").decode()
    ok("html has no raw script tag", "<script>alert(1)" not in body)
    ok("html escapes service name", "evil&lt;svc&gt;" in body)

    good = sum(1 for _, p in checks if p)
    for name, p in checks:
        print(f"{'ok ' if p else 'FAIL'} {name}")
    print(f"{good}/{len(checks)} passed")
    return 0 if good == len(checks) else 1


# ---------- CLI ----------

def _print_json(obj):
    print(json.dumps(obj, indent=2, default=str))


def main(argv=None):
    E = os.environ.get
    ap = argparse.ArgumentParser(description="team coordination: tickets, deploy locks, service status")
    ap.add_argument("--db", default=E("COORD_DB", str(Path(__file__).resolve().parent / "coord.db")))
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    t = sub.add_parser("ticket")
    ts = t.add_subparsers(dest="action", required=False)
    o = ts.add_parser("open")
    o.add_argument("--svc", required=True); o.add_argument("--title", required=True)
    o.add_argument("--body"); o.add_argument("--prio", default="med", choices=VALID_PRIO)
    o.add_argument("--pcap")
    l = ts.add_parser("list")
    l.add_argument("--svc"); l.add_argument("--status"); l.add_argument("--json", action="store_true")
    tk = ts.add_parser("take"); tk.add_argument("id", type=int); tk.add_argument("--as", dest="holder", required=True)
    d = ts.add_parser("done"); d.add_argument("id", type=int); d.add_argument("--note")
    f = ts.add_parser("fail"); f.add_argument("id", type=int); f.add_argument("--note")

    k = sub.add_parser("lock")
    ks = k.add_subparsers(dest="action", required=False)
    a = ks.add_parser("acquire"); a.add_argument("svc"); a.add_argument("--holder", required=True)
    a.add_argument("--ttl", type=float, default=300.0); a.add_argument("--note")
    r = ks.add_parser("release"); r.add_argument("svc"); r.add_argument("--holder", required=True)
    s = ks.add_parser("status"); s.add_argument("svc", nargs="?"); s.add_argument("--json", action="store_true")

    v = sub.add_parser("svc")
    vs = v.add_subparsers(dest="action", required=False)
    vst = vs.add_parser("set"); vst.add_argument("name")
    vst.add_argument("--port", type=int); vst.add_argument("--owner")
    vst.add_argument("--status", choices=VALID_STATUS); vst.add_argument("--note")
    vl = vs.add_parser("list"); vl.add_argument("--json", action="store_true")

    sub.add_parser("board")

    srv = sub.add_parser("serve")
    srv.add_argument("--port", type=int, default=9001); srv.add_argument("--bind", default="127.0.0.1")
    srv.add_argument("--token", default=E("COORD_TOKEN"))

    args = ap.parse_args(argv)
    if args.selftest:
        raise SystemExit(selftest())
    if not args.cmd:
        ap.print_help(); return 2
    con = db_open(args.db)

    try:
        if args.cmd == "ticket":
            if args.action == "open":
                tid = ticket_open(con, args.svc, args.title, body=args.body, prio=args.prio, pcap=args.pcap)
                print(f"#{tid} open [{args.prio}] {args.svc}: {args.title}")
            elif args.action == "list" or args.action is None:
                rows = ticket_list(con, svc=getattr(args, "svc", None), status=getattr(args, "status", None))
                if getattr(args, "json", False):
                    _print_json(rows); return 0
                if not rows:
                    print("(empty)"); return 0
                for r in rows:
                    print(f"#{r['id']:>3} {r['svc']:10} {r['prio']:4} {r['status']:8} "
                          f"{(r['assignee'] or '-'):10} {_fmt_age(r['created']):>4}  {r['title']}")
            elif args.action == "take":
                ticket_take(con, args.id, args.holder); print(f"#{args.id} claimed by {args.holder}")
            elif args.action == "done":
                ticket_close(con, args.id, "done", note=args.note); print(f"#{args.id} done")
            elif args.action == "fail":
                ticket_close(con, args.id, "failed", note=args.note); print(f"#{args.id} failed")
            else:
                raise SystemExit(f"unknown ticket action: {args.action}")

        elif args.cmd == "lock":
            if args.action == "acquire":
                okx, info = lock_acquire(con, args.svc, args.holder, ttl=args.ttl, note=args.note)
                if okx:
                    print(f"lock on {args.svc}: acquired by {args.holder} for {int(args.ttl)}s")
                    return 0
                age = _fmt_age(info["acquired"])
                print(f"lock on {args.svc}: HELD by {info['holder']} ({age} ago, ttl={int(info['ttl'])}s, "
                      f"note={info['note'] or ''}) -- refused", file=sys.stderr)
                return 10
            if args.action == "release":
                try:
                    did = lock_release(con, args.svc, args.holder)
                except PermissionError as e:
                    print(str(e), file=sys.stderr); return 11
                print(f"lock on {args.svc}: {'released' if did else 'nothing to release'}")
            elif args.action == "status" or args.action is None:
                if getattr(args, "svc", None):
                    info = _lock_row(con, args.svc)
                    if getattr(args, "json", False):
                        _print_json(info); return 0
                    if not info:
                        print(f"{args.svc}: no lock")
                    else:
                        tag = "EXPIRED" if info["expired"] else "held"
                        print(f"{args.svc}: {tag} by {info['holder']} ({_fmt_age(info['acquired'])} ago, "
                              f"ttl={int(info['ttl'])}s)")
                else:
                    infos = lock_list(con)
                    if getattr(args, "json", False):
                        _print_json(infos); return 0
                    if not infos:
                        print("(no locks)"); return 0
                    for info in infos:
                        tag = "EXPIRED" if info["expired"] else "held"
                        print(f"  {info['svc']:12} {info['holder']:10} {tag:8} "
                              f"{_fmt_age(info['acquired']):>4} ago")

        elif args.cmd == "svc":
            if args.action == "set":
                svc_set(con, args.name, port=args.port, owner=args.owner, status=args.status, note=args.note)
                print(f"{args.name}: saved")
            elif args.action == "list" or args.action is None:
                rows = svc_list(con)
                if getattr(args, "json", False):
                    _print_json(rows); return 0
                if not rows:
                    print("(no services registered)"); return 0
                for r in rows:
                    print(f"  {r['name']:12} :{r['port'] or '-':<5} {r['status']:8} "
                          f"owner={r['owner'] or '-':10} {r['note'] or ''}")

        elif args.cmd == "board":
            print(board_text(con))

        elif args.cmd == "serve":
            tok = args.token or _mk_token()
            _run_server(con, args.bind, args.port, tok)

        else:
            raise SystemExit(f"unknown command: {args.cmd}")

    except (ValueError, LookupError) as e:
        print(f"error: {e}", file=sys.stderr); return 2

    return 0


def _mk_token():
    # short, url-safe, unguessable -- enough to stop drive-by hits on the LAN
    import secrets
    return secrets.token_urlsafe(8)


if __name__ == "__main__":
    raise SystemExit(main())
