#!/usr/bin/env python3
"""Local practice game on loopback: mock gameserver + N copies of the toy notes service.
Everything binds to 127.x addresses; nothing leaves this machine.

  python3 lab/lab.py --teams 4 --tick 10 --patched 3
      team i's "vulnbox" = 127.0.1.i:8000        you are team 1
      gameserver         = 127.0.0.1:9000
        GET /flagIds     {"notes": {"127.0.1.2": ["<note id>", ...], ...}}   (last LIFETIME ticks)
        PUT /flags       JSON list, header X-Team-Token: team1  -> [{"flag":..,"msg":..}]
        GET /scoreboard  attack / defense / SLA per team
  --patched 3    team 3 runs the fixed service, so exploits get nothing from it

Then, in other terminals (see lab/README.md):
  set -a; source lab/lab.env; set +a
  python3 offense/runner.py        python3 offense/submitter.py        python3 defense/monitor.py ...
"""
import argparse, http.server, json, os, secrets, string, sys, threading, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import notes_service

ap = argparse.ArgumentParser()
ap.add_argument("--teams", type=int, default=4)
ap.add_argument("--tick", type=float, default=10)
ap.add_argument("--lifetime", type=int, default=5, help="flag lifetime in ticks")
ap.add_argument("--patched", type=int, nargs="*", default=[])
ap.add_argument("--port", type=int, default=9000)
ap.add_argument("--service-port", type=int, default=8000)
args = ap.parse_args()

ip = lambda t: f"127.0.1.{t}"
teams = range(1, args.teams + 1)
lock = threading.Lock()
flags = {}                                   # flag -> (owner team, tick)
flag_ids = {t: [] for t in teams}            # team -> [(tick, note id)]
stolen = set()                               # (flag, attacker)
score = {t: {"attack": 0, "lost": 0, "sla_ok": 0, "sla_total": 0} for t in teams}
tick_no = 0


def http_call(url, data=None, headers=None):
    return urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers or {}), timeout=3).read()


def new_flag():
    return "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(31)) + "="


def checker_loop():
    """Each tick: store a new flag in every team's service through normal use, then read it back."""
    global tick_no
    while True:
        tick_no += 1
        for t in teams:
            base, flag = f"http://{ip(t)}:{args.service_port}", new_flag()
            ok = False
            try:
                token = json.loads(http_call(base + "/register", b""))["token"]
                nid = json.loads(http_call(base + "/note", flag.encode(), {"X-Token": token}))["id"]
                ok = http_call(f"{base}/note/{nid}", headers={"X-Token": token}).decode() == flag
                with lock:
                    flags[flag] = (t, tick_no)
                    flag_ids[t] = [(k, i) for k, i in flag_ids[t] if k > tick_no - args.lifetime] + [(tick_no, nid)]
            except Exception:
                pass
            with lock:
                score[t]["sla_total"] += 1
                score[t]["sla_ok"] += ok
        time.sleep(args.tick)


class Game(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def reply(self, code, obj):
        body = obj.encode() if isinstance(obj, str) else json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        with lock:
            if self.path == "/flagIds":
                return self.reply(200, {"notes": {ip(t): [i for _, i in flag_ids[t]] for t in teams}})
            if self.path == "/scoreboard":
                rows = [f"tick {tick_no}", "team        attack  flags_lost  sla"]
                for t in teams:
                    s = score[t]
                    sla = 100 * s["sla_ok"] // max(1, s["sla_total"])
                    rows.append(f"{ip(t):<11} {s['attack']:>6}  {s['lost']:>10}  {sla:>3}%"
                                + ("  (patched)" if t in args.patched else ""))
                return self.reply(200, "\n".join(rows) + "\n")
        self.reply(404, "not found\n")

    def do_PUT(self):
        token = self.headers.get("X-Team-Token", "")
        if self.path != "/flags" or not token.startswith("team") or not token[4:].isdigit() or int(token[4:]) not in teams:
            return self.reply(403, [{"flag": "", "msg": "invalid team token"}])
        me = int(token[4:])
        try:
            sub = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        except ValueError:
            return self.reply(400, [{"flag": "", "msg": "invalid json"}])
        out = []
        with lock:
            for f in sub[:100]:
                owner, born = flags.get(f, (None, 0))
                if owner is None:
                    msg = "invalid flag"
                elif owner == me:
                    msg = "this is your own flag"
                elif born <= tick_no - args.lifetime:
                    msg = "flag is too old"
                elif (f, me) in stolen:
                    msg = "already submitted"
                else:
                    stolen.add((f, me)); score[me]["attack"] += 1; score[owner]["lost"] += 1
                    msg = "accepted"
                out.append({"flag": f, "msg": msg})
        self.reply(200, out)


for t in teams:
    threading.Thread(target=notes_service.serve(ip(t), args.service_port, t in args.patched).serve_forever, daemon=True).start()
threading.Thread(target=checker_loop, daemon=True).start()
print(f"lab up: {args.teams} teams on 127.0.1.1-{args.teams}:{args.service_port}, gameserver http://127.0.0.1:{args.port} "
      f"(tick {args.tick}s, patched: {args.patched or 'none'})", flush=True)
try:
    http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Game).serve_forever()
except KeyboardInterrupt:
    pass
