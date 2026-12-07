#!/usr/bin/env python3
"""Service health monitor. Bell + log on every state change. States: UP, MUMBLE, DOWN.

A port that accepts connections is not a passing checker, so add a functional check per service:

  monitor.py                                   # TCP only, VULNBOX_IP + SERVICE_PORTS from env
  monitor.py --http 8080=/api/health           # GET must answer below HTTP 500, else MUMBLE
  monitor.py --http 8080=/login=Sign in        # ...and the body must contain "Sign in"
  monitor.py --cmd 1337="python3 my_check.py"  # your own check script; non-zero exit = MUMBLE
  monitor.py --disk /                          # warn when a filesystem passes 90% (logs/pcaps fill it)
"""
import argparse, os, shutil, socket, subprocess, time, urllib.error, urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("--host", default=os.environ.get("VULNBOX_IP", "127.0.0.1"))
ap.add_argument("--ports", nargs="+", type=int,
                default=[int(p) for p in os.environ.get("SERVICE_PORTS", "").split() if p.isdigit()])
ap.add_argument("--http", action="append", default=[], metavar="PORT=/path[=text]")
ap.add_argument("--cmd", action="append", default=[], metavar="PORT=command")
ap.add_argument("--disk", action="append", default=[])
ap.add_argument("--interval", type=float, default=10)
ap.add_argument("--log", default="monitor.log")
ap.add_argument("--once", action="store_true")
args = ap.parse_args()
if "{{" in args.host:
    args.host = "127.0.0.1"
http = {int(p): rest.split("=", 1) for p, rest in (x.split("=", 1) for x in args.http)}
cmds = {int(p): c for p, c in (x.split("=", 1) for x in args.cmd)}
ports = sorted(set(args.ports) | set(http) | set(cmds))
if not ports:
    ap.error("no ports: set SERVICE_PORTS or pass --ports/--http/--cmd")


def check(port):
    try:
        socket.create_connection((args.host, port), timeout=3).close()
    except OSError:
        return "DOWN"
    if port in http:
        path, *want = http[port]
        try:
            body = urllib.request.urlopen(f"http://{args.host}:{port}{path}", timeout=5).read()
        except urllib.error.HTTPError as e:
            if e.code >= 500:
                return "MUMBLE"
            body = e.read()
        except OSError:
            return "MUMBLE"
        if want and want[0].encode() not in body:
            return "MUMBLE"
    if port in cmds:
        try:
            if subprocess.run(cmds[port], shell=True, timeout=20, capture_output=True,
                              env=dict(os.environ, CHECK_HOST=args.host, CHECK_PORT=str(port))).returncode:
                return "MUMBLE"
        except subprocess.TimeoutExpired:
            return "MUMBLE"
    return "UP"


def emit(key, value, bad):
    line = f"{time.strftime('%H:%M:%S')} {key} {value}"
    print(("\a" if bad else "") + line, flush=True)
    with open(args.log, "a") as f:
        f.write(line + "\n")


state = {}
while True:
    for p in ports:
        now = check(p)
        if state.get(p) != now:
            emit(f"{args.host}:{p}", now, now != "UP")
            state[p] = now
    for d in args.disk:
        full = shutil.disk_usage(d).used / shutil.disk_usage(d).total > 0.9
        if state.get(d) != full:
            emit(f"disk {d}", "OVER 90%" if full else "ok", full)
            state[d] = full
    if args.once:
        raise SystemExit(0 if all(state[p] == "UP" for p in ports) else 1)
    time.sleep(args.interval)
