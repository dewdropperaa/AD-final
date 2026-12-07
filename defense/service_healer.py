#!/usr/bin/env python3
"""
service_healer.py  --  keep your scored services ALIVE, automatically.

WHY THIS EXISTS
---------------
In attack-defense CTF, availability is a MULTIPLIER on your whole score. A service that is
DOWN for several rounds costs you far more than a few stolen flags. During the game everyone's
head is buried in code, and nobody notices a service crashed 4 rounds ago. This script notices
in seconds and brings it back up for you.

WHAT IT DOES (the only fix that is safe to automate)
----------------------------------------------------
  * Every few seconds it checks each service port (like monitor.py does).
  * If a service stops answering for a few checks in a row, it runs that service's RESTART
    command for you, logs it, and rings the alert.
  * That's it. A restart of a crashed service does NOT lose flags (your data stays in its
    volume / mounted folder). So this is safe to do automatically.

WHAT IT DELIBERATELY DOES *NOT* DO (because it would lose you points)
--------------------------------------------------------------------
  * It never patches code  -> a bad auto-patch can break the service. Humans patch.
  * It never blocks traffic -> a bad auto-block can hit the game checker = you go DOWN.
  * It never restores or rolls back DATA -> that deletes flags = CORRUPT.
  * It refuses any restart command that deletes docker volumes (same guard as deploy_patch.sh).

HOW TO USE IT
-------------
  1. Tell it how to restart each service. Make a file  defense/restart.txt  with one line per
     service:   <port>   <restart command>
     Example:
         8080   docker compose -f /root/svc1/docker-compose.yml restart
         1337   docker compose -f /root/svc2/docker-compose.yml restart web
     (Use `docker compose restart` -- it keeps data. NEVER `down -v`.)

  2. Run it (reads VULNBOX_IP + SERVICE_PORTS from config.env):
         python3 defense/service_healer.py
     Safe practice first (shows what it WOULD do, restarts nothing):
         python3 defense/service_healer.py --dry-run
     Check once and exit (for scripts/tests):
         python3 defense/service_healer.py --once

  If a port has no line in restart.txt, the healer only ALERTS for it (never guesses a command).
"""

import argparse
import os
import socket
import subprocess
import time

# ---- settings, all overridable on the command line -------------------------------------------
ap = argparse.ArgumentParser()
ap.add_argument("--host", default=os.environ.get("VULNBOX_IP", "127.0.0.1"),
                help="box address (default: VULNBOX_IP from config.env)")
ap.add_argument("--ports", nargs="+", type=int,
                default=[int(p) for p in os.environ.get("SERVICE_PORTS", "").split() if p.isdigit()],
                help="service ports (default: SERVICE_PORTS from config.env)")
ap.add_argument("--restart-file", default=os.path.join(os.path.dirname(__file__), "restart.txt"),
                help="file mapping 'port  restart command' (default: defense/restart.txt)")
ap.add_argument("--interval", type=float, default=5, help="seconds between checks (default 5)")
ap.add_argument("--fails", type=int, default=3,
                help="consecutive DOWN checks before restarting (default 3, avoids blips)")
ap.add_argument("--cooldown", type=float, default=60,
                help="min seconds between two restarts of the same service (default 60)")
ap.add_argument("--log", default=os.path.join(os.environ.get("LOG_DIR", "logs"), "healer.log"))
ap.add_argument("--dry-run", action="store_true", help="show what it would do, restart nothing")
ap.add_argument("--once", action="store_true", help="check every service once, then exit")
args = ap.parse_args()

if "{{" in str(args.host):          # config.env not filled in yet -> fall back to loopback
    args.host = "127.0.0.1"
if not args.ports:
    ap.error("no ports: set SERVICE_PORTS in config.env, or pass --ports")

# restart commands that would DELETE your flags: refuse them outright (same spirit as deploy_patch.sh)
DESTRUCTIVE = (" down -v", " down --volumes", "volume rm", "volume prune", "system prune", " rm -rf ")


def load_restarts(path):
    """Read 'port  command' lines from restart.txt. Blank lines and #comments are ignored."""
    table = {}
    if not os.path.exists(path):
        return table
    for raw in open(path):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)          # split on first run of whitespace
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        table[int(parts[0])] = parts[1]
    return table


def log(line):
    """Print to the screen (with a bell on bad news) and append to logs/healer.log."""
    stamp = time.strftime("%H:%M:%S")
    text = f"{stamp} {line}"
    bad = (" DOWN" in line) or ("CRIT" in line) or ("WARN" in line)
    print(("\a" if bad else "") + text, flush=True)
    try:
        os.makedirs(os.path.dirname(args.log) or ".", exist_ok=True)
        with open(args.log, "a") as f:
            f.write(text + "\n")
    except OSError:
        pass


def is_up(port):
    """A service is 'up' if it accepts a TCP connection. (Simple on purpose.)"""
    try:
        socket.create_connection((args.host, port), timeout=3).close()
        return True
    except OSError:
        return False


def restart(port, command):
    """Run the service's restart command, unless it looks destructive or we're in dry-run."""
    if any(bad in f" {command} " for bad in DESTRUCTIVE):
        log(f"CRIT healer: REFUSING restart for :{port} -- command would delete flag data: {command}")
        return
    if args.dry_run:
        log(f"WARN healer: [dry-run] would restart :{port} with -> {command}")
        return
    log(f"WARN healer: :{port} is DOWN -> restarting now: {command}")
    try:
        r = subprocess.run(command, shell=True, timeout=120, capture_output=True, text=True)
        tail = (r.stdout + r.stderr).strip().splitlines()[-3:]
        if r.returncode == 0:
            log(f"OK   healer: restart command for :{port} finished (rc=0)")
        else:
            log(f"CRIT healer: restart command for :{port} FAILED (rc={r.returncode}) -- needs a human. "
                + (" | ".join(tail) if tail else ""))
    except subprocess.TimeoutExpired:
        log(f"CRIT healer: restart command for :{port} timed out -- needs a human")


def main():
    restarts = load_restarts(args.restart_file)
    log(f"OK   healer: watching {args.host} ports {args.ports} "
        f"({'DRY-RUN, no restarts' if args.dry_run else 'will auto-restart on crash'}); "
        f"{len(restarts)} restart command(s) loaded")

    fails = {p: 0 for p in args.ports}      # how many checks in a row this port has been down
    last_restart = {p: 0.0 for p in args.ports}
    was_up = {p: True for p in args.ports}

    while True:
        for p in args.ports:
            up = is_up(p)

            if up:
                if not was_up[p]:
                    log(f"OK   healer: :{p} is back UP")
                was_up[p] = True
                fails[p] = 0
                continue

            # service is down
            was_up[p] = False
            fails[p] += 1
            if fails[p] == 1:
                log(f"WARN healer: :{p} not answering (check 1/{args.fails})")

            if fails[p] >= args.fails:
                if p not in restarts:
                    log(f"CRIT healer: :{p} is DOWN and has no restart command in "
                        f"{os.path.basename(args.restart_file)} -- a human must restart it")
                    fails[p] = 0            # don't spam; alert again only after it recovers
                elif time.time() - last_restart[p] < args.cooldown:
                    pass                   # we restarted recently; give it time to come up
                else:
                    restart(p, restarts[p])
                    last_restart[p] = time.time()
                    fails[p] = 0           # reset; next loop re-checks whether it worked

        if args.once:
            down = [p for p in args.ports if not is_up(p)]
            raise SystemExit(1 if down else 0)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
