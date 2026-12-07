#!/usr/bin/env python3
"""One alert feed for the whole kit: follows every tool's log, colours by severity, rings on CRIT.

  alerts.py                     # follows $LOG_DIR/*.log (files that appear later are picked up)
  alerts.py --from-start        # replay existing content first
  alerts.py --min WARN          # hide INFO / OK

Repeats of the same alert inside --window seconds are collapsed into one "(xN)" line so a flood
cannot scroll a different alert off the screen. Everything shown is also written to alerts.log.
Inside tmux, CRIT alerts also flash in the status line of every window.
"""
import argparse, glob, os, re, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--dir", default=os.environ.get("LOG_DIR", "."))
ap.add_argument("--min", default="INFO", choices=["INFO", "OK", "WARN", "CRIT"])
ap.add_argument("--window", type=float, default=20)
ap.add_argument("--from-start", action="store_true")
ap.add_argument("--once", action="store_true", help="process what is there and exit (for tests)")
ap.add_argument("--no-bell", action="store_true")
ap.add_argument("--no-log", action="store_true", help="another alerts.py already writes alerts.log")
args = ap.parse_args()

# first match wins
RULES = [
    ("CRIT", r"\bCRIT\b|\bLEAK\b|FLAG-OUT|\bDOWN\b|UPSTREAM-DOWN|STILL DOWN|OVER 90%|auto-reverted|ADCTF-PAT"),
    ("WARN", r"\bWARN(ING)?\b|MUMBLE|\bBLOCK\b|WOULD-BLOCK|BAD RULE|submit failed|flag ids fetch failed|: 0/\d+ teams|rolling back"
             r"|'(invalid|unknown)': \d+|\b[1-9]\d* errors"),
    ("OK", r"\bUP\b|accepted|\bok\b|rolled back, service is up|[1-9]\d* new flags"),
    ("INFO", r"."),
]
RULES = [(s, re.compile(r)) for s, r in RULES]
# (pattern, why, do). Groups from the pattern fill {1} {2} ... in both texts. First match wins.
HINTS = [(re.compile(a), b, c) for a, b, c in [
    (r"LEAK .*IP \S+\.(\d+) > (\S+)\.\d+:", "a flag left service port {1} towards {2}: that client is reading flags through a bug (under NAT this can also be the checker)",
     "defense/pcap_search.py pcaps/*.pcap --flag-out --port {1} --show   -> shows the request and its nature; then defense/block.sh '<bytes unique to it>' and patch"),
    (r"FLAG-OUT (\S+)", "a flag was sent to {1} through the filter proxy", "defense/pcap_search.py pcaps/*.pcap --flag-out --show ; then defense/block.sh --proxy '<regex>'"),
    (r"(WOULD-)?BLOCK (\S+) rule=(.*)", "filter rule {3} matched traffic from {2}", "watch the scoreboard one tick: if SLA drops the rule also hits the checker -> delete that line from defense/rules.txt"),
    (r":(\d+) DOWN", "service on port {1} is not answering: SLA is being lost every tick", "restart the service; if a patch broke it: defense/backup.sh list ; defense/backup.sh restore <tgz> <dir>"),
    (r":(\d+) MUMBLE", "port {1} answers but the functional check fails: the checker will fail too", "undo the last patch or filter rule for this service; check its logs"),
    (r"NEW LISTENER (\S+)", "a new port opened on this box at {1}: a bind shell or backdoor unless you just started something", "sudo ss -tlnp | grep '{1}'   -> gives the pid ; ps -fp <pid> ; kill <pid>"),
    (r"LISTENER at baseline.*: (\S+)", "{1} was already open and is not a declared service", "sudo ss -tlnp | grep '{1}' ; if it is not needed stop it, if it is a service add its port to SERVICE_PORTS"),
    (r"OUTBOUND connection from this box to (\S+):(\d+)", "this box opened a connection to {1} port {2}: reverse shell or data leaving, unless a service really calls out", "sudo ss -tnp | grep '{1}'   -> pid ; ps -fp <pid> ; kill <pid> ; then find the entry point with pcap_search"),
    (r"SHELL-LIKE process.*pid=(\d+)", "process {1} looks like an interactive or piped shell: someone has code execution", "ps -fp {1} ; kill -9 {1} ; then pcap_search --flag-out --show to find which service let them in"),
    (r"IDENTITY FILE CHANGED (\S+)", "{1} changed: a new user, SSH key, cron job or sudo rule = persistence", "inspect {1} now; remove what you did not add; run passwd"),
    (r"FILE (ADDED|MODIFIED|REMOVED) (\S+)", "service code {1}: {2}. If nobody on the team just patched, it is a planted file or tampering", "less {2} ; to undo: defense/backup.sh list ; defense/backup.sh restore <tgz> <dir>"),
    (r"CONTAINER (\S+): \S+ -> (\S+)", "container {1} is now {2}: crashed service = SLA loss", "docker logs --tail 50 {1} ; docker compose -f <file> up -d"),
    (r"NEW LOGIN (.*)", "new session on this box: {1}", "who ; if it is not a teammate: passwd, clean ~/.ssh/authorized_keys, pkill -KILL -t <tty>"),
    (r"(\S+): 0/\d+ teams", "exploit {1} got no flags from anyone: patched everywhere, or it broke", "offense/runner.py --test <a team ip> --only {1}"),
    (r"submit failed", "gameserver not reachable; flags stay queued and are retried", "check SUBMIT_URL / VPN; nothing is lost until flags expire"),
    (r"OVER 90%", "disk almost full: services and captures will start failing", "rm the oldest files in pcaps/ ; truncate large logs"),
    (r"lm9edem: (.*)", "health check failed: {1}", "./lm9edem health   (prints the fix for each failed line)"),
]]


def hint(text):
    for rx, why, do in HINTS:
        m = rx.search(text)
        if m:
            g = [m.group(0)] + [x or "" for x in m.groups()]
            fill = lambda t: re.sub(r"\{(\d)\}", lambda k: g[int(k.group(1))], t)
            return fill(why), fill(do)
    return None


RANK = {"INFO": 0, "OK": 1, "WARN": 2, "CRIT": 3}
COLOR = {"CRIT": "\033[1;97;41m", "WARN": "\033[1;33m", "OK": "\033[32m", "INFO": "\033[2m"}
SKIP = {"alerts.log"}
own_log = os.path.join(args.dir, "alerts.log")
offsets, seen = {}, {}  # path -> byte offset ; key -> [first shown ts, suppressed count, sev, src, text]


def out(sev, src, text, count=0):
    stamp = time.strftime("%H:%M:%S")
    suffix = f"  (x{count} more in {args.window:.0f}s)" if count else ""
    tty = sys.stdout.isatty()
    line = f"{stamp} {sev:<4} [{src}] {text}{suffix}"
    print((COLOR[sev] + line + "\033[0m") if tty else line, flush=True)
    if not args.no_log:
        with open(own_log, "a") as f:
            f.write(line + "\n")
    h = hint(text) if sev in ("CRIT", "WARN") and not count else None
    if h:
        extra = f"         why: {h[0]}\n         do:  {h[1]}"
        print(extra, flush=True)
        if not args.no_log:
            with open(own_log, "a") as f:
                f.write(extra + "\n")
    if sev == "CRIT" and not count:
        if not args.no_bell:
            sys.stdout.write("\a"); sys.stdout.flush()
        if os.environ.get("NOTIFY_WALL") == "1":  # reaches every logged-in terminal, also outside tmux
            subprocess.run(["wall", f"lm9edem CRIT [{src}] {text[:160]}"], capture_output=True)
        if os.environ.get("TMUX"):
            subprocess.run(["tmux", "display-message", "-d", "4000", f"CRIT [{src}] {text[:120]}"], capture_output=True)


def handle(src, raw):
    text = re.sub(r"^\d\d:\d\d:\d\d(\.\d+)?\s+", "", raw.strip().lstrip("\a"))
    if not text:
        return
    sev = next(s for s, r in RULES if r.search(text))
    if RANK[sev] < RANK[args.min]:
        return
    key = (src, sev, re.sub(r"\d+", "#", text)[:90])  # same alert, different numbers -> same key
    now = time.time()
    hit = seen.get(key)
    if hit and now - hit[0] < args.window:
        hit[1] += 1
        return
    seen[key] = [now, 0, sev, src, text]
    out(sev, src, text)


def flush_collapsed(force=False):
    now = time.time()
    for key, (t0, n, sev, src, text) in list(seen.items()):
        if force or now - t0 >= args.window:
            if n:
                out(sev, src, text, n)
            del seen[key]


def poll():
    for path in sorted(glob.glob(os.path.join(args.dir, "*.log"))):
        name = os.path.basename(path)
        if name in SKIP:
            continue
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        if path not in offsets:
            offsets[path] = 0 if (args.from_start or started) else size  # files born later are read whole
        if size < offsets[path]:
            offsets[path] = 0  # truncated / rotated
        if size == offsets[path]:
            continue
        with open(path, "rb") as f:
            f.seek(offsets[path])
            chunk = f.read()
        cut = chunk.rfind(b"\n") + 1  # only whole lines
        offsets[path] += cut
        for line in chunk[:cut].decode(errors="ignore").splitlines():
            handle(name[:-4], line)


os.makedirs(args.dir, exist_ok=True)
started = False
poll()
started = True
if args.once:
    flush_collapsed(force=True)
    raise SystemExit
print(f"alerts: following {args.dir}/*.log  (min {args.min}, collapse window {args.window:.0f}s)", flush=True)
try:
    while True:
        time.sleep(0.5)
        poll()
        flush_collapsed()
except KeyboardInterrupt:
    pass
