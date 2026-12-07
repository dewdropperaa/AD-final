#!/usr/bin/env python3
"""Host watchdog for your own vulnbox: reports anything that CHANGES after the baseline.

Checks every --interval seconds (first pass = baseline, silent):
  listeners   a new listening TCP port
  outbound    the box itself opening a connection to a new remote host (a service should not)
  processes   command lines that look like an interactive / piped shell
  identity    /etc/passwd, shadow, sudoers, every authorized_keys, cron files
  files       code changed, added or removed inside SERVICE_DIRS (data files ignored)
  logins      a new interactive session (who)
  containers  a container appeared, vanished, or changed state (restart loop = crashing service)

  watch_host.py                 # loop, lines also appended to $LOG_DIR/watch_host.log
  watch_host.py --quiet-for 60  # after YOU deploy a patch: suppress file alerts for 60 s
Run as root to see every process and file.
"""
import argparse, glob, hashlib, os, re, subprocess, time

E = os.environ.get
ap = argparse.ArgumentParser()
ap.add_argument("--interval", type=float, default=5)
ap.add_argument("--dirs", nargs="*", default=[d for d in E("SERVICE_DIRS", "").split() if "{{" not in d])
ap.add_argument("--ignore", default=r"\.(db|sqlite3?|log|pid|sock|pyc|tmp|swp)$|flag_ids\.json$|/(data|uploads|tmp|cache|sessions|__pycache__|node_modules|\.git|backups|pcaps|logs)/")
ap.add_argument("--log", default=os.path.join(E("LOG_DIR", "."), "watch_host.log"))
ap.add_argument("--quiet-for", type=float, default=0)
ap.add_argument("--once", action="store_true", help="print the baseline and exit")
args = ap.parse_args()

clean = lambda v: [x for x in v.split() if "{{" not in x]
SERVICE_PORTS = set(clean(E("SERVICE_PORTS", "")))
TRUSTED = set(clean(E("GAMESERVER_IP", "")) + clean(E("ADMIN_IPS", "")))
ignore_re = re.compile(args.ignore)
SHELL_RE = re.compile(r"/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b.*\s-\w*e|\bsocat\b.*\b(exec|system|pty)\b|\b(ba|da|z)?sh\s+-i\b"
                      r"|python\S*\s+-c\s.*\b(socket|pty)\b|\b(curl|wget)\b.*\|\s*(ba|da)?sh\b|base64\s+(-d|--decode).*\|\s*(ba|da)?sh\b"
                      r"|\bmkfifo\b|\bperl\s+-e\s.*socket", re.I)
IDENTITY = ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/crontab", "/root/.ssh/authorized_keys",
            "/home/*/.ssh/authorized_keys", "/etc/cron.d/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*",
            "/etc/sudoers.d/*", "/etc/ssh/sshd_config", "/etc/ld.so.preload", "/root/.bashrc"]
quiet_until = time.time() + args.quiet_for


def sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def listeners():
    return {l.split()[3] for l in sh(["ss", "-tlnH"]).splitlines() if len(l.split()) > 3}


def outbound(listening_ports):
    out = set()
    for l in sh(["ss", "-tnH", "state", "established"]).splitlines():
        p = l.split()
        if len(p) < 4:
            continue
        local, peer = p[-2], p[-1]
        lport, phost = local.rsplit(":", 1)[1], peer.rsplit(":", 1)[0].strip("[]")
        if lport in listening_ports or phost.startswith(("127.", "::1")) or phost in TRUSTED:
            continue  # inbound to one of our listeners, loopback, or a trusted host
        out.add(f"{phost}:{peer.rsplit(':', 1)[1]}")
    return out


def shells():
    found = {}
    for d in glob.glob("/proc/[0-9]*"):
        try:
            cmd = open(d + "/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="ignore").strip()
        except OSError:
            continue
        if cmd and SHELL_RE.search(cmd) and "watch_host.py" not in cmd:
            found[d[6:]] = cmd[:160]
    return found


def identity():
    out = {}
    for pat in IDENTITY:
        for f in glob.glob(pat):
            try:
                out[f] = hashlib.sha1(open(f, "rb").read()).hexdigest()
            except OSError:
                out[f] = "unreadable"
    return out


def files():
    out = {}
    for root in args.dirs:
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if not ignore_re.search(os.path.join(dp, d) + "/")]
            for fn in fns:
                p = os.path.join(dp, fn)
                if ignore_re.search(p):
                    continue
                try:
                    st = os.stat(p)
                    out[p] = (st.st_mtime_ns, st.st_size, st.st_mode)
                except OSError:
                    pass
    return out


def logins():
    return {" ".join(l.split()[:2] + l.split()[4:5]) for l in sh(["who"]).splitlines() if l.strip()}


def containers():
    return dict(l.split(" ", 1) for l in sh(["docker", "ps", "-a", "--format", "{{.Names}} {{.State}}"]).splitlines() if " " in l)


def emit(sev, msg):
    line = f"{time.strftime('%H:%M:%S')} {sev} {msg}"
    print(line, flush=True)
    try:
        with open(args.log, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def snapshot():
    ls = listeners()
    return {"listen": ls, "out": outbound({a.rsplit(":", 1)[1] for a in ls}), "shell": shells(),
            "ident": identity(), "files": files(), "login": logins(), "cont": containers()}


prev = snapshot()
emit("INFO", f"baseline: {len(prev['listen'])} listeners, {len(prev['files'])} watched files, "
             f"{len(prev['ident'])} identity files, {len(prev['cont'])} containers")
for addr in sorted(prev["listen"]):
    if SERVICE_PORTS and addr.rsplit(":", 1)[1] not in SERVICE_PORTS | {"22"} and not addr.startswith(("127.", "[::1]")):
        emit("WARN", f"LISTENER at baseline not in SERVICE_PORTS: {addr}")
for pid, cmd in prev["shell"].items():
    emit("CRIT", f"SHELL-LIKE process already running pid={pid}: {cmd}")
if args.once:
    raise SystemExit

while True:
    time.sleep(args.interval)
    cur = snapshot()
    for a in sorted(cur["listen"] - prev["listen"]):
        emit("CRIT", f"NEW LISTENER {a}")
    for a in sorted(prev["listen"] - cur["listen"]):
        emit("WARN", f"LISTENER GONE {a}")
    for a in sorted(cur["out"] - prev["out"]):
        emit("WARN", f"OUTBOUND connection from this box to {a}")
    for pid in cur["shell"].keys() - prev["shell"].keys():
        emit("CRIT", f"SHELL-LIKE process pid={pid}: {cur['shell'][pid]}")
    for f in sorted(cur["ident"].keys() | prev["ident"].keys()):
        if cur["ident"].get(f) != prev["ident"].get(f):
            emit("CRIT", f"IDENTITY FILE CHANGED {f}")
    if time.time() >= quiet_until:
        changed = [f for f in cur["files"].keys() | prev["files"].keys() if cur["files"].get(f) != prev["files"].get(f)]
        for f in sorted(changed)[:10]:
            what = "ADDED" if f not in prev["files"] else "REMOVED" if f not in cur["files"] else "MODIFIED"
            emit("CRIT" if what == "ADDED" else "WARN", f"FILE {what} {f}")
        if len(changed) > 10:
            emit("WARN", f"FILE ... and {len(changed) - 10} more changes")
    for s in sorted(cur["login"] - prev["login"]):
        emit("WARN", f"NEW LOGIN {s}")
    for name in sorted(cur["cont"].keys() | prev["cont"].keys()):
        a, b = prev["cont"].get(name), cur["cont"].get(name)
        if a != b:
            emit("CRIT" if b in (None, "exited", "restarting", "dead") else "WARN", f"CONTAINER {name}: {a} -> {b}")
    prev = cur
