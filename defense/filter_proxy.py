#!/usr/bin/env python3
"""Inline TCP filter for one service (stdlib only).

Put it in front of a service: rebind the service to an internal port, let this listen on the
public one. Client bytes matching a rule close the connection; flags leaving are logged.

  filter_proxy.py --listen 8080 --upstream 127.0.0.1:18080 --rules defense/rules.txt
  filter_proxy.py ... --dry-run        # log matches, block nothing (start here)

rules file: one Python regex per line, '#' comments. Reloaded automatically when it changes.
"""
import argparse, os, re, socket, sys, threading, time, urllib.parse

ap = argparse.ArgumentParser()
ap.add_argument("--listen", type=int, required=True)
ap.add_argument("--upstream", required=True, help="host:port")
ap.add_argument("--rules", default=os.path.join(os.path.dirname(__file__), "rules.txt"))
ap.add_argument("--flag-regex", default=os.environ.get("FLAG_REGEX", ""))
ap.add_argument("--trusted", default=os.environ.get("GAMESERVER_IP", ""), help="never filtered")
ap.add_argument("--dry-run", action="store_true")
ap.add_argument("--log", default=os.path.join(os.environ.get("LOG_DIR", "."), "filter_proxy.log"))
args = ap.parse_args()

uhost, uport = args.upstream.rsplit(":", 1)
flag_re = re.compile(args.flag_regex.encode()) if args.flag_regex and "{{" not in args.flag_regex else None
rules, rules_mtime, lock = [], 0.0, threading.Lock()


def log(msg):
    line = f"{time.strftime('%H:%M:%S')} {msg}"
    print(line, flush=True)
    with lock, open(args.log, "a") as f:
        f.write(line + "\n")


def load_rules():
    global rules, rules_mtime
    try:
        m = os.path.getmtime(args.rules)
    except OSError:
        return
    if m == rules_mtime:
        return
    new = []
    for ln in open(args.rules, "rb").read().splitlines():
        ln = ln.strip()
        if ln and not ln.startswith(b"#"):
            try:
                new.append(re.compile(ln))
            except re.error as e:
                log(f"BAD RULE {ln!r}: {e}")
    rules, rules_mtime = new, m
    log(f"loaded {len(new)} rules")


def pipe(src, dst, peer, inbound, filtered):
    buf = b""
    try:
        while data := src.recv(65536):
            # shortcut: keeps an 8 KiB window, so a payload split across more than that slips through
            buf = (buf + data)[-8192:]
            if inbound and filtered:
                # also match the URL-decoded form, so %2e%2e%2f cannot dodge a rule written for ../
                dec = urllib.parse.unquote_to_bytes(buf.replace(b"+", b" "))
                hit = next((r for r in rules if r.search(buf) or r.search(dec)), None)
                if hit:
                    log(f"{'WOULD-BLOCK' if args.dry_run else 'BLOCK'} {peer} rule={hit.pattern!r}")
                    if not args.dry_run:
                        break
            elif not inbound and filtered and flag_re and flag_re.search(buf):
                log(f"FLAG-OUT {peer}")  # a non-checker client received a flag
                buf = b""
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


def handle(client, addr):
    load_rules()
    try:
        up = socket.create_connection((uhost, int(uport)), timeout=5)
        up.settimeout(None)
    except OSError as e:
        log(f"UPSTREAM-DOWN {e}")
        client.close()
        return
    filtered = addr[0] != args.trusted
    threading.Thread(target=pipe, args=(client, up, addr[0], True, filtered), daemon=True).start()
    threading.Thread(target=pipe, args=(up, client, addr[0], False, filtered), daemon=True).start()


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", args.listen))
srv.listen(512)
load_rules()
log(f"listening :{args.listen} -> {args.upstream} dry_run={args.dry_run}")
try:
    while True:
        c, a = srv.accept()
        threading.Thread(target=handle, args=(c, a), daemon=True).start()
except KeyboardInterrupt:
    sys.exit(0)
