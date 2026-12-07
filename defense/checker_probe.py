#!/usr/bin/env python3
"""
checker_probe.py  --  prove a service is REALLY OK, the way the jury checker does.

WHY THIS EXISTS
---------------
monitor.py tells you a port is open. The jury does something harder: it STORES a flag in your
service and, a few rounds later, READS IT BACK. You score OK only if both work. So a service can
have its port wide open and still be:

  * MUMBLE  -- it answers, but store-then-read does not round-trip (a bad patch broke a route,
               a dependency is down, it returns the wrong thing).
  * CORRUPT -- it works for NEW flags, but flags stored earlier are GONE (a rebuild wiped the
               volume, someone restored data, the DB was reset). This is the silent score-killer:
               the port is up, monitor.py is green, and you are losing points every round.

This probe does exactly what the checker does, so you see MUMBLE/CORRUPT in SECONDS instead of
finding out from the scoreboard a round later. It is the strong health check that
service_healer.py and deploy_patch.sh lean on.

WHAT IT DOES EACH ROUND, PER SERVICE
------------------------------------
  1. TCP connect. No connection -> DOWN.
  2. Store a fresh, unique probe token (a harmless flag-shaped string of OUR own -- never a real
     scored flag) and get back its id.  Store fails -> MUMBLE.
  3. Read that token straight back.  Missing/garbled -> MUMBLE.
  4. Remember (id, token) so later rounds can re-read it.
  5. Re-read a sample of tokens we stored in earlier rounds (only ones younger than the flag
     lifetime -- older ones are allowed to have expired). If a service that just passed steps 2-3
     has LOST one of those -> CORRUPT.

It prints one line per state change (bell on anything not UP), like monitor.py. With --once it
makes a single pass and exits 0 only if every probed service is UP -- that is what deploy_patch.sh
uses to roll back a patch that passes the port check but fails the checker.

CONFIG  (defense/probes.txt, one line per service)
--------------------------------------------------
  Built-in REST prober (covers most web services: register? -> POST a flag -> GET it back):

    <port> http store=/note read=/note/{id}
    <port> http register=/register token_key=token token_header=X-Token \
                store=/note store_method=POST id_key=id read=/note/{id} expect={flag}

      register       optional path POSTed first; the token in its JSON reply is reused
      token_key      JSON key holding that token                      (default: token)
      token_header   send the token as this request header            (default: none)
      store          path the flag is POSTed to                       (required)
      store_method   POST or PUT                                       (default: POST)
      store_ct       Content-Type for the store body                  (default: text/plain)
      id_key         JSON key in the store reply that is the id; if omitted, the whole reply
                     body (trimmed) is used as the id
      read           path to GET the flag back; {id} and {token} are filled in   (required)
      expect         text the read body must contain; {flag} and {id} are filled in
                                                                       (default: {flag})

  Escape hatch for anything not shaped like that (raw TCP, a DB, a custom protocol): run YOUR
  own tiny script, which the probe drives in two modes via the environment.

    <port> cmd python3 defense/probes/svc2_probe.py

      the command is run with:  PROBE_MODE=store|read  FLAG=<token>  PROBE_ID=<id, read mode>
                                CHECK_HOST=<host>  CHECK_PORT=<port>
      store mode: store FLAG in the service, print its id on stdout, exit 0.
      read  mode: read the item for PROBE_ID, exit 0 ONLY if FLAG is in it.

USAGE
-----
  python3 defense/checker_probe.py                      # loop, read defense/probes.txt, VULNBOX_IP from env
  python3 defense/checker_probe.py --once               # one pass; exit 0 iff all UP (for scripts)
  python3 defense/checker_probe.py --once --port 8080   # just one service (deploy_patch.sh uses this)
  python3 defense/checker_probe.py --selftest           # no network; prove UP/MUMBLE/CORRUPT/DOWN logic

Run it from the START of the game (in the defense screen) so it builds up a history of stored
tokens -- only then can the CORRUPT check catch a rebuild that wiped your flags.
Stdlib only. Loopback-safe. Reads/writes nothing but its own small state file (logs/probe_state.json).
"""
import argparse, json, os, secrets, socket, subprocess, sys, time, urllib.error, urllib.request
from pathlib import Path


# ----------------------------------------------------------------------------- config parsing
def parse_probes(text):
    """probes.txt -> {port: spec dict}. Ignores blank lines and # comments; supports trailing '\\'."""
    specs = {}
    # join continuation lines ending in backslash
    joined, buf = [], ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        joined.append(buf)
        buf = ""
    if buf:
        joined.append(buf)
    for line in joined:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2 or not parts[0].isdigit():
            raise ValueError(f"probes.txt: bad line (need '<port> http|cmd ...'): {line!r}")
        port, kind = int(parts[0]), parts[1]
        if kind == "http":
            kv = {}
            for tok in parts[2:]:
                if "=" not in tok:
                    raise ValueError(f"probes.txt: expected key=value, got {tok!r} on: {line!r}")
                k, v = tok.split("=", 1)
                kv[k] = v
            if "store" not in kv or "read" not in kv:
                raise ValueError(f"probes.txt: http probe for :{port} needs both store= and read=")
            kv.setdefault("store_method", "POST")
            kv.setdefault("store_ct", "text/plain")
            kv.setdefault("token_key", "token")
            kv.setdefault("expect", "{flag}")
            specs[port] = {"kind": "http", **kv}
        elif kind == "cmd":
            cmd = line.split(None, 2)[2] if len(parts) > 2 else ""
            if not cmd:
                raise ValueError(f"probes.txt: cmd probe for :{port} needs a command")
            specs[port] = {"kind": "cmd", "cmd": cmd}
        else:
            raise ValueError(f"probes.txt: unknown probe kind {kind!r} (use http or cmd): {line!r}")
    return specs


# ----------------------------------------------------------------------------- the two probers
def _http_req(url, method="GET", data=None, headers=None, ct=None, timeout=5):
    h = dict(headers or {})
    if ct:
        h["Content-Type"] = ct
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.getcode(), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def http_store(host, port, spec, flag, timeout):
    """Return the id of the stored flag, or raise on failure."""
    base = f"http://{host}:{port}"
    headers = {}
    if spec.get("register"):
        code, body = _http_req(base + spec["register"], "POST", b"", timeout=timeout)
        if code >= 400:
            raise RuntimeError(f"register HTTP {code}")
        tok = json.loads(body or b"{}").get(spec["token_key"])
        if not tok:
            raise RuntimeError("register gave no token")
        if spec.get("token_header"):
            headers[spec["token_header"]] = tok
        spec["_token"] = tok  # reuse the same token for the read
    code, body = _http_req(base + spec["store"], spec["store_method"], flag.encode(),
                           headers=headers, ct=spec["store_ct"], timeout=timeout)
    if code >= 400:
        raise RuntimeError(f"store HTTP {code}")
    if spec.get("id_key"):
        nid = json.loads(body or b"{}").get(spec["id_key"])
        if nid is None:
            raise RuntimeError(f"store reply had no {spec['id_key']!r}")
        return str(nid)
    return (body or b"").decode(errors="ignore").strip()


def http_read(host, port, spec, flag, nid, timeout):
    """Return True iff the flag reads back from id nid."""
    base = f"http://{host}:{port}"
    headers = {}
    tok = spec.get("_token")
    if tok and spec.get("token_header"):
        headers[spec["token_header"]] = tok
    path = spec["read"].replace("{id}", nid).replace("{token}", tok or "")
    code, body = _http_req(base + path, "GET", headers=headers, timeout=timeout)
    if code >= 400:
        return False
    want = spec["expect"].replace("{flag}", flag).replace("{id}", nid)
    return want.encode() in (body or b"")


def cmd_run(spec, host, port, mode, flag, nid, timeout):
    env = dict(os.environ, PROBE_MODE=mode, FLAG=flag, CHECK_HOST=host, CHECK_PORT=str(port))
    if nid is not None:
        env["PROBE_ID"] = nid
    try:
        r = subprocess.run(spec["cmd"], shell=True, timeout=timeout, capture_output=True, env=env)
    except subprocess.TimeoutExpired:
        raise RuntimeError("probe command timed out")
    if r.returncode:
        raise RuntimeError(f"probe command exit {r.returncode}")
    return r.stdout.decode(errors="ignore").strip()


def cmd_store(spec, host, port, flag, timeout):
    nid = cmd_run(spec, host, port, "store", flag, None, timeout)
    if not nid:
        raise RuntimeError("store printed no id")
    return nid


def cmd_read(spec, host, port, flag, nid, timeout):
    try:
        cmd_run(spec, host, port, "read", flag, nid, timeout)
        return True
    except RuntimeError:
        return False


# ----------------------------------------------------------------------------- one probe pass
def tcp_open(host, port, timeout):
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def probe_once(host, port, spec, state, now, flag_life, sample, timeout):
    """Return (STATE, detail). Updates state[port] (list of {id,flag,ts}) in place."""
    if not tcp_open(host, port, timeout):
        return "DOWN", "no connection"

    flag = "PROBE_" + secrets.token_hex(12)  # harmless, clearly ours, never a scored flag
    try:
        if spec["kind"] == "http":
            nid = http_store(host, port, spec, flag, timeout)
        else:
            nid = cmd_store(spec, host, port, flag, timeout)
    except Exception as e:
        return "MUMBLE", f"store failed: {e}"

    try:
        ok = (http_read if spec["kind"] == "http" else cmd_read)(host, port, spec, flag, nid, timeout)
    except Exception as e:
        return "MUMBLE", f"read failed: {e}"
    if not ok:
        return "MUMBLE", "stored flag did not read back"

    hist = state.setdefault(str(port), [])
    hist.append({"id": nid, "flag": flag, "ts": now})

    # CORRUPT check: a fresh flag works, so if an EARLIER one (still within lifetime) is gone,
    # the service lost stored data.
    checkable = [h for h in hist[:-1] if now - h["ts"] <= flag_life]
    lost = None
    for h in checkable[:sample]:
        try:
            back = (http_read if spec["kind"] == "http" else cmd_read)(host, port, spec, h["flag"], h["id"], timeout)
        except Exception:
            back = False
        if not back:
            lost = h
            break

    # prune: drop expired tokens and (if found) the lost one, keep the newest `keep`
    keep = max(sample * 4, 40)
    state[str(port)] = [h for h in hist if now - h["ts"] <= flag_life and h is not lost][-keep:]

    if lost is not None:
        age = int(now - lost["ts"])
        return "CORRUPT", f"a flag stored {age}s ago is gone (data loss; port is up)"
    return "UP", f"round-trip ok ({len(checkable)} older flags still readable)"


# ----------------------------------------------------------------------------- state file
def load_state(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    try:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(state))
    except OSError:
        pass


# ----------------------------------------------------------------------------- selftest
def selftest():
    import http.server, threading
    notes = {}  # id -> flag ; a stand-in for a service that stores and returns flags

    class H(http.server.BaseHTTPRequestHandler):
        garble = False

        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            flag = self.rfile.read(n).decode()
            nid = secrets.token_hex(6)
            notes[nid] = flag
            body = json.dumps({"id": nid}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            nid = self.path.rsplit("/", 1)[-1]
            val = notes.get(nid)
            if val is None:
                self.send_response(404); self.end_headers(); return
            out = (b"WRONG" if H.garble else val.encode())
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
            self.wfile.write(out)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    spec = {"kind": "http", "store": "/note", "store_method": "POST", "store_ct": "text/plain",
            "id_key": "id", "read": "/note/{id}", "expect": "{flag}", "token_key": "token"}
    st, t = {}, time.time()
    cfg = dict(flag_life=900, sample=5, timeout=5)

    def one(parsed=None):
        s = parsed if parsed is not None else dict(spec)
        return probe_once("127.0.0.1", port, s, st, time.time(), **cfg)[0]

    checks = []
    # round 1: everything works -> UP
    checks.append(("fresh round-trip is UP", one() == "UP"))
    # a few more rounds build history, all UP
    checks.append(("repeated rounds stay UP", all(one() == "UP" for _ in range(3))))
    # config parses from text, incl. continuation and comments
    try:
        p = parse_probes("# c\n8080 http store=/note \\\n    read=/note/{id}\n1337 cmd python3 x.py\n")
        checks.append(("probes.txt parses", p[8080]["read"] == "/note/{id}" and p[1337]["kind"] == "cmd"))
    except Exception as e:
        checks.append(("probes.txt parses", False))
    # MUMBLE: service answers but returns the wrong body
    H.garble = True
    checks.append(("wrong body is MUMBLE", one() == "MUMBLE"))
    H.garble = False
    one()  # recover, store a fresh good flag
    # CORRUPT: simulate a rebuild that wiped stored data. New flags still store/read fine, but the
    # flags from earlier rounds are gone -- exactly what the jury marks CORRUPT.
    notes.clear()
    checks.append(("lost old flag is CORRUPT", one() == "CORRUPT"))
    # DOWN: nothing listening (close the socket, not just stop serving)
    srv.shutdown(); srv.server_close()
    checks.append(("closed port is DOWN", one() == "DOWN"))

    ok = True
    for name, passed in checks:
        print(f"{'ok ' if passed else 'FAIL'} {name}")
        ok = ok and passed
    return 0 if ok else 1


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="checker-style store/read health probe")
    ap.add_argument("--host", default=os.environ.get("VULNBOX_IP", "127.0.0.1"))
    ap.add_argument("--probes", default=os.environ.get("PROBES", str(Path(__file__).with_name("probes.txt"))))
    ap.add_argument("--state", default=os.environ.get("PROBE_STATE", "logs/probe_state.json"))
    ap.add_argument("--port", type=int, action="append", help="probe only this port (repeatable)")
    ap.add_argument("--interval", type=float, default=float(os.environ.get("TICK", "10") or 10))
    ap.add_argument("--flag-life", type=float,
                    default=float(os.environ.get("FLAG_LIFETIME", "900") or 900),
                    help="seconds a stored flag is expected to survive (older ones may expire)")
    ap.add_argument("--sample", type=int, default=5, help="old flags to re-read each round for CORRUPT")
    ap.add_argument("--timeout", type=float, default=5)
    ap.add_argument("--log", default="logs/probe.log")
    ap.add_argument("--once", action="store_true", help="one pass; exit 0 iff every probed service is UP")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        raise SystemExit(selftest())

    if "{{" in args.host:
        args.host = "127.0.0.1"
    try:
        specs = parse_probes(Path(args.probes).read_text())
    except FileNotFoundError:
        sys.exit(f"no probes file: {args.probes} (copy a line from the examples in it, per service)")
    except ValueError as e:
        sys.exit(str(e))
    if args.port:
        specs = {p: s for p, s in specs.items() if p in set(args.port)}
    if not specs:
        sys.exit("no services to probe (probes.txt empty, all commented out, or --port matched nothing)")

    state = load_state(args.state)

    def emit(port, st, detail):
        line = f"{time.strftime('%H:%M:%S')} {args.host}:{port} {st}  {detail}"
        print(("\a" if st != "UP" else "") + line, flush=True)
        try:
            Path(args.log).parent.mkdir(parents=True, exist_ok=True)
            with open(args.log, "a") as f:
                f.write(line + "\n")
        except OSError:
            pass

    last = {}
    while True:
        results = {}
        for port in sorted(specs):
            st, detail = probe_once(args.host, port, dict(specs[port]), state, time.time(),
                                    args.flag_life, args.sample, args.timeout)
            results[port] = st
            if args.once or last.get(port) != st:
                emit(port, st, detail)
            last[port] = st
        save_state(args.state, state)
        if args.once:
            raise SystemExit(0 if all(v == "UP" for v in results.values()) else 1)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
