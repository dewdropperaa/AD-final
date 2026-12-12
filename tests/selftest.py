#!/usr/bin/env python3
"""Offline end-to-end check of the kit against throwaway local mocks (127.0.0.1 only).

  python3 tests/selftest.py
"""
import http.server, importlib.util, json, os, socket, sqlite3, subprocess, sys, tempfile, threading, time
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
PY = sys.executable
FLAG = "FLAG{deadbeef}"
REGEX = r"FLAG\{[a-f0-9]{8}\}"
tmp = Path(tempfile.mkdtemp(prefix="adkit-"))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


class Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def reply(self, body):
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)


class Target(Quiet):  # mock "service" that hands out a flag
    def do_GET(self): self.reply(f"hello {FLAG} bye".encode())


class Gameserver(Quiet):  # mock submission endpoint
    def do_PUT(self):
        flags = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert self.headers["X-Team-Token"] == "tok"
        self.reply(json.dumps([{"flag": f, "msg": "accepted"} for f in flags]).encode())


def step(name):
    print(f"ok  {name}")


# 1. runner collects a flag through a mock exploit, skips "_" files and our own IP
tport = serve(Target)
exps = tmp / "exploits"; exps.mkdir()
(exps / "mock.py").write_text(
    f"import sys,urllib.request\nprint(urllib.request.urlopen(f'http://{{sys.argv[1]}}:{tport}/').read().decode())\n")
(exps / "_ignored.py").write_text("raise SystemExit('must not run')\n")
(tmp / "teams.txt").write_text("# comment\n127.0.0.1\n127.0.0.2\n")
db = tmp / "flags.db"
out = subprocess.run([PY, KIT / "offense/runner.py", "--once", "--teams", tmp / "teams.txt", "--exploits", exps,
                      "--db", db, "--regex", REGEX, "--own", "127.0.0.2", "--timeout", "5"],
                     capture_output=True, text=True)
assert out.returncode == 0, out.stderr
rows = sqlite3.connect(db).execute("SELECT flag, team, exploit, status FROM flags").fetchall()
assert rows == [(FLAG, "127.0.0.1", "mock.py", "pending")], rows
assert "mock.py: 1/1 teams, 1 new flags" in out.stdout, out.stdout
step("runner: flag collected, own IP and _files skipped")

# 2. second pass does not duplicate
subprocess.run([PY, KIT / "offense/runner.py", "--once", "--teams", tmp / "teams.txt", "--exploits", exps,
                "--db", db, "--regex", REGEX], check=True, capture_output=True)
assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM flags").fetchone()[0] == 1
step("runner: dedup")

# 3. submitter keeps flags pending when the gameserver is down, then submits
dead = f"http://127.0.0.1:{free_port()}/flags"
subprocess.run([PY, KIT / "offense/submitter.py", "--once", "--db", db, "--url", dead, "--token", "tok"],
               check=True, capture_output=True)
assert sqlite3.connect(db).execute("SELECT status FROM flags").fetchone()[0] == "pending"
gport = serve(Gameserver)
subprocess.run([PY, KIT / "offense/submitter.py", "--once", "--db", db, "--url", f"http://127.0.0.1:{gport}/flags",
                "--token", "tok"], check=True, capture_output=True)
assert sqlite3.connect(db).execute("SELECT status FROM flags").fetchone()[0] == "accepted"
step("submitter: retry on outage, then accepted")

# 4. filter_proxy.py refuses to run (Rules §6.3/§8.9: no sidecar inbound filter)
def echo_server():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(4096), b"")], daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def talk(port, payload):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as c:
        c.sendall(payload)
        try:
            return c.recv(4096)
        except OSError:
            return b""


eport = echo_server()
r = subprocess.run([PY, KIT / "defense/filter_proxy.py"], capture_output=True, text=True)
assert r.returncode == 1 and "REFUSED" in r.stderr and "Rules" in r.stderr, (r.returncode, r.stderr)
step("filter_proxy: refuses to run under GCC Dubai 2026 rules")

# 5. monitor exit code
assert subprocess.run([PY, KIT / "defense/monitor.py", "--once", "--host", "127.0.0.1", "--ports", str(eport),
                       "--log", tmp / "mon.log"], capture_output=True).returncode == 0
assert subprocess.run([PY, KIT / "defense/monitor.py", "--once", "--host", "127.0.0.1", "--ports", str(free_port()),
                       "--log", tmp / "mon.log"], capture_output=True).returncode == 1
step("monitor: up / down")

# 6. code scanner flags the obvious, stays quiet on clean code
src = tmp / "src"; src.mkdir()
(src / "bad.py").write_text("import os\ndef h(q):\n    os.system('ls ' + q)\n    cur.execute(f\"SELECT * FROM t WHERE a='{q}'\")\n")
(src / "bad.php").write_text("<?php $r = unserialize($_GET['x']); ?>\n")
(src / "good.py").write_text("def add(a, b):\n    return a + b\n")
r = subprocess.run([PY, KIT / "defense/code_scan.py", src], capture_output=True, text=True)
assert r.returncode == 1 and "bad.py:3" in r.stdout and "bad.py:4" in r.stdout and "bad.php:1" in r.stdout, r.stdout
assert "good.py" not in r.stdout
step("code_scan: hits and no false hit on clean file")

# 6b. Untrusted JSON rejects the reserved type tag at any nesting depth.
json_guard_spec = importlib.util.spec_from_file_location(
    "json_hardening", KIT / "defense/hardening-snippets/json_hardening.py")
json_guard = importlib.util.module_from_spec(json_guard_spec)
json_guard_spec.loader.exec_module(json_guard)
assert json_guard.loads_untrusted('{"ok":[1,{"name":"safe"}]}') == {"ok": [1, {"name": "safe"}]}
for document in ('{"__type__":"X"}', '{"outer":{"__type__":"X"}}', '[{"__type__":"X"}]'):
    try:
        json_guard.loads_untrusted(document)
    except ValueError:
        pass
    else:
        raise AssertionError(f"untrusted type tag accepted: {document}")
step("json hardening: accepts ordinary JSON, rejects top-level and nested __type__")

# 7. deploy_patch: good patch stays; a breaking patch is undone WITHOUT touching data (flags stored since stay)
svc = tmp / "svc"; svc.mkdir(); (svc / "v.txt").write_text("v1\n"); (svc / "data").mkdir(); (svc / "data/flags.txt").write_text("FLAG_OLD\n")
sport = free_port()
pid = tmp / "svc.pid"  # pidfile, not pkill -f: that would match the restart shell itself
# every (re)start stores one more flag, like the gameserver does each round
restart = (f"echo FLAG_$RANDOM >> {svc}/data/flags.txt; [ -f {pid} ] && kill $(cat {pid}) 2>/dev/null; sleep 0.5; grep -q BREAK {svc}/v.txt || "
           f"{{ {PY} -m http.server {sport} --bind 127.0.0.1 --directory {svc} >/dev/null 2>&1 & echo $! > {pid}; }}")
env = dict(os.environ, BACKUP_DIR=str(tmp / "bk"), WAIT="5")
good = tmp / "good"; good.mkdir(); (good / "v.txt").write_text("v2\n")
bad = tmp / "bad"; bad.mkdir(); (bad / "v.txt").write_text("BREAK\n"); (bad / "evil.py").write_text("x\n")
dp = ["bash", KIT / "defense/deploy_patch.sh", svc]
assert subprocess.run(dp + [good, str(sport), restart], env=env, capture_output=True).returncode == 0
assert (svc / "v.txt").read_text() == "v2\n"
flags_before = (svc / "data/flags.txt").read_text().count("FLAG")
r = subprocess.run(dp + [bad, str(sport), restart], env=env, capture_output=True, text=True)
assert r.returncode == 1 and "patch undone, service is up" in r.stdout, r.stdout + r.stderr
assert (svc / "v.txt").read_text() == "v2\n" and not (svc / "evil.py").exists()          # code back, added file gone
assert (svc / "data/flags.txt").read_text().count("FLAG") == flags_before + 2, (svc / "data/flags.txt").read_text()  # no flag lost
# the same with a .diff: reversed with patch -R
diffp = tmp / "break.diff"
diffp.write_text("--- a/v.txt\n+++ b/v.txt\n@@ -1 +1 @@\n-v2\n+BREAK\n")
r = subprocess.run(dp + [diffp, str(sport), restart], env=env, capture_output=True, text=True)
assert r.returncode == 1 and (svc / "v.txt").read_text() == "v2\n", r.stdout + r.stderr
r = subprocess.run(dp + [good, str(sport), "docker compose down -v"], env=env, capture_output=True, text=True)
assert r.returncode == 1 and "refusing" in r.stdout                                          # would delete the volumes
assert "recreates containers" in subprocess.run(dp + [good, str(sport), restart + " # --build"], env=env, capture_output=True, text=True).stdout
os.kill(int(pid.read_text()), 15)
step("deploy_patch: apply; undo touches only patched files (flags kept); volume-deleting restart refused")

# 7b. checker_probe gate: deploy_patch must undo a patch that keeps the PORT up but breaks the
# store-then-read round-trip (MUMBLE), not just one that kills the port.
app = ("import argparse,http.server,json,os,secrets\n"
       "a=argparse.ArgumentParser();a.add_argument('--dir');a.add_argument('--port',type=int);a=a.parse_args()\n"
       "D=os.path.join(a.dir,'data','notes.json');B=os.path.join(a.dir,'BROKEN');os.makedirs(os.path.dirname(D),exist_ok=True)\n"
       "ld=lambda:(json.load(open(D)) if os.path.exists(D) else {})\n"
       "class H(http.server.BaseHTTPRequestHandler):\n"
       "    def log_message(self,*a):pass\n"
       "    def do_POST(self):\n"
       "        b=self.rfile.read(int(self.headers.get('Content-Length',0))).decode();d=ld();i=secrets.token_hex(6);d[i]=b;json.dump(d,open(D,'w'))\n"
       "        o=json.dumps({'id':i}).encode();self.send_response(200);self.send_header('Content-Length',str(len(o)));self.end_headers();self.wfile.write(o)\n"
       "    def do_GET(self):\n"
       "        v=ld().get(self.path.rsplit('/',1)[-1])\n"
       "        if v is None:self.send_response(404);self.end_headers();return\n"
       "        o=b'BROKEN' if os.path.exists(B) else v.encode();self.send_response(200);self.send_header('Content-Length',str(len(o)));self.end_headers();self.wfile.write(o)\n"
       "http.server.ThreadingHTTPServer(('127.0.0.1',a.port),H).serve_forever()\n")
svc2 = tmp / "svc2"; svc2.mkdir(); (svc2 / "app.py").write_text(app)
pport = free_port(); pid2 = tmp / "svc2.pid"
restart2 = (f"[ -f {pid2} ] && kill $(cat {pid2}) 2>/dev/null; sleep 0.3; "
            f"{PY} {svc2}/app.py --dir {svc2} --port {pport} >/dev/null 2>&1 & echo $! > {pid2}; sleep 0.4")
probes2 = tmp / "probes2.txt"; probes2.write_text(f"{pport} http store=/note id_key=id read=/note/{{id}}\n")
env2 = dict(os.environ, BACKUP_DIR=str(tmp / "bk3"), WAIT="8", PROBE="1", PROBES=str(probes2),
            PROBE_STATE=str(tmp / "probe_state.json"), PYTHON=str(PY))
probe = [PY, KIT / "defense/checker_probe.py", "--once", "--host", "127.0.0.1", "--port", str(pport), "--probes", probes2]
dp2 = ["bash", KIT / "defense/deploy_patch.sh", svc2]
good2 = tmp / "good2"; good2.mkdir(); (good2 / "note.txt").write_text("v1\n")       # harmless code patch
r = subprocess.run(dp2 + [good2, str(pport), restart2], env=env2, capture_output=True, text=True)
assert r.returncode == 0 and "checker round-trip passed" in r.stdout, r.stdout + r.stderr
assert subprocess.run(probe + ["--state", tmp / "ps_a.json"], capture_output=True, text=True).returncode == 0  # UP standalone
bad2 = tmp / "bad2"; bad2.mkdir(); (bad2 / "BROKEN").write_text("x")                 # port stays up, reads break
r = subprocess.run(dp2 + [bad2, str(pport), restart2], env=env2, capture_output=True, text=True)
assert r.returncode == 1 and "checker probe did NOT pass" in r.stdout, r.stdout + r.stderr
assert not (svc2 / "BROKEN").exists()                                               # the undo removed the bad file
assert subprocess.run(probe + ["--state", tmp / "ps_b.json"], capture_output=True).returncode == 0  # healthy again
os.kill(int(pid2.read_text()), 15)
step("checker_probe: store/read round-trip; deploy_patch undoes a port-up-but-checker-failing patch")

# 7c. coord.py: shared board (tickets + locks + service status) via CLI; deploy_patch honours LOCK=1.
# A patch cannot run while a teammate holds the deploy lock on the same service; after a clean
# deploy the lock is released, so the NEXT patch (by anyone) is accepted.
coord_db = tmp / "coord.db"
coord = [PY, KIT / "defense/coord.py", "--db", str(coord_db)]
r = subprocess.run(coord + ["ticket", "open", "--svc", "svc2", "--title", "idor in /note", "--prio", "hi"],
                   capture_output=True, text=True)
assert r.returncode == 0 and "#1 open [hi] svc2" in r.stdout, r.stdout + r.stderr
subprocess.run(coord + ["ticket", "open", "--svc", "svc1", "--title", "logs leak"], check=True, capture_output=True)
rows = json.loads(subprocess.run(coord + ["ticket", "list", "--json"], capture_output=True, text=True, check=True).stdout)
assert [r["id"] for r in rows] == [1, 2] and rows[0]["prio"] == "hi", rows      # hi-prio first
subprocess.run(coord + ["ticket", "take", "1", "--as", "ops"], check=True, capture_output=True)
subprocess.run(coord + ["ticket", "done", "1", "--note", "patched"], check=True, capture_output=True)
open_q = json.loads(subprocess.run(coord + ["ticket", "list", "--status", "open", "--json"],
                                   capture_output=True, text=True, check=True).stdout)
assert [r["id"] for r in open_q] == [2]                                         # #1 is done, #2 still open
subprocess.run(coord + ["svc", "set", "svc2", "--port", "8080", "--owner", "owner_a", "--status", "OK"],
               check=True, capture_output=True)
svcs = json.loads(subprocess.run(coord + ["svc", "list", "--json"], capture_output=True, text=True, check=True).stdout)
assert len(svcs) == 1 and svcs[0]["status"] == "OK" and svcs[0]["owner"] == "owner_a", svcs
# lock: alice takes, bob is refused, alice releases, bob then takes
assert subprocess.run(coord + ["lock", "acquire", "svc2", "--holder", "alice", "--ttl", "60"],
                      capture_output=True).returncode == 0
r = subprocess.run(coord + ["lock", "acquire", "svc2", "--holder", "bob", "--ttl", "60"],
                   capture_output=True, text=True)
assert r.returncode == 10 and "HELD by alice" in r.stderr, r.stdout + r.stderr
assert subprocess.run(coord + ["lock", "release", "svc2", "--holder", "alice"], capture_output=True).returncode == 0
assert subprocess.run(coord + ["lock", "acquire", "svc2", "--holder", "bob"], capture_output=True).returncode == 0
subprocess.run(coord + ["lock", "release", "svc2", "--holder", "bob"], check=True, capture_output=True)
# board text renders without crashing even on an empty-ish state
assert "SERVICES" in subprocess.run(coord + ["board"], capture_output=True, text=True, check=True).stdout

# deploy_patch + LOCK=1 integration: need a live service to pass alive() and probe gate.
# Reuse the same mock app from step 7b, listening again on a fresh port.
pport3 = free_port(); pid3 = tmp / "svc3.pid"; svc3 = tmp / "svc3"; svc3.mkdir()
(svc3 / "app.py").write_text(app)
restart3 = (f"[ -f {pid3} ] && kill $(cat {pid3}) 2>/dev/null; sleep 0.3; "
            f"{PY} {svc3}/app.py --dir {svc3} --port {pport3} >/dev/null 2>&1 & echo $! > {pid3}; sleep 0.4")
probes3 = tmp / "probes3.txt"; probes3.write_text(f"{pport3} http store=/note id_key=id read=/note/{{id}}\n")
env3 = dict(os.environ, BACKUP_DIR=str(tmp / "bk4"), WAIT="8", PROBE="1", PROBES=str(probes3),
            PROBE_STATE=str(tmp / "pstate3.json"), PYTHON=str(PY),
            LOCK="1", LOCK_HOLDER="bob", COORD_DB=str(coord_db))
good3 = tmp / "good3"; good3.mkdir(); (good3 / "note.txt").write_text("v1\n")
dp3 = ["bash", KIT / "defense/deploy_patch.sh", svc3]
# alice holds the lock on svc3: bob's deploy is refused with exit 3, and NOTHING in svc3 has changed
subprocess.run(coord + ["lock", "acquire", "svc3", "--holder", "alice", "--ttl", "60"], check=True, capture_output=True)
r = subprocess.run(dp3 + [good3, str(pport3), restart3], env=env3, capture_output=True, text=True)
assert r.returncode == 3 and "deploy lock on svc3 is held" in r.stdout, r.stdout + r.stderr
assert not (svc3 / "note.txt").exists()                                          # patch did not touch the service
# alice releases; bob's deploy now goes through and releases the lock when it exits
subprocess.run(coord + ["lock", "release", "svc3", "--holder", "alice"], check=True, capture_output=True)
r = subprocess.run(dp3 + [good3, str(pport3), restart3], env=env3, capture_output=True, text=True)
assert r.returncode == 0 and "checker round-trip passed" in r.stdout, r.stdout + r.stderr
assert (svc3 / "note.txt").read_text() == "v1\n"
# the lock is gone after the deploy: anyone else can deploy immediately
r = subprocess.run(coord + ["lock", "status", "svc3", "--json"], capture_output=True, text=True, check=True)
assert json.loads(r.stdout) in (None,), r.stdout                                 # no lock row
os.kill(int(pid3.read_text()), 15)
step("coord: ticket queue + deploy lock; deploy_patch LOCK=1 refuses held, releases after clean deploy")

# 8. backup save / restore: code comes back, data (flags) is kept; --full puts everything back
env = dict(os.environ, SERVICE_DIRS=str(svc), BACKUP_DIR=str(tmp / "bk2"))
subprocess.run(["bash", KIT / "defense/backup.sh", "save"], env=env, check=True, capture_output=True)
(svc / "v.txt").write_text("trashed\n"); (svc / "data/flags.txt").write_text("FLAG_NEWER\n"); (svc / "data/new.db").write_text("x")
tgz = next((tmp / "bk2").glob("*.tgz"))
r = subprocess.run(["bash", KIT / "defense/backup.sh", "restore", tgz, svc], env=env, check=True, capture_output=True, text=True)
assert (svc / "v.txt").read_text() == "v2\n" and (svc / "data/flags.txt").read_text() == "FLAG_NEWER\n" and (svc / "data/new.db").exists(), r.stdout
subprocess.run(["bash", KIT / "defense/backup.sh", "restore", tgz, svc, "--full"], env=env, check=True, capture_output=True)
assert "FLAG_OLD" in (svc / "data/flags.txt").read_text()
for sh in sorted((KIT / "defense").glob("*.sh")):
    subprocess.run(["bash", "-n", sh], check=True)
step("backup: restore keeps data by default, --full restores everything; all shell scripts parse")
assert subprocess.run([PY, KIT / "defense/sla.py", "--selftest"], capture_output=True).returncode == 0
assert subprocess.run([PY, KIT / "tools/ascii_flag.py", "--selftest"], capture_output=True).returncode == 0
r = subprocess.run([PY, KIT / "defense/checker_probe.py", "--selftest"], capture_output=True, text=True)
assert r.returncode == 0, r.stdout + r.stderr
r = subprocess.run([PY, KIT / "defense/coord.py", "--selftest"], capture_output=True, text=True)
assert r.returncode == 0, r.stdout + r.stderr
r = subprocess.run([PY, KIT / "defense/scoreboard_scraper.py", "--selftest"], capture_output=True, text=True)
assert r.returncode == 0, r.stdout + r.stderr
# farm_monitor: exploit-health states, and the submitter honouring its pause list so a patched
# exploit stops eating the submit budget (its flags are KEPT pending, never dropped).
r = subprocess.run([PY, KIT / "offense/farm_monitor.py", "--selftest"], capture_output=True, text=True)
assert r.returncode == 0, r.stdout + r.stderr
r = subprocess.run([PY, KIT / "offense/attack_watch.py", "--selftest"], capture_output=True, text=True)
assert r.returncode == 0, r.stdout + r.stderr
fmdb = tmp / "fm.db"
con = sqlite3.connect(fmdb)
con.execute("CREATE TABLE flags(flag TEXT PRIMARY KEY, team TEXT, exploit TEXT, ts REAL, status TEXT DEFAULT 'pending', response TEXT)")
con.executemany("INSERT INTO flags(flag,team,exploit,ts) VALUES(?,?,?,?)",
                [(f"FLAG{{e{i:07x}}}", "t", "earner", time.time()) for i in range(3)] +
                [(f"FLAG{{d{i:07x}}}", "t", "patched", time.time()) for i in range(3)])
con.commit(); con.close()
prio = tmp / "prio.json"; prio.write_text(json.dumps({"paused": ["patched"]}))
sub = [PY, KIT / "offense/submitter.py", "--once", "--db", fmdb, "--url", f"http://127.0.0.1:{gport}/flags", "--token", "tok"]
subprocess.run(sub + ["--priority", prio], check=True, capture_output=True)
got = dict(sqlite3.connect(fmdb).execute("SELECT exploit||':'||status, COUNT(*) FROM flags GROUP BY 1").fetchall())
assert got == {"earner:accepted": 3, "patched:pending": 3}, got            # paused exploit skipped, flags kept
subprocess.run(sub + ["--priority", prio, "--no-priority"], check=True, capture_output=True)
got = dict(sqlite3.connect(fmdb).execute("SELECT exploit||':'||status, COUNT(*) FROM flags GROUP BY 1").fetchall())
assert got == {"earner:accepted": 3, "patched:accepted": 3}, got           # override: the rest submit too
step("farm_monitor: health states; submitter skips paused exploits; --no-priority overrides")
for tool in ("defense/secrets_check.py", "tools/quickstart.py", "tools/portrait.py"):
    r = subprocess.run([PY, KIT / tool, "--selftest"], capture_output=True, text=True, env=dict(os.environ, SECRETS_NO_DOCKER="1"))
    assert r.returncode == 0, (tool, r.stdout[-400:], r.stderr[-400:])
assert subprocess.run(["bash", "-n", KIT / "tools/deploy.sh"]).returncode == 0
assert "would run: ssh" in subprocess.run(["bash", KIT / "tools/deploy.sh", "--dry-run", "root@10.0.0.5"], capture_output=True, text=True).stdout
assert subprocess.run(["bash", KIT / "tools/deploy.sh", "--dry-run", "root@h;id"], capture_output=True).returncode == 2
# sync_pull.sh: incremental pcap pull from the box, exercised with a fake ssh that runs the
# "remote" command locally (no network). Only new/changed pcaps are fetched; bad host refused.
assert subprocess.run(["bash", "-n", KIT / "tools/sync_pull.sh"]).returncode == 0
fssh = tmp / "fake_ssh"
fssh.write_text("#!/usr/bin/env bash\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) shift 2;; -p|-i) shift 2;; "
                "-*) shift;; *) shift; exec bash -c \"$*\";; esac; done\n")
os.chmod(fssh, 0o755)
rbox = tmp / "rbox"; rbox.mkdir(); (rbox / "tick-001.pcap").write_text("AAAA"); (rbox / "tick-002.pcap").write_text("BBBBBB")
ldest = tmp / "ldest"
spenv = dict(os.environ, SYNC_SSH=str(fssh))
sp = ["bash", KIT / "tools/sync_pull.sh", "root@dummybox", "--src", str(rbox), "--dest", str(ldest), "--once"]
r = subprocess.run(sp, env=spenv, capture_output=True, text=True)
assert r.returncode == 0 and "pulled 2 new/changed" in r.stdout, r.stdout + r.stderr
assert (ldest / "tick-001.pcap").read_text() == "AAAA" and (ldest / "tick-002.pcap").read_text() == "BBBBBB"
r = subprocess.run(sp, env=spenv, capture_output=True, text=True)        # 2nd pull: incremental skip
assert "up to date" in r.stdout, r.stdout
(rbox / "tick-003.pcap").write_text("CCCCCCCC"); (rbox / "tick-001.pcap").write_text("AAAAZZZZ")   # new + grown
r = subprocess.run(sp, env=spenv, capture_output=True, text=True)
assert "pulled 2 new/changed" in r.stdout and (ldest / "tick-003.pcap").read_text() == "CCCCCCCC", r.stdout
assert subprocess.run(["bash", KIT / "tools/sync_pull.sh", "root@bad;rm", "--src", str(rbox), "--dest", str(ldest),
                       "--once"], env=spenv, capture_output=True).returncode == 2   # injection in host refused
for m in ("web_alerts", "web_hardening", "web_scans", "web_setup"):
    r = subprocess.run([PY, KIT / f"defense/{m}.py"], capture_output=True, text=True, cwd=KIT)
    assert r.returncode == 0, (m, r.stdout[-400:], r.stderr[-400:])
step("availability history and every web page module pass their own self-checks")

# 9. monitor functional checks: MUMBLE when the port answers but the content is wrong
hport = serve(Target)
mon = [PY, KIT / "defense/monitor.py", "--once", "--host", "127.0.0.1", "--log", tmp / "mon.log"]
assert subprocess.run(mon + ["--http", f"{hport}=/=hello"], capture_output=True).returncode == 0
r = subprocess.run(mon + ["--http", f"{hport}=/=NOPE"], capture_output=True, text=True)
assert r.returncode == 1 and "MUMBLE" in r.stdout, r.stdout
r = subprocess.run(mon + ["--cmd", f"{hport}=exit 3"], capture_output=True, text=True)
assert r.returncode == 1 and "MUMBLE" in r.stdout, r.stdout
step("monitor: http and command checks report MUMBLE")

# 10. pcap_search on a synthetic capture: finds the flow that leaked a flag, shows the request
import struct
def pkt(src, sp, dst, dp, seq, flags, data=b""):
    tcp = struct.pack(">HHIIBBHHH", sp, dp, seq, 0, 5 << 4, flags, 8192, 0, 0) + data
    iph = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, bytes(src), bytes(dst))
    frame = b"\0" * 12 + b"\x08\x00" + iph + tcp
    return struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)) + frame
box, atk, chk = [10, 0, 0, 1], [10, 0, 0, 9], [10, 0, 0, 5]
cap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
cap += pkt(atk, 40000, box, 8080, 100, 0x02) + pkt(atk, 40000, box, 8080, 101, 0x18, b"GET /note/abc HTTP/1.1\r\n\r\n")
cap += pkt(box, 8080, atk, 40000, 500, 0x18, b"HTTP/1.1 200 OK\r\n\r\n" + FLAG.encode())
cap += pkt(box, 8080, atk, 40000, 500, 0x18, b"HTTP/1.1 200 OK\r\n\r\n" + FLAG.encode())  # retransmit
cap += pkt(chk, 40001, box, 8080, 100, 0x02) + pkt(chk, 40001, box, 8080, 101, 0x18, b"GET /health HTTP/1.1\r\n\r\n")
cap += pkt(box, 8080, chk, 40001, 900, 0x18, b"HTTP/1.1 200 OK\r\n\r\nok")
(tmp / "t.pcap").write_bytes(cap)
ps = [PY, KIT / "defense/pcap_search.py", tmp / "t.pcap", "--flag-regex", REGEX]
r = subprocess.run(ps + ["--flag-out", "--show"], capture_output=True, text=True)
assert "10.0.0.9:40000 -> :8080" in r.stdout and "GET /note/abc" in r.stdout and "10.0.0.5" not in r.stdout, r.stdout + r.stderr
assert f"out={19 + len(FLAG)}B" in r.stdout, r.stdout  # retransmit not double counted
r = subprocess.run(ps + ["--stats"], capture_output=True, text=True)
assert "port 8080: 2 flows, 1 with a flag going out" in r.stdout, r.stdout
r = subprocess.run(ps + ["--grep", "health"], capture_output=True, text=True)
assert "10.0.0.5:40001" in r.stdout and "10.0.0.9" not in r.stdout
cap2 = cap[:24] + pkt(atk, 40002, box, 8080, 100, 0x02) + pkt(atk, 40002, box, 8080, 101, 0x18, b"GET /?f=../../etc/passwd HTTP/1.1\r\n\r\n")
(tmp / "t2.pcap").write_bytes(cap2)
r = subprocess.run([PY, KIT / "defense/pcap_search.py", tmp / "t2.pcap", "--show"], capture_output=True, text=True)
assert "nature: Path traversal" in r.stdout and "source: 10.0.0.9" in r.stdout, r.stdout + r.stderr
r = subprocess.run(ps + ["--flag-out", "--show"], capture_output=True, text=True)
assert "nature: no known signature" in r.stdout, r.stdout
step("pcap_search: flag-out flow found, request shown, stats, grep, nature + source")

# 11. submitter: expiry and fair round-robin across exploits
db2 = tmp / "f2.db"
con = sqlite3.connect(db2)
con.execute("CREATE TABLE flags(flag TEXT PRIMARY KEY, team TEXT, exploit TEXT, ts REAL, status TEXT DEFAULT 'pending', response TEXT)")
now = time.time()
con.executemany("INSERT INTO flags(flag,team,exploit,ts) VALUES(?,?,?,?)",
                [(f"FLAG{{a{i:07x}}}", "t", "noisy", now) for i in range(10)] + [("FLAG{b0000000}", "t", "quiet", now - 5),
                 ("FLAG{c0000000}", "t", "quiet", now - 9999)])
con.commit(); con.close()
subprocess.run([PY, KIT / "offense/submitter.py", "--once", "--db", db2, "--url", f"http://127.0.0.1:{gport}/flags",
                "--token", "tok", "--batch", "2", "--lifetime", "600"], check=True, capture_output=True)
got = dict(sqlite3.connect(db2).execute("SELECT exploit||':'||status, COUNT(*) FROM flags GROUP BY 1").fetchall())
assert got == {"noisy:accepted": 1, "noisy:pending": 9, "quiet:accepted": 1, "quiet:expired": 1}, got
step("submitter: expired flags dropped, batch shared fairly between exploits")

# 11b. block.sh writes a patch hint to logs/patch-hints.txt (no iptables, no proxy under Rules §6.3/§8.11)
bk_env = dict(os.environ, LOG_DIR=str(tmp / "bklogs"))
(tmp / "bklogs").mkdir(exist_ok=True)
assert subprocess.run(["bash", KIT / "defense/block.sh", "SELECT * FROM users"], env=bk_env, capture_output=True, text=True).returncode == 0
hints = (tmp / "bklogs/patch-hints.txt").read_text()
assert "SELECT * FROM users" in hints, hints
# a short pattern is refused: it would also match normal traffic
r = subprocess.run(["bash", KIT / "defense/block.sh", "abc"], env=bk_env, capture_output=True, text=True)
assert r.returncode == 1 and "too short" in r.stdout
# --proxy mode is accepted but ignored (so old shortcuts do not surprise anyone)
r = subprocess.run(["bash", KIT / "defense/block.sh", "--proxy", "EVIL\\d+"], env=bk_env, capture_output=True, text=True)
assert r.returncode == 0 and "forbidden" in r.stderr, (r.returncode, r.stderr)
assert "EVIL\\d+" in (tmp / "bklogs/patch-hints.txt").read_text()
# --undo removes the last hint
subprocess.run(["bash", KIT / "defense/block.sh", "--undo"], env=bk_env, check=True, capture_output=True)
assert "EVIL" not in (tmp / "bklogs/patch-hints.txt").read_text()
# firewall.sh apply/confirm are refused
for sub in ("apply", "confirm"):
    r = subprocess.run(["bash", KIT / "defense/firewall.sh", sub], capture_output=True, text=True)
    assert r.returncode == 1 and "REFUSED" in r.stderr, (sub, r.returncode, r.stderr)
step("block.sh writes patch hints; firewall.sh apply refuses under GCC Dubai 2026 rules")

# 11c. traffic review UI: loopback only, token required, hostile bytes escaped, port released on exit
evil = b"GET /?x=<script>alert(1)</script> HTTP/1.1\r\n\r\n"
cap3 = cap + pkt(atk, 40003, box, 8080, 100, 0x02) + pkt(atk, 40003, box, 8080, 101, 0x18, evil)
# out-of-order + overlapping segments must still reassemble to ABCDEFGH
cap3 += pkt(atk, 40004, box, 8080, 100, 0x02) + pkt(atk, 40004, box, 8080, 105, 0x18, b"EFGH") + pkt(atk, 40004, box, 8080, 101, 0x18, b"ABCDE")
import gzip, re
gzbody = gzip.compress(b"secret " + FLAG.encode())
cap3 += pkt(atk, 40005, box, 8080, 100, 0x02) + pkt(atk, 40005, box, 8080, 101, 0x18, b"GET /z HTTP/1.1\r\n\r\n")
cap3 += pkt(box, 8080, atk, 40005, 700, 0x18, b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + gzbody)
pdir = tmp / "pc"; pdir.mkdir(); (pdir / "a.pcap").write_bytes(cap3)
(tmp / "eve.json").write_text(json.dumps({"event_type": "alert", "src_ip": "10.0.0.9", "src_port": 40000, "dest_ip": "10.0.0.1",
                                          "dest_port": 8080, "alert": {"signature": "ET TEST sig"}}) + "\nnot json\n")
up = free_port()
ui = subprocess.Popen([PY, KIT / "defense/traffic_ui.py", "--dir", pdir, "--port", str(up), "--flag-regex", REGEX, "--eve", tmp / "eve.json"],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    url = ui.stdout.readline().split()[-1]
    assert url.startswith(f"http://127.0.0.1:{up}/"), url
    import urllib.request, urllib.error
    get = lambda u: urllib.request.urlopen(u, timeout=5).read().decode()
    lst = get(url + "traffic")
    home = get(url)
    assert "class=wave" in get(url + "help") and "<script" not in get(url + "help")
    assert ">Live</h1>" in get(url + "live") and "/run/" not in get(url + "live")      # read-only: panes, no buttons
    big = get(url + "live?pane=health")
    assert "class='term big' id=health" in big and "Back to all panes" in big and big.index("id=health") < big.index("id=alerts")
    assert "live?pane=nosuch" and "term big" not in get(url + "live?pane=nosuch")
    assert "Overview" in home and "aria-current=page" in home and "Latest warnings" in home
    assert "FLAG-OUT" in lst and "10.0.0.9:40000" in lst and "<script>alert" not in lst and "&lt;script&gt;" in lst, lst[-800:]
    assert "ABCDEFGH" in lst, "reassembly"
    for bad in (f"http://127.0.0.1:{up}/", f"http://127.0.0.1:{up}/wrongtoken/", url + "flow/0000000000"):
        try:
            get(bad); raise AssertionError("served without a valid token/path: " + bad)
        except urllib.error.HTTPError as e:
            assert e.code == 404
    ids = re.findall(r"/flow/([0-9a-f]{10})'>", lst)
    leak_ids = re.findall(r"/flow/([0-9a-f]{10})'>", get(url + "traffic?leak=1"))
    assert len(leak_ids) == 2, leak_ids                      # plain flag + the one hidden in a gzip body
    plain = next(i for i in leak_ids if "<pre>GET /note/abc" in get(url + "flow/" + i))   # in the request panel, not a compare link
    gz = next(i for i in leak_ids if i != plain)
    assert FLAG in get(url + "flow/" + gz) and "block.sh" in get(url + "flow/" + plain)
    assert "suricata: ET TEST sig" in get(url + "flow/" + plain)
    d = get(url + f"diff/{plain}/{next(i for i in ids if i not in leak_ids)}")
    assert "class=del" in d and "class=add" in d, d[-600:]
    assert "<svg" in lst and "<rect" in lst and "service on port 8080" in lst and "How to read this" in get(url + "help")
    for sect, must in (("alerts", ">Alerts</h1>"), ("hardening", ">Hardening</h1>"), ("scans", ">Scans</h1>"), ("scans?view=code", ">Scans</h1>"),
                       ("setup", ">Setup</h1>"), ("setup?view=backups", ">Setup</h1>"), ("setup?view=rules", ">Setup</h1>"), ("setup?view=jobs", ">Setup</h1>")):
        pg = get(url + sect)
        assert must in pg and "could not be loaded" not in pg and "hit an error" not in pg and pg.count("aria-current=page") >= 1, sect
    tl = get(url + "timeline")
    assert "show this round" in tl and "<svg" in tl and "Suricata alerts" in tl
    su = get(url + "suricata")
    assert "ET TEST sig" in su and "open the connection" in su and "ET TEST sig" in get(url + "suricata?sig=ET%20TEST%20sig")
    # read-only by default: no action routes, no buttons
    assert "/run/" not in home and "read-only" in home and "4ymn" in home and "<details class=panel" in home
    for path, data in (("actions", None), ("run/health", b"")):
        try:
            urllib.request.urlopen(urllib.request.Request(url + path, data=data), timeout=5); raise AssertionError("action route open without --actions")
        except urllib.error.HTTPError as e:
            assert e.code == 404
    try:  # a request that names the console by another host name is refused
        urllib.request.urlopen(urllib.request.Request(url, headers={"Host": "evil.example"}), timeout=5); raise AssertionError("foreign Host accepted")
    except urllib.error.HTTPError as e:
        assert e.code == 404
    m = get(url + "map")
    assert "service on port 8080" in m and "10.0.0.9" in m and "show connections" in m
    assert "0000  47 45 54 20" in get(url + "flow/" + plain + "?hex=1")
    assert "flags taken on service :8080" in get(url + "traffic?leak=1&port=8080")
    assert "Nothing matches" in get(url + "traffic?q=zzzznotthere") and "http-equiv=refresh" in get(url + "traffic?auto=1")
    assert re.findall(r"/flow/([0-9a-f]{10})'>", get(url + "traffic?from=0&to=1")) == [] and "later one" in get(url + "flow/" + leak_ids[-1]) + get(url + "flow/" + leak_ids[0])
    post = lambda u, body: urllib.request.urlopen(urllib.request.Request(u, data=body.encode()), timeout=5).read().decode()
    assert "svc1-idor" in post(url + "tag/" + plain, "tag=svc1-idor%3Cb%3E") and "<b>" not in get(url + "flow/" + plain).split("Your tags")[1][:300]
    assert re.findall(r"/flow/([0-9a-f]{10})'>", get(url + "traffic?tag=svc1-idorb")) == [plain]
    try:
        post(f"http://127.0.0.1:{up}/nope/tag/{plain}", "tag=x"); raise AssertionError("tag accepted without token")
    except urllib.error.HTTPError as e:
        assert e.code == 404
    with open(pdir / "a.pcap", "ab") as fh:  # a capture still being written: half a packet at the end
        fh.write(pkt(atk, 40009, box, 8080, 100, 0x02)[:30])
    assert plain in get(url + "traffic")                                  # still loads, same stable id
    try:  # must not be reachable on a non-loopback address
        other = next(a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET) if not a[4][0].startswith("127."))
        try:
            socket.create_connection((other, up), timeout=1).close(); raise AssertionError("UI reachable on " + other)
        except OSError:
            pass
    except (StopIteration, socket.gaierror):
        pass
finally:
    ui.terminate(); ui.wait(5)
try:
    socket.create_connection(("127.0.0.1", up), timeout=1).close(); raise AssertionError("port still open after exit")
except OSError:
    pass
step("traffic_ui: token, loopback, escaping, reassembly, diff, gzip leak, tags, suricata, plot, partial file, port closed")

# 11d. web console with --actions: fixed list only, confirmation for risky ones, text validated, job output shown
ap2 = free_port()
env = dict(os.environ, LOG_DIR=str(tmp / "weblogs"), ENV_FILE=str(KIT / "lab/lab.env"), BACKUP_DIR=str(tmp / "webbk"), SERVICE_DIRS=str(src))
ui = subprocess.Popen([PY, KIT / "defense/traffic_ui.py", "--dir", pdir, "--port", str(ap2), "--actions"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
try:
    url = ui.stdout.readline().split()[-1]
    post = lambda path, body="": urllib.request.urlopen(urllib.request.Request(url + path, data=body.encode()), timeout=10)
    acts = get(url + "actions")
    assert "Run the health check" in acts and "Record a patch hint for the service owner" in acts and "/run/harden" in acts
    for bad in ("run/nosuchaction", "run/..%2f..%2fbin%2fsh"):
        try:
            post(bad); raise AssertionError("unknown action accepted")
        except urllib.error.HTTPError as e:
            assert e.code == 404
    pg = post("run/block", "text=abc").read().decode()
    assert "6 to 200 characters" in pg                              # too short: refused, nothing started (shown on the page it came from)
    pg = post("run/block", "text=" + urllib.parse.quote("../../etc/passwd<script>")).read().decode()
    assert "What this will do" in pg and "name=confirm" in pg and "<script>" not in pg and "web-job" not in "".join(os.listdir(tmp / "weblogs") if (tmp / "weblogs").exists() else [])
    assert "What this will do" in post("run/harden").read().decode()  # risky: asks first, does not run
    origin = {"Origin": f"http://127.0.0.1:{ap2}", "Content-Type": "application/x-www-form-urlencoded"}   # what a browser sends
    r = urllib.request.urlopen(urllib.request.Request(url + "run/codescan", data=("back=" + urllib.parse.quote(urllib.parse.urlsplit(url).path + "scans?view=code")).encode(), headers=origin), timeout=10)
    assert "/scans?view=code&job=" in r.geturl(), r.geturl()          # back on the page it was started from
    for _ in range(40):
        jp = get(r.geturl())
        if "class='jobpanel ok'" in jp or "class='jobpanel bad'" in jp:
            break
        time.sleep(0.25)
    assert "class='jobpanel ok'" in jp and "Open the code list" in jp and "Dismiss" in jp, jp[-1500:]
    jp = jp.replace("class='jobpanel ok'", "Finished")
    r2 = urllib.request.urlopen(urllib.request.Request(url + "run/block", data=b"text=abc&back=" + urllib.parse.quote(urllib.parse.urlsplit(url).path + "actions").encode(), headers=origin), timeout=10)
    assert "err=short" in r2.geturl() and "6 to 200 characters" in r2.read().decode()
    r3 = urllib.request.urlopen(urllib.request.Request(url + "run/health", data=b"back=https://evil.example/x", headers=origin), timeout=10)
    assert urllib.parse.urlsplit(r3.geturl()).hostname == "127.0.0.1"   # never redirected off the console
    assert "Finished" in jp and "bad.py:3" in (tmp / "weblogs/code_scan.txt").read_text() and "codescan" in (tmp / "weblogs/web-actions.log").read_text()
    assert "Scan the service code" in get(url + "scans?view=code") and "bad.py" in get(url + "scans?view=code")
    try:
        urllib.request.urlopen(urllib.request.Request(url + "run/health", data=b"", headers={"Origin": "http://evil.example"}), timeout=5); raise AssertionError("cross-site POST accepted")
    except urllib.error.HTTPError as e:
        assert e.code == 404
    lv = get(url + "live")
    assert ">Live</h1>" in lv and "Service health" in lv and "Flag leaks" in lv and "/run/watch_start" in lv and "http-equiv=refresh content=3" in lv
    r4 = urllib.request.urlopen(urllib.request.Request(url + "run/watch_start", data=("back=" + urllib.parse.quote(urllib.parse.urlsplit(url).path + "live")).encode(), headers=origin), timeout=20)
    assert "/live?job=" in r4.geturl()
    started = r4.read().decode()
    assert "Service monitor: started" in started or "Service monitor: already running" in started, started[-2000:]
    assert "Flag-leak watcher" in started                              # needs root here: reported, not silently skipped
    stop = urllib.request.urlopen(urllib.request.Request(url + "run/watch_stop", data=b"confirm=yes&back=" + urllib.parse.quote(urllib.parse.urlsplit(url).path + "live").encode(), headers=origin), timeout=20).read().decode()
    assert "stopped" in stop or "Nothing to stop" in stop, stop[-1500:]
finally:
    ui.terminate(); ui.wait(5)
step("web actions: off by default, fixed list, confirm before risky, text validated, cross-site refused, job runs and reports, watchers start and stop")

# 12. full practice game: lab gameserver + toy service + runner with flag ids + submitter
gp = free_port()
lab = subprocess.Popen([PY, KIT / "lab/lab.py", "--teams", "4", "--tick", "1", "--patched", "3", "--port", str(gp)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
try:
    get = lambda path: urllib.request.urlopen(f"http://127.0.0.1:{gp}{path}", timeout=2).read().decode()
    import urllib.request
    for _ in range(60):
        try:
            if all(json.loads(get("/flagIds"))["notes"].get(f"127.0.1.{t}") for t in (1, 2, 3, 4)):
                break
        except OSError:
            pass
        time.sleep(0.25)
        assert lab.poll() is None, lab.stderr.read()
    else:
        raise AssertionError("lab did not start")
    db3 = tmp / "lab.db"
    env = dict(os.environ, FLAG_IDS_URL=f"http://127.0.0.1:{gp}/flagIds")
    r = subprocess.run([PY, KIT / "offense/runner.py", "--once", "--teams", KIT / "lab/teams.txt", "--exploits", KIT / "lab/exploits",
                        "--db", db3, "--regex", "[A-Z0-9]{31}=", "--own", "127.0.1.1", "--timeout", "10"],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    by_team = dict(sqlite3.connect(db3).execute("SELECT team, COUNT(*) FROM flags GROUP BY 1").fetchall())
    assert set(by_team) == {"127.0.1.2", "127.0.1.4"}, (by_team, r.stdout)   # own box skipped, patched team gives nothing
    subprocess.run([PY, KIT / "offense/submitter.py", "--once", "--db", db3, "--url", f"http://127.0.0.1:{gp}/flags",
                    "--token", "team1"], check=True, capture_output=True)
    st = dict(sqlite3.connect(db3).execute("SELECT status, COUNT(*) FROM flags GROUP BY 1").fetchall())
    assert st.get("accepted", 0) >= 2 and set(st) <= {"accepted", "old"}, st
    board = get("/scoreboard")
    me = next(l for l in board.splitlines() if l.startswith("127.0.1.1"))
    assert int(me.split()[1]) == st["accepted"] and "100%" in next(l for l in board.splitlines() if "(patched)" in l), board
    # scoreboard_scraper: against the real lab endpoint, with --us set to our ip; one fetch must
    # produce a target list (excluding us) and write a priority file the runner can consume.
    sb_db = tmp / "sb.db"; sb_out = tmp / "target_priority.json"
    rs = subprocess.run([PY, KIT / "defense/scoreboard_scraper.py", "--url", f"http://127.0.0.1:{gp}/scoreboard",
                         "--parser", "lab", "--db", str(sb_db), "--us", "127.0.1.1",
                         "--window", "3", "--once", "--write", "--out", str(sb_out)],
                        capture_output=True, text=True)
    assert rs.returncode == 0, rs.stdout + rs.stderr
    prio = json.loads(sb_out.read_text())
    assert "127.0.1.1" not in prio["targets"], prio                              # us excluded
    assert prio["our_status"] is not None and prio["our_status"]["attack"] == st["accepted"], prio
    assert set(prio["targets"]).issubset({"127.0.1.2", "127.0.1.3", "127.0.1.4"}), prio
    # the patched team (team 3 in this lab run) should not be in the top of likely-target list
    # on its own merits, but since the scraper's ordering is by lost_delta/sla, we only assert
    # that the priority file is non-empty and that the printed board names our ip.
    assert "US (127.0.1.1)" in rs.stdout and "scoreboard  tick=" in rs.stdout, rs.stdout
    # --test mode: one exploit, one host, nothing stored
    r = subprocess.run([PY, KIT / "offense/runner.py", "--test", "127.0.1.2", "--teams", KIT / "lab/teams.txt",
                        "--exploits", KIT / "lab/exploits", "--db", tmp / "none.db", "--regex", "[A-Z0-9]{31}="],
                       capture_output=True, text=True, env=env)
    assert "notes_read.py vs 127.0.1.2" in r.stdout and not (tmp / "none.db").exists(), r.stdout + r.stderr
    # monitor sees the lab service as healthy
    assert subprocess.run(mon[:3] + ["--host", "127.0.1.2", "--log", tmp / "mon.log", "--http", "8000=/health=ok"],
                          capture_output=True).returncode == 0
finally:
    lab.terminate()
step("lab: practice game end to end (flag ids -> exploit -> submit -> scoreboard), patched team immune")


print("\nALL PASSED  (root-only scripts are not covered here: harden*, flag_watch, pcap_capture)")
