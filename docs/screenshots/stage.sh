#!/usr/bin/env bash
# Runs INSIDE the throwaway screenshot container (as root). Builds a realistic demo game with the real kit,
# mounted read-only at /opt/lm9edem; everything it writes goes to /opt/demo. Not for use on a real box.
set -uo pipefail
K=/opt/lm9edem; D=/opt/demo
apk add -q bash python3 tmux iproute2 coreutils findutils grep tar procps iptables ncurses tcpdump socat gawk >/dev/null 2>&1 || { echo "package install failed"; exit 1; }
mkdir -p $D/logs $D/backups $D/pcaps $D/shots /srv/notes /srv/shop
export LOG_DIR=$D/logs BACKUP_DIR=$D/backups PCAP_DIR=$D/pcaps ENV_FILE=$D/config.env TERM=xterm-256color COLORTERM=truecolor LANG=C.UTF-8

# ---- demo services: the toy notes app (port 8000, played by the lab) and a "shop" folder with baked-in secrets
cp $K/lab/notes_service.py /srv/notes/app.py
printf 'services:\n  notes:\n    build: .\n    ports: ["8000:8000"]\n' > /srv/notes/docker-compose.yml
printf '127.0.0.1 game router (NAT)\n127.0.1.1 our vulnbox\n' > $D/hosts.txt
printf 'from flask import Flask, request\nimport os\napp = Flask(__name__)\napp.secret_key = "dev"\n\n@app.route("/item")\ndef item():\n    os.system("convert " + request.args["f"])\n    return open("/srv/shop/data/" + request.args["f"]).read()\n' > /srv/shop/app.py
printf 'services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: postgres\n  web:\n    build: .\n    ports: ["8080:8080"]\n    environment:\n      POSTGRES_PASSWORD: postgres\n      FLASK_DEBUG: "1"\n' > /srv/shop/docker-compose.yml
start=$(date -d '-50 min' +%H:%M)
cat > $ENV_FILE <<EOF
TEAM_ID="1"
VULNBOX_IP="127.0.1.1"
GAMESERVER_IP="10.60.0.1"
ADMIN_IPS=""
SERVICE_PORTS="8000 8080"
SERVICE_DIRS="/srv/notes /srv/shop"
FLAG_REGEX='[A-Z0-9]{31}='
TICK_SECONDS=120
ROUND_START="$start"
NAT_MODE=1
NOTIFY_WALL=0
SUBMIT_MODE="http"
SUBMIT_URL="http://127.0.0.1:9000/flags"
SUBMIT_TOKEN="team2"
FLAG_IDS_URL="http://127.0.0.1:9000/flagIds"
EOF
set -a; . $ENV_FILE; set +a

# ---- the game: lab gameserver + 4 teams, we are 127.0.1.1; port 8080 (shop) stays down on purpose
python3 $K/lab/lab.py --teams 4 --tick 10 > $D/lab.out 2>&1 &
sleep 2
# capture and leak watcher first, as on game day
bash $K/defense/pcap_capture.sh lo > $D/capture.out 2>&1 &
bash $K/defense/flag_watch.sh lo > /dev/null 2>&1 &
# service history for the scoreboard: the last 50 minutes, with an outage and a failing-checks stretch
python3 - <<'PY'
import time
now = time.time(); f = open("/opt/demo/logs/monitor.log", "w")
for t, port, st in [(-3000, 8000, "UP"), (-3000, 8080, "UP"), (-2050, 8000, "MUMBLE"), (-1800, 8000, "UP"), (-1300, 8080, "DOWN"), (-1050, 8080, "UP"), (-420, 8080, "DOWN")]:
    f.write(f"{time.strftime('%H:%M:%S', time.localtime(now + t))} 127.0.1.1:{port} {st}\n")
PY
python3 $K/defense/monitor.py --host 127.0.1.1 --ports 8000 8080 --http 8000=/health=ok --log $LOG_DIR/monitor.log > /dev/null 2>&1 &
python3 $K/tools/alerts.py --no-bell > /dev/null 2>&1 &

tmux -f /dev/null new-session -d -s qs -x 140 -y 40 "sleep 3600"
(cd /srv/shop && python3 -m http.server 8080 --bind 0.0.0.0 > /dev/null 2>&1 & echo $! > /tmp/shop.pid)
sleep 1
tmux respawn-pane -k -t qs "cd $K; python3 tools/quickstart.py --yes --env /tmp/qs.env; sleep 3600"; sleep 4
tmux capture-pane -p -e -S - -t qs > $D/shots/term-quickstart.ans; tmux kill-session -t qs
pkill -f "http.server 8080"; sleep 1   # the shop stays down for the rest of the demo, on purpose

# ---- hardening (backup, audits, deep audit, secrets, code list) before the watchdog, as lm9edem up does
bash $K/defense/harden_all.sh > $D/shots/harden.ans 2>&1
python3 $K/defense/watch_host.py --interval 3 > /dev/null 2>&1 &
sleep 4

# ---- another team attacks us: the lab exploit run as team 2 against our box, several rounds, plus attack-shaped probes
mkdir -p $D/farm && printf '127.0.1.1\n' > $D/farm/teams.txt
for r in 1 2 3; do
  python3 $K/offense/runner.py --once --teams $D/farm/teams.txt --exploits $K/lab/exploits --db $D/farm/flags.db --own 127.0.1.2 \
    --regex "$FLAG_REGEX" --flag-ids-url "$FLAG_IDS_URL" >> $D/logs/runner.log 2>&1
  python3 - <<'PY'
import socket
for req in (b"GET /note/../../etc/passwd HTTP/1.1\r\nHost: 127.0.1.1\r\n\r\n", b"GET /note/1' or '1'='1 HTTP/1.1\r\nHost: 127.0.1.1\r\n\r\n",
            b"GET /health HTTP/1.1\r\nHost: 127.0.1.1\r\nUser-Agent: sqlmap/1.8\r\n\r\n"):
    try:
        s = socket.create_connection(("127.0.1.1", 8000), timeout=2); s.sendall(req); s.recv(4096); s.close()
    except OSError:
        pass
PY
  sleep 10
done
python3 $K/offense/submitter.py --once --db $D/farm/flags.db --url "$SUBMIT_URL" --token team2 >> $D/logs/submitter.log 2>&1
# something suspicious on the box for the watchdog to report
python3 -m http.server 4444 --bind 0.0.0.0 > /dev/null 2>&1 &
touch /srv/notes/app.py; echo "# planted" > /srv/notes/.cache.py
sleep 8

# ---- a CVE report in the scanner's format (the demo container itself has no vulnerable packages to show)
cat > $LOG_DIR/cve-report.txt <<'EOF'
== /   (scanning; a whole filesystem can take several minutes, do not interrupt)
┌──────────┬────────────────┬──────────┬──────────┬───────────────────┬───────────────┬──────────────────────────────────────┐
│ Library  │ Vulnerability  │ Severity │  Status  │ Installed Version │ Fixed Version │                Title                 │
├──────────┼────────────────┼──────────┼──────────┼───────────────────┼───────────────┼──────────────────────────────────────┤
│ libssl3  │ CVE-2024-5535  │ CRITICAL │ fixed    │ 3.1.4-r5          │ 3.1.6-r0      │ openssl: SSL_select_next_proto buffer │
│ flask    │ CVE-2023-30861 │ HIGH     │ fixed    │ 2.2.2             │ 2.2.5         │ flask: possible disclosure of cookie  │
│ werkzeug │ CVE-2024-34069 │ HIGH     │ fixed    │ 2.2.2             │ 3.0.3         │ werkzeug: debugger remote execution   │
│ busybox  │ CVE-2023-42366 │ HIGH     │ affected │ 1.36.1-r15        │               │ busybox: heap overflow in awk         │
└──────────┴────────────────┴──────────┴──────────┴───────────────────┴───────────────┴──────────────────────────────────────┘
EOF
# a Suricata eve.json tied to two real captured connections
python3 - <<'PY'
import glob, json, sys
sys.path.insert(0, "/opt/lm9edem/defense"); import pcap_search as ps, re
fl = ps.load(sorted(glob.glob("/opt/demo/pcaps/*.pcap")), re.compile(rb"[A-Z0-9]{31}="))
hits = [f for f in fl if b"../" in f["c2s"]][:1] + [f for f in fl if b"sqlmap" in f["c2s"]][:1]
with open("/opt/demo/eve.json", "w") as out:
    for f, sig, sev in zip(hits, ["ET WEB_SERVER Directory traversal attempt", "ET SCAN sqlmap user agent"], [1, 2]):
        import time as _t
        out.write(json.dumps({"timestamp": _t.strftime("%Y-%m-%dT%H:%M:%S", _t.localtime(f["ts"])), "event_type": "alert", "src_ip": f["cip"], "src_port": f["cport"], "dest_ip": f["sip"],
                              "dest_port": f["sport"], "alert": {"signature": sig, "severity": sev, "category": "Web Application Attack"}}) + "\n")
PY
cp $D/eve.json /var/log/suricata.eve.json 2>/dev/null; export SURICATA_EVE=$D/eve.json

# ---- the web console, actions on, forwarded so the host browser can reach it (it listens on loopback only)
python3 $K/defense/traffic_ui.py --dir $PCAP_DIR --port 18801 --actions --eve $SURICATA_EVE --hosts $D/hosts.txt > $D/console.out 2>&1 &
sleep 2
socat TCP-LISTEN:18800,fork,reuseaddr TCP:127.0.0.1:18801 > /dev/null 2>&1 &
sleep 1
head -1 $D/console.out | awk '{print $NF}' | sed 's#.*/\([^/]*\)/$#\1#' > $D/token

# ---- terminal screens, each run in a fixed-size tmux pane and captured with colours
tmux -f /dev/null new-session -d -s shot -x 140 -y 48 "sleep 3600"
tmux set -g default-terminal tmux-256color; tmux set -as terminal-features ',*:RGB'
snap() {  # snap <name> <keys...>: send keys to the pane, wait, capture
  local name=$1; shift
  for k in "$@"; do tmux send-keys -t shot "$k"; sleep 0.6; done
  sleep "${WAIT:-2}"
  # plain commands keep their whole output (scrollback); full-screen programs only their screen
  if [ -n "${HIST:-}" ]; then tmux capture-pane -p -e -S - -t shot; else tmux capture-pane -p -e -t shot; fi > $D/shots/$name.ans
}
run() { tmux respawn-pane -k -t shot "cd $K; set -a; . $ENV_FILE; set +a; export LOG_DIR=$LOG_DIR BACKUP_DIR=$BACKUP_DIR PCAP_DIR=$PCAP_DIR ENV_FILE=$ENV_FILE COLORTERM=truecolor LM9EDEM_INTRO=0; $1; sleep 3600"; sleep "${2:-2}"; }
run "./lm9edem menu" 4;                      snap term-menu
tmux send-keys -t shot m Enter; WAIT=4       snap term-live-board
tmux clear-history -t shot
run "./lm9edem health" 3;                    HIST=1 snap term-health
run "python3 tools/portrait.py --frame open"; snap term-portrait
tmux clear-history -t shot; run "python3 defense/secrets_check.py --no-docker" 4; HIST=1 snap term-secrets
tmux clear-history -t shot; run "python3 defense/code_scan.py /srv --min med" 2; HIST=1 snap term-codescan
tmux clear-history -t shot; run "bash tools/deploy.sh --local" 3; HIST=1 snap term-deploy-preflight
tmux clear-history -t shot; run "python3 defense/pcap_search.py $PCAP_DIR/*.pcap --flag-out --show | head -40" 3; HIST=1 snap term-pcap-search
run "python3 defense/traffic_tui.py --dir $PCAP_DIR --hosts $D/hosts.txt" 3
snap term-tui-detail f                       # flags-only first: the newest rows are the monitor's empty port checks
snap term-tui-filters c a                    # one attack type across every connection
snap term-tui-hex c f x
snap term-tui-map x 3
snap term-tui-timeline 4
# the tiled defense screen (tmux inside tmux, so the whole layout is captured)
tmux respawn-pane -k -t shot "cd $K; set -a; . $ENV_FILE; set +a; export LOG_DIR=$LOG_DIR BACKUP_DIR=$BACKUP_DIR PCAP_DIR=$PCAP_DIR ENV_FILE=$ENV_FILE; unset TMUX; NO_ATTACH=1 SESSION=adctf ./dashboard.sh defense >/dev/null 2>&1; unset TMUX; tmux attach -t adctf"
sleep 9; tmux capture-pane -p -e -t shot > $D/shots/term-dashboard.ans
tmux kill-session -t adctf 2>/dev/null
echo "staged"
