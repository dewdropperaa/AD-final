#!/usr/bin/env bash
# One command -> one tmux screen with every tool in its own titled pane, tiled to fit.
#   ./dashboard.sh defense     on the vulnbox (run with sudo -E for capture + leak watch)
#   ./dashboard.sh offense     on the laptop that runs the exploit farm
#   ./dashboard.sh all         both windows in one session
#   ./dashboard.sh lab         practice: local lab + offense + defense against 127.0.1.1
#   ./dashboard.sh stop        kill the session and everything in it
# Env file: config.env (lab mode: lab/lab.env). Override with ENV_FILE=...
# Extra monitor checks: MONITOR_ARGS='--http 8080=/health=ok --disk /' in the env file.
#
# Keys (prefix = Ctrl-b):  arrows = move between panes   z = zoom a pane / back   n / p = next / previous window
#                          [ = scroll (q to leave)        d = detach (everything keeps running; reattach: ./dashboard.sh <mode>)
# Mouse is on: click a pane to focus it, wheel to scroll, drag a border to resize.
set -euo pipefail
KIT="$(cd "$(dirname "$0")" && pwd)"
MODE="${1:-}"; S="${SESSION:-adctf}"
command -v tmux >/dev/null || { echo "tmux is required (apt install tmux)"; exit 1; }
case "$MODE" in
  stop) tmux kill-session -t "$S" 2>/dev/null && echo "stopped" || echo "not running"; exit 0 ;;
  defense|offense|all) ENV_FILE="${ENV_FILE:-$KIT/config.env}" ;;
  lab) ENV_FILE="${ENV_FILE:-$KIT/lab/lab.env}" ;;
  *) sed -n '2,13p' "$0"; exit 1 ;;
esac
if tmux has-session -t "$S" 2>/dev/null; then exec tmux attach -t "$S"; fi
[ "$MODE" = lab ] || ! grep -q '{{' "$ENV_FILE" || echo "note: $ENV_FILE still has {{PLACEHOLDERS}}; panes that need them will say so"
export LOG_DIR="${LOG_DIR:-$KIT/logs}"; mkdir -p "$LOG_DIR"

ROOT=""; [ "$(id -u)" = 0 ] || ROOT="sudo -n -E "
PRE="cd '$KIT'; set -a; . '$ENV_FILE'; set +a; export ENV_FILE='$ENV_FILE' LOG_DIR='$LOG_DIR' PYTHONUNBUFFERED=1 PCAP_DIR=\"\${PCAP_DIR:-$KIT/pcaps}\""
W=""   # current window

# pane <title> <command>: first call in a window reuses its initial pane, later calls split
pane() {
  local title=$1 cmd=$2 id
  local body="$PRE; printf '\\033]2;%s\\033\\\\' '$title'; $cmd; echo; echo '[$title exited - press enter for a shell]'; read -r; exec bash"
  if [ -z "$W" ]; then echo "pane before window"; exit 1; fi
  if [ "${FIRST:-1}" = 1 ]; then id=$(tmux respawn-pane -k -t "$W" -P -F '#{pane_id}' "$body" 2>/dev/null || true)
       [ -n "$id" ] || { tmux respawn-pane -k -t "$W" "$body"; id=$(tmux display-message -p -t "$W" '#{pane_id}'); }
       FIRST=0
  else id=$(tmux split-window -d -t "$W" -P -F '#{pane_id}' "$body"); tmux select-layout -t "$W" tiled >/dev/null
  fi
  tmux select-pane -t "$id" -T "$title"
}
window() {  # window <name>
  if [ -z "$W" ]; then tmux new-session -d -s "$S" -n "$1" -x "${COLUMNS:-220}" -y "${LINES:-55}"
  else tmux new-window -d -t "$S" -n "$1"; fi
  W="$S:$1"; FIRST=1
}
finish() {  # finish <layout>: alerts pane (first) becomes the big one
  tmux select-layout -t "$W" "$1" >/dev/null
  tmux select-pane -t "$W.0"
}
needroot() { echo "$ROOT$1 || { echo; echo 'needs root: start the dashboard with  sudo -E ./dashboard.sh $MODE'; }"; }

# once(<pattern> <log> <command>): start a watcher only if none is running; otherwise follow the running one's log.
# Two copies would write every alert and every captured connection twice.
once() { echo "if pgrep -f '$1' >/dev/null; then echo 'already running (started elsewhere): following its log'; exec tail -n 40 -F '$2'; else $3; fi"; }

defense_window() {
  window defense
  pane "ALERTS  (everything, by severity)" "python3 tools/alerts.py"
  pane "service health" "$(once defense/monitor.py "$LOG_DIR/monitor.log" "python3 defense/monitor.py --log '$LOG_DIR/monitor.log' \${MONITOR_ARGS:-}")"
  pane "host watchdog" "$(once defense/watch_host.py "$LOG_DIR/watch_host.log" "if [ -n '$ROOT' ] && sudo -n true 2>/dev/null; then exec sudo -n -E python3 defense/watch_host.py; else exec python3 defense/watch_host.py; fi")"
  pane "lm9edem (120s)" "./lm9edem 120"
  pane "flag leaks (live)" "$(once 'tcpdump .* -A' "$LOG_DIR/flag_watch.log" "$(needroot "bash defense/flag_watch.sh ${IFACE:-any}")")"
  pane "traffic capture" "$(once 'tcpdump .* -G' /dev/null "$(needroot "bash defense/pcap_capture.sh ${IFACE:-any}")")"
  # Auto-patch: continuously classifies new attacks in local pcaps, writes copy-paste patch
  # proposals to logs/patch-proposals/<svc>-<class>.md. Idempotent (same attack class per service
  # only generates one proposal). Idles cleanly on missing FLAG_REGEX or empty pcaps dir.
  pane "patch proposer (reads attacks -> logs/patch-proposals/)" "python3 defense/auto_patch.py --loop --interval 15 2>&1 | tee -a '$LOG_DIR/auto_patch.log'"
  pane "shell: patch / pcap_search / hints" "echo 'defense/pcap_search.py \"\$PCAP_DIR\"/*.pcap --flag-out --show'; echo 'defense/deploy_patch.sh DIR PATCH PORT \"RESTART\"'; echo 'defense/block.sh \"<pattern>\"   # records a patch hint, no iptables/proxy (Rules §8.11/§6.3)'; echo 'defense/auto_patch.py --once   # scan pcaps NOW, write patch proposals'; exec bash"
  tmux set-window-option -t "$W" main-pane-width 50% >/dev/null
  finish main-vertical
}
offense_window() {
  window offense
  pane "ALERTS  (everything, by severity)" "python3 tools/alerts.py $([ "$MODE" = offense ] || echo --no-log)"
  pane "exploit runner" "python3 offense/runner.py 2>&1 | tee -a '$LOG_DIR/runner.log'"
  pane "flag submitter" "python3 offense/submitter.py 2>&1 | tee -a '$LOG_DIR/submitter.log'"
  # attack auto-exploit: watches local pcaps, generates exploits, verifies against our box, goes live.
  # Idles cleanly on missing FLAG_REGEX or VULNBOX_IP so a half-filled config does not silently fail.
  pane "attack auto-exploit (pcaps -> exploit -> all teams)" \
    "case \"\${VULNBOX_IP:-}\" in ''|*'{{'*) echo 'VULNBOX_IP is not set in config.env on this laptop.'; echo 'Fix: edit config.env, set VULNBOX_IP=<your vulnbox IP>, then relaunch ./dashboard.sh offense.' ;; *) python3 offense/attack_watch.py --auto-promote --vulnbox \"\$VULNBOX_IP\" 2>&1 | tee -a '$LOG_DIR/attack_watch.log' ;; esac"
  # pcap sync: pull captures from the vulnbox so attack_watch sees what landed there.
  # Skipped in lab mode: loopback pcaps are already local.
  if [ "$MODE" != lab ]; then
    pane "pcap sync from vulnbox (feeds the auto-exploit)" \
      "case \"\${VULNBOX_IP:-}\" in ''|*'{{'*) echo 'VULNBOX_IP is not set in config.env on this laptop.'; echo 'Fix: edit config.env, set VULNBOX_IP=<your vulnbox IP>, then relaunch ./dashboard.sh offense.'; echo 'You also need SSH key access: ssh-copy-id root@<vulnbox>' ;; *) bash tools/sync_pull.sh root@\"\$VULNBOX_IP\" 2>&1 | tee -a '$LOG_DIR/sync_pull.log' ;; esac"
  fi
  pane "flags per exploit (10s)" "while :; do clear; date +%T; python3 offense/submitter.py --stats 2>/dev/null | column -t; sleep 10; done"
  pane "shell: write / test exploits" "echo 'offense/runner.py --test \$VULNBOX_IP --only <name>'; exec bash"
  tmux set-window-option -t "$W" main-pane-width 45% >/dev/null
  finish main-vertical
}
logs_window() {
  window logs
  pane "ALERT HISTORY (with why / do)" "tail -n 300 -F '$LOG_DIR/alerts.log'"
  pane "raw logs of every tool" "tail -n 20 -F '$LOG_DIR'/monitor.log '$LOG_DIR'/watch_host.log '$LOG_DIR'/flag_watch.log '$LOG_DIR'/runner.log '$LOG_DIR'/submitter.log '$LOG_DIR'/attack_watch.log '$LOG_DIR'/sync_pull.log '$LOG_DIR'/auto_patch.log '$LOG_DIR'/lm9edem.log 2>/dev/null"
  finish even-horizontal
}
lab_window() {
  window lab
  pane "lab gameserver + 4 teams" "python3 lab/lab.py --teams 4 --tick \${TICK_SECONDS:-10} ${LAB_ARGS:-}"
  pane "scoreboard (5s)" "sleep 2; while :; do clear; curl -s 127.0.0.1:9000/scoreboard || echo 'lab not up'; sleep 5; done"
  finish even-horizontal
}

case "$MODE" in
  defense) defense_window; logs_window ;;
  offense) offense_window; logs_window ;;
  all) defense_window; offense_window; logs_window ;;
  lab) lab_window; sleep 1.5; defense_window; offense_window; logs_window ;;
esac

tmux set-option -t "$S" mouse on >/dev/null
tmux set-option -t "$S" pane-border-status top >/dev/null
tmux set-option -t "$S" pane-border-format " #{pane_title} " >/dev/null
tmux set-option -t "$S" pane-active-border-style "fg=green,bold" >/dev/null
tmux set-option -t "$S" history-limit 20000 >/dev/null
tmux set-option -t "$S" bell-action any >/dev/null
tmux set-option -t "$S" visual-bell off >/dev/null
tmux set-option -t "$S" monitor-bell on >/dev/null
tmux set-option -t "$S" window-status-bell-style "fg=white,bg=red,bold" >/dev/null
tmux set-option -t "$S" status-right " Ctrl-b n = next tab | Ctrl-b z = zoom pane | Ctrl-b d = detach | %H:%M:%S " >/dev/null
tmux set-option -t "$S" status-interval 1 >/dev/null
tmux select-window -t "$S:$( [ "$MODE" = offense ] && echo offense || echo defense )"
[ -n "${NO_ATTACH:-}" ] && { echo "session '$S' started (NO_ATTACH set)"; exit 0; }
exec tmux attach -t "$S"
