#!/usr/bin/env bash
# prep_timer.sh -- a 30-minute preparation-phase countdown with milestone reminders.
#
# Reads PREP-CHECKLIST.md next to this script to know WHAT to do at each minute.
# Shouts at the big milestones (P-25, P-15, P-10, P-5, P-1, P0) and at scoring start.
# Does NOT interrupt your work: it just prints a single line per minute, plus a loud
# banner at each milestone. Ctrl-C stops it.
#
#   tools/prep_timer.sh                     # standard 30-min prep
#   tools/prep_timer.sh --mins 20           # if you joined late
#   tools/prep_timer.sh --dry-run           # print all milestones at once, then exit
set -uo pipefail

MINS=30
DRY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --mins) MINS="${2:-30}"; shift ;;
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown: $1"; exit 2 ;;
  esac; shift
done
case "$MINS" in
  ''|*[!0-9]*) echo "--mins must be a whole number"; exit 2 ;;
esac
[ "$MINS" -ge 1 ] && [ "$MINS" -le 60 ] || { echo "--mins must be 1..60"; exit 2; }

# ANSI colours
if [ -t 1 ]; then B=$'\033[1m' G=$'\033[32m' Y=$'\033[1;33m' R=$'\033[1;31m' C=$'\033[1;36m' Z=$'\033[0m'
else B="" G="" Y="" R="" C="" Z=""; fi

# NOTE: milestones are indexed by MINUTES REMAINING from the END of prep (P-30 = 30 min to go).
# Each entry: "<mins-remaining>|<who>|<what>".
milestones=(
  "30|ALL|Prep phase started. Everyone on your tracks. See PREP-CHECKLIST.md."
  "28|Ops|Should have deployed the kit and ssh-copy-id done. Running ./lm9edem quickstart."
  "25|Ops|Should be running sudo -E ./lm9edem up (hardening)."
  "25|Owners|Should have service source open on their laptops; running code_scan."
  "25|Traffic|Pcap capture and flag_watch should both be running on the defense screen."
  "20|Ops|Rotating shared secrets (./lm9edem -> k). Confirm with ./lm9edem health after each."
  "15|Ops|Shared secrets done; now walk the hardening report NEEDS-HUMAN list."
  "15|Owners|Picked the ONE obvious bug per service. Writing a minimal patch."
  "10|ALL|10 MINUTES LEFT. Owners finalise patches and drop them for Ops."
  "10|Ops|Applying each owner's patch via deploy_patch.sh (auto-rollback on break)."
  "5|ALL|HARD STOP ON RISKY CHANGES. Next 5 minutes = backup + health + handoff only."
  "5|Ops|defense/backup.sh save ; ./lm9edem -> t (cron jobs) ; ./lm9edem health."
  "5|Coach|On the offense laptop: ./dashboard.sh offense. Confirm attack_watch + sync_pull panes are green."
  "1|ALL|1 MINUTE LEFT. Final health check. Hands off the vulnbox."
  "0|ALL|SCORING STARTS NOW. Coach watches scoreboard. Traffic watches logs/patch-proposals/. Owners stand by."
)

banner() {  # banner <colour> <text>
  local col="$1" txt="$2"
  local w=${#txt}; local line
  printf -v line '%*s' $((w + 6)) ''; line="${line// /#}"
  printf '\n%s%s%s\n' "$col" "$line" "$Z"
  printf '%s##  %s  ##%s\n' "$col" "$txt" "$Z"
  printf '%s%s%s\n\n' "$col" "$line" "$Z"
  # terminal bell three times
  printf '\a'; sleep 0.1; printf '\a'; sleep 0.1; printf '\a'
  # also wall if available (needs /dev/tty/*) and NOTIFY_WALL set
  if [ "${NOTIFY_WALL:-0}" = 1 ] && command -v wall >/dev/null 2>&1; then
    echo "$txt" | wall 2>/dev/null || true
  fi
}

show_milestone() {  # show_milestone <mins_remaining>
  local m="$1" found=0
  for entry in "${milestones[@]}"; do
    local em="${entry%%|*}"; local rest="${entry#*|}"
    local who="${rest%%|*}"; local what="${rest#*|}"
    if [ "$em" = "$m" ]; then
      case "$m" in
        0)   banner "$R" "P+0  SCORING STARTS NOW" ;;
        1|5) banner "$R" "P-$m  $who" ;;
        10|15) banner "$Y" "P-$m  $who" ;;
        *)   banner "$C" "P-$m  $who" ;;
      esac
      printf '%s  %s%s\n' "$G" "$what" "$Z"
      found=1
    fi
  done
  [ "$found" = 1 ] && printf '\n'
}

if [ "$DRY" = 1 ]; then
  echo "All milestones for a $MINS-minute prep phase (dry-run):"
  for m in $(seq "$MINS" -1 0); do show_milestone "$m"; done
  exit 0
fi

start_ts=$(date +%s)
end_ts=$((start_ts + MINS * 60))
printf '%sprep_timer%s  countdown %sPREP START%s -> %sSCORING START%s (%d min from now)\n' \
       "$B" "$Z" "$G" "$Z" "$R" "$Z" "$MINS"
printf '  Checklist: PREP-CHECKLIST.md next to this script. Ctrl-C to stop.\n\n'

# Print the P-MINS banner immediately.
show_milestone "$MINS"

last_min=$((MINS + 1))
while :; do
  now=$(date +%s)
  if [ "$now" -ge "$end_ts" ]; then
    show_milestone 0
    exit 0
  fi
  remaining=$(( (end_ts - now + 59) / 60 ))  # ceil to minutes
  if [ "$remaining" != "$last_min" ]; then
    # print a tiny per-minute heartbeat in dim
    printf '  %sP-%d (wall %s)%s\n' "$C" "$remaining" "$(date +%H:%M)" "$Z"
    show_milestone "$remaining"
    last_min="$remaining"
  fi
  sleep 10
done
