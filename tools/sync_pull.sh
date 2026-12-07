#!/usr/bin/env bash
# sync_pull.sh  --  pull fresh captures from the vulnbox to this laptop, so the offense loop
#                   (attack_watch.py -> exploit_from_capture.py -> runner.py) always has the
#                   latest attacks to learn from. Defense captures ON the box; offense runs HERE.
#
#   tools/sync_pull.sh [user@]host [--port N] [--key FILE] [--src DIR] [--dest DIR]
#                      [--interval S] [--once] [--dry-run]
#
# Defaults: user root, port 22, remote src ~/ad-ctf-kit/pcaps, local dest ./pcaps, loop every 15s.
# It is PULL-ONLY and never deletes anything on the box. Each cycle it lists the box's *.pcap and
# copies only the ones that are new or have grown -- cheap and polite on the game network.
#
# Then, on this laptop:   python3 offense/attack_watch.py --auto-promote --vulnbox <box-ip>
set -uo pipefail

USR=root HOST="" PORT=22 KEY="" SRC='~/ad-ctf-kit/pcaps' DEST="./pcaps" INTERVAL=15 ONCE=0 DRY=0
if [ -t 1 ]; then B=$'\033[1m' G=$'\033[32m' Y=$'\033[1;33m' R=$'\033[1;31m' C=$'\033[1;36m' Z=$'\033[0m'
else B="" G="" Y="" R="" C="" Z=""; fi
usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
die()   { printf '%sFAILED%s   %s\n' "$R" "$Z" "$1"; shift; for l in "$@"; do printf '         %s\n' "$l"; done; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="${2:-}"; shift ;;  --key) KEY="${2:-}"; shift ;;
    --src) SRC="${2:-}"; shift ;;    --dest) DEST="${2:-}"; shift ;;
    --interval) INTERVAL="${2:-}"; shift ;;  --once) ONCE=1 ;;  --dry-run) DRY=1 ;;  -h|--help) usage ;;
    -*) echo "unknown option: $1"; usage ;;
    *)  [ -z "$HOST" ] || { echo "only one host, got a second: $1"; usage; }
        case "$1" in *@*) USR="${1%@*}"; HOST="${1##*@}" ;; *) HOST="$1" ;; esac ;;
  esac; shift
done

# ---- validate everything that reaches ssh or a remote shell (same rules as tools/deploy.sh)
[ -n "$HOST" ] || usage
[[ $HOST =~ ^[A-Za-z0-9._:][A-Za-z0-9._:-]*$ ]] || die "refusing host '$HOST': only letters, digits and . _ : - are allowed"
[[ $USR =~ ^[A-Za-z0-9._][A-Za-z0-9._-]*$ ]] || die "refusing user '$USR': only letters, digits and . _ - are allowed"
[[ $PORT =~ ^[0-9]{1,5}$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "refusing port '$PORT': must be 1-65535"
[[ $SRC =~ ^[A-Za-z0-9._/~+-]+$ ]] && [[ $SRC != -* ]] || die "refusing remote src '$SRC'" "use a plain path like ~/ad-ctf-kit/pcaps"
[[ $INTERVAL =~ ^[0-9]+$ ]] && [ "$INTERVAL" -ge 1 ] || die "refusing interval '$INTERVAL': whole seconds, >= 1"
case "$DEST" in *';'*|*'$'*|*'`'*) die "refusing dest '$DEST': no ; \$ \` characters" ;; esac

SSHBIN="${SYNC_SSH:-ssh}"                       # SYNC_SSH lets tests swap in a local stand-in for ssh
SSH=("$SSHBIN" -o BatchMode=yes -o ConnectTimeout=6 -p "$PORT")
[ -n "$KEY" ] && SSH+=(-i "$KEY")
TGT="$USR@$HOST"
human() { numfmt --to=iec --suffix=B "${1:-0}" 2>/dev/null || echo "${1:-0}B"; }
stamp() { date +%H:%M:%S; }

pull_once() {
  mkdir -p "$DEST" 2>/dev/null || { printf '%s %sFAILED%s cannot create dest %s\n' "$(stamp)" "$R" "$Z" "$DEST"; return 2; }
  local listcmd="cd $SRC 2>/dev/null && find . -maxdepth 1 -type f -name '*.pcap' -printf '%f\t%s\n' 2>/dev/null | sort"
  if [ "$DRY" = 1 ]; then
    printf '  would list:  %s %s "%s"\n' "$SSHBIN" "$TGT" "$listcmd"
    printf '  would fetch (new/changed pcaps):  %s %s "cd %s && tar czf - -- <files>" | tar xzf - -C %s\n' "$SSHBIN" "$TGT" "$SRC" "$DEST"
    return 0
  fi
  local listing rc
  listing=$("${SSH[@]}" "$TGT" "$listcmd"); rc=$?
  if [ "$rc" != 0 ]; then
    printf '%s %sWARN%s  cannot reach %s (ssh exit %s) -- is the box up / VPN connected / key installed?\n' \
           "$(stamp)" "$Y" "$Z" "$TGT" "$rc"
    return 1
  fi

  local need=() name size
  while IFS=$'\t' read -r name size; do
    [ -n "$name" ] || continue
    if [ -f "$DEST/$name" ] && [ "$(stat -c %s "$DEST/$name" 2>/dev/null)" = "$size" ]; then continue; fi
    need+=("$name")
  done <<< "$listing"

  if [ "${#need[@]}" = 0 ]; then
    printf '%s up to date (%s pcap(s) on the box, nothing new)\n' "$(stamp)" "$(grep -c . <<<"$listing" 2>/dev/null || echo 0)"
    return 0
  fi

  local err; err=$(mktemp)
  "${SSH[@]}" "$TGT" "cd $SRC && tar czf - -- ${need[*]}" | tar xzf - -C "$DEST" 2>"$err"
  local st=("${PIPESTATUS[@]}")
  rm -f "$err"
  if [ "${st[0]}" = 0 ] && [ "${st[1]}" = 0 ]; then
    local got=0
    for name in "${need[@]}"; do got=$((got + $(stat -c %s "$DEST/$name" 2>/dev/null || echo 0))); done
    printf '%s %spulled%s %d new/changed pcap(s), %s: %s\n' "$(stamp)" "$G" "$Z" "${#need[@]}" "$(human "$got")" "${need[*]}"
    return 0
  fi
  printf '%s %sWARN%s  pull incomplete (ssh exit %s, tar exit %s)\n' "$(stamp)" "$Y" "$Z" "${st[0]}" "${st[1]}"
  return 1
}

printf '%s%ssync_pull%s %s:%s -> %s  (every %ss%s)\n' "$B" "$C" "$Z" "$TGT" "$SRC" "$DEST" "$INTERVAL" \
       "$([ "$ONCE" = 1 ] && echo ', once' || true)"
[ "$DRY" = 1 ] && printf '%sDRY RUN: commands are printed, nothing is transferred.%s\n' "$Y" "$Z"

if [ "$ONCE" = 1 ] || [ "$DRY" = 1 ]; then
  pull_once; exit $?
fi
while true; do
  pull_once
  sleep "$INTERVAL"
done
