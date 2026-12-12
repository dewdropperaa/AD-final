#!/usr/bin/env bash
# One-command deploy + preflight: puts the kit on your vulnbox and pulls the service source back.
#   tools/deploy.sh [user@]host [--port N] [--key FILE] [--dest DIR] [--with-cve] [--no-pull] [--dry-run]
#   tools/deploy.sh --local      only the tool check (preflight), on this machine
# Defaults: user root, port 22, dest ~/ad-ctf-kit. Nothing is installed on the box, nothing uses the internet.
# Exit: 0 all good, 1 something missing but usable, 2 could not deploy (or the kit cannot run there).
set -uo pipefail
KIT="$(cd "$(dirname "$0")/.." && pwd)"
USR=root HOST="" PORT=22 KEY="" DEST="~/ad-ctf-kit" CVE=0 PULL=1 DRY=0 LOCAL=0
if [ -t 1 ]; then COL=1; B=$'\033[1m' G=$'\033[32m' Y=$'\033[1;33m' R=$'\033[1;31m' C=$'\033[1;36m' Z=$'\033[0m'
else COL=0 B="" G="" Y="" R="" C="" Z=""; fi
usage() { sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
die()   { printf '%sFAILED%s   %s\n' "$R" "$Z" "$1"; shift; for l in "$@"; do printf '         %s\n' "$l"; done; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="${2:-}"; shift ;;  --key) KEY="${2:-}"; shift ;;  --dest) DEST="${2:-}"; shift ;;
    --with-cve) CVE=1 ;;  --no-pull) PULL=0 ;;  --dry-run) DRY=1 ;;  --local) LOCAL=1 ;;  -h|--help) usage ;;
    -*) echo "unknown option: $1"; usage ;;
    *)  [ -z "$HOST" ] || { echo "only one host, got a second: $1"; usage; }
        case "$1" in *@*) USR="${1%@*}"; HOST="${1##*@}" ;; *) HOST="$1" ;; esac ;;
  esac; shift
done

# ---- embedded preflight: runs on the box (or here with --local). Arg 1: 1 = colour. Exit 0/1/2 as above.
read -r -d '' PREFLIGHT <<'EOF'
main() {
  PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
  if [ "${1:-0}" = 1 ]; then G=$'\033[32m' Y=$'\033[1;33m' R=$'\033[1;31m' Z=$'\033[0m'; else G="" Y="" R="" Z=""; fi
  rc=0 pk=""
  has() { command -v "$1" >/dev/null 2>&1; }
  ok()  { printf '  %sOK%s       %-10s %s\n' "$G" "$Z" "$1" "$2"; }
  miss() { [ "$rc" -ge "$4" ] || rc=$4; pk="$pk $3"; printf '  %sMISSING%s  %-10s %s\n' "$([ "$4" = 2 ] && echo "$R" || echo "$Y")" "$Z" "$1" "$2"; }
  if has python3 && v=$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3]); sys.exit(sys.version_info < (3, 8))'); then ok python3 "$v"
  elif has python3; then miss python3 "version $v is older than 3.8: the kit will not run" python3 2
  else miss python3 "not installed: the kit will not run (every tool is Python 3 or needs it)" python3 2; fi
  has tcpdump && ok tcpdump "$(tcpdump --version 2>&1 | head -1)" || miss tcpdump "no traffic capture, no flag-leak watcher, nothing to search after an attack" tcpdump 1
  has tmux && ok tmux "$(tmux -V)" || miss tmux "no tiled defense screen; the tools still run, one per SSH session" tmux 1
  if has iptables; then ok iptables "present (read-only: firewall.sh apply is disabled by Rules §8.11)"
  elif has nft; then ok iptables "nft only: firewall.sh status falls back on it (apply still disabled)"
  else miss iptables "neither iptables nor nft: defense/firewall.sh status will be blank" iptables 1; fi
  if has docker; then ok docker "$(docker --version 2>/dev/null)"
    if docker compose version >/dev/null 2>&1; then ok compose "v2 (docker compose)"
    elif has docker-compose; then ok compose "v1 (docker-compose)"
    else miss compose "rebuilding a patched container needs docker build/run by hand" compose 1; fi
  else miss docker "container checks skipped (fine if the services run without docker)" docker 1; fi
  has ss && ok ss "present" || miss ss "no port listing: health hints, hardening port audit and watchdog go blind" iproute 1
  if [ "$(id -u)" = 0 ]; then ok sudo "not needed, you are root"
  elif has sudo; then ok sudo "present (you are $(id -un), run the kit with sudo -E)"
  else miss sudo "you are $(id -un) without sudo: traffic capture and hardening need root" sudo 1; fi
  has curl && ok curl "present" || miss curl "no quick manual checks like: curl 127.0.0.1:PORT (the kit itself uses Python)" curl 1
  has gawk && ok gawk "present" || miss gawk "awk one-liners fall back to $(command -v awk || echo 'no awk at all')" gawk 1
  pm=""; for m in apt-get dnf yum apk pacman; do has "$m" && { pm=$m; break; }; done
  if [ -n "$pk" ]; then
    s=""; [ "$(id -u)" = 0 ] || s="sudo "; names=""
    for p in $pk; do case "$pm:$p" in
      apt-get:docker) p=docker.io ;; apt-get:compose) p=docker-compose-v2 ;; apt-get:iproute) p=iproute2 ;;
      dnf:compose|yum:compose) p=docker-compose-plugin ;; apk:compose) p=docker-cli-compose ;; pacman:compose) p=docker-compose ;;
      apk:iproute|pacman:iproute) p=iproute2 ;; pacman:python3) p=python ;; *:compose) p=docker-compose ;; esac; names="$names $p"; done
    case "$pm" in apt-get) c="apt-get install -y" ;; dnf|yum) c="$pm install -y" ;; apk) c="apk add" ;; pacman) c="pacman -S --needed" ;; *) c="" ;; esac
    if [ -n "$c" ]; then printf '  install (only if the box has a package mirror; not run): %s%s%s\n' "$s" "$c" "$names"
    else printf '  no known package manager (apt/dnf/apk/pacman); missing:%s\n' "$names"; fi
  fi
  return "$rc"
}
main "$@" </dev/null
EOF

# ---- embedded service finder: arg 1 = list | tar, arg 2 = kit dest. Compose folders + SERVICE_DIRS, minus big data.
read -r -d '' FINDER <<'EOF'
main() {
  mode=$1 dest=$2; case "$dest" in "~/"*) dest="$HOME/${dest#\~/}" ;; esac
  sd=$(sed -nE "s/^[[:space:]]*SERVICE_DIRS=[\"']?([^\"'#]*).*/\1/p" "$dest/config.env" 2>/dev/null | head -1)
  case "$sd" in *"{{"*) sd="" ;; esac; set -f
  mapfile -t D < <({ find /root /home /opt /srv -maxdepth 3 \( -name 'docker-compose*.y*ml' -o -name 'compose*.y*ml' \) 2>/dev/null |
    while read -r f; do dirname "$f"; done; printf '%s\n' $sd; } | grep '^/' | grep -v "^$dest" | sort -u | while read -r d; do [ -d "$d" ] && echo "$d"; done)
  [ ${#D[@]} -gt 0 ] || { [ "$mode" = list ] && echo "none"; return 3; }
  ex=$(mktemp); trap 'rm -f "$ex"' EXIT
  # size guard: any single file over 50 MB, and data-looking folders (data, db, volumes, mysql, ...) over 50 MB
  { find "${D[@]}" -xdev \( -name node_modules -o -name .git \) -prune -o -type f -size +50M -print 2>/dev/null
    find "${D[@]}" -xdev \( -name node_modules -o -name .git \) -prune -o -mindepth 1 -maxdepth 3 -type d -print 2>/dev/null |
    while read -r s; do shopt -s nocasematch; case "${s##*/}" in
      data|*[-_]data|db|database|volume*|storage|uploads|mysql*|mariadb|postgres*|pgdata|redis*|mongo*|minio|elastic*|media|logs|cache)
        [ "$(du -sm "$s" 2>/dev/null | cut -f1)" -gt 50 ] 2>/dev/null && echo "$s" ;; esac; done
  } | sed 's#^/##' > "$ex"
  if [ "$mode" = list ]; then
    for d in "${D[@]}"; do echo "dir  $d ($(du -sh --exclude=node_modules --exclude=.git "$d" 2>/dev/null | cut -f1))"; done
    sed 's#^#skip /#; s#$# (over 50 MB, probably data)#' "$ex"; return 0
  fi
  tar -C / -czf - --exclude=node_modules --exclude=.git --exclude='*.log' -X "$ex" -- "${D[@]#/}" 2>/dev/null
}
main "$@" </dev/null
EOF

if [ "$LOCAL" = 1 ]; then
  printf '%s[1/1] Preflight on this machine (%s)%s\n' "$B$C" "$(hostname)" "$Z"
  bash -s -- "$COL" <<<"$PREFLIGHT"; exit $?
fi

# ---- validate everything that reaches ssh or a remote shell
[ -n "$HOST" ] || usage
[[ $HOST =~ ^[A-Za-z0-9._:][A-Za-z0-9._:-]*$ ]] || die "refusing host '$HOST': only letters, digits and . _ : - are allowed"
[[ $USR =~ ^[A-Za-z0-9._][A-Za-z0-9._-]*$ ]] || die "refusing user '$USR': only letters, digits and . _ - are allowed"
[[ $PORT =~ ^[0-9]{1,5}$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "refusing port '$PORT': must be 1-65535"
[[ $DEST =~ ^[A-Za-z0-9._/~+-]+$ ]] && [[ $DEST != -* ]] || die "refusing dest '$DEST'" "no spaces, quotes or ; \$ \` characters: use a plain path like ~/ad-ctf-kit or /root/kit"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=6 -p "$PORT")
if [ -n "$KEY" ]; then
  [ -r "$KEY" ] || { [ "$DRY" = 1 ] && echo "note: key file $KEY not found here (dry run, continuing)" || die "key file '$KEY' is not readable"; }
  SSH+=(-i "$KEY")
fi
TGT="$USR@$HOST"; N=5; i=0; RC=0; READY=() MISSING=()
step() { i=$((i+1)); printf '\n%s[%d/%d] %s%s\n' "$B$C" "$i" "$N" "$1" "$Z"; }
ok()   { printf '  %sOK%s       %s\n' "$G" "$Z" "$1"; READY+=("$1"); }
warn() { printf '  %sMISSING%s  %s\n' "$Y" "$Z" "$1"; MISSING+=("$1"); [ "$RC" -ge 1 ] || RC=1; }
show() { printf '  would run: %s\n' "$*"; }
q()    { printf '%q ' "$@"; }
rq()   { printf "%s'%s'" "$(q "${SSH[@]}" "$TGT")" "$1"; }   # how the ssh call looks, remote command in quotes
human() { numfmt --to=iec --suffix=B "${1:-0}" 2>/dev/null || echo "${1:-0} bytes"; }
bytes() { grep -oE '^[0-9]+ bytes' "$1" | cut -d' ' -f1; }
[ "$DRY" = 1 ] && printf '%sDRY RUN: commands are printed, nothing is executed.%s\n' "$Y" "$Z"

step "Reachability: $TGT port $PORT"
if [ "$DRY" = 1 ]; then show "$(q "${SSH[@]}" "$TGT" true)"
elif "${SSH[@]}" "$TGT" true </dev/null; then ok "SSH to $TGT works (key login, no password prompt)"
else die "cannot log in to $TGT on port $PORT" \
  "1. your key is not installed on the box: ssh-copy-id -p $PORT $TGT   (then run this again)" \
  "2. wrong address or the game VPN is down: check the IP from the organizers and that the VPN is up (ping $HOST)"; fi

step "Preflight on the box: tools the kit needs"
if [ "$DRY" = 1 ]; then show "$(rq "bash -s -- $COL") <<< (embedded preflight script, $(wc -l <<<"$PREFLIGHT") lines)"
else "${SSH[@]}" "$TGT" "bash -s -- $COL" <<<"$PREFLIGHT"; prc=$?
  case $prc in 0) ok "every tool present" ;; 1) warn "some tools missing (see list above), kit usable" ;;
    2) warn "python3 >= 3.8 missing: the kit will be copied but will NOT run until it is installed"; RC=2 ;;
    *) die "preflight did not run (ssh exit $prc)" ;; esac
fi

step "Copy the kit to $TGT:$DEST"
EXCL=(--exclude=lab/flags.db --exclude=__pycache__ --exclude='*.pcap')   # logs backups pcaps offline service-src: left out below
mapfile -t MEM < <(cd "$KIT" && find . -mindepth 1 -maxdepth 1 -printf '%P\n' | grep -vxE 'logs|backups|pcaps|offline|service-src' | sort)
[ "$CVE" = 1 ] && [ -d "$KIT/offline/cve" ] && MEM+=(offline/cve)
# an existing config.env on the box (already filled in) survives a re-deploy
RCMD="mkdir -p $DEST && { [ ! -f $DEST/config.env ] || cp -p $DEST/config.env $DEST/.config.env.keep; } && tar -xzf - -C $DEST && { [ ! -f $DEST/.config.env.keep ] || mv -f $DEST/.config.env.keep $DEST/config.env; }"
if [ "$DRY" = 1 ]; then show "$(q tar -C "$KIT" -czf - "${EXCL[@]}" -- "${MEM[@]}")| dd bs=64k | $(rq "$RCMD")"
else
  err=$(mktemp); trap 'rm -f "$err"' EXIT
  tar -C "$KIT" -czf - "${EXCL[@]}" -- "${MEM[@]}" | dd bs=64k 2>"$err" | "${SSH[@]}" "$TGT" "$RCMD"
  st=("${PIPESTATUS[@]}")
  if [ "${st[0]}" = 0 ] && [ "${st[2]}" = 0 ]; then ok "kit copied to $DEST ($(human "$(bytes "$err")") transferred$([ "$CVE" = 1 ] && echo ', with offline/cve'))"
  else die "copy failed (tar exit ${st[0]}, ssh exit ${st[2]})" "is the disk full or $DEST not writable? try: ssh $TGT df -h"; fi
fi

step "Pull service source to this laptop"
OUT="./service-src/$HOST-$(date +%H%M%S)"
if [ "$PULL" = 0 ]; then printf '  SKIPPED  (--no-pull)\n'
else
  echo "  why: the code can be read offline here even if the box is slow or under attack"
  if [ "$DRY" = 1 ]; then show "$(rq "bash -s -- list $DEST") <<< (embedded finder script)"
    show "mkdir -p $(q "$OUT")&& $(rq "bash -s -- tar $DEST") <<< (embedded finder script) | dd bs=64k | $(q tar -xzf - -C "$OUT")"
  else
    list=$("${SSH[@]}" "$TGT" "bash -s -- list $DEST" <<<"$FINDER"); lrc=$?
    if [ "$lrc" = 3 ]; then warn "no service folders found (no compose file under /root /home /opt /srv, SERVICE_DIRS not set)"
    elif [ "$lrc" != 0 ]; then warn "could not list service folders (ssh exit $lrc)"
    else
      sed 's/^/  /' <<<"$list"; mkdir -p "$OUT"; err2=$(mktemp); trap 'rm -f "$err" "$err2"' EXIT
      "${SSH[@]}" "$TGT" "bash -s -- tar $DEST" <<<"$FINDER" | dd bs=64k 2>"$err2" | tar -xzf - -C "$OUT"
      st=("${PIPESTATUS[@]}")
      if [ "${st[2]}" = 0 ]; then ok "service source in $OUT ($(human "$(bytes "$err2")"), node_modules/.git/*.log/big data left out)"
      else warn "service pull incomplete (ssh exit ${st[0]}, tar exit ${st[2]}); what arrived is in $OUT"; fi
    fi
  fi
fi

step "Summary"
for r in "${READY[@]}"; do printf '  %sready%s    %s\n' "$G" "$Z" "$r"; done
for m in "${MISSING[@]}"; do printf '  %smissing%s  %s\n' "$Y" "$Z" "$m"; done
[ "$DRY" = 1 ] && echo "  (dry run: nothing was checked)"
SP=""; [ "$PORT" = 22 ] || SP="-p $PORT "; SK=""; [ -z "$KEY" ] || SK="-i $KEY "
cat <<T

  ${B}Next:${Z}
    ssh $SP$SK$TGT
    cd $DEST && sudo -E ./lm9edem quickstart    # writes config.env from what it detects
    sudo -E ./lm9edem up                        # hardening, then the defense screen
  ${B}Web console from this laptop${Z} (then open the URL lm9edem prints):
    ssh $SP$SK-L 8765:127.0.0.1:8765 $TGT
T
exit "$RC"
