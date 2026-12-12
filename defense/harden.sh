#!/usr/bin/env bash
# Vulnbox first-5-minutes hardening. Audits by default; only changes things with --apply.
#   harden.sh            -> audit only (prints findings)
#   harden.sh --apply    -> also locks SSH to keys (only if a key is already installed)
set -uo pipefail
APPLY=0; [ "${1:-}" = "--apply" ] && APPLY=1
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
h() { printf '\n== %s ==\n' "$1"; }

h "Listening sockets (anything not in SERVICE_PORTS / 22 is suspicious)"
ss -tulpn 2>/dev/null | awk -v p=" ${SERVICE_PORTS:-} 22 " 'NR==1{print;next}
  {n=split($5,a,":"); port=a[n]; print (index(p," "port" ") ? "  ok  " : "  ??  ") $0}'

h "Users with a login shell / uid 0"
awk -F: '$3==0 || $7 !~ /(nologin|false)$/ {print "  "$1" uid="$3" shell="$7}' /etc/passwd

h "authorized_keys (remove keys you do not recognise)"
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -f "$f" ] && { echo "  $f:"; awk '{print "    "$1" ..."substr($2,length($2)-12)" "$3}' "$f"; }
done

h "Cron / timers"
for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | grep -v '^#' | sed "s/^/  [$u] /"; done
ls /etc/cron.d 2>/dev/null | sed 's/^/  cron.d: /'

h "SUID binaries outside standard paths"
find / -xdev -perm -4000 -type f 2>/dev/null | grep -Ev '^/(usr/)?(s?bin|lib|libexec)/' | sed 's/^/  /'

h "World-writable files in service dirs"
for d in ${SERVICE_DIRS:-}; do find "$d" -xdev -perm -0002 -type f 2>/dev/null | sed 's/^/  /'; done

h "Default-looking secrets in service dirs (rotate them, but keep the checker working)"
for d in ${SERVICE_DIRS:-}; do
  grep -rInE "(password|passwd|secret|api_?key|token)[\"' ]*[:=]" "$d" 2>/dev/null \
    --include='*.py' --include='*.php' --include='*.js' --include='*.go' --include='*.env' \
    --include='*.yml' --include='*.yaml' --include='*.json' --include='*.conf' | head -30 | sed 's/^/  /'
done

h "Docker"
command -v docker >/dev/null && docker ps --format '  {{.Names}}  {{.Ports}}' 2>/dev/null

if [ "$APPLY" = 1 ]; then
  h "Applying SSH lockdown"
  # Rules §8.10: must not change settings for accounts the organiser uses. Rules §9.6-9.7: must
  # grant inspection access on request. If the organiser logs in as root with a password, flipping
  # PasswordAuthentication to "no" locks them out and is a violation. Require an explicit
  # ADCTF_SSH_LOCKDOWN=1 (set only after confirming at the briefing) before changing sshd_config.
  if [ "${ADCTF_SSH_LOCKDOWN:-0}" != 1 ]; then
    echo "  SKIPPED: refusing to change sshd_config until ADCTF_SSH_LOCKDOWN=1 is set."
    echo "  Why: Rules §8.10 forbids changing settings on organiser-owned accounts. If the"
    echo "  organiser logs in as root with a password, disabling password auth locks them out."
    echo "  At the briefing, ask whether root belongs to your team. Only if YES, run:"
    echo "    sudo ADCTF_SSH_LOCKDOWN=1 defense/harden.sh --apply"
    echo "  Meanwhile: install your SSH key (ssh-copy-id root@<box>) and set a strong password (passwd)."
  elif [ -s /root/.ssh/authorized_keys ]; then
    cp -n /etc/ssh/sshd_config /etc/ssh/sshd_config.orig
    sed -i -E 's/^#?\s*PasswordAuthentication.*/PasswordAuthentication no/; s/^#?\s*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
    if sshd -t; then
      systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload
      echo "  ssh is now key-only. KEEP THIS SESSION OPEN and test a new login before closing."
    else
      cp /etc/ssh/sshd_config.orig /etc/ssh/sshd_config; echo "  sshd config invalid, reverted"
    fi
  else
    echo "  no key in /root/.ssh/authorized_keys -> not disabling passwords (would lock you out)."
    echo "  install your key, then rerun. Meanwhile: run 'passwd' now."
  fi
else
  printf '\nAudit only. Re-run with --apply to lock SSH to keys (needs ADCTF_SSH_LOCKDOWN=1 after briefing).\n'
  printf 'Also check at the briefing whether root is your account before running: passwd\n'
fi
