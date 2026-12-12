#!/usr/bin/env bash
# Run-first, all-in-one vulnbox hardening. DEFENSE ONLY. Shows progress, writes a full report.
#   sudo -E defense/harden_all.sh          (after: set -a; source config.env; set +a)
# Applies only what cannot break a service or lock you out; everything else is listed in the
# report as NEEDS-HUMAN with the exact command. Report: $LOG_DIR/hardening-report.txt
# It cannot fix the bugs inside the services themselves: that is what code_scan + patching is for.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo -E $0"; exit 1; }
D="$(cd "$(dirname "$0")" && pwd)"; LOG_DIR="${LOG_DIR:-$D/../logs}"; mkdir -p "$LOG_DIR"
R="$LOG_DIR/hardening-report.txt"; : > "$R"
N=11; i=0; done_n=0; skip_n=0; human_n=0
pbar()  { local n=$(( $1 * 30 / N )) k; for ((k=0;k<30;k++)); do [ $k -lt $n ] && printf '█' || printf '░'; done; }
step()  { i=$((i+1)); printf '\n\033[1;36m%s\033[0m \033[1m[%d/%d] %s\033[0m\n' "$(pbar "$i")" "$i" "$N" "$1"; printf '\n[%d/%d] %s\n' "$i" "$N" "$1" >> "$R"; }
ok()    { done_n=$((done_n+1));  printf '  \033[32mDONE\033[0m        %s\n' "$1"; echo "  DONE        $1" >> "$R"; }
skip()  { skip_n=$((skip_n+1));  printf '  \033[2mSKIPPED\033[0m     %s\n' "$1"; echo "  SKIPPED     $1" >> "$R"; }
human() { human_n=$((human_n+1)); printf '  \033[1;33mNEEDS-HUMAN\033[0m %s\n              -> %s\n' "$1" "$2"; printf '  NEEDS-HUMAN %s\n              -> %s\n' "$1" "$2" >> "$R"; }
ports_up() { for p in ${SERVICE_PORTS:-}; do timeout 1 bash -c "exec 3<>/dev/tcp/127.0.0.1/$p" 2>/dev/null || timeout 2 bash -c "exec 3<>/dev/tcp/${VULNBOX_IP:-127.0.0.1}/$p" 2>/dev/null || return 1; done; }
ext_listeners() { ss -tlnH 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\])' | sed 's/.*://' | sort -u; }

step "Backup of every service directory (nothing else runs without it)"
if BACKUP_DIR="${BACKUP_DIR:-$D/../backups}" bash "$D/backup.sh" save >> "$R" 2>&1; then ok "snapshots in ${BACKUP_DIR:-backups/}"; else echo "  backup failed, stopping (see $R)"; exit 1; fi
ports_up && before=up || before=down

step "Audit: host, containers, data stores"
for a in harden.sh harden_docker.sh harden_db.sh; do echo "##### $a" >> "$R"; bash "$D/$a" >> "$R" 2>&1; done
n=$(grep -cE '^\s+(\?\?|!!)' "$R"); ok "full audit written to the report ($n item(s) marked ?? or !!)"

step "Deep audit: accounts, privileges, debug switches, container escapes"
empty=$(awk -F: '$2=="" {print $1}' /etc/shadow 2>/dev/null | tr '\n' ' ')
[ -z "${empty// }" ] && ok "no account with an empty password" || human "accounts with an EMPTY password: $empty" "passwd <user>   or lock it: passwd -l <user>"
nopw=$(grep -rhE '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -5)
[ -z "$nopw" ] && ok "no passwordless sudo rules" || human "passwordless sudo: $(echo "$nopw" | tr '\n' ';')" "visudo: remove NOPASSWD for accounts a service can reach"
uid0=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ' ')
[ -z "${uid0// }" ] && ok "root is the only uid 0 account" || human "extra uid 0 accounts: $uid0" "userdel <user>   (a second root account is a backdoor)"
rootsvc=""; for p in ${SERVICE_PORTS:-}; do
  pid=$(ss -tlnpH "sport = :$p" 2>/dev/null | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2)
  [ -n "$pid" ] && [ "$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')" = root ] && [ "$(ps -o comm= -p "$pid")" != docker-proxy ] && rootsvc="$rootsvc $p"
done
[ -z "$rootsvc" ] && ok "no service listens directly as root" || human "services running as root on port(s):$rootsvc (a bug there gives full control of the box)" "run it as its own user (systemd User= / compose user:) when you have a quiet moment; test with the monitor after"
dbg=""; for d in ${SERVICE_DIRS:-}; do dbg="$dbg $(grep -rIlE '(^|[^A-Z_])(DEBUG|FLASK_DEBUG|APP_DEBUG|DJANGO_DEBUG)["'"'"' ]*[:=] *["'"'"']?(1|true|True|on)\b' "$d" --include='*.yml' --include='*.yaml' --include='*.env' --include='.env' --include='*.ini' --include='*.conf' --include='settings*.py' 2>/dev/null | head -5 | tr '\n' ' ')"; done
[ -z "${dbg// }" ] && ok "no debug switch left on in service configs" || human "debug mode enabled in:$dbg" "set it to 0/false and rebuild with deploy_patch.sh (debug consoles and stack traces help attackers)"
if command -v docker >/dev/null && docker ps -q >/dev/null 2>&1; then
  sock=$(docker ps -q | xargs -r docker inspect -f '{{.Name}}{{range .Mounts}} {{.Source}}{{end}}' 2>/dev/null | grep docker.sock | cut -d' ' -f1 | tr '\n' ' ')
  [ -z "${sock// }" ] && ok "no container has the docker socket mounted" || human "containers with the docker socket (full host control from inside): $sock" "remove the /var/run/docker.sock volume from the compose file and rebuild"
else skip "container checks (docker not available)"; fi
tmpx=$(find /tmp /var/tmp /dev/shm -xdev -type f -perm -0100 2>/dev/null | head -5 | tr '\n' ' ')
[ -z "${tmpx// }" ] && ok "no executables sitting in temp directories" || human "executable files in temp dirs: $tmpx" "inspect, then delete what you did not put there"

step "Kernel settings that are safe for any service"
for kv in net.ipv4.tcp_syncookies=1 kernel.dmesg_restrict=1 kernel.kptr_restrict=1 kernel.yama.ptrace_scope=1 \
          fs.protected_symlinks=1 fs.protected_hardlinks=1 fs.suid_dumpable=0 net.ipv4.conf.all.rp_filter=1; do
  sysctl -qw "$kv" 2>/dev/null && ok "$kv" || skip "$kv (not settable here)"
done   # ip_forward is deliberately left alone: docker needs it

step "SSH: key-only login"
# Rules §8.10: must not change organiser-owned account settings. harden.sh --apply now refuses
# to flip sshd_config to key-only unless ADCTF_SSH_LOCKDOWN=1 is set (opt-in after the briefing
# confirms root is your account). Pass that through here when it is set in the environment.
if [ -s /root/.ssh/authorized_keys ] && command -v sshd >/dev/null; then
  ADCTF_SSH_LOCKDOWN="${ADCTF_SSH_LOCKDOWN:-0}" bash "$D/harden.sh" --apply 2>&1 | sed -n '/Applying SSH/,$p' >> "$R"
  if [ "${ADCTF_SSH_LOCKDOWN:-0}" = 1 ]; then
    ok "password login disabled (KEEP this session open and test a new login)"
  else
    human "SSH still allows passwords: set ADCTF_SSH_LOCKDOWN=1 only AFTER the briefing confirms root is your account (Rules §8.10)" \
          "sudo ADCTF_SSH_LOCKDOWN=1 -E $D/harden.sh --apply   (and in the meantime: passwd)"
  fi
else human "no SSH key installed for root, so passwords stay enabled" "ssh-copy-id root@<box> from your laptop, then confirm at briefing root is yours, then: sudo ADCTF_SSH_LOCKDOWN=1 -E $D/harden.sh --apply ; and run: passwd"; fi

step "Exposed databases, caches and unexpected ports"
unexpected=$(comm -23 <(ext_listeners) <(printf '%s\n' ${SERVICE_PORTS:-} 22 | sort -u) | tr '\n' ' ')
if [ -z "${unexpected// }" ]; then ok "every open port is a declared service or SSH"
else human "open ports that are not declared services: $unexpected" "$D/harden_db.sh shows how to bind a data store to 127.0.0.1; a real service port goes into SERVICE_PORTS"; fi

step "File permissions inside service directories"
ww=0; for d in ${SERVICE_DIRS:-}; do ww=$((ww + $(find "$d" -xdev -type f -perm -0002 2>/dev/null | wc -l))); done
[ "$ww" = 0 ] && ok "no world-writable files" || human "$ww world-writable file(s) (listed in the audit above)" "chmod o-w <file> once you know the service does not need to write it as another user"

step "Shared secrets (identical on every team's box)"
sec=$(SERVICE_DIRS="${SERVICE_DIRS:-}" LOG_DIR="$LOG_DIR" timeout 60 python3 "$D/secrets_check.py" --report "$LOG_DIR/secrets-report.txt" 2>/dev/null | tail -1)
case "$sec" in
  *" 0 weak"*) ok "$sec -> $LOG_DIR/secrets-report.txt" ;;
  *weak*) human "$sec: anyone can forge sessions or tokens with the weak ones" "read $LOG_DIR/secrets-report.txt (each has its safe rotation steps), or the web console Scans > Shared secrets" ;;
  *) skip "secret check did not run (SERVICE_DIRS not set?)" ;;
esac

step "Source code review list"
python3 "$D/code_scan.py" ${SERVICE_DIRS:-} --min med > "$LOG_DIR/code_scan.txt" 2>&1
ok "$(grep -c '^\[HIGH\]' "$LOG_DIR/code_scan.txt") high / $(grep -c '^\[MED\]' "$LOG_DIR/code_scan.txt") medium lines to read first -> $LOG_DIR/code_scan.txt"

step "PHP runtime version and configuration inventory"
if command -v php >/dev/null 2>&1; then
  if bash "$D/php-hardening.sh" --audit >> "$R" 2>&1; then
    human "PHP settings were inventoried; changes are not automatic to protect service availability" "review $R, then run defense/php-hardening.sh --apply during a monitored maintenance window"
  else
    human "PHP runtime audit failed; no PHP configuration was changed" "inspect $R and run defense/php-hardening.sh --audit manually"
  fi
else
  skip "PHP CLI not installed"
fi

step "Installed software CVE/version scan"
if [ -x "$D/../offline/cve/trivy" ]; then
  if timeout 900 bash "$D/../tools/cve_scan.sh" scan >> "$R" 2>&1 &&
      [ -s "$LOG_DIR/cve-report.txt" ] &&
      ! grep -q 'scan failed for ' "$LOG_DIR/cve-report.txt"; then
    critical=$(grep -c '│ CRITICAL │' "$LOG_DIR/cve-report.txt" || true)
    high=$(grep -c '│ HIGH     │' "$LOG_DIR/cve-report.txt" || true)
    if [ "$critical" -eq 0 ] && [ "$high" -eq 0 ]; then
      ok "offline CVE scan found no HIGH/CRITICAL packages"
    else
      human "$critical CRITICAL and $high HIGH vulnerable package finding(s) in $LOG_DIR/cve-report.txt" "review vendor advisories, update only affected packages, then validate each service with its checker before keeping the update"
    fi
  else
    human "offline CVE scan failed or timed out; inspect $LOG_DIR/cve-report.txt" "refresh the scanner/database on a connected prep machine with tools/cve_scan.sh update, then retry tools/cve_scan.sh scan"
  fi
else
  human "offline Trivy scanner/database is not installed; no package-version CVE scan was run" "on a connected prep machine run tools/cve_scan.sh update, copy offline/cve to the box, then run tools/cve_scan.sh scan"
fi

ports_up && after=up || after=down
{ printf '\n== SUMMARY ==\n%d done, %d skipped, %d need a human\nservices before: %s   after: %s\n' "$done_n" "$skip_n" "$human_n" "$before" "$after"
  echo "not covered by any script: the bugs inside the services (read code_scan.txt, patch with deploy_patch.sh)"; } | tee -a "$R"
[ "$before" = up ] && [ "$after" = down ] && { printf '\033[1;31mA SERVICE WENT DOWN DURING HARDENING: defense/backup.sh list ; defense/deploy_patch.sh ...\033[0m\n'; exit 2; }
echo "full report: $R"
