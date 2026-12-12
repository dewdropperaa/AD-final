#!/usr/bin/env bash
# Audit by default. Apply only after reviewing the report:
#   sudo -E bash defense/php-hardening.sh --apply
# Optional valid IANA timezone: PHP_HARDEN_TIMEZONE=UTC
set -euo pipefail

mode="${1:---audit}"
case "$mode" in
  --audit|--apply) ;;
  *) echo "usage: $0 [--audit|--apply]" >&2; exit 2 ;;
esac

if ! command -v php >/dev/null 2>&1; then
  echo "PHP CLI not found; no PHP configuration changed."
  exit 0
fi

timezone="${PHP_HARDEN_TIMEZONE:-UTC}"
if ! php -r 'exit(in_array($argv[1], timezone_identifiers_list(), true) ? 0 : 1);' -- "$timezone"; then
  echo "invalid PHP timezone: $timezone" >&2
  exit 2
fi

php_version="$(php -r 'echo PHP_VERSION;')"
php_version_id="$(php -r 'echo PHP_VERSION_ID;')"
root="${PHP_HARDEN_ROOT:-/}"
if [[ "$root" != "/" ]]; then
  echo "PHP version: $php_version (test/config root: $root)"
else
  echo "PHP version: $php_version"
fi
echo "Timezone to enforce: $timezone"
php --ini
php -i 2>/dev/null | grep -E '^(session.upload_progress.enabled|error_log|date.timezone|fatal_error_backtraces) =>' || true

declare -a config_roots=() scan_dirs=()
for candidate in \
  "$root/etc/php" "$root/etc/php.d" "$root/etc/php-fpm.d" \
  "$root/etc/opt/remi" "$root/usr/local/etc/php" "$root/usr/local/etc/php-fpm.d"
do
  [[ -d "$candidate" ]] && config_roots+=("$candidate")
done
[[ -f "$root/etc/php.ini" ]] && config_roots+=("$root/etc/php.ini")
[[ -f "$root/usr/local/etc/php.ini" ]] && config_roots+=("$root/usr/local/etc/php.ini")

declare -a ini_files=() pool_files=()
for candidate in "${config_roots[@]}"; do
  if [[ -f "$candidate" ]]; then
    [[ "$(basename "$candidate")" == "php.ini" ]] && ini_files+=("$candidate")
    continue
  fi
  while IFS= read -r -d '' file; do
    if [[ "$(basename "$file")" == "php.ini" ]]; then
      ini_files+=("$file")
    elif [[ "$file" == */pool.d/*.conf || "$file" == */php-fpm.d/*.conf ]]; then
      pool_files+=("$file")
    fi
  done < <(find "$candidate" -type f \( -name php.ini -o -path '*/pool.d/*.conf' -o -path '*/php-fpm.d/*.conf' \) -print0 2>/dev/null)
  while IFS= read -r -d '' dir; do
    scan_dirs+=("$dir")
  done < <(find "$candidate" -type d -name conf.d -print0 2>/dev/null)
done
if [[ "$root" == "/" ]]; then
  ini_report="$(php --ini)"
  active_ini="$(printf '%s\n' "$ini_report" | sed -n 's/^Loaded Configuration File: //p' | head -1 | tr -d '\r')"
  [[ -f "$active_ini" ]] && ini_files+=("$active_ini")
  active_scan_dir="$(printf '%s\n' "$ini_report" | sed -n 's/^Scan for additional .ini files in: //p' | head -1 | tr -d '\r')"
  [[ -n "$active_scan_dir" && -d "$active_scan_dir" ]] && scan_dirs+=("$active_scan_dir")
fi

(( ${#ini_files[@]} > 0 )) && mapfile -t ini_files < <(printf '%s\n' "${ini_files[@]}" | sort -u)
(( ${#pool_files[@]} > 0 )) && mapfile -t pool_files < <(printf '%s\n' "${pool_files[@]}" | sort -u)
(( ${#scan_dirs[@]} > 0 )) && mapfile -t scan_dirs < <(printf '%s\n' "${scan_dirs[@]}" | sort -u)

if (( ${#ini_files[@]} == 0 && ${#pool_files[@]} == 0 && ${#scan_dirs[@]} == 0 )); then
  echo "No php.ini or PHP-FPM pool configurations found in known locations."
  if [[ "$root" == "/" ]]; then
    echo "Active configuration: "; php --ini
  fi
  exit 0
fi

echo "Configuration files found:"
printf '  php.ini: %s\n' "${ini_files[@]:-none}"
printf '  FPM pool: %s\n' "${pool_files[@]:-none}"
printf '  conf.d: %s\n' "${scan_dirs[@]:-none}"

if [[ "$mode" == "--audit" ]]; then
  echo "Audit only. Run with --apply to back up, update, validate, and gracefully reload."
  exit 0
fi

if [[ "$root" != "/" ]]; then
  echo "Refusing --apply with PHP_HARDEN_ROOT: test roots are audit-only." >&2
  exit 2
fi
if [[ "$(id -u)" != 0 ]]; then
  echo "run as root to apply PHP configuration changes" >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemctl is required for guarded service reloads; no files changed." >&2
  exit 1
fi

declare -a active_services=()
while IFS= read -r service; do
  [[ "$service" =~ ^(php.*-fpm|apache2|httpd)\.service$ ]] && active_services+=("$service")
done < <(systemctl list-units --type=service --state=active --no-legend 2>/dev/null | awk '{print $1}')
if (( ${#active_services[@]} == 0 )); then
  echo "No active PHP-FPM or Apache service detected; refusing to edit configs." >&2
  exit 1
fi

check_ports() {
  local port
  for port in ${SERVICE_PORTS:-}; do
    [[ "$port" =~ ^[0-9]+$ ]] && (( port > 0 && port < 65536 )) || return 1
    timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/$port" >/dev/null 2>&1 ||
      timeout 2 bash -c "exec 3<>/dev/tcp/${VULNBOX_IP:-127.0.0.1}/$port" >/dev/null 2>&1 || return 1
  done
}
wait_for_ports() {
  local attempt
  for attempt in {1..30}; do
    check_ports && return 0
    sleep 1
  done
  return 1
}
if [[ -z "${SERVICE_PORTS:-}" ]]; then
  echo "SERVICE_PORTS is required for an apply run so service availability can be checked." >&2
  exit 1
fi
if ! check_ports; then
  echo "A declared SERVICE_PORTS endpoint is already down or invalid; no files changed." >&2
  exit 1
fi

stamp="$(date +%Y%m%d%H%M%S)_$$"
declare -a changed_files=() backup_files=()
rollback() {
  local index failed=0
  for ((index=${#changed_files[@]}-1; index>=0; index--)); do
    if [[ -n "${backup_files[index]}" ]]; then
      cp -p "${backup_files[index]}" "${changed_files[index]}" || failed=1
      rm -f "${backup_files[index]}" || failed=1
    else
      rm -f "${changed_files[index]}" || failed=1
    fi
  done
  return "$failed"
}
restore_on_exit=0
on_exit() {
  if [[ "$restore_on_exit" == 1 ]] && (( ${#changed_files[@]} > 0 )); then
    rollback || echo "One or more PHP configuration files could not be restored." >&2
    for service in "${active_services[@]}"; do systemctl reload "$service" >/dev/null 2>&1 || true; done
    if wait_for_ports; then
      echo "PHP hardening rolled back and declared ports answer again." >&2
    else
      echo "PHP hardening rolled back, but a declared service port is still down; investigate immediately." >&2
    fi
  fi
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

write_managed_block() {
  local file="$1" kind="$2" temp mode_value file_version_id fatal
  temp="$(mktemp "${file}.XXXXXX")"
  mode_value=644
  if [[ -f "$file" ]]; then
    mode_value="$(stat -c '%a' "$file")"
    cp -p "$file" "$file.pre-hardening.$stamp"
    backup_files+=("$file.pre-hardening.$stamp")
  else
    backup_files+=("")
  fi
  changed_files+=("$file")
  file_version_id="$php_version_id"
  if [[ "$file" =~ /([0-9]+)\.([0-9]+)(/|$) ]]; then
    file_version_id=$((BASH_REMATCH[1] * 10000 + BASH_REMATCH[2] * 100))
  fi
  fatal=0
  (( file_version_id >= 80500 )) && fatal=1
  if [[ -f "$file" ]]; then
    if [[ "$kind" == "pool" ]]; then
      awk -v timezone="$timezone" -v fatal="$fatal" '
        function settings() {
          print "; BEGIN AD-Dewdropper PHP hardening"
          print "php_admin_value[session.upload_progress.enabled] = Off"
          print "php_admin_value[error_log] = syslog"
          print "php_admin_value[date.timezone] = " timezone
          if (fatal) print "php_admin_value[fatal_error_backtraces] = 0"
          print "; END AD-Dewdropper PHP hardening"
        }
        $0 == "; BEGIN AD-Dewdropper PHP hardening" {skip=1; next}
        $0 == "; END AD-Dewdropper PHP hardening" {skip=0; next}
        skip {next}
        /^\[[^]]+\]/ {print; settings(); next}
        {print}
      ' "$file" > "$temp"
    else
      awk '
        $0 == "; BEGIN AD-Dewdropper PHP hardening" {skip=1; next}
        $0 == "; END AD-Dewdropper PHP hardening" {skip=0; next}
        !skip {print}
      ' "$file" > "$temp"
    fi
  else
    : > "$temp"
  fi
  if [[ "$kind" != "pool" ]]; then {
    printf '\n; BEGIN AD-Dewdropper PHP hardening\n'
    printf 'session.upload_progress.enabled = Off\n'
    printf 'error_log = syslog\n'
    printf 'date.timezone = %s\n' "$timezone"
    if (( fatal )); then
      printf 'fatal_error_backtraces = 0\n'
    fi
    printf '; END AD-Dewdropper PHP hardening\n'
  } >> "$temp"; fi
  chmod "$mode_value" "$temp"
  mv -f "$temp" "$file"
}

restore_on_exit=1
for file in "${ini_files[@]}"; do write_managed_block "$file" ini; done
for file in "${pool_files[@]}"; do write_managed_block "$file" pool; done
for dir in "${scan_dirs[@]}"; do
  write_managed_block "$dir/99-ad-dewdropper-hardening.ini" ini
done

valid=1
php -r 'exit(0);' >/dev/null 2>&1 || valid=0
for service in "${active_services[@]}"; do
  if [[ "$service" == php*-fpm.service ]]; then
    binary="php-fpm${service#php}"
    binary="${binary%-fpm.service}"
    if command -v "$binary" >/dev/null 2>&1; then
      "$binary" -t >/dev/null 2>&1 || valid=0
    elif command -v php-fpm >/dev/null 2>&1; then
      php-fpm -t >/dev/null 2>&1 || valid=0
    else
      echo "No PHP-FPM config-test binary found for $service." >&2
      valid=0
    fi
  elif [[ "$service" == apache2.service || "$service" == httpd.service ]]; then
    if command -v apachectl >/dev/null 2>&1; then
      apachectl configtest >/dev/null 2>&1 || valid=0
    elif command -v httpd >/dev/null 2>&1; then
      httpd -t >/dev/null 2>&1 || valid=0
    else
      echo "No Apache config-test binary found for $service." >&2
      valid=0
    fi
  fi
done
if [[ "$valid" != 1 ]]; then
  echo "Configuration validation failed; reverting changes." >&2
  exit 1
fi

for service in "${active_services[@]}"; do
  if ! systemctl reload "$service"; then
    echo "Graceful reload failed for $service; reverting changes." >&2
    exit 1
  fi
done

if ! wait_for_ports; then
  echo "A declared service port stopped answering; reverting changes." >&2
  exit 1
fi

restore_on_exit=0
echo "PHP hardening applied; validated configuration and gracefully reloaded: ${active_services[*]}"
echo "Backups retained beside original files with suffix .pre-hardening.$stamp"
