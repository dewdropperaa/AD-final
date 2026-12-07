#!/usr/bin/env bash
# Apply a patch safely: backup -> apply -> restart -> check port -> undo the patch if the service died.
#   deploy_patch.sh <service_dir> <patch.diff | dir_with_new_files> <port> "<restart command>"
# e.g. deploy_patch.sh /root/svc1 fix.diff 8080 "docker compose -f /root/svc1/docker-compose.yml up -d"
#
# Flags live in the service's data. Undoing a patch must never roll data back, or every flag stored since the
# backup is lost and the checker marks the service CORRUPT. So the undo touches ONLY the files the patch
# changed: a .diff is reversed with patch -R; a folder of files puts back the previous version of exactly those
# files and removes the ones it added. The full snapshot is kept as a last resort, never restored automatically.
# A port that answers is not a passing checker: watch the scoreboard for one round after every patch.
set -euo pipefail
dir="${1:?service dir}"; patch="${2:?patch file or dir}"; port="${3:?port}"; restart="${4:?restart command}"
[ -d "$dir" ] && [ "$(realpath "$dir")" != "/" ] || { echo "bad service dir"; exit 1; }
bk="${BACKUP_DIR:-./backups}/$(basename "$dir")-prepatch-$(date +%H%M%S).tgz"
mkdir -p "$(dirname "$bk")"

# restart commands that destroy service data: refused, or warned about
case " $restart " in
  *" down "*-v*|*" down "*--volumes*|*"volume rm"*|*"volume prune"*|*"system prune"*)
    echo "refusing: this restart command deletes docker volumes, which hold the flags (CORRUPT for every stored flag)"; exit 1 ;;
esac
case " $restart " in
  *--build*|*--force-recreate*|*" down "*|*" rm "*)
    echo "warning: this restart recreates containers. Data a service keeps INSIDE its container (not in a volume or"
    echo "         a mounted folder) is lost with it: stored flags vanish and the checker reports CORRUPT."
    echo "         Check the compose file has volumes for the data before using it; 'docker compose restart <svc>' keeps it." ;;
esac

alive() { for _ in $(seq 1 "${WAIT:-30}"); do (exec 3<>"/dev/tcp/${CHECK_HOST:-127.0.0.1}/$port") 2>/dev/null && return 0; sleep 1; done; return 1; }

here="$(cd "$(dirname "$0")" && pwd)"

# Shared deploy lock: set LOCK=1 to refuse running while another teammate is already patching
# this service through coord.py. The lock has a TTL so a crashed holder never permanently blocks
# the service. Opt-in; no LOCK = old behaviour (identical).
lock_svc="$(basename "$dir")"
lock_holder="${LOCK_HOLDER:-${USER:-op}}"
lock_held=0
coord_args=("$here/coord.py")
[ -n "${COORD_DB:-}" ] && coord_args+=(--db "$COORD_DB")
release_lock() {
  [ "$lock_held" = 1 ] || return 0
  "${PYTHON:-python3}" "${coord_args[@]}" lock release "$lock_svc" --holder "$lock_holder" >/dev/null 2>&1 || true
}
trap release_lock EXIT
if [ -n "${LOCK:-}" ]; then
  if "${PYTHON:-python3}" "${coord_args[@]}" lock acquire "$lock_svc" --holder "$lock_holder" \
       --ttl "${LOCK_TTL:-300}" --note "deploy_patch"; then
    lock_held=1
  else
    echo "refusing: deploy lock on $lock_svc is held by another teammate (see: coord.py lock status $lock_svc)"
    exit 3
  fi
fi

# A port that answers is not a passing checker. Set PROBE=1 to also run checker_probe.py (store a
# flag, read it back) after the restart: if it reports MUMBLE/CORRUPT, the patch is undone just like
# a dead port. Needs a line for this port in defense/probes.txt (or $PROBES).
probe_ok() {
  [ -n "${PROBE:-}" ] || return 0   # opt-in: no PROBE set means port check only (old behaviour)
  local probes="${PROBES:-$here/probes.txt}"
  echo "checker probe: storing a flag and reading it back on :$port ..."
  CHECK_HOST="${CHECK_HOST:-127.0.0.1}" "${PYTHON:-python3}" "$here/checker_probe.py" --once \
    --host "${CHECK_HOST:-127.0.0.1}" --port "$port" --probes "$probes" --timeout "${PROBE_TIMEOUT:-5}"
}

tar -czf "$bk" -C "$(dirname "$dir")" "$(basename "$dir")"; echo "backup (last resort only): $bk"

undo_dir="$(mktemp -d)"; added=()
if [ -d "$patch" ]; then
  # remember the current version of every file the patch will overwrite, and which files it adds
  while IFS= read -r -d '' rel; do
    rel="${rel#./}"
    if [ -e "$dir/$rel" ]; then mkdir -p "$undo_dir/$(dirname "$rel")"; cp -a "$dir/$rel" "$undo_dir/$rel"
    else added+=("$rel"); fi
  done < <(cd "$patch" && find . -type f -print0)
  cp -a "$patch"/. "$dir"/
  undo() { cp -a "$undo_dir"/. "$dir"/; for rel in "${added[@]}"; do rm -f -- "$dir/$rel"; done; }
else
  patch -p1 -d "$dir" --dry-run < "$patch" >/dev/null || { echo "patch does not apply cleanly, nothing changed"; exit 1; }
  patch -p1 -d "$dir" < "$patch"
  undo() { patch -R -p1 -d "$dir" < "$patch" >/dev/null; }
fi
echo "patch applied (files changed only; data untouched)"

bash -c "$restart" || true
if alive; then
  if probe_ok; then echo "OK: port $port up and checker round-trip passed"; rm -rf "$undo_dir"; exit 0; fi
  echo "FAILED: port $port answers but the checker probe did NOT pass (MUMBLE/CORRUPT), undoing the patch"
else
  echo "FAILED: port $port down, undoing the patch (only the patched files; data and flags stay)"
fi
undo
rm -rf "$undo_dir"
bash -c "$restart" || true
alive && echo "patch undone, service is up" || { echo "STILL DOWN after undoing the patch: fix by hand now (last-resort snapshot: $bk)"; exit 2; }
exit 1
