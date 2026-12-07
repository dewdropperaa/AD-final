#!/usr/bin/env bash
# Snapshot / restore service directories. Run this FIRST, before touching anything.
#   backup.sh save                 -> backups/<name>-<timestamp>.tgz for every dir in SERVICE_DIRS
#   backup.sh list
#   backup.sh restore <tgz> <dir>  -> puts back the code, keeps the data (flags); add --full for everything
set -euo pipefail
OUT="${BACKUP_DIR:-./backups}"
mkdir -p "$OUT"

case "${1:-}" in
  save)
    : "${SERVICE_DIRS:?set SERVICE_DIRS (source config.env)}"
    for d in $SERVICE_DIRS; do
      [ -d "$d" ] || { echo "skip (missing): $d"; continue; }
      f="$OUT/$(basename "$d")-$(date +%H%M%S).tgz"
      tar -czf "$f" -C "$(dirname "$d")" "$(basename "$d")"
      echo "saved $f"
    done ;;
  list) ls -lh "$OUT" ;;
  restore)
    # Default: put back the CODE from the snapshot and leave every data file alone. Rolling data back would delete
    # all flags stored since the snapshot (checker: CORRUPT). Files that are not in the snapshot are never removed.
    #   restore <tgz> <dir>          code only (data-like folders and files skipped, listed in DATA_RE)
    #   restore <tgz> <dir> --full   everything, data too (only when the service cannot start otherwise)
    tgz="${2:?tgz}"; dir="${3:?target dir}"; mode="${4:-}"
    [ -f "$tgz" ] || { echo "no such backup: $tgz"; exit 1; }
    [ "$(realpath "$dir")" != "/" ] || { echo "refusing /"; exit 1; }
    DATA_RE="${DATA_RE:-(^|/)(data|db|database|storage|uploads|upload|files|media|volumes|flags|sessions|state|var|tmp|cache|logs?)(/|$)|\.(db|sqlite3?|db-journal|wal|log|pid|sock)$}"
    tmp=$(mktemp -d); tar -xzf "$tgz" -C "$tmp"
    src="$tmp/$(basename "$dir")"; [ -d "$src" ] || src="$tmp/$(ls "$tmp" | head -1)"
    if [ "$mode" = --full ]; then
      mv "$dir" "$dir.broken.$(date +%s)"; cp -a "$src" "$dir"
      echo "restored everything in $dir, data too (old copy kept as $dir.broken.*). Flags stored since the snapshot are gone."
    else
      n=0; kept=0
      while IFS= read -r -d '' rel; do
        rel="${rel#./}"
        if [[ "$rel" =~ $DATA_RE ]]; then kept=$((kept+1)); continue; fi
        cmp -s "$src/$rel" "$dir/$rel" 2>/dev/null && continue
        mkdir -p "$dir/$(dirname "$rel")"; cp -a "$src/$rel" "$dir/$rel"; n=$((n+1))
      done < <(cd "$src" && find . -type f -print0)
      echo "restored $n code file(s) in $dir; $kept data file(s) left as they are, nothing deleted (flags kept)."
      echo "if the service still cannot start because of its data: backup.sh restore $tgz $dir --full"
    fi
    rm -rf "$tmp" ;;
  *) sed -n '2,6p' "$0"; exit 1 ;;
esac
