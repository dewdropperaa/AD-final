#!/usr/bin/env bash
# Known-CVE scan with an OFFLINE database kept inside the project (offline/cve/).
#   tools/cve_scan.sh update          needs internet: fetch/refresh the scanner (Trivy) and its database
#   tools/cve_scan.sh scan [path...]  offline: OS packages + language dependencies; default = / , each
#                                     SERVICE_DIRS entry and every running container image
#   tools/cve_scan.sh status          scanner version and database age
# Results: $LOG_DIR/cve-report.txt (HIGH and CRITICAL only). Scanning never touches the network.
# This finds CVEs in installed software. It does not find the bugs planted in the event's own services.
set -uo pipefail
KIT="$(cd "$(dirname "$0")/.." && pwd)"; C="${CVE_DIR:-$KIT/offline/cve}"; T="$C/trivy"
LOG_DIR="${LOG_DIR:-$KIT/logs}"; OUT="$LOG_DIR/cve-report.txt"
case "${1:-}" in
  update)
    mkdir -p "$C"
    case "$(uname -m)" in x86_64) A=64bit ;; aarch64|arm64) A=ARM64 ;; *) echo "unsupported arch $(uname -m)"; exit 1 ;; esac
    V=$(curl -fsSL https://api.github.com/repos/aquasecurity/trivy/releases/latest | grep '"tag_name"' | head -1 | cut -d'"' -f4)
    [ -n "$V" ] || { echo "cannot reach GitHub"; exit 1; }
    f="trivy_${V#v}_Linux-$A.tar.gz"; base="https://github.com/aquasecurity/trivy/releases/download/$V"
    if [ "$("$T" --version 2>/dev/null | awk 'NR==1{print $2}')" != "${V#v}" ]; then
      curl -fsSL -o "$C/$f" "$base/$f" && curl -fsSL -o "$C/sums.txt" "$base/trivy_${V#v}_checksums.txt" || { echo "download failed"; exit 1; }
      # a scanner binary runs as root on the vulnbox: refuse it unless the published checksum matches
      (cd "$C" && grep " $f\$" sums.txt | sha256sum -c -) || { echo "CHECKSUM MISMATCH, not installing"; rm -f "$C/$f"; exit 1; }
      tar -xzf "$C/$f" -C "$C" trivy && rm -f "$C/$f" "$C/sums.txt"
    fi
    echo "downloading the vulnerability database (shows progress; can take a few minutes, do not interrupt)"
    "$T" image --download-db-only --cache-dir "$C/cache" || { echo "database download failed"; exit 1; }
    date +%F > "$C/db-updated"; "$0" status ;;
  status)
    [ -x "$T" ] || { echo "not installed: run  tools/cve_scan.sh update  (with internet)"; exit 1; }
    echo "scanner: $("$T" --version | head -1)   database fetched: $(cat "$C/db-updated" 2>/dev/null || echo unknown)   size: $(du -sh "$C" | cut -f1)" ;;
  scan)
    [ -x "$T" ] || { echo "not installed: run  tools/cve_scan.sh update  (with internet)"; exit 1; }
    shift; mkdir -p "$LOG_DIR"; : > "$OUT"
    opts=(--cache-dir "$C/cache" --skip-db-update --skip-java-db-update --offline-scan --scanners vuln --severity HIGH,CRITICAL --quiet --timeout 10m)
    targets=("$@"); [ ${#targets[@]} -gt 0 ] || { targets=(/); for d in ${SERVICE_DIRS:-}; do [[ $d == *"{{"* ]] || targets+=("$d"); done; }
    for t in "${targets[@]}"; do
      echo "== $t   (scanning; a whole filesystem can take several minutes, do not interrupt)" | tee -a "$OUT"
      "$T" rootfs "${opts[@]}" --skip-dirs "$KIT/offline" --skip-dirs /proc --skip-dirs /sys --skip-dirs /mnt "$t" >> "$OUT" 2>&1 || echo "  scan failed for $t" | tee -a "$OUT"
    done
    if [ $# -eq 0 ] && command -v docker >/dev/null; then
      for img in $(docker ps --format '{{.Image}}' 2>/dev/null | sort -u); do
        echo "== image $img" | tee -a "$OUT"; "$T" image "${opts[@]}" "$img" >> "$OUT" 2>&1 || echo "  scan failed for $img" | tee -a "$OUT"
      done
    fi
    echo "CRITICAL: $(grep -c '│ CRITICAL │' "$OUT")   HIGH: $(grep -c '│ HIGH     │' "$OUT")   (database from $(cat "$C/db-updated" 2>/dev/null || echo unknown))   full report: $OUT" ;;
  *) sed -n '2,8p' "$0"; exit 1 ;;
esac
