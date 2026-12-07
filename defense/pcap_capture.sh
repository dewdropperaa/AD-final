#!/usr/bin/env bash
# Rolling traffic capture: one pcap per tick, old ones pruned. Feed them to pcap_search.py
# (offline, stdlib) or rsync them to a laptop running Tulip.
#   pcap_capture.sh [iface]        needs root + tcpdump
# Env: PCAP_DIR (./pcaps), TICK_SECONDS (120), PCAP_KEEP_MIN (240), SERVICE_PORTS (limits capture)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
DIR="${PCAP_DIR:-./pcaps}"; mkdir -p "$DIR"
filter="tcp and not port 22"
if [ -n "${SERVICE_PORTS:-}" ] && [[ "$SERVICE_PORTS" != *"{{"* ]]; then
  filter="tcp and ($(for p in $SERVICE_PORTS; do printf 'port %s or ' "$p"; done | sed 's/ or $//'))"
fi
( while sleep 300; do find "$DIR" -name '*.pcap' -mmin "+${PCAP_KEEP_MIN:-240}" -delete; done ) &
trap 'kill %1 2>/dev/null' EXIT
echo "capturing '$filter' on ${1:-any} -> $DIR (rotate every ${TICK_SECONDS:-120}s)"
tcpdump -i "${1:-any}" -nn -s0 -U -Z root -G "${TICK_SECONDS:-120}" -w "$DIR/%Y%m%d-%H%M%S.pcap" $filter
