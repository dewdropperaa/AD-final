#!/usr/bin/env bash
# Block an attack by its content, right now.
#   block.sh 'literal bytes'      firewall: add to block_patterns.txt and re-apply (needs root).
#                                 Auto-reverts in 60 s unless you run: defense/firewall.sh confirm
#   block.sh --proxy 'regex'      filter proxy: add to rules.txt (reloaded live, no root)
#   block.sh --list | --undo      show rules / remove the last one added by this script
# Content only, never by IP: under NAT every team and the checker share one address.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"; F="$D/block_patterns.txt"
[ "${1:-}" = --proxy ] && { F="$D/rules.txt"; shift; proxy=1; }
case "${1:-}" in
  --list) grep -vnE '^\s*(#|$)' "$D/block_patterns.txt" "$D/rules.txt" 2>/dev/null || echo "no rules"; exit 0 ;;
  --undo) for f in "$D/block_patterns.txt" "$D/rules.txt"; do [ -s "$f" ] && sed -i '$ d' "$f" && echo "removed last line of $f"; done
          [ "$(id -u)" = 0 ] && "$D/firewall.sh" apply; exit 0 ;;
  "") sed -n '2,8p' "$0"; exit 1 ;;
esac
pat="$1"
# a short pattern will match normal requests too and cost SLA
[ "${#pat}" -ge 6 ] || { echo "pattern too short (<6 chars): it would also hit the checker"; exit 1; }
printf '%s\n' "$pat" >> "$F"; echo "added to $F: $pat"
if [ -n "${proxy:-}" ]; then echo "filter_proxy picks it up on the next connection (start it with --dry-run first to see what it would hit)"
elif [ "$(id -u)" = 0 ]; then "$D/firewall.sh" apply
else echo "now run: sudo -E $D/firewall.sh apply   then, after checking services still work:   sudo $D/firewall.sh confirm"; fi
echo "watch the scoreboard for one tick; if SLA drops: $0 --undo"
