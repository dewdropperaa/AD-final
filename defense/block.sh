#!/usr/bin/env bash
# Record a patch hint for owners. Under GCC Dubai 2026 rules we cannot block an attack
# with a firewall rule (§8.11) or a sidecar proxy (§6.3, §8.9). Instead, owners patch
# the matching request shape INSIDE the service code (regex / parser check, §6.2).
#
# This script no longer touches iptables or any proxy. It just appends a timestamped
# hint to logs/patch-hints.txt so the owner of the service picks it up.
#
#   block.sh 'literal bytes'      append a hint for the owner (no root needed)
#   block.sh --list               show hints
#   block.sh --undo               remove the last hint
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
LOG_DIR="${LOG_DIR:-$D/../logs}"; mkdir -p "$LOG_DIR"
HINTS="$LOG_DIR/patch-hints.txt"

case "${1:-}" in
  --list)
    [ -s "$HINTS" ] && cat "$HINTS" || echo "no hints yet in $HINTS"
    exit 0 ;;
  --undo)
    [ -s "$HINTS" ] && { sed -i '$ d' "$HINTS"; echo "removed last hint from $HINTS"; } || echo "no hints to remove"
    exit 0 ;;
  --proxy)
    echo "ignored: --proxy mode used a separate inbound filter, forbidden by Rules §6.3/§8.9." >&2
    shift ;;
  "") sed -n '2,13p' "$0"; exit 1 ;;
esac

pat="$1"
# a short pattern will match normal requests too; owners would spend SLA testing it
[ "${#pat}" -ge 6 ] || { echo "pattern too short (<6 chars): it would also hit the checker"; exit 1; }
printf '%s  %s\n' "$(date -u +%FT%TZ)" "$pat" >> "$HINTS"
cat <<MSG
hint added to $HINTS

  pattern: $pat

Next step for the service owner (Rules §6.2):
  1. Find where the service parses this input.
  2. Reject the request there (regex, length check, type check).
  3. Rebuild the container with defense/deploy_patch.sh so the port stays up.
Do NOT add this pattern to an iptables rule or to a sidecar proxy.
MSG
