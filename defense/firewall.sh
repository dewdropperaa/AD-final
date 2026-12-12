#!/usr/bin/env bash
# Vulnbox firewall helper.
#
# GCC Dubai 2026 rules forbid us from installing or enabling our own iptables/nftables
# rules on the vulnbox (Rules §8.11), and from blocking inbound competition traffic
# through a WAF or pattern filter (§6.3, §8.9). So `apply` and `confirm` are disabled.
# Defence must happen in the service code or in the proxy that ships inside the service
# bundle (§6.2, §6.3).
#
#   firewall.sh status    -> read-only: show iptables chains; never changes anything
#   firewall.sh flush     -> remove any ADCTF/ADCTF_DOCKER chains THIS kit may have left
#                             behind from before the rules were tightened. Defensive only.
#   firewall.sh apply     -> refused, with the rule reference.
#   firewall.sh confirm   -> refused, with the rule reference.
set -uo pipefail
CH=ADCTF; DCH=ADCTF_DOCKER
PIDF=/run/adctf-fw-revert.pid

flush() {
  iptables -D INPUT -j $CH 2>/dev/null || true
  iptables -D DOCKER-USER -j $DCH 2>/dev/null || true
  for c in $CH $DCH; do iptables -F $c 2>/dev/null || true; iptables -X $c 2>/dev/null || true; done
  [ -f $PIDF ] && { kill "$(cat $PIDF)" 2>/dev/null || true; rm -f $PIDF; }
}

refuse() {
  cat >&2 <<'MSG'
REFUSED: installing or modifying iptables rules on the vulnbox is forbidden by
GCC Dubai 2026 Rules §8.11 (network settings) and §6.3 / §8.9 (no inbound
pattern/WAF filter). Penalty: 10 min team suspension, disqualification if kept
or reinstated after being told. See RULES.md and defense/hardening-snippets/
for allowed defences (patch the service code or the proxy inside the service
bundle). To undo rules a previous version of this kit may have left in place:
  sudo defense/firewall.sh flush
MSG
  exit 1
}

case "${1:-}" in
  apply|confirm) refuse ;;
  flush)
    [ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
    flush; echo "flushed (any ADCTF* chains this kit may have added are removed)" ;;
  status)
    for c in $CH $DCH; do iptables -L $c -n -v --line-numbers 2>/dev/null || echo "$c: not present"; done ;;
  *) sed -n '2,15p' "$0"; exit 1 ;;
esac
