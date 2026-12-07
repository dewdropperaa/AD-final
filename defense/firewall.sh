#!/usr/bin/env bash
# Vulnbox firewall in its own chains so it never clobbers docker / existing rules.
#   firewall.sh apply     -> install rules, AUTO-REVERT in 60s unless confirmed
#   firewall.sh confirm   -> keep the rules
#   firewall.sh flush     -> remove everything this script added
#   firewall.sh status
#
# Two chains, because host services and docker-published services take different paths:
#   ADCTF        hooked in INPUT        (services listening on the host itself)
#   ADCTF_DOCKER hooked in DOCKER-USER  (services published from containers; matched on the
#                                        ORIGINAL destination port, before docker's DNAT)
# Layers, each optional:
#   patterns   defense/block_patterns.txt, one literal string per line -> connection reset
#   flood      per-source SYN limit. Set NAT_MODE=1 when the game router SNATs everything to one
#              IP (then every team AND the checker share a source, so the limit must be off).
#   default    DROP on host ports that are not a service port (INPUT only, never in DOCKER-USER)
# Content-only filtering: this script never blocks a team by IP.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
CH=ADCTF; DCH=ADCTF_DOCKER
PATTERNS="${BLOCK_PATTERNS:-$(dirname "$0")/block_patterns.txt}"
RATE="${RATE_PER_SRC:-60/sec}"; BURST="${RATE_BURST:-120}"
NAT_MODE="${NAT_MODE:-0}"
PIDF=/run/adctf-fw-revert.pid

flush() {
  iptables -D INPUT -j $CH 2>/dev/null || true
  iptables -D DOCKER-USER -j $DCH 2>/dev/null || true
  for c in $CH $DCH; do iptables -F $c 2>/dev/null || true; iptables -X $c 2>/dev/null || true; done
}

# service_rules <chain> <port-match...> : pattern resets + flood limit for one port
service_rules() {
  local chain=$1 p=$2; shift 2
  if [ -f "$PATTERNS" ]; then
    while IFS= read -r pat; do
      [ -z "$pat" ] || [ "${pat#\#}" != "$pat" ] && continue
      iptables -A "$chain" -p tcp "$@" -m string --algo bm --string "$pat" -j LOG --log-prefix "ADCTF-PAT "
      iptables -A "$chain" -p tcp "$@" -m string --algo bm --string "$pat" -j REJECT --reject-with tcp-reset
    done < "$PATTERNS"
  fi
  if [ "$NAT_MODE" != 1 ]; then
    iptables -A "$chain" -p tcp "$@" --syn -m hashlimit --hashlimit-name "ad${chain: -3}$p" \
      --hashlimit-mode srcip --hashlimit-above "$RATE" --hashlimit-burst "$BURST" -j DROP
  fi
}

case "${1:-}" in
  apply)
    : "${SERVICE_PORTS:?set SERVICE_PORTS}"
    flush
    iptables -N $CH
    iptables -A $CH -i lo -j ACCEPT
    iptables -A $CH -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    [ "$NAT_MODE" = 1 ] || [ -z "${GAMESERVER_IP:-}" ] || iptables -A $CH -s "$GAMESERVER_IP" -j ACCEPT
    iptables -A $CH -p icmp -j ACCEPT
    iptables -A $CH -p udp --dport "${VPN_PORT:-51820}" -j ACCEPT          # game VPN, if it terminates here
    for ip in ${ADMIN_IPS:-}; do iptables -A $CH -s "$ip" -p tcp --dport 22 -j ACCEPT; done
    [ -n "${ADMIN_IPS:-}" ] || iptables -A $CH -p tcp --dport 22 -j ACCEPT   # no admin list -> ssh stays open
    for p in $SERVICE_PORTS; do
      service_rules $CH "$p" --dport "$p"
      iptables -A $CH -p tcp --dport "$p" -j ACCEPT
    done
    iptables -A $CH -j LOG --log-prefix "ADCTF-DROP " -m limit --limit 5/min
    iptables -A $CH -j DROP
    iptables -I INPUT 1 -j $CH
    if iptables -L DOCKER-USER -n >/dev/null 2>&1; then
      iptables -N $DCH
      [ "$NAT_MODE" = 1 ] || [ -z "${GAMESERVER_IP:-}" ] || iptables -A $DCH -s "$GAMESERVER_IP" -j RETURN
      for p in $SERVICE_PORTS; do
        service_rules $DCH "$p" -m conntrack --ctorigdstport "$p" --ctdir ORIGINAL
      done
      iptables -A $DCH -j RETURN     # never default-drop here: containers need their own traffic
      iptables -I DOCKER-USER 1 -j $DCH
      echo "docker detected: content/flood rules also installed in DOCKER-USER"
    fi
    # dead-man switch: a bad rule must not cost you the box
    ( sleep 60; "$0" flush; echo "firewall auto-reverted (not confirmed)" | wall 2>/dev/null ) &
    echo $! > $PIDF
    echo "applied (NAT_MODE=$NAT_MODE). Test SSH + services from another terminal, then: $0 confirm   (auto-revert in 60s)" ;;
  confirm)
    [ -f $PIDF ] && kill "$(cat $PIDF)" 2>/dev/null && rm -f $PIDF && echo "confirmed, rules kept" || echo "nothing pending" ;;
  flush) [ -f $PIDF ] && { kill "$(cat $PIDF)" 2>/dev/null || true; rm -f $PIDF; }; flush; echo "flushed" ;;
  status) for c in $CH $DCH; do iptables -L $c -n -v --line-numbers 2>/dev/null || echo "$c: not applied"; done ;;
  *) sed -n '2,6p' "$0"; exit 1 ;;
esac
