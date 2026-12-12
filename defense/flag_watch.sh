#!/usr/bin/env bash
# Alert when a flag leaves your box towards anyone except the gameserver = you are being exploited.
# The printed line shows which service port leaked and to whom. Needs root + tcpdump.
#   flag_watch.sh [iface]
# shortcut: plaintext only. TLS services need in-service logging (filter_proxy is disabled under Rules §6.3/§8.9).
set -euo pipefail
: "${FLAG_REGEX:?set FLAG_REGEX}" "${VULNBOX_IP:?set VULNBOX_IP}" "${GAMESERVER_IP:?set GAMESERVER_IP}"
tcpdump -i "${1:-any}" -nn -l -A "tcp and src host $VULNBOX_IP and not dst host $GAMESERVER_IP" 2>/dev/null |
  while IFS= read -r line; do
    if [[ $line =~ ^[0-9]{2}:[0-9]{2}:[0-9]{2} ]]; then hdr=$line
    elif grep -qE -- "$FLAG_REGEX" <<<"$line"; then printf '\aLEAK %s\n' "${hdr:-?}"; fi
  done | tee -a "${LOG_DIR:-.}/flag_watch.log"
