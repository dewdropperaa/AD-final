#!/usr/bin/env bash
# Data-store exposure audit: finds databases/caches/queues reachable from outside the box.
# Read-only. Checks listening sockets on the host and published docker ports.
#   harden_db.sh
set -uo pipefail
declare -A NAME=( [3306]=mysql [5432]=postgres [6379]=redis [27017]=mongodb [11211]=memcached
                  [9200]=elasticsearch [5672]=rabbitmq [15672]=rabbitmq-mgmt [2379]=etcd [9000]=minio
                  [8086]=influxdb [5984]=couchdb [7474]=neo4j [9042]=cassandra [1433]=mssql )
found=0
while read -r addr; do
  port="${addr##*:}"; host="${addr%:*}"
  [ -n "${NAME[$port]:-}" ] || continue
  found=1
  case "$host" in
    127.*|"[::1]"|localhost) echo "  ok  ${NAME[$port]} on $addr (local only)" ;;
    *) echo "  !!  ${NAME[$port]} on $addr is reachable from the game network" ;;
  esac
done < <( { ss -tlnH 2>/dev/null | awk '{print $4}';
            command -v docker >/dev/null && docker ps --format '{{.Ports}}' 2>/dev/null | grep -oE '[0-9.:\[\]]+:[0-9]+->' | sed 's/->//'; } | sort -u )
[ "$found" = 1 ] || echo "  no known data-store ports listening"

cat <<'EOF'

If something is marked !! (and it is not itself a scored service):
  docker      publish as "127.0.0.1:PORT:PORT" or drop the ports: entry, then rebuild
  redis       bind 127.0.0.1 ; requirepass <secret>        (redis.conf)
  mysql       bind-address = 127.0.0.1                     (my.cnf) ; drop anonymous/remote root users
  postgres    listen_addresses = 'localhost' ; pg_hba.conf: no "trust" for non-local
  mongodb     net.bindIp: 127.0.0.1 ; security.authorization: enabled
  memcached   -l 127.0.0.1
Changing a password means changing it in the service's config too: restart, then run monitor.py
with a functional check before the next tick.
EOF
