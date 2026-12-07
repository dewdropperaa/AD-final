#!/usr/bin/env bash
# Docker environment audit for a vulnbox: what is exposed, what is over-privileged, how to rebuild.
# Read-only: prints findings and the commands to act on them.
#   harden_docker.sh
set -uo pipefail
command -v docker >/dev/null || { echo "docker not installed"; exit 0; }
h() { printf '\n== %s ==\n' "$1"; }

h "Containers and published ports (0.0.0.0 = reachable by every team)"
docker ps --format '  {{.Names}}\t{{.Image}}\t{{.Ports}}'

h "Published ports that are NOT in SERVICE_PORTS (databases/caches should not be here)"
docker ps --format '{{.Names}} {{.Ports}}' | grep -oE '^[^ ]+|0\.0\.0\.0:[0-9]+|\[?::\]?:[0-9]+' | awk -v p=" ${SERVICE_PORTS:-} " '
  !/:/ {name=$0; next} {n=split($0,a,":"); if (!index(p," "a[n]" ")) print "  ?? "name" publishes "a[n]}' | sort -u

h "Over-privileged containers"
for c in $(docker ps -q); do
  docker inspect -f '{{.Name}} privileged={{.HostConfig.Privileged}} net={{.HostConfig.NetworkMode}} pid={{.HostConfig.PidMode}} user={{.Config.User}} caps={{.HostConfig.CapAdd}}' "$c" |
    awk '/privileged=true|net=host|pid=host|caps=\[[A-Z]/ {print "  !! "$0; next} /user= / {print "  root "$0; next} {print "  ok "$0}'
done

h "Host paths mounted into containers (rw mounts of / /etc /root docker.sock are escapes)"
for c in $(docker ps -q); do
  docker inspect -f '{{.Name}}{{range .Mounts}}{{if eq .Type "bind"}} {{.Source}}->{{.Destination}}({{if .RW}}rw{{else}}ro{{end}}){{end}}{{end}}' "$c" | sed 's/^/  /'
done

h "Compose files (the source of truth: patch here, then rebuild)"
for d in ${SERVICE_DIRS:-}; do find "$d" -maxdepth 3 \( -name 'docker-compose*.y*ml' -o -name 'compose*.y*ml' \) 2>/dev/null | sed 's/^/  /'; done

h "Secrets and defaults inside compose/env files (identical on every team's box: rotate if the checker allows)"
for d in ${SERVICE_DIRS:-}; do
  grep -rInE '(PASSWORD|SECRET|TOKEN|KEY)\s*[:=]' "$d" --include='*.yml' --include='*.yaml' --include='.env' --include='*.env' 2>/dev/null | head -20 | sed 's/^/  /'
done

h "Data volumes (flags live here: back these up too, never delete them)"
docker volume ls --format '  {{.Name}}'

cat <<'EOF'

Useful commands
  docker compose -f <file> up -d --build <svc>     rebuild one service after a patch
  docker compose -f <file> logs -f --tail 50 <svc> watch for crashes after a patch
  docker exec -it <container> sh                   look inside (source may only exist in the image)
  docker cp <container>:/app ./app-src             pull source out of an image for code_scan.py
  docker stats --no-stream                         spot a container being resource-starved
To stop exposing a database: change "5432:5432" to "127.0.0.1:5432:5432" (or remove ports:) and rebuild.
EOF
