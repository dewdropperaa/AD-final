#!/usr/bin/env bash
# Run ONCE, BEFORE the event, on a machine with internet: downloads everything the team may want
# offline into ./offline/. This is the only script in the kit that touches the network.
#   tools/fetch_offline.sh
# Afterwards, offline:  pip install --no-index --find-links offline/wheels pwntools
#                       docker load -i offline/images/<name>.tar
set -uo pipefail
OUT="${OFFLINE_DIR:-./offline}"; mkdir -p "$OUT"/{wheels,repos,images}

echo "== python wheels =="
pip download -d "$OUT/wheels" ${PIP_PACKAGES:-pwntools pycryptodome requests beautifulsoup4 pyjwt paramiko flask ipython} || echo "pip download failed"

echo "== reference repos (traffic analyzer, practice gameserver, exploit farm, payload reference) =="
for r in ${REPOS:-OpenAttackDefenseTools/tulip pomo-mondreganto/ForcAD C4T-BuT-S4D/S4DFarm fox-it/pcap-broker}; do
  [ -d "$OUT/repos/$(basename "$r")" ] || git clone --depth 1 "https://github.com/$r" "$OUT/repos/$(basename "$r")" || echo "clone failed: $r"
done

echo "== docker base images (rebuilding a service offline needs its base image) =="
if command -v docker >/dev/null; then
  for img in ${IMAGES:-python:3.12-slim node:20-slim php:8.3-apache golang:1.22 nginx:alpine postgres:16 redis:7 mysql:8 alpine:3 ubuntu:22.04 debian:12-slim}; do
    f="$OUT/images/$(echo "$img" | tr '/:' '__').tar"
    [ -f "$f" ] || { docker pull "$img" && docker save "$img" -o "$f"; } || echo "image failed: $img"
  done
fi

echo "== system packages to have installed on laptops (not downloaded here) =="
echo "   tcpdump wireshark-common(tshark) nmap socat netcat jq sqlite3 gdb ghidra/radare2 strace ltrace patchelf rsync tmux"
echo "   offline docs: zeal or devdocs for python/php/js/go, plus man pages"
du -sh "$OUT"/* 2>/dev/null
