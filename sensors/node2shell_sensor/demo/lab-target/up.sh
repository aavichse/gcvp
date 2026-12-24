#!/usr/bin/env bash
# Bring up the Node 22 lab target on port 18080 of the current host.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=node2shell-lab:node22
PORT=${PORT:-18080}
NAME=${NAME:-node2shell-lab-node22}
docker build -t "$IMAGE" -f "$HERE/Dockerfile.node22" "$HERE" >/tmp/lab-build.log 2>&1 \
  || { tail -40 /tmp/lab-build.log; exit 1; }
docker rm -f "$NAME" >/dev/null 2>&1 || true
# Drop --rm so we can inspect exit cause after a crash.
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "$PORT:3000" "$IMAGE" >/dev/null
echo "[+] $NAME up on :$PORT"
for _ in $(seq 1 20); do
  curl -sS -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:$PORT/decode" -XPOST 2>/dev/null \
    | grep -q '^[0-9]' && { echo "[+] ready"; exit 0; }
  sleep 0.25
done
echo "[!] container never answered on :$PORT" >&2
exit 1
