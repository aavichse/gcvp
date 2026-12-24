#!/usr/bin/env bash
set -euo pipefail
docker rm -f "${NAME:-node2shell-lab-node22}" >/dev/null 2>&1 || true
echo "[+] removed"
