#!/usr/bin/env bash
# stage.sh — copy demo files to attacker + target using the same config file
# simulate.sh uses.  Needs config.yaml (or config2.yaml) with a `target:` and
# `attacker:` block containing `host`, `user`, `port`, and `auth`.
#
# Behavior:
#   - TARGET gets: deploy-detect.sh, deploy-block.sh, verify.sh, restore.sh,
#                  cleanup.sh, clear-logs.sh, _state.sh, README.md
#                  in /root/php2shell-demo/
#   - ATTACKER gets: attack-619-UAF.sh, trigger-OOM.sh, trigger-OOM.py,
#                    PoC619_http.py, PoC618_http.py (if present alongside the
#                    .sh scripts in a /root or sibling dir)  in /root/php2shell-demo/
#
# Usage: ./stage.sh -c path/to/config.yaml
set -euo pipefail

# ---- argparse ----
CONFIG_FILE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -c|--config) CONFIG_FILE="$2"; shift 2 ;;
        -h|--help)   echo "usage: $0 -c <config.yaml>"; exit 0 ;;
        *)           echo "unknown arg: $1"; exit 2 ;;
    esac
done
if [[ -z "$CONFIG_FILE" ]]; then
    echo "[stage] ERROR: -c <config.yaml> is required (same config simulate.sh uses)"
    exit 2
fi
if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "[stage] ERROR: config file not found: ${CONFIG_FILE}"
    echo "[stage] hint:  config path is resolved relative to your current directory."
    echo "[stage]        Expected usage (from repo root):"
    echo "[stage]          ./setup/defenses/sensors/php2shell_sensor/demo/stage.sh -c config.yaml"
    exit 2
fi

DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"

# ---- parse YAML for target/attacker hosts + creds ----
# Minimal parser (same style as simulate.sh does elsewhere via python).
read_cfg() {
    python3 - "$CONFIG_FILE" "$1" <<'PYEOF'
import sys, yaml, os
with open(sys.argv[1]) as f:
    cfg = yaml.safe_load(f)
path = sys.argv[2].split(".")
cur = cfg
for p in path:
    if cur is None or p not in cur:
        print(""); sys.exit(0)
    cur = cur[p]
if cur is None: cur = ""
print(cur)
PYEOF
}

T_HOST="$(read_cfg target.host)"
T_PORT="$(read_cfg target.port)"
T_USER="$(read_cfg target.user)"
T_AUTH="$(read_cfg target.auth.method)"
T_PASS="$(read_cfg target.auth.password)"
T_KEY="$(read_cfg target.auth.key_path)"

A_HOST="$(read_cfg attacker.host)"
A_PORT="$(read_cfg attacker.port)"
A_USER="$(read_cfg attacker.user)"
A_AUTH="$(read_cfg attacker.auth.method)"
A_PASS="$(read_cfg attacker.auth.password)"
A_KEY="$(read_cfg attacker.auth.key_path)"

for v in T_HOST T_USER A_HOST A_USER; do
    if [[ -z "${!v}" ]]; then
        echo "[stage] ERROR: ${v} is empty in ${CONFIG_FILE}"; exit 2
    fi
done
T_PORT="${T_PORT:-22}"
A_PORT="${A_PORT:-22}"

# ---- SSH/SCP wrappers ----
_scp() {    # _scp <host_key> <src> <dst-path-on-remote>
    local hkey="$1" src="$2" dst="$3"
    local host user port auth pass key
    case "$hkey" in
        target)   host="$T_HOST"; user="$T_USER"; port="$T_PORT"; auth="$T_AUTH"; pass="$T_PASS"; key="$T_KEY" ;;
        attacker) host="$A_HOST"; user="$A_USER"; port="$A_PORT"; auth="$A_AUTH"; pass="$A_PASS"; key="$A_KEY" ;;
        *) echo "bad host key: $hkey"; return 2 ;;
    esac
    local base_opts=(-o StrictHostKeyChecking=no -o LogLevel=ERROR -P "$port")
    if [[ "$auth" == "password" ]]; then
        SSHPASS="$pass" sshpass -e scp "${base_opts[@]}" "$src" "${user}@${host}:${dst}"
    else
        scp -i "$key" "${base_opts[@]}" "$src" "${user}@${host}:${dst}"
    fi
}
_ssh() {    # _ssh <host_key> <command>
    local hkey="$1"; shift
    local host user port auth pass key
    case "$hkey" in
        target)   host="$T_HOST"; user="$T_USER"; port="$T_PORT"; auth="$T_AUTH"; pass="$T_PASS"; key="$T_KEY" ;;
        attacker) host="$A_HOST"; user="$A_USER"; port="$A_PORT"; auth="$A_AUTH"; pass="$A_PASS"; key="$A_KEY" ;;
    esac
    local base_opts=(-o StrictHostKeyChecking=no -o LogLevel=ERROR -p "$port")
    if [[ "$auth" == "password" ]]; then
        SSHPASS="$pass" sshpass -e ssh "${base_opts[@]}" "${user}@${host}" "$@"
    else
        ssh -i "$key" "${base_opts[@]}" "${user}@${host}" "$@"
    fi
}

# Verify sshpass if any host uses password auth
if [[ "$T_AUTH" == "password" || "$A_AUTH" == "password" ]]; then
    command -v sshpass >/dev/null || {
        echo "[stage] ERROR: sshpass not installed (needed for password auth in $CONFIG_FILE)"
        echo "              apt install sshpass"; exit 2; }
fi

STAGE_PATH="/root/php2shell-demo"

echo "[stage] target  = ${T_USER}@${T_HOST}:${T_PORT}"
echo "[stage] attacker= ${A_USER}@${A_HOST}:${A_PORT}"
echo

# ---- target: operator-side demo scripts ----
echo "[stage] uploading operator scripts to target:${STAGE_PATH}/"
_ssh target "mkdir -p ${STAGE_PATH}"
TARGET_FILES=(deploy-detect.sh deploy-block.sh stop.sh start.sh restore.sh cleanup.sh clear-logs.sh verify.sh verify-109618.sh verify-109619.sh verify_109618.py verify_109619.py _state.sh README.md DEMO.md trigger-OOM.py)
for f in "${TARGET_FILES[@]}"; do
    src="${DEMO_DIR}/${f}"
    [[ -f "$src" ]] || { echo "  SKIP $f (not in demo/)"; continue; }
    _scp target "$src" "${STAGE_PATH}/${f}"
    echo "  + ${f}"
done
_ssh target "chmod +x ${STAGE_PATH}/*.sh 2>/dev/null; chmod +x ${STAGE_PATH}/*.py 2>/dev/null; true"

# ---- attacker: payload scripts ----
echo
echo "[stage] uploading attacker scripts to attacker:${STAGE_PATH}/"
_ssh attacker "mkdir -p ${STAGE_PATH}"

# Attack drivers and PHP2Shell PoCs — attack-619-UAF.sh expects the PoC python
# scripts on PATH or in the same dir, so ship both when we can find them.
ATTACKER_FILES=(attack-618-UAF.sh attack-619-UAF.sh trigger-OOM.sh trigger-OOM.py)
for f in "${ATTACKER_FILES[@]}"; do
    src="${DEMO_DIR}/${f}"
    [[ -f "$src" ]] || { echo "  SKIP $f (not in demo/)"; continue; }
    _scp attacker "$src" "${STAGE_PATH}/${f}"
    echo "  + ${f}"
done

# Companion PoC python scripts, if present next to the orchestrator (any of
# these common locations).  Both named variants are tried so a user who kept
# the originals or renamed them for HTTP use is covered.
for poc in PoC619.py PoC619_http.py PoC618.py PoC618_http.py; do
    for dir in \
        "${DEMO_DIR}" \
        "$(cd "$DEMO_DIR/../../../../.." && pwd)" \
        "$(cd "$DEMO_DIR/../../../../../.." && pwd)/code_inspection" \
        "$HOME/code_inspection" \
        "/tmp"
    do
        if [[ -f "${dir}/${poc}" ]]; then
            _scp attacker "${dir}/${poc}" "${STAGE_PATH}/${poc}"
            echo "  + ${poc}   (from ${dir})"
            break
        fi
    done
done
_ssh attacker "chmod +x ${STAGE_PATH}/*.sh 2>/dev/null; chmod +x ${STAGE_PATH}/*.py 2>/dev/null; true"

cat <<DONE

[stage] done.

  TARGET   ${T_USER}@${T_HOST}:${STAGE_PATH}/
    ./deploy-detect.sh [SENSOR...]  — put sensors into observe-only
                                      (default: all 4; or e.g. 'php php2shell')
    ./deploy-block.sh  [SENSOR...]  — put sensors into block/mitigate mode
    ./stop.sh          [SENSOR...]  — stop sensors (keeps unit installed)
    ./start.sh         [SENSOR...]  — start sensors (uses existing mode)
    ./verify.sh                     — 5-signal readout
    ./restore.sh                    — undo demo changes (uses snapshot)
    ./cleanup.sh                    — emergency wipe (no snapshot needed)
    SENSOR aliases: rce | egress | php | php2shell

  ATTACKER ${A_USER}@${A_HOST}:${STAGE_PATH}/
    ./attack-619-UAF.sh         — fire PoC619
    ./trigger-OOM.sh       — fire the OOM crash probe
    ./trigger-OOM.py       — python entry point

Both machines now have the files.  Sensors can either be left pre-installed
by \`simulate.sh setup\` (config defenses:) or installed/switched by
deploy-detect.sh / deploy-block.sh — both paths are idempotent and the
snapshot in /var/lib/ai-counter-sec/ ensures restore.sh can revert either.
DONE
