#!/bin/bash
# Put sensors into BLOCK / MITIGATE mode:
#   php_sensor:        --mitigate-oom-bailout  (SIGKILL worker on OOM)
#   php2shell_sensor:  --mode block            (field-name byte flip)
#   rce_sensor:        default (detection only; no block knob by design)
#   egress_sensor:     default (detection only, same)
#
# Works whether sensors were pre-installed by `simulate.sh setup` or not.
# Snapshots pre-demo state on first invocation (idempotent with deploy-detect.sh).
#
# Usage:
#   ./deploy-block.sh                        # all four sensors
#   ./deploy-block.sh php php2shell          # only these two (aliases OK)
#   ./deploy-block.sh /path/to/sensors/      # explicit sensor source dir
#   ./deploy-block.sh /path/to/sensors/ php  # explicit source + just php_sensor
#
# Run on TARGET.
set -eu
DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${DEMO_DIR}/_state.sh"

SENSORS_DIR=""
if [[ $# -gt 0 && -d "$1" && -f "$1/install.sh" ]]; then
    SENSORS_DIR="$1"; shift
fi
SENSORS_DIR="${SENSORS_DIR:-$(resolve_sensors_dir)}"
if [[ -z "$SENSORS_DIR" || ! -f "$SENSORS_DIR/install.sh" ]]; then
    echo "[deploy-block] ERROR: cannot find sensor source tree."
    exit 2
fi

SELECTED="$(expand_sensor_list "$@")" || exit 2

snapshot_once
tune_webapp_for_demo

echo "[deploy-block] installing/reconfiguring in BLOCK mode: ${SELECTED}"
cd "$SENSORS_DIR"
# shellcheck disable=SC2086
PHP_SENSOR_MITIGATE_OOM_BAILOUT=1 \
PHP2SHELL_SENSOR_MODE=block \
    bash install.sh $SELECTED 2>&1 | sed 's/^/  /'

echo
echo "--- status (block mode) ---"
for u in ai-counter-sec-rce-sensor ai-counter-sec-egress-sensor \
         ai-counter-sec-php-sensor ai-counter-sec-php2shell-sensor; do
    state="$(systemctl is-active "$u" 2>/dev/null || true)"
    [[ -z "$state" || "$state" == "inactive" ]] && [[ ! -f "/etc/systemd/system/${u}.service" ]] && state="not-installed"
    printf '  %-40s %s\n' "$u" "$state"
done

echo
echo "[deploy-block] attack-619-UAF   -> php2shell log: write_ret=0; update() = 0"
echo "               trigger-OOM -> php-sensor log: mitigated=1; HTTP 000"
echo "[deploy-block] use restore.sh to return to pre-demo state,"
echo "                or stop.sh / start.sh to toggle without uninstalling."
echo
TAIL_FILES=()
for s in $SELECTED; do
    f="/var/log/ai-counter-sec/${s//_/-}.log"
    [[ -f "$f" ]] && TAIL_FILES+=("$f")
done
if [[ ${#TAIL_FILES[@]} -gt 0 ]]; then
    exec tail -F "${TAIL_FILES[@]}"
fi
