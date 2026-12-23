#!/bin/bash
# Put sensors into DETECT mode (observe-only).  Works whether sensors were
# pre-installed by `simulate.sh setup` (via config defenses: list) or not —
# install.sh is idempotent and reconfigures the existing unit if present.
#
# On FIRST invocation (either deploy-detect.sh or deploy-block.sh), snapshots
# the pre-demo state so restore.sh can undo everything.  Subsequent calls
# leave the snapshot alone.
#
# Usage:
#   ./deploy-detect.sh                       # all four sensors
#   ./deploy-detect.sh php php2shell         # only these two (aliases OK)
#   ./deploy-detect.sh /path/to/sensors/     # explicit sensor source dir + all four
#   ./deploy-detect.sh /path/to/sensors/ php # explicit source dir + just php_sensor
#
# Run on TARGET.
set -eu
DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${DEMO_DIR}/_state.sh"

# Optional first arg: path to sensors source tree.  If it's an existing dir
# containing install.sh, consume it; otherwise treat it as a sensor name.
SENSORS_DIR=""
if [[ $# -gt 0 && -d "$1" && -f "$1/install.sh" ]]; then
    SENSORS_DIR="$1"; shift
fi
SENSORS_DIR="${SENSORS_DIR:-$(resolve_sensors_dir)}"
if [[ -z "$SENSORS_DIR" || ! -f "$SENSORS_DIR/install.sh" ]]; then
    echo "[deploy-detect] ERROR: cannot find sensor source tree."
    echo "                Either run \`simulate.sh setup\` first (which installs it"
    echo "                to /opt/ai-counter-sec/sensors-src), or pass the dir as arg."
    exit 2
fi

SELECTED="$(expand_sensor_list "$@")" || exit 2

snapshot_once
tune_webapp_for_demo

echo "[deploy-detect] installing/reconfiguring in DETECT mode: ${SELECTED}"
# Clear any stale drop-ins from a prior block-mode run (only for selected sensors).
for s in $SELECTED; do
    dashed="${s//_/-}"
    rm -f "/etc/systemd/system/ai-counter-sec-${dashed}.service.d/"*.conf 2>/dev/null || true
done
systemctl daemon-reload

cd "$SENSORS_DIR"
# shellcheck disable=SC2086
PHP_SENSOR_MITIGATE_OOM_BAILOUT=0 \
PHP2SHELL_SENSOR_MODE=detect \
    bash install.sh $SELECTED 2>&1 | sed 's/^/  /'

echo
echo "--- status (detect mode) ---"
for u in ai-counter-sec-rce-sensor ai-counter-sec-egress-sensor \
         ai-counter-sec-php-sensor ai-counter-sec-php2shell-sensor; do
    state="$(systemctl is-active "$u" 2>/dev/null || true)"
    [[ -z "$state" || "$state" == "inactive" ]] && [[ ! -f "/etc/systemd/system/${u}.service" ]] && state="not-installed"
    printf '  %-40s %s\n' "$u" "$state"
done

echo
echo "[deploy-detect] use restore.sh to return to pre-demo state,"
echo "                or stop.sh / start.sh to toggle without uninstalling."
echo
# Tail only the logs for the sensors we actually have installed, so this
# doesn't block forever on files that may not exist yet.
TAIL_FILES=()
for s in $SELECTED; do
    f="/var/log/ai-counter-sec/${s//_/-}.log"
    [[ -f "$f" ]] && TAIL_FILES+=("$f")
done
if [[ ${#TAIL_FILES[@]} -gt 0 ]]; then
    exec tail -F "${TAIL_FILES[@]}"
fi
