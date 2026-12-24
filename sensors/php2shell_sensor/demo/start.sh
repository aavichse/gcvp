#!/bin/bash
# Start sensors that were installed (by either `simulate.sh setup` or a prior
# deploy-{detect,block}.sh run) but are currently stopped — the inverse of
# stop.sh.  Does NOT reconfigure the mode; whichever mode the unit was last
# installed in is the mode it comes back in.
#
# Usage:
#   ./start.sh                     # start all four sensors (that are installed)
#   ./start.sh php php2shell       # start only these two (aliases OK)
#
# Run on TARGET.
set -eu
DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${DEMO_DIR}/_state.sh"

SELECTED="$(expand_sensor_list "$@")" || exit 2

echo "[start] starting: ${SELECTED}"
for s in $SELECTED; do
    dashed="${s//_/-}"
    unit="ai-counter-sec-${dashed}.service"
    if [[ -f "/etc/systemd/system/${unit}" ]]; then
        state="$(systemctl is-active "$unit" 2>/dev/null || true)"
        if [[ "$state" != "active" ]]; then
            systemctl start "$unit" && echo "  [OK] ${unit} started"
        else
            echo "  [skip] ${unit} already active"
        fi
    else
        echo "  [skip] ${unit} not installed"
        echo "          (run deploy-detect.sh or deploy-block.sh first)"
    fi
done

echo
echo "--- status ---"
for u in ai-counter-sec-rce-sensor ai-counter-sec-egress-sensor \
         ai-counter-sec-php-sensor ai-counter-sec-php2shell-sensor; do
    state="$(systemctl is-active "$u" 2>/dev/null || true)"
    [[ -z "$state" || "$state" == "inactive" ]] && [[ ! -f "/etc/systemd/system/${u}.service" ]] && state="not-installed"
    printf '  %-40s %s\n' "$u" "$state"
done
