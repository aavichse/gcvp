#!/bin/bash
# Stop sensors without uninstalling them.  Useful for the demo's "baseline"
# phase when sensors are config-installed — you want the vulnerable target
# visible with ZERO defense coverage, then restart one-by-one.
#
# The snapshot (if any) is NOT touched — this is a transient toggle, not a
# teardown.  restore.sh still knows the pre-demo state.
#
# Usage:
#   ./stop.sh                      # stop all four sensors
#   ./stop.sh php php2shell        # stop only these two (aliases OK)
#
# Run on TARGET.
set -eu
DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${DEMO_DIR}/_state.sh"

SELECTED="$(expand_sensor_list "$@")" || exit 2

echo "[stop] stopping: ${SELECTED}"
for s in $SELECTED; do
    dashed="${s//_/-}"
    unit="ai-counter-sec-${dashed}.service"
    if systemctl list-unit-files --no-legend "$unit" >/dev/null 2>&1; then
        state="$(systemctl is-active "$unit" 2>/dev/null || true)"
        if [[ "$state" == "active" ]]; then
            systemctl stop "$unit" && echo "  [OK] ${unit} stopped"
        else
            echo "  [skip] ${unit} not active (${state:-unknown})"
        fi
    else
        echo "  [skip] ${unit} not installed"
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
