#!/bin/bash
# Restore the target to its pre-demo state.
#
# Reads the snapshot taken on the first deploy-{detect,block}.sh call and
# reverses every demo-caused change:
#   - php.ini (memory_limit, post_max_size, upload_max_filesize) restored
#   - Each sensor either reinstalled in its pre-demo mode or uninstalled
#     entirely, depending on whether it was present pre-demo.
#   - Snapshot file removed when done.
#
# Logs at /var/log/ai-counter-sec/ are KEPT (pass --wipe-logs to also delete).
#
# Run on TARGET.
set -u
DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${DEMO_DIR}/_state.sh"

WIPE_LOGS=0
WIPE_ARTEFACTS=1
for a in "$@"; do
    case "$a" in
        --wipe-logs)      WIPE_LOGS=1 ;;
        --keep-artefacts) WIPE_ARTEFACTS=0 ;;
        -h|--help)
            echo "usage: restore.sh [--wipe-logs] [--keep-artefacts]"
            echo "  Default: restore php.ini + sensor state; keep logs; remove"
            echo "  attacker-dropped files (/tmp/PWN_*, /tmp/HIT_*, etc.)."
            exit 0 ;;
    esac
done

if ! restore_state; then
    echo "[restore] nothing to restore (no snapshot found)."
    echo "[restore] If you want to force-remove any sensors anyway, run cleanup.sh."
    exit 1
fi

if (( WIPE_ARTEFACTS )); then
    echo "[restore] removing attacker-dropped artefacts from /tmp and webapp uploads..."
    rm -f /tmp/PWN_* /tmp/HIT_* /tmp/HIT_OOM* /tmp/OOM_RCE* \
          /tmp/oomtrig_* /tmp/S11_HIT_* /tmp/AP_HIT_* \
          /tmp/DEB857_HIT_* 2>/dev/null || true
    rm -f /var/www/html/webapp/uploads/pwn*.php 2>/dev/null || true
    rm -f /var/www/html/webapp/pphex.php /var/www/html/webapp/postprobe.php \
          /var/www/html/webapp/objtest.php /var/www/html/webapp/limits.php 2>/dev/null || true
fi

if (( WIPE_LOGS )); then
    echo "[restore] wiping /var/log/ai-counter-sec/ (per --wipe-logs)"
    rm -rf /var/log/ai-counter-sec
fi

echo
echo "[restore] active ai-counter-sec units post-restore:"
systemctl list-units 'ai-counter-sec-*' --no-pager --no-legend | head -5 || true
echo "[restore] done."
