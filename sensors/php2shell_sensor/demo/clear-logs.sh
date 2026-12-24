#!/bin/bash
# Clear sensor logs + kernel BPF trace + leftover demo artifacts so the next
# attack produces output on a clean slate.  Useful between demo takes.
#
# Non-destructive: does not stop sensors, touch sessions, or change
# unit state.  restore.sh is still the right teardown.
#
# Usage:
#   ./clear-logs.sh                       # clear every sensor log + bpf trace
#                                         # + /tmp/PWN_* on target
#   ./clear-logs.sh php2shell             # only clear logs for this sensor
#                                         # (aliases: rce|egress|php|php2shell)
#   ./clear-logs.sh --keep-pwn            # don't touch /tmp/PWN_*
#   ./clear-logs.sh --trace-only          # only clear BPF trace, leave logs
#
# Run on TARGET.
set -eu
DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${DEMO_DIR}/_state.sh"

KEEP_PWN=0
TRACE_ONLY=0
FILTER_ARGS=()
for a in "$@"; do
    case "$a" in
        --keep-pwn)   KEEP_PWN=1 ;;
        --trace-only) TRACE_ONLY=1 ;;
        -h|--help)
            sed -n '2,15p' "$0"; exit 0 ;;
        -*)
            echo "unknown flag: $a" >&2; exit 2 ;;
        *)
            FILTER_ARGS+=("$a") ;;
    esac
done

LOG_DIR="/var/log/ai-counter-sec"

if (( ! TRACE_ONLY )); then
    # Which sensor logs to clear.  No positional args = all; otherwise expand
    # via the shared alias-aware list (same syntax as start.sh/stop.sh).
    if (( ${#FILTER_ARGS[@]} == 0 )); then
        LOGS=( "${LOG_DIR}"/*.log )
    else
        SELECTED="$(expand_sensor_list "${FILTER_ARGS[@]}")" || exit 2
        LOGS=()
        for s in $SELECTED; do
            dashed="${s//_/-}"
            f="${LOG_DIR}/${dashed}.log"
            [[ -f "$f" ]] && LOGS+=("$f")
        done
    fi

    for f in "${LOGS[@]}"; do
        [[ -f "$f" ]] || continue
        before=$(stat -c%s "$f" 2>/dev/null || echo 0)
        : > "$f"
        echo "  [log]  $f  (was ${before} B)"
    done
fi

# BPF trace buffer — shared across every BPF prog on the box.  Always clear it
# unless user explicitly scoped with sensor filters (then they may want to keep
# other sensors' trace output).
if (( ! ${#FILTER_ARGS[@]} )) || (( TRACE_ONLY )); then
    for t in /sys/kernel/debug/tracing/trace /sys/kernel/tracing/trace; do
        if [[ -w "$t" ]]; then
            : > "$t"
            echo "  [trace] $t  cleared"
            break
        fi
    done
fi

# Demo artifacts: PWN files that attack-619-UAF / trigger-OOM landings would drop.
# Only remove if full-wipe (no sensor filters) and not --keep-pwn.
if (( ! TRACE_ONLY )) && (( ! ${#FILTER_ARGS[@]} )) && (( ! KEEP_PWN )); then
    n=$(find /tmp -maxdepth 1 -name 'PWN_*' 2>/dev/null | wc -l)
    find /tmp -maxdepth 1 -name 'PWN_*' -delete 2>/dev/null || true
    echo "  [pwn]  /tmp/PWN_*  removed (${n} files)"
fi

echo "[clear-logs] done."
