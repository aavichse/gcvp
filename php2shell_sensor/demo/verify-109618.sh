#!/bin/bash
# Independent third-party verification of CVE-2026-109618 state on the target.
#
# Wraps verify_109618.py from rdwr-namikb's PHP2Shell lab -- a condition-check
# harness, not an exploit.  It spawns a local PHP CLI built-in server bound to
# 127.0.0.1:<port>, fires the 10,000-nested-fields multipart body with
# memory_limit tuned to 8M (trigger) and again with -1 (control), and reports
# whether the OOM / _zend_bailout path left half-initialized session state
# persisted on disk (the CVE condition).
#
# Verdict:
#   session(cl=... done=0)  → VULNERABLE  (sensor off or detect-only)
#   session(absent)         → DEFUSED     (block mode blocked update(), no state persisted)
#
# Run on TARGET.  Needs /opt/php-8.5.4/bin/php (built once from source during
# the sury-recipe research phase; present on the lab targets).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
PHP_BIN="${PHP_BIN:-/opt/php-8.5.4/bin/php}"
PORT="${PORT:-8089}"
LABEL="${LABEL:-$(date +%s)}"

if [[ ! -x "$PHP_BIN" ]]; then
    echo "[verify-109618] ERROR: PHP binary not found: $PHP_BIN" >&2
    echo "    override with:  PHP_BIN=/path/to/php $0" >&2
    exit 1
fi

cd "$HERE"
echo "[verify-109618] php=$PHP_BIN  port=$PORT  label=$LABEL"
echo "[verify-109618] --- trigger (memory_limit=8M) ---"
python3 verify_109618.py "$PHP_BIN" "$PORT" "trg-${LABEL}" 8M 1 2>&1 \
    | awk '/run1/{print "  "$0}'
echo "[verify-109618] --- control (memory_limit=-1) ---"
python3 verify_109618.py "$PHP_BIN" "$PORT" "ctl-${LABEL}" -1 1 2>&1 \
    | awk '/run1/{print "  "$0}'
echo
echo "[verify-109618] interpret:"
echo "    trigger session(cl=... done=0)  →  VULNERABLE (CVE-109618 condition present)"
echo "    trigger session(absent)         →  DEFUSED    (php2shell_sensor --mode block blocked update())"
echo "    control session(cl=... done=1)  →  (expected on any build — no OOM, normal completion)"
