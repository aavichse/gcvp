#!/bin/bash
# Independent third-party verification of CVE-2026-109619 state on the target.
#
# Wraps verify_109619.py from rdwr-namikb's PHP2Shell lab -- a condition-check
# harness, not an exploit.  Invokes php-cgi over CGI stdin with a hand-crafted
# session record containing __wakeup / __unserialize / missing-class references,
# with session.upload_progress.enabled flipped between 1 (trigger) and 0 (control).
# The harness reports whether PHP's pre-RINIT session-decode path corrupted
# global state (the CVE condition).
#
# Verdict:
#   trigger startup_diags=3 destroyed=True GLOBALS_SESSION=True  →  VULNERABLE
#   trigger startup_diags=0 destroyed=False GLOBALS_SESSION=False → DEFUSED
#
# Run on TARGET.  Needs /opt/php-8.5.4/bin/php-cgi.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
PHP_CGI="${PHP_CGI:-/opt/php-8.5.4/bin/php-cgi}"
LABEL="${LABEL:-$(date +%s)}"

if [[ ! -x "$PHP_CGI" ]]; then
    echo "[verify-109619] ERROR: php-cgi binary not found: $PHP_CGI" >&2
    echo "    override with:  PHP_CGI=/path/to/php-cgi $0" >&2
    exit 1
fi

cd "$HERE"
echo "[verify-109619] php-cgi=$PHP_CGI  label=$LABEL"
echo "[verify-109619] --- trigger (upload_progress.enabled=1) ---"
python3 verify_109619.py "$PHP_CGI" "trg-${LABEL}" 1 2>&1 \
    | grep -E "^ run" | sed 's/^/  /'
echo "[verify-109619] --- control (upload_progress.enabled=0) ---"
python3 verify_109619.py "$PHP_CGI" "ctl-${LABEL}" 0 2>&1 \
    | grep -E "^ run" | sed 's/^/  /'
echo
echo "[verify-109619] interpret (across all three runs per mode):"
echo "    trigger startup_diags=3 destroyed=True GLOBALS_SESSION=True    →  VULNERABLE"
echo "    trigger startup_diags=0 destroyed=False GLOBALS_SESSION=False  →  DEFUSED"
echo "                                                                      (php2shell_sensor --mode block"
echo "                                                                       prevents the crafted session from being written)"
echo "    control startup_diags=0 destroyed=False                        →  (expected — upload_progress off)"
