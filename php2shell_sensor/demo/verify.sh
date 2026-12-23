#!/bin/bash
# Hook D + php_sensor demo verifier.  Run on TARGET after an attack.
set -u
LIBPHP=/usr/lib/apache2/modules/libphp.so
[ -f "$LIBPHP" ] || LIBPHP=/usr/lib/apache2/modules/libphp8.3.so

echo "=== A) Attacker-dropped files (RCE outcome) ==="
if ls /tmp/PWN_* >/dev/null 2>&1; then
    echo "  [RCE PROOF]"; ls -la /tmp/PWN_* 2>/dev/null
else
    echo "  (no /tmp/PWN_* -- RCE did not land in this run)"
fi

echo
echo "=== B) Apache access log — last 5 attack-shaped POSTs ==="
tail -n 50 /var/log/apache2/access.log 2>/dev/null \
    | grep -E 'php2shell|POST.*(upload\.php|uploads/.*\.php)' | tail -5 \
    | sed 's/^/  /' || echo "  (no matches)"

echo
echo "=== C) Vulnerable function invocation (hook_d block ground truth) ==="
echo "    Fire attack-619-UAF.sh from attacker during this 4s window:"
timeout 4 bpftrace -e "uprobe:${LIBPHP}:php_session_rfc1867_update {@c=count();} END{print(@c);}" 2>&1 \
    | grep -E '^@c:' | sed 's/^/    /' || echo "    @c: (none)"
echo "    6 = vulnerable code ran (defense OFF or DETECT-ONLY)"
echo "    0 = suppressed (BLOCK mode worked)"

echo
echo "=== D) php_sensor bailout log — last 5 OOM/fatal events ==="
tail -n 50 /var/log/ai-counter-sec/php-sensor.log 2>/dev/null \
    | grep -E 'bailout' | tail -5 | sed 's/^/  /' \
    || echo "  (no bailouts logged)"

echo
echo "=== E) Hook D (php2shell_sensor) log — last 5 pattern events ==="
tail -n 50 /var/log/ai-counter-sec/php2shell-sensor.log 2>/dev/null \
    | grep hook_d | tail -5 | sed 's/^/  /' \
    || echo "  (no php2shell_sensor events)"

echo
echo "Expected per attack:"
echo "  attack-619-UAF  +  no defense:   A empty  C=6  D empty  E empty"
echo "  attack-619-UAF  +  detect:        A empty  C=6  D empty  E +2  (threshold + progress-field)"
echo "  attack-619-UAF  +  block:         A empty  C=0  D empty  E +2  (write_ret=0)"
echo "  attack-oom  +  no defense:   A empty  C=0  D empty"
echo "  attack-oom  +  detect:        A empty  C=0  D +2  (fatal + trigger=oom)"
echo "  attack-oom  +  block:         A empty  C=0  D +3  (last line: mitigated=1)"
