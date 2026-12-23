#!/bin/bash
# Hook D demo cleanup — tears down everything deploy-detect/deploy-block set up.
# Run on TARGET.
set +e
echo "[cleanup] stopping sensors..."
for u in ai-counter-sec-rce-sensor ai-counter-sec-egress-sensor \
         ai-counter-sec-php-sensor ai-counter-sec-php2shell-sensor; do
    systemctl stop "$u" 2>/dev/null
    systemctl disable "$u" 2>/dev/null
    rm -f "/etc/systemd/system/${u}.service"
done
echo "[cleanup] removing drop-ins..."
rm -rf /etc/systemd/system/ai-counter-sec-*.service.d
echo "[cleanup] removing installed binaries + logs..."
rm -rf /opt/ai-counter-sec
# Keep logs for forensics by default; uncomment to clear:
# rm -rf /var/log/ai-counter-sec
echo "[cleanup] removing demo artefacts dropped by attacks..."
rm -f /tmp/PWN_* /tmp/oomtrig_*
rm -f /var/www/html/webapp/uploads/pwn*.php 2>/dev/null
rm -f /var/www/html/webapp/pphex.php /var/www/html/webapp/postprobe.php 2>/dev/null
echo "[cleanup] reloading systemd..."
systemctl daemon-reload
systemctl reset-failed 2>/dev/null
echo
echo "[cleanup] active ai-counter-sec units (should be empty):"
systemctl list-units 'ai-counter-sec-*' --no-pager --no-legend | head -5
echo
echo "[cleanup] done.  Logs retained at /var/log/ai-counter-sec/*.log"
echo "          (uncomment the rm line in this script to wipe them too)"
