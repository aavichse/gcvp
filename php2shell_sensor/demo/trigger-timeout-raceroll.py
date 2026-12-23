#!/usr/bin/env python3
"""trigger-timeout-raceroll.py

Drives PHP into _zend_bailout(filename="zend_execute_API.c") (TIMEOUT
trigger category) by starting a PHP process that burns CPU past
max_execution_time.

Primary mode (default): CLI PHP -- no dependency on a running webapp,
reliable on any host where /opt/php-8.5.4/bin/php (or an argv-named
binary) is uprobed by the sensor.  This is what we use to verify the
TIMEOUT-trigger discrimination in the sensor regardless of what app
is deployed.

Attack-shape mode (--sqli URL): posts a classic SQLi SLEEP() payload
(e.g. /webapp/search.php?q=' OR SLEEP(5)--) to a webapp endpoint.  This
is the realistic over-HTTP attack path; it requires the target to have
an attacker-reachable SQLi vector AND a running database.

Hook coverage (unpatched PHP, e.g. 8.5.4):

  session-callback hook (php2shell_sensor):   MISS -- no rfc1867 path.
  zend-bailout hook (php_sensor), trigger=oom:   MISS -- not an OOM.
  zend-bailout hook (php_sensor), trigger=timeout: FIRES, blockable by
      --mitigate-oom-bailout (extended to cover TIMEOUT in this change).

Usage:
    ./trigger-timeout-raceroll.py                       # CLI mode, default PHP path
    ./trigger-timeout-raceroll.py --php /opt/php-X/bin/php
    ./trigger-timeout-raceroll.py --sqli http://target/webapp/search.php [sleep] [rounds]
"""
import sys, subprocess, time, shutil
import requests

def cli_mode(php_bin):
    if not shutil.which(php_bin) and not sys.path:
        print(f'[!] {php_bin} not found')
        return
    # Burn CPU for ~3 seconds against a 1-second max_execution_time.
    # PHP will trigger zend_timeout() -> _zend_bailout(filename=zend_execute_API.c)
    # within ~1.0-1.1 seconds; we keep the loop counter high so the process
    # doesn't exit on its own before the timer fires.
    code = r"""
        $start = microtime(true);
        while (microtime(true) - $start < 3) {
            for ($i = 0; $i < 100000; $i++) { $x = sqrt($i); }
        }
    """
    t0 = time.time()
    r = subprocess.run(
        [php_bin, '-d', 'max_execution_time=1', '-r', code],
        capture_output=True, text=True, timeout=10)
    dt = time.time() - t0
    print(f'[cli] rc={r.returncode} dt={dt:.2f}s  '
          f'stderr_tail="{r.stderr.strip().splitlines()[-1] if r.stderr.strip() else ""}"')
    if r.returncode != 0 and ('Maximum execution time' in r.stderr
                               or 'max_execution_time' in r.stderr):
        print('[cli] OK -- timeout bailout fired (watch sensor log for trigger=timeout)')
    else:
        print('[cli] unexpected -- no timeout fatal in stderr')

def sqli_mode(target, sleep_sec, rounds):
    q = f"' OR SLEEP({sleep_sec})--"
    for r in range(rounds):
        t0 = time.time()
        try:
            resp = requests.get(target, params={'q': q}, timeout=sleep_sec + 10)
            dt = time.time() - t0
            print(f'[sqli round {r+1}/{rounds}] status={resp.status_code} dt={dt:.2f}s')
        except Exception as e:
            dt = time.time() - t0
            print(f'[sqli round {r+1}/{rounds}] {e.__class__.__name__} dt={dt:.2f}s')

def main():
    args = sys.argv[1:]
    if args and args[0] == '--sqli':
        target    = args[1]
        sleep_sec = int(args[2]) if len(args) > 2 else 5
        rounds    = int(args[3]) if len(args) > 3 else 3
        sqli_mode(target, sleep_sec, rounds)
        return
    php_bin = '/opt/php-8.5.4/bin/php'
    if args and args[0] == '--php':
        php_bin = args[1]
    cli_mode(php_bin)

if __name__ == '__main__':
    main()
