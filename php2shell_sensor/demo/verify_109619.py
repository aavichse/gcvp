#!/usr/bin/env python3
"""Controlled verification of the 109619 pre-RINIT session-decode PoC.

2x2: {vulnerable 8.4.4, patched 8.4.27} x {upload_progress on, off}

Same crafted session record as the official regression test. Measures:
  - "PHP Request Startup" diagnostics (pre-RINIT decode attempted)
  - whether $_SESSION is left in the global symbol table
  - whether the session record survives the upload-progress update
  - whether session_status() is still PHP_SESSION_NONE

Usage: verify_109619.py <php-cgi> <label> <0|1>
"""
import os
import subprocess
import sys
import tempfile

RECORD = ('w|O:1:"W":1:{s:1:"a";i:1;}'
          'u|O:1:"U":1:{s:1:"a";i:2;}'
          'c|C:4:"Cust":7:{payload}'
          'e|a:2:{i:0;E:11:"Suit:Hearts";i:1;r:7;}'
          'm|O:7:"Missing":1:{s:1:"x";i:3;}')
SID = "rfc1867nousercode"
BOUNDARY = "---------------------------20896060251896012921717172737"

WORKER = r'''<?php
$file = getenv('TEST_SESSION_FILE');
$record = getenv('TEST_SESSION_RECORD');
echo "GLOBALS_SESSION=", array_key_exists('_SESSION', $GLOBALS) ? "yes" : "no", "\n";
echo "STATUS_NONE=", session_status() === PHP_SESSION_NONE ? "yes" : "no", "\n";
$after = @file_get_contents($file);
echo "PRESERVED=", ($after === $record ? "yes" : "no"), "\n";
echo "PREFIX=", ($after !== false && strncmp($after, $record, strlen($record)) === 0 ? "yes" : "no"), "\n";
echo "APPENDED=", substr($after === false ? '' : $after, strlen($record), 20), "\n";
echo "AFTER_LEN=", strlen($after === false ? '' : $after), "\n";
'''


def run(php_cgi, enabled, repeat, cleanup="0"):
    d = tempfile.mkdtemp(prefix="v619_")
    sess = os.path.join(d, f"sess_{SID}")
    worker = os.path.join(d, "worker.php")
    open(sess, "w").write(RECORD)
    open(worker, "w").write(WORKER)

    body = (
        f"--{BOUNDARY}\r\n"
        f"Content-Disposition: form-data; name=\"PHPSESSID\"\r\n\r\n{SID}\r\n"
        f"--{BOUNDARY}\r\n"
        f"Content-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\nkey\r\n"
        f"--{BOUNDARY}\r\n"
        f"Content-Disposition: form-data; name=\"file1\"; filename=\"file1.txt\"\r\n\r\n1\r\n"
        f"--{BOUNDARY}--\r\n"
    ).encode()

    ini = {
        "error_reporting": "E_ALL",
        "display_errors": "1",
        "html_errors": "0",
        "log_errors": "0",
        "file_uploads": "1",
        "upload_max_filesize": "1024",
        "session.save_path": d,
        "session.name": "PHPSESSID",
        "session.use_strict_mode": "0",
        "session.use_cookies": "0",
        "session.use_only_cookies": "0",
        "session.cache_limiter": "",
        "session.save_handler": "files",
        "session.serialize_handler": "php",
        "session.upload_progress.enabled": enabled,
        "session.upload_progress.cleanup": cleanup,
        "session.upload_progress.prefix": "upload_progress_",
        "session.upload_progress.name": "PHP_SESSION_UPLOAD_PROGRESS",
        "session.upload_progress.freq": "1%",
        "session.upload_progress.min_freq": "0",
    }
    cmd = [php_cgi, "-n", "-q"]
    for k, v in ini.items():
        cmd += ["-d", f"{k}={v}"]
    cmd += ["-f", worker]

    env = os.environ.copy()
    env.update({
        "REDIRECT_STATUS": "1",
        "REQUEST_METHOD": "POST",
        "CONTENT_TYPE": f"multipart/form-data; boundary={BOUNDARY}",
        "CONTENT_LENGTH": str(len(body)),
        "SCRIPT_FILENAME": worker,
        "PATH_TRANSLATED": worker,
        "QUERY_STRING": "",
        "TEST_SESSION_RECORD": RECORD,
        "TEST_SESSION_FILE": sess,
    })

    results = []
    for _ in range(repeat):
        open(sess, "w").write(RECORD)
        p = subprocess.run(cmd, input=body, capture_output=True, env=env, cwd=d, timeout=30)
        out = p.stdout.decode("latin1", "replace")
        startup = out.count("PHP Request Startup")
        destroyed = "Session has been destroyed" in out
        gsess = "GLOBALS_SESSION=yes" in out
        status_none = "STATUS_NONE=yes" in out
        preserved = "PRESERVED=yes" in out
        prefix = "PREFIX=yes" in out
        appended = next((l.split("APPENDED=", 1)[1] for l in out.splitlines()
                         if l.startswith("APPENDED=")), "")
        results.append((startup, destroyed, gsess, status_none, preserved, prefix, appended, out))
    return results


def main():
    php_cgi, label, enabled = sys.argv[1], sys.argv[2], sys.argv[3]
    cleanup = sys.argv[4] if len(sys.argv) > 4 else "0"
    results = run(php_cgi, enabled, 3, cleanup)
    print(f"=== {label}  upload_progress.enabled={enabled} cleanup={cleanup} ===")
    for i, (startup, destroyed, gsess, none, preserved, prefix, appended, out) in enumerate(results, 1):
        print(f" run {i}: startup_diags={startup} destroyed={destroyed} "
              f"GLOBALS_SESSION={gsess} STATUS_NONE={none} exact={preserved} "
              f"prefix={prefix} appended={appended!r}")
    startup, destroyed, gsess, none, preserved, prefix, appended, out = results[0]
    print(" --- relevant output:")
    for line in out.splitlines():
        if any(k in line for k in ("PHP Request Startup", "GLOBALS_SESSION", "STATUS_NONE",
                                   "PRESERVED", "PREFIX", "APPENDED", "AFTER_LEN",
                                   "Fatal error", "Warning")):
            print("   ", line[:170])


if __name__ == "__main__":
    sys.exit(main())
