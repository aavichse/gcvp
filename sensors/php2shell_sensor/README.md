# php2shell_sensor

Pre-exploitation BPF sensor for **CVE-2026-109618 / CVE-2026-109619** ("PHP2Shell")
RCE primitive.  Attaches a uprobe to `php_session_rfc1867_callback` in every
mapped `libphp*.so`.  In block mode, flips one byte of the
`PHP_SESSION_UPLOAD_PROGRESS` form-field name via `bpf_probe_write_user`,
causing PHP's internal `strcmp` against `PS(rfc1867_name)` to miss and
preventing the vulnerable `php_session_rfc1867_update` call chain from ever
executing.

Validated: `php_session_rfc1867_update` call count drops **6 → 0** per PoC
request in block mode.  Upload still completes with HTTP 200; attacker sees
no error.  Complements the shipping `php_sensor --bailouts oom` + optional
`--mitigate-oom-bailout` hook, which covers the OOM-triggered info-leak
variant of the same CVE family.

## Build + install

Uses the shared `sensors/install.sh`.  From this repo, on the target:

```bash
cd setup/defenses/sensors
# Observe-only
PHP2SHELL_SENSOR_MODE=detect bash install.sh php2shell_sensor

# Block mode (field-name mutation)
PHP2SHELL_SENSOR_MODE=block bash install.sh php2shell_sensor

# Install BOTH complementary sensors together:
PHP_SENSOR_MITIGATE_OOM_BAILOUT=1 PHP2SHELL_SENSOR_MODE=block \
    bash install.sh php_sensor php2shell_sensor
```

Installs to `/opt/ai-counter-sec/php2shell_sensor` + `.bpf.o`, writes a systemd
unit `ai-counter-sec-php2shell-sensor.service` with the log at
`/var/log/ai-counter-sec/php2shell-sensor.log`.

## Config knobs (env vars for install.sh)

| Env var | Value | Meaning |
|---|---|---|
| `PHP2SHELL_SENSOR_MODE` | `detect` (default) \| `block` | detect-only vs field-name mutation |
| `PHP2SHELL_SENSOR_WARMUP` | seconds (default 20) | accepted but currently no-op |
| `PHP2SHELL_SENSOR_RATE_PROC` / `_RATE_PAIR` | per-sec cap | no-op (sensor has light event volume) |

## Symbol resolution

Automatic.  Tries in order:
1. **Direct ELF symbol lookup** — finds `php_session_rfc1867_callback` in
   `.symtab` or `.dynsym` (works on unstripped builds).
2. **Dispatch-pointer fallback** — reads the GLOBAL exported variable
   `php_rfc1867_callback` from a live PHP worker's `/proc/<pid>/mem` to
   discover the callback's runtime address, then computes the file offset
   (works on stripped sury / distro libphp — the LOCAL symbol is gone from
   `.symtab` after `strip --strip-unneeded` but the dispatch var survives
   in `.dynsym`).

Both paths yield identical offsets.  Validated against both unstripped and
`strip --strip-unneeded`-stripped libphp8.5.so.

## Known limitations

- `/proc/<pid>/maps` scanner runs once at startup; new libphp binaries
  installed after sensor startup aren't picked up until restart. (Future:
  inotify + glob discovery.)
- Block mode currently rewrites EVERY `PHP_SESSION_UPLOAD_PROGRESS` field it
  sees — effectively `session.upload_progress.enabled=0` per-request.  For
  lower FP cost, add per-source-IP suspicion gating so legitimate progress
  tracking only breaks for IPs that previously tripped the pattern detector.
  (Future.)

## Demo

See `demo/README.md` for a full three-terminal walkthrough (both sensors,
both attacks, baseline/detect/block modes).
