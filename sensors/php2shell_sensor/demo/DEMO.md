# PHP2Shell demo — run sheet

Every command below is tagged with **where to run it**:

- **[O]** orchestrator laptop (this repo checkout; drives `stage.sh`)
- **[T]** target VM  (`/root/php2shell-demo/`)
- **[A]** attacker VM (`/root/php2shell-demo/`)

The target hosts Apache + mod_php 8.5.4 on `:80` and (unused for this demo) LiteSpeed lsphp on `:8088`.  The attacker's internal IP in the lab is `192.0.2.4`; the target's is `192.0.2.5`.

---

## 0. Stage files (once per demo)

```
[O]  ./stage.sh                                   # SCPs demo files to [T] and [A] per config.yaml
```

Confirms both machines have `/root/php2shell-demo/` populated.

## 1. Baseline — zero defense

Stop every sensor, show the target is undefended, fire traffic:

```
[T]  ./stop.sh                                    # stop all four sensors (unit still installed)
[T]  ./clear-logs.sh                              # empty logs + BPF trace + any stale /tmp/PWN_*
```

**Benign request** — proves the webapp is live and sensors are silent:

```
[A]  curl -s -i http://192.0.2.5/webapp/upload.php | head -5
```

Expected: `HTTP/1.1 200 OK`, Apache's upload-form HTML.

```
[T]  tail -5 /var/log/apache2/access.log           # benign GET visible here
[T]  wc -l /var/log/ai-counter-sec/*.log           # all sensor logs still 0 bytes
```

**Attacks (three) — undefended target:**

```
[A]  ./trigger-OOM.sh       192.0.2.5                              # 12 MB PROGRESS value → OOM bailout
[A]  ./attack-618-UAF.sh    http://192.0.2.5/webapp/upload.php     # CVE-2026-109618 — wraps PoC618.py
[A]  ./attack-619-UAF.sh    http://192.0.2.5/webapp/upload.php     # CVE-2026-109619 — wraps PoC619.py
```

(For the raw unfiltered PoC output, `python3 PoC618.py <url>` / `python3 PoC619.py <url>` are available in the same directory — identical sensor-side behaviour, more verbose attacker-side.)

**Independent verification harnesses (local on target, no network):**

```
[T]  ./verify-109618.sh                            # OOM/_zend_bailout condition probe
[T]  ./verify-109619.sh                            # pre-RINIT session-decode condition probe
```

With no defense, both harnesses report **VULNERABLE** (see table below).

## 2. Detect mode — observe, don't block

```
[T]  ./clear-logs.sh
[T]  ./deploy-detect.sh                            # install (or reconfigure) all four sensors
[T]  tail -f /var/log/ai-counter-sec/*.log &       # watch live (Ctrl-C to stop)
```

Re-fire the three attack commands above from **[A]**, then the two verify commands on **[T]**.  Each attack now also lights up the relevant sensor logs; the attacker-visible outcome is unchanged (OOM still crashes the request, UAF still doesn't land RCE).

## 3. Block mode — mitigate inline

```
[T]  ./clear-logs.sh
[T]  ./deploy-block.sh                             # switches hooked sensors to --mode block
```

Re-fire the same three attacks + two verify commands.  Now:
- `trigger-OOM` still produces OOM but `php_sensor --mitigate-oom` SIGKILLs the worker before it writes the fatal-error body → attacker sees TCP RST.
- `attack-618-UAF` and `attack-619-UAF` both hit the sensor's byte-flip on `PHP_SESSION_UPLOAD_PROGRESS` → `update()` never runs, UAF never fires.  Attacker-side HTTP 200 looks identical to detect mode (silent defense); defender-side the event shows `write_ret=0`.
- **Verify harnesses now report DEFUSED** — the condition-check tooling says the binary is no longer vulnerable.

## 4. Teardown

```
[T]  ./restore.sh                                  # undo all demo changes (snapshot-based)
```

Returns the target to whichever state preceded `deploy-detect.sh`.

---

## Script × sensor matrix

Columns show what each sensor's log emits (nothing / 1–N events / specific fields).  **D** = detect mode, **B** = block mode.  "—" = no event.

| Script | run from | php_sensor log (D) | php_sensor log (B) | php2shell_sensor log (D) | php2shell_sensor log (B) | rce_sensor log | attacker-side outcome |
|---|---|---|---|---|---|---|---|
| **benign `curl`** (GET upload.php) | [A] | — | — | — | — | — | HTTP 200 + upload-form HTML.  Apache access log only. |
| **`trigger-OOM.sh`** (12 MB PROGRESS → `_zend_bailout`; lab trigger, not an exploit) | [A] | 1 × `bailout trigger=oom … mitigated=0` | 1 × `bailout … mitigated=1`  *(SIGKILL)* | — *(OOM fires before PROGRESS callback)* | — | — | D: `HTTP 200` + "Allowed memory size…" body.  B: `connection reset` (TCP RST). |
| **`attack-618-UAF.sh`** (wraps PoC618 — outer `post_bytes_processed` zval, CVE-109618) | [A] | — | — | 2 × `kind=progress-field` + `kind=threshold` (`write_ret=-1`) | 2 × same events, `write_ret=0` *(byte-flip succeeded)* | — | HTTP 200, no `/tmp/PWN_*`, no `:9999` callback.  Dispatch doesn't land on obtainable builds. |
| **`attack-619-UAF.sh`** (wraps PoC619 — inner `current_file_bytes_processed` zval, CVE-109619) | [A] | — | — | 2 × same shape | 2 × same, `write_ret=0` | — | Same as 618. |
| **`verify-109618.sh`** (rdwr lab harness, OOM/bailout condition probe) | [T] | 1 × `bailout trigger=oom … mitigated=0` *(hook on `/opt/php-8.5.4/bin/php` fires once per harness request)* | 1 × `bailout … mitigated=1` | 2 × `progress-field` (`write_ret=-1`) *(req A + req B)* | 2 × same, `write_ret=0` | — | D (vulnerable): `session(cl=2569180 bp=5311 done=0)`.  B (defused): `session(absent)`. |
| **`verify-109619.sh`** (rdwr lab harness, pre-RINIT decode probe) | [T] | — *(no OOM)* | — | 3 × `progress-field` (`write_ret=-1`) *(one per harness re-run)* | 3 × same, `write_ret=0` | — | D (vulnerable): `startup_diags=3 destroyed=True GLOBALS_SESSION=True`.  B (defused): `startup_diags=0 destroyed=False GLOBALS_SESSION=False`. |

### Notes on the table

- **Peer attribution** (`server=…(pid) peer=a.b.c.d:port attr=tid|ancestry`) appears on *every* `php2shell_sensor` event once the per-process accept hook has warmed up (few requests after each sensor restart).  Cold events show `peer=? attr=none`.
- **`rce_sensor` stays silent across all six rows** because none of these attacks actually land a shell on the binaries we have.  If the forge ever landed, you'd see one `rce_sensor` event per spawned `/bin/sh`, attributed to the Apache worker tgid + attacker IP.  It's shown here so the roster is complete and the operator knows what to look for in the "if it ever landed" case.
- **`egress_sensor`** (not in the table by request) would fire *on top of* `rce_sensor` for the outbound `:9999` callback the forge payload tries to send.  Same "silent unless the forge lands" story.
- `php_sensor` has a **second hook** on `php_exec` (PHP-level shell-out) that isn't exercised by any script here — the Wiz PoCs bypass PHP's exec layer via direct libc `system()`.  The `php_exec` hook catches webshell-style followups (a separate attack class) and is left un-demoed in this run.

### Attacker-side vs defender-side signal

- **`trigger-OOM.sh` is the only script whose attacker-side output changes between detect and block** (fatal-error HTML vs TCP RST).  The UAF rows (`attack-618-UAF.sh`, `attack-619-UAF.sh`, direct `PoC618.py` / `PoC619.py`) return identical HTTP 200 output in both modes — this is the intended silent-defense property: the attacker can't tell from the response alone whether a sensor is installed, in detect mode, or in block mode.
- To prove block mode actually mitigated on the UAF path, check **defender-side signals the attacker never sees**: `write_ret=0` in `/var/log/ai-counter-sec/php2shell-sensor.log`, or re-run the `verify-109618.sh` / `verify-109619.sh` harnesses and look for the `DEFUSED` verdict.

### Where "detect" and "block" come from, concretely

- `./deploy-detect.sh`: sets `--mode detect` for `php2shell_sensor`, omits `--mitigate-oom` from `php_sensor`'s `ExecStart`.  BPF uprobes/tracepoints still fire and log; no payload mutation, no SIGKILL.
- `./deploy-block.sh`: sets `--mode block` for `php2shell_sensor` (BPF `bpf_probe_write_user` flips the `'P'` in `PHP_SESSION_UPLOAD_PROGRESS` inside the callback), and adds `--mitigate-oom` to `php_sensor` (BPF `bpf_send_signal(SIGKILL)` on `_zend_bailout` entry).

### Cheat-sheet: one-liner "did it work?" checks

```
[T]  tail -5 /var/log/ai-counter-sec/php2shell-sensor.log       # pattern + mitigation
[T]  tail -5 /var/log/ai-counter-sec/php-sensor.log             # OOM bailouts
[T]  tail -5 /var/log/ai-counter-sec/rce-sensor.log             # any shell spawns
[A]  ls -la /tmp/PWN_* 2>/dev/null                              # did any RCE land?
[A]  (nc -l -p 9999 &) ; sleep 10 ; cat /tmp/*callback* 2>/dev/null   # did :9999 fire?
```
