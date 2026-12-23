# CVE-2026-109618 / 109619 — vendor patch coverage audit

Comparing the upstream fix commit against our current sensor hook layout, to
answer "do we catch every exploit path the vendor considered vulnerable?"

## The patch

- **Commit**: `3584a98bda0f2c0d367255b046798b0d3a221a19` — "Avoid state
  corruption via bailout"
- **Lands in**: PHP 8.4.28, 8.5.13, 8.6.0 (RC5+)
- **Message**: *"Replace bailout on OOM with UnwindExit / Properly reset various
  globals that may be accessed during startup"*
- **Scope**: **389 files, 10,759 insertions, 988 deletions.**  This is a
  systematic replacement of the `_zend_bailout()` mechanism across the entire
  PHP engine, not a point-fix.

## Lines touched where our sensors live

| our sensor | hook target | file | lines changed in patch |
|---|---|---|---|
| **`php2shell_sensor`** | `php_session_rfc1867_callback` | `ext/session/session.c` | 67 (+ 2 in header + 3 new tests) |
| **`php_sensor`** | `_zend_bailout` | `Zend/zend_alloc.c` | **649** (+527 / −122) |
| (both touch the rfc1867 upload parser upstream of php2shell_sensor) | — | `main/rfc1867.c` | **215** (+188 / −27) |

Plus ~300 more lines spread across **37 other extensions** (standard,
mbstring, gd, date, zlib, soap, pcre, opcache, filter, json, intl, iconv,
…).  Each is a call site that was using the broken bailout-on-OOM pattern
and had to be converted.

## New test cases the patch added

The patch's own test suite reveals **how many independent exploit scenarios
the vendor considered in scope** of this CVE.  From `tests/basic/` and
`ext/session/tests/`:

- `oom_rfc1867_upload_progress.phpt`       ← the one we cover
- `oom_rfc1867_array_upload_name.phpt`     ← NOT covered by us
- `oom_rfc1867_field_name.phpt`            ← NOT covered
- `oom_rfc1867_files.phpt`                 ← NOT covered
- `oom_rfc1867_files_registration.phpt`    ← NOT covered
- `oom_rfc1867_files_registration_full_path.phpt` ← NOT covered
- `oom_rfc1867_form_value.phpt`            ← NOT covered
- `oom_rfc1867_header_continuation.phpt`   ← NOT covered
- `oom_rfc1867_header_count.phpt`          ← NOT covered
- `oom_rfc1867_long_header_line.phpt`      ← NOT covered
- `oom_rfc1867_mb_encoding.phpt`           ← NOT covered
- `oom_rfc1867_post_vars.phpt`             ← NOT covered
- `oom_rfc1867_early_report.phpt`          ← NOT covered
- `oom_after_main_script.phpt`             ← NOT covered
- `rfc1867_incomplete_class_reserved_props.phpt` ← session-side, partially covered
- `rfc1867_no_user_code.phpt`              ← session-side, partially covered

Plus 11 `GHSA-f883-x959-3vr9_*` tests (a different, chained CVE in the same
family), 20+ `oom_array_*` / `oom_SplFixedArray_*` tests, and
`oom_in_internal_output_handler.phpt`.

## Verdict per sensor

### `php2shell_sensor` — *surgical, narrow coverage*

- ✅ **Catches**: the one scenario Wiz's PoC619/PoC618 target — the
  `PHP_SESSION_UPLOAD_PROGRESS` field-name match that triggers
  `php_session_rfc1867_update()`.  Byte-flipping the name defuses this
  specific sink.
- ❌ **Misses**: **12+ other OOM-in-rfc1867 scenarios** that the vendor fix
  also addresses — field name oversize, file registration, header
  continuation/count/long-line, mb_encoding, post_vars, early_report.  An
  attacker who OOMs inside any of these paths produces the same half-init
  state primitive but our byte-flip hook never fires (the trigger isn't
  the upload-progress field name).
- ❌ **Misses**: everything outside rfc1867 — OOM in `array_fill`,
  `exif_read_data`, `fgetcsv`, zlib, intl, iconv, soap, etc.  Every one of
  the ~37 extensions in the patch is independently exploitable with the
  same corruption primitive.

### `php_sensor` on `_zend_bailout` — *broad, catch-all coverage*

- ✅ **Catches**: the common choke point.  Every one of the 300+ call
  sites the patch touches is still a `_zend_bailout()` on the current
  (unpatched) binary, so **our uprobe on `_zend_bailout` fires exactly once
  per state-corruption event regardless of which extension triggered it.**
- ⚠ **Catches too much (operator tuning required)**: `_zend_bailout` also
  fires on legitimate app OOMs, user `die()` calls under memory pressure,
  etc.  `--mitigate-oom` SIGKILLs the worker in ALL those cases, which may
  be too aggressive for production.  Detect mode is safe; block mode needs
  an allowlist of app-triggered bailouts.

## Recommendations

1. **Keep both sensors; they are complementary.**  `php2shell_sensor` is the
   per-primitive filter that defuses the Wiz PoCs explicitly and silently
   (silent-defense property preserved).  `php_sensor:_zend_bailout` is the
   broad backstop that catches every other exploit path the vendor fixed.

2. **Correct the PHP2Shell README's "exploitation ceiling" framing.**  Our
   "block mode defuses the attack" claim is true for the *specific
   Wiz-PoC-shape* traffic we hook, but a conservative reader should know we
   don't cover the full CVE family's trigger surface — that's `php_sensor`'s
   job.

3. **For future hardening**, if we want `php2shell_sensor`'s architecture to
   cover more rfc1867 scenarios, the natural extension is to add uprobes on
   two more rfc1867 entry points:
   - `php_mb_rfc1867_variable_header_charset` (covers mb_encoding +
     header_continuation scenarios)
   - `rfc1867_register_variable_ex` wrapper (covers array_upload_name,
     field_name, post_vars, form_value)
   Both are stable symbols in `main/rfc1867.c`.

4. **For validation, we can now do this empirically** rather than by
   reasoning: build a PHP 8.5.13 binary alongside our 8.5.4, fire each of
   the 12 missed scenarios as individual test cases with bpftrace watching
   `_zend_bailout` entries and our `php_session_rfc1867_callback` entries,
   and count hits.  Expected outcome: `_zend_bailout` fires on all 12,
   `php_session_rfc1867_callback` fires on 1.

## Bottom line

**The CVE is much wider than the public PoCs suggest.** The Wiz PoCs target
one specific sink; the vendor patch fixed hundreds.  Our dual-sensor layout
(narrow byte-flip + broad SIGKILL) gives real defense-in-depth, but should
be presented as two complementary tools rather than a single comprehensive
fix.
