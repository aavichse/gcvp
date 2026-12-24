# PoCs for attack shapes outside the session-callback hook

Multipart-upload PoCs plus CLI shapes, each reaching _zend_bailout on
unpatched PHP (e.g. 8.5.4) via a trigger shape that php2shell_sensor's
byte-signature hook does not match.  All are caught by the zend-bailout
hook in php_sensor; they exist to prove that the hook's filename-based
filter covers the full attacker-reachable surface of this CVE family.

Outcome: no new sensor binary is needed.  The only code change made to
the sensors is extending the zend-bailout hook's filename filter from
"zend_alloc.c only" to "zend_alloc.c OR zend_execute_API.c" and
emitting a `trigger` category in the log line.

## Trigger category names (as of 2026-11-09)

The sensor classifies every observed bailout by the filename of its
call site:

    trigger=oom    filename ~ zend_alloc.c         -- memory_limit exhausted
    trigger=fatal  filename ~ zend_execute_API.c   -- any noreturn fatal via
                                                     zend_error_noreturn, which
                                                     includes max_execution_time
                                                     timeouts, trigger_error(
                                                     E_USER_ERROR) with an
                                                     attacker-controlled message,
                                                     and engine-internal E_ERROR.
    trigger=other  everything else (main.c script-shutdown, die/exit)

The `fatal` label was previously `timeout` -- renamed after bpftrace on
raw _zend_bailout events confirmed the same filename funnels all of
max_execution_time, trigger_error(E_USER_ERROR), and engine E_ERROR, so
the earlier narrower name was misleading.

## Coverage matrix

| PoC script                           | reaches bailout | bailout filename       | trigger label | session-callback hook | zend-bailout hook (default) | zend-bailout hook (--mitigate-oom-bailout) |
|--------------------------------------|-----------------|------------------------|---------------|-----------------------|-----------------------------|--------------------------------------------|
| trigger-regvar-namebomb.py           | yes             | Zend/zend_alloc.c      | oom           | MISS                  | logged                      | SIGKILL                                    |
| trigger-regvar-arraybomb.py          | yes             | Zend/zend_alloc.c      | oom           | MISS                  | logged                      | SIGKILL                                    |
| trigger-header-continuation.py       | yes             | Zend/zend_alloc.c      | oom           | MISS                  | logged                      | SIGKILL                                    |
| trigger-timeout-raceroll.py          | yes             | Zend/zend_execute_API.c| fatal         | MISS                  | logged (was dropped)        | SIGKILL (new behavior)                     |
| `trigger_error(E_USER_ERROR)` CLI    | yes             | Zend/zend_execute_API.c| fatal         | MISS                  | logged                      | SIGKILL                                    |

## Log line format

The bailout hook's log line now carries `trigger=oom|fatal|other`:

    2026-11-09T... php_sensor bailout uid=33 container=host comm=apache2 \
        pid=4780 trigger=oom   file=".../zend_alloc.c" ...
    2026-11-09T... php_sensor bailout uid=33 container=host comm=apache2 \
        pid=4781 trigger=fatal file=".../zend_execute_API.c" ...

The default filter (`--bailouts oom`) emits both OOM and FATAL and drops
`other` (shutdown).  `--bailouts all` keeps every event including the
other category.

## Running the PoCs

Each HTTP-based script posts to a PHP endpoint that reads $_POST or
$_FILES (any upload handler -- the exploit is in rfc1867 parsing, not
app code):

    ./trigger-regvar-namebomb.py      http://target/upload.php
    ./trigger-regvar-arraybomb.py     http://target/upload.php
    ./trigger-header-continuation.py  http://target/upload.php
    ./trigger-timeout-raceroll.py     http://target/upload.php

Target-side preconditions:
  - memory_limit ~ 128M (default) for the three OOM PoCs so the
    attacker payload reaches the ceiling
  - max_execution_time = 1-2 for the timeout PoC (CLI mode doesn't
    need this; SQLi mode does)

### Verifying detection

    sudo tail -f /var/log/ai-counter-sec/php-sensor.log

Expected per PoC:
  - namebomb, arraybomb, header-continuation: one or more `trigger=oom`
  - timeout-raceroll (CLI default): a `trigger=fatal` line
  - any app-side `trigger_error(E_USER_ERROR)`: a `trigger=fatal` line

With `--mitigate-oom-bailout`:
  - all of the above produce a SIGKILLed worker on bailout entry;
    client sees connection reset / 502

## Does the upstream patch close any of these?

The vendor fix (3584a98 "Avoid state corruption via bailout") is scoped
specifically to OOM: it replaces `_zend_bailout()` with `UnwindExit` at
every OOM call site (37 extensions, 300+ sites).  Nothing in the patch
touches `zend_timeout()` or `trigger_error`'s path to
`zend_error_noreturn` in `Zend/zend_execute_API.c`.

### Empirical confirmation (2026-11-09)

Built PHP-8.5 branch head (8.5.14-dev, `UnwindExit` symbol confirmed in
the binary) as `/opt/php-8.5-patched` alongside `/opt/php-8.5.4`.  Ran
the shapes against both binaries under one side-sensor with
`--bailouts all`:

    binary               OOM bailout        FATAL bailout
    ------               -----------        -------------
    8.5.4 unpatched      fires              fires
    8.5.14-dev patched   SUPPRESSED         still fires

Log excerpt:

    unpatched trigger=oom   file="/opt/php-build/php-8.5.4/Zend/zend_alloc.c"      line=418
    patched   (no OOM line)
    unpatched trigger=fatal file="/opt/php-build/php-8.5.4/Zend/zend_execute_API.c" line=1367
    patched   trigger=fatal file="/opt/php-src-8.5-patched/Zend/zend_execute_API.c" line=1403

Also confirmed with `trigger_error('msg', E_USER_ERROR)`: emits
`trigger=fatal` on both binaries (different line numbers due to source
divergence, but same call-site function).  So the upstream patch does
NOT address user-driven `trigger_error(E_USER_ERROR)` either.

### On patched builds the FATAL category is all that's left

After upgrading PHP:
  - OOM path: closed by the patch.  No `trigger=oom` events.
  - FATAL path: still fires.  `trigger=fatal` events observed for
    max_execution_time timeouts, `trigger_error(E_USER_ERROR)`, and
    engine-internal E_ERROR fatals.

So the sensor's primary residual value on a patched target is the
FATAL trigger category.

## How exploitable is the FATAL category in practice?

TL;DR: strong as a **detection** signal; weak as an exploit primitive.

The CVE-2026-109618 half-initialized HashTable primitive requires the
bailout to interrupt a mid-allocation state (e.g. a `zend_string_init`
or hash-bucket insert that is partway through).  OOM gives this
deterministically, because the allocator itself is the fatal source.
Timeout gives it rarely, via a SIGALRM race landing in the alloc
window (~10^-6 per request -- see "How realistic is the timeout
exploit path" in the write-up).

For `trigger_error(E_USER_ERROR)` the fatal fires from application
code, which runs AFTER allocations have fully completed.  The engine
state at the point of the fatal is consistent.  To probe whether this
"application fatal mid-engine-build" can produce the primitive in
practice, six code shapes were tested on both unpatched 8.5.4 and
patched 8.5.14-dev, with libc malloc (`USE_ZEND_ALLOC=0
MALLOC_CHECK_=3`) to enable strict UAF / double-free detection:

  1. JsonSerializable::jsonSerialize() calling trigger_error mid-encode
  2. __toString() calling trigger_error mid-concat
  3. __destruct() calling trigger_error during GC
  4. ArrayAccess::offsetSet() calling trigger_error mid-insert
  5. set_error_handler() escalating E_WARNING to E_USER_ERROR
  6. Recursive fatal via nested set_error_handler

Result: all six exited cleanly with rc=255 (PHP's normal post-fatal
exit).  No SIGSEGV, no SIGABRT, no `zend_mm_heap corrupted`, no
`memory leak`, no glibc malloc-corruption warnings -- on EITHER binary,
across 50-100 repetitions per shape.  Empirically, these shapes do
NOT produce an observable corruption primitive.

So the realistic FATAL attack surface is:
  - **Strong detection value**: any attacker-controlled
    `trigger_error(E_USER_ERROR)` call in a real app (e.g.,
    "Invalid user: $input") emits `trigger=fatal` and is a reliable
    probe signal.
  - **Weak primitive value**: the half-init HT primitive does not
    reliably form from app-level fatal paths.  The only FATAL-category
    sub-shape that could produce it is the SIGALRM race from timeout,
    and that's probabilistic (~10^-6 per request).

For the sensor:
  - Keep the FATAL category enabled -- high-signal in logs on patched
    AND unpatched targets.
  - Treat `--mitigate-oom-bailout`-driven SIGKILL on `trigger=fatal` as
    defense-in-depth: cheap, catches the rare timeout-race corruption
    case, and stops app-DoS from `trigger_error(E_USER_ERROR)` chains
    as a bonus.
