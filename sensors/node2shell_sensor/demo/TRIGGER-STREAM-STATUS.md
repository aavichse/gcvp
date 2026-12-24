# node2shell_sensor -- status + design-choice record

Follow-up to PLAN.md §12 "Trigger-stream construction -- deferred research task",
expanded to cover the sensor fixes that fell out of validating the trigger
work: offset-derivation robustness, BTF-driven rodata layout, and a second
predicate that matches the real-world exploit shape.  Reflects the state
on 2026-11-17 after three rounds of iteration.

## Current scorecard

| # | measurable outcome | result on 22.22.0 | result on 22.23.5 (patched) | result on 26.8.2 |
|---|---|---|---|---|
| 1 | detect-mode event, correct `sig=`, correct `nbt[]/bl[]` fields | **1 event** `sig=2(safe-loop) nbt=[1,2,1] bl=[2^24,0,2^24]` | **0 events** (correct negative control) | **1 event** `sig=2(safe-loop) nbt=[1,2,1] bl=[2^24,0,2^24]` |
| 2 | CVE-dependent crash / abort | Not reached as CVE-dependent (see "Crash path" below -- it is a generic unhandled-stream-error DoS, same on patched and unpatched, same on random garbage) | same | same |
| 3 | block-mode suppression: HTTP 400 + Node alive + sensor event with `write_ret=0` | **1 event** `write_ret=0` HTTP 400 Z_BUF_ERROR, container `running` | 0 events, Z_BUF_ERROR on client, container running | **1 event** `write_ret=0` HTTP 400 Z_BUF_ERROR, container running |
| 4 | patched-Node negative control: zero events on CVE stream | n/a | **0 events** -- correctly silent for the reasons analysed in "Predicate 2" below | n/a |

Outcomes 1, 3, 4 reached on all three bundles.  Outcome 2 withdrawn as a
CVE-specific achievement -- see "Crash path" for the honest finding.

## What changed in the sensor this session

The brief's original scope was "trigger stream only, do not modify the sensor."
Three issues surfaced during trigger validation that could not be worked around
on the trigger side, so the scope was explicitly widened to touch the sensor:

1. **Dynamic offset deriver (new).**  `derive_state_offsets_dyn.{c,h}` parses
   the Node ELF, `mmap`s every PT_LOAD segment at its own `p_vaddr` with
   `MAP_FIXED_NOREPLACE`, resolves `BrotliDecoderStateMetablockBegin` in
   `.symtab`/`.dynsym`, calls it against a scratch buffer under a
   `sigsetjmp` segfault guard, and scans the result for the 13-uint64
   fingerprint `[CAP, CAP, CAP, *, 1, 1, 1, 1, 0, 1, 0, 1, 0]`.  Compiler-
   codegen-agnostic by construction; verified on brotli bundles 1.0.9
   (Node 20.20.2), 1.1.0 (Node 22.22.0), 1.2.0 (Node 24.22.0, Node 26.8.2).
   The existing objdump-pattern `derive_offsets()` is now the fallback.

2. **BTF-driven rodata layout (bug fix).**  The loader was writing offsets
   to `rodata_data[0..2]` assuming source-declaration order; the BPF
   compiler actually laid the three `const volatile __u32` vars out at
   offsets `+4/+8/+12`, so every write went to the wrong variable.  The
   resulting silent crossing between `num_block_types_offset` and
   `block_length_offset` is what made the sensor appear to "detect the
   CVE" before -- it was reading `block_length[tree]` at the num_block_types
   slot, `block_length[tree]==0` at wrapper entry is a call-site invariant,
   so the `nbt_t <= 1` predicate was tautological.  Fixed by looking up
   each variable's real offset via the datasec BTF entry.

3. **Predicate 2 -- real-world exploit signature (new).**  The original
   `nbt[tree] <= 1` predicate is correct for the vulnerability's canonical
   description (`DecodeBlockTypeAndLength` returns BROTLI_FALSE from its
   `<=1` early return).  The algebra in "Why NBLTYPES=1 is unreachable"
   below shows that branch is not reachable from any valid single-metablock
   Brotli stream.  The real exploit path (public PoC, ELLIO ITW) uses
   `NBLTYPES_I = 2` plus the streaming decoder's save-state-on-FALSE bug,
   which trips a DIFFERENT failure mode in the same wrapper.  Predicate 2
   catches that:
   > On uprobe entry of a Safe-variant wrapper, if `safe_failed[state_ptr]`
   > exists (meaning the PREVIOUS wrapper call for this decoder instance
   > returned 0 AND left `bl[tree]==0`), fire `sig=2(safe-loop)`.  On the
   > paired uretprobe, set `safe_failed[state_ptr] = {tree, fired=0}`
   > exactly when `ret==0 AND bl[tree]==0`; clear the entry on any other
   > exit.  A `fired` flag dedupes to one event per save-state run.

   This is NOT a timing heuristic.  The signal is "two consecutive
   Safe-wrapper fires on the same decoder-state pointer without a
   successful block-length update in between."  On patched decoders the
   wrapper returns `NEEDS_MORE_INPUT = 2` for the same input shape, not 0,
   so `ret==0 ∧ bl==0` is never true -- hence the clean zero-events result
   on 22.23.5 that outcome 4 needs.

## Ground truth measured this session

- `buffer.u8[0]` at state + 0x48, `buffer_length` at state + 0x50 (brotli_reg_t
  = uint64 on 64-bit), `ringbuffer` at state + 0x88 (= buffer.u8 + 64).  Matches
  the syrex1013 public PoC spray layout byte-for-byte; the 1.1.0 vs 1.2.0 struct
  shift the PoC's comment speculates about is not present on these bundles.
- `br` starts at state + 0x08 (after the 4-byte `loop_counter` padded to 8),
  `br.bit_pos_` at state + 0x10.  Layout-invariant across bundles -- the
  potential bit_pos_ refinement in "Possible refinements" below assumes this.
- Decoder's `state` field is the first member, at state + 0x00.  The
  original loader's `state_offset = 0x10` was reading `br.bit_pos_` instead;
  the dynamic deriver gets it right.
- `BrotliDecoderStateMetablockBegin` disasm on Node 22 (GCC/musl) emits
  `movdqa <rip-rel>, %xmm0; movups %xmm0, 0x118(%rdi)` to initialise
  `block_length[0..1] = CAP`, plus a scalar `movq $0x1000000, 0x128(%rdi)`
  for `block_length[2]`.  Node 26 (Clang 16-ish) uses an in-register
  construction: `mov $0x1000000, %eax; movq %rax, %xmm0; punpcklqdq
  %xmm0, %xmm0; movups %xmm0, 0x118(%rdi)`.  Both codegen patterns are
  handled by the dynamic deriver because it doesn't read instructions; the
  static `derive_offsets()` needed two separate handlers and is one of
  the reasons for retiring it as the primary.

## Why NBLTYPES=1 is structurally unreachable

The brief and PLAN.md §12 both assume a well-formed stream with `NBLTYPES_X = 1`
can be constructed such that `block_length[X]` drains to 0 mid-metablock.  It
cannot:

1. `BrotliDecoderStateMetablockBegin` sets `block_length[X] = BROTLI_BLOCK_SIZE_CAP
   = 2^24` (`c/dec/state.c:101`).  With `NBLTYPES_X = 1` the metablock-header
   parser short-circuits past the block-length read (`c/dec/decode.c:2512-2521`),
   so this value stays put.
2. `block_length[X]` decrements by 1 per emitted literal (for X=0), per command
   (for X=1), or per explicit distance (for X=2).  Draining to 0 requires 2^24
   decrements within one metablock.
3. MLEN is capped at 2^24 (24-bit `MNIBBLES=0b10` encoding).  Draining 2^24
   literals requires MLEN = 2^24 and one insert-only command with insert_len
   = 2^24.  BUT: for the loop's top-of-iteration `if (bl[tree]==0)` check to
   succeed before `--i` ends the loop, `insert_len` must be `> 2^24`.  Then
   `s->meta_block_remaining_len -= insert_len` at `c/dec/decode.c:1952` goes
   negative up-front, and `WriteRingBuffer` (`:1286`) raises
   `BROTLI_DECODER_ERROR_FORMAT_BLOCK_LENGTH_1` on the first ring-buffer
   wrap -- long before `block_length[0]` reaches 0.
4. Multi-command variants: non-last commands require `copy >= 2`, so
   `sum(insert) > 2^24` AND `sum(insert+copy) <= 2^24` forces `sum(copy) < 0`.
   Multi-metablock variants: `BrotliDecoderStateMetablockBegin` resets
   `block_length[*]` to CAP, so no drain carries.  Large-window brotli (WBITS
   > 24) would let the loop run past 2^24 iterations before the ring buffer
   wraps, but Node's `zlib.brotliDecompress` doesn't set
   `BROTLI_DECODER_PARAM_LARGE_WINDOW` by default.

So the theoretical CVE branch is unreachable from stock Node.  `trigger-literal.br`
(77 bytes, sha256 `cc10aa793651…`) is kept in `demo/` as a tested-negative
artifact -- `attack-node2shell.py --mode cve` ships it for symmetry; the
`cve-public` and `cve-crash` modes carrying the real-world exploit shape
are the ones that reach the sensor.

## Crash path

We previously counted an exit-137 "Decompression failed" as a CVE-driven crash.
Cross-bundle testing across all three bundles later in the same session showed
that the crash is actually a generic unhandled-stream-error DoS:

```
body            Node 22.22.0    Node 22.23.5    Node 26.8.2
cve-public      exit=137        exit=137        exit=137   "unexpected EOF"
cve-crash       exit=137        exit=137        exit=137   "Decompression failed"
os.urandom(64)  exit=137        exit=137        exit=137   "Decompression failed"
```

Patched dies the same way as unpatched on the same bytes, including on random
garbage.  The `/crash` endpoint has no `.on('error')` handler on the
decompressor stream, so ANY malformed `Content-Encoding: br` body becomes an
`uncaughtException` and kills the worker.  That's an application-layer DoS
surface (the shape of `syrex1013/server-crash.js`), not a CVE-specific one.
Outcome 2 as previously counted is withdrawn.

A real CVE-dependent crash would require the native-SIGSEGV OOB-write chain
(`craft_controlled_oob` + ~16 KB x 25 heap groom + ~4 MB spray + target-address
inside a reachable allocation, tuned per Node binary SHA as PLAN §4 describes).
Reaching that reliably is outside this scope -- PLAN §4 itself says "shell
only works on precisely 24.22.0 x86_64 with the specific binary SHA used
upstream."

## Predicate 2 in detail

```
     wrapper ENTRY (uprobe)          wrapper EXIT (uretprobe)
     ───────────────────────         ─────────────────────────
     read nbt[tree], bl[tree]         read bl[tree], retval
     stash (state_ptr, tree)
       into safe_ctx[tid]

     if safe_failed[state_ptr]?       if ret == 0 AND bl[tree] == 0:
       ∧ not .fired:                     safe_failed[state_ptr] =
         FIRE sig=2                        {tree, fired=0}
         .fired = 1                     else:
                                         delete safe_failed[state_ptr]
                                       delete safe_ctx[tid]
```

Return-value semantics per bundle (from bpftrace-measured values this session):

```
                             unpatched (BROTLI_BOOL)      patched (BrotliDecoderErrorCode)
  success (bl[tree] set)       1 = BROTLI_TRUE              0 = BROTLI_DECODER_SUCCESS
  <=1 CVE branch              0 = BROTLI_FALSE             -17 = _ERROR_FORMAT_BLOCK_SWITCH
  input truncation             0 = BROTLI_FALSE             +2 = _NEEDS_MORE_INPUT
```

So `ret == 0 AND bl[tree] == 0` is TRUE exclusively on unpatched decoders
when the wrapper failed.  Patched decoders either succeed (bl[tree] non-zero)
or return non-zero (error code or NEEDS_MORE_INPUT).

**Block action for sig=2**: `bpf_probe_write_user(bl[tree] = 1)`.  Next
`CommandBegin` check sees `bl[tree] != 0`, skips the wrapper call, decoder
tries to read the next command from (desynchronised) bits, hits whatever
format error the stream has, returns up to node:zlib.  Loop broken.

**Dedup**: a `fired` flag on `safe_failed[state_ptr]` means one event per
save-state run.  Underlying uprobe + uretprobe still fire on every wrapper
invocation (2-16+ per PoC request depending on bundle); only one ring-buffer
event reaches userspace.  See "Dedup and hook-fire count" below.

## Dedup and hook-fire count

Measured on Node 22.22.0 for one `cve-public` POST this session:

```
kernel-side uprobe fires        : 2   (or up to 16 on busier runs)
kernel-side uretprobe fires     : 2
ring-buffer events to userspace : 1
```

The hook fires every time the CPU hits the Safe wrapper's entry/exit; the BPF
program dedups via `safe_failed[state_ptr].fired`.  Per-fire overhead is
~1-5 µs (uprobe trap + BPF program), and legitimate brotli traffic
essentially never hits the Safe wrappers (they only run on block-type
transitions, which are rare in natural streams), so steady-state cost is
negligible even without hook-side dedup.

Hook-level "fire once" is not an available primitive -- uprobes attach to
instruction addresses and have no notion of per-decoder-instance.  Dedup
policy belongs in the BPF program where the key (state_ptr) can express it.

## Known false positives

Predicate 2 fires on `ret == 0 AND bl[tree] == 0` at a Safe wrapper exit.
On unpatched decoders that condition is true in three sub-cases of
`DecodeBlockTypeAndLength`:

```
PATH A -- CVE "<=1" branch:          next_in unchanged, bit_pos_ unchanged
PATH B -- SafeReadSymbol trunc:      next_in ADVANCED, bit_pos_ ADVANCED
PATH C -- SafeReadBlockLength trunc: next_in unchanged, bit_pos_ unchanged
                                     (memento-restored by the caller)
```

Only PATH A is the actual CVE.  PATHS B and C are legitimate input truncation
inside the block-type / block-length Huffman reads that the streaming decoder
would resolve on the next DecompressStream call with more input -- i.e. the
exact "chunk boundary mid-stream" case that matters when an unpatched Node
server receives a well-formed brotli body in multiple TCP chunks and the
boundary happens to fall inside the few-bit window of a block-type transition.

### Required conditions for the FP to actually land

1. Server on an affected Node version (the sensor's whole target set).
2. Brotli stream with `NBLTYPES_X > 1` for some tree.  Default encoders
   (Node's `zlib.brotliCompressSync`, Chrome, python-brotli, Cloudflare/
   Fastly/Akamai CDN encoders at common quality levels) do NOT emit
   `NBLTYPES > 1` for small-to-medium bodies.  Block-type splits appear
   at quality >= 8 on larger (tens-to-hundreds of KB), content-varied
   bodies.
3. An actual block-type transition during decode -- 2-5 per MB at best
   in a multi-block-type stream.
4. The HTTP chunk boundary lands inside the block-type Huffman decode's
   few-bit window (1-11 bits for block-type, 3-39 bits for block-length).
5. Application reaches the decoder via streaming (`createBrotliDecompress()`
   piped from `req`, or Express 5 + body-parser 2 with `inflate: true`),
   not batch (`brotliDecompress` after `req.on('end')`).

Rough rate estimate: for a 1 MB body in 1500-byte chunks with 2-5
transitions, the per-body probability of at least one coincidence is
~0.5-1%.  Small bodies that fit in one segment: zero.  Typical API JSON
through body-parser 2 with no multi-block-type encoding: effectively
never.

### Block-mode impact of an FP

Block action writes `bl[tree] = 1`, telling the decoder to skip the
wrapper call on that transition.  For a legitimate stream the next few
bits were block-type + block-length codes; reading them as the start of
an IC symbol desynchronises the bit stream.  Decoder hits a Huffman
format error (typically `BROTLI_DECODER_ERROR_FORMAT_HUFFMAN_SPACE` or
`_FORMAT_DICTIONARY`), Node returns HTTP 400 `Z_BUF_ERROR`.  No crash,
no cascading failure; the next request is independent.  The affected
user's request fails.

## Sensor-change alternatives (not landed this session)

Three complementary knobs are available if the operator wants to shrink
the FP risk further.  None is landed yet; documenting trade-offs so
the sensor owner can pick.

### Option 1 -- bit_pos_ refinement (recommended if any)

~15 lines of BPF-side change.  At wrapper entry stash `br.bit_pos_`
(state + 0x10, layout-invariant across tested bundles).  At wrapper
exit compare to the entry value.  If bits were consumed, we are in
PATH B (SafeReadSymbol truncation) which is definitionally a legitimate
truncation -- do NOT mark `safe_failed`.

Effect: eliminates PATH B as a FP source.  Does not help with PATH C
(SafeReadBlockLength truncation, where the caller explicitly restores
the bit reader via `BrotliBitReaderRestoreState`, so bit_pos_ at exit
equals bit_pos_ at entry just like PATH A).  Rough net: ~25-30% FP
rate reduction, free of cost (one more probe_read per hook).

### Option 2 -- cross-call input-progress tracker

Hook `BrotliDecoderDecompressStream` entry + exit to track whether new
input arrived between consecutive Safe-wrapper fires on the same
`state_ptr`.  Only keep the `safe_failed` mark if NO successful wrapper
call happened across intervening DecompressStream invocations that did
see fresh input.

Effect: eliminates both PATH B and PATH C as FP sources on streams that
actually resolve when more input arrives -- which is the entire
legitimate-truncation set.  Cost: three additional probe points per
decoder instance, more map state keyed on state_ptr, ring-buffer
sync between wrapper and DecompressStream probes.  Non-trivial; a
day of implementation + careful cross-TID testing.

### Option 3 -- tighter predicate: require nbt[tree] <= 1 at exit

Reduces predicate 2 to predicate 1 semantically.  By the "NBLTYPES=1
unreachable" argument above, the predicate would never fire on any
reachable stream -- zero FPs and zero TPs.  Only useful if the operator
wants the sensor to be defensibly silent while the CVE patch is being
rolled out, instead of actively matching the real exploit shape.

### Option 4 -- detect-mode rollout convention (current PLAN §8)

Not a code change; a deployment policy.  Run detect mode for 1-2 weeks
in production, review sig=2 event rate against known-good traffic,
promote to block mode only if the rate is at or near zero.  This is the
standard rollout pattern the other sensors in this project already use.
In practice this is what should actually happen regardless of whether
options 1-3 ship, because even option 2 has residual edge cases that
only production traffic will surface.

My recommendation: ship option 1 (free cost, clean win); keep option 2
as a reserve if production detect-mode logs show PATH C landing at a
meaningful rate; option 3 only as a toggle for operators who want
canonical-CVE-only matching; option 4 always.

## Files delivered this session

Under `setup/defenses/sensors/node2shell_sensor/`:

- `derive_state_offsets_dyn.c`, `derive_state_offsets_dyn.h` -- dynamic
  offset deriver linked into the sensor binary (primary).
- `node2shell_sensor.c` -- modified: uses `derive_state_offsets_dyn` as
  primary with objdump-pattern fallback, BTF-driven rodata writes, attaches
  3 uretprobes on Safe variants in addition to the 6 uprobes, log line
  format gains a `sig=N(name)` prefix.
- `node2shell_sensor.bpf.c` -- modified: event struct gains a `signal`
  field, `check_blockswitch` evaluates predicates 1 and 2 independently,
  three uretprobe programs maintain the `safe_failed` and `safe_ctx` maps,
  block action for sig=2 writes `bl[tree] = 1`.
- `Makefile` -- compiles the new source.
- `make_attack_paths_slide.py`, `node2shell-attack-paths.pptx` --
  call-graph slide comparing the real exploit path and the DoS-only
  variant we previously thought was a CVE crash, with the shared hook
  point marked and the two predicates' coverage annotated.

Under `setup/defenses/sensors/node2shell_sensor/demo/`:

- `build-trigger-stream.py` -- builds the 77-byte NBLTYPES_L=1 trigger
  per PLAN §12.2.  Kept as a tested-negative artifact: unreachable in
  practice, useful for walking through the recipe and for
  reviewing the bit-level layout.
- `trigger-literal.br` -- cached output of the above (sha256
  cc10aa793651…).
- `derive-state-offsets.py` -- Python reference / verification tool for
  the dynamic deriver's output; not called at sensor runtime.
- `attack-node2shell.py` -- modified: default `--mode cve-public` sends
  the 13-byte public PoC; `cve-crash` includes a 256 KB spray tuned
  for brotli 1.1.0's state layout; default URL is
  `http://192.0.2.5:18080/decode`.  `--mode cve` still ships
  trigger-literal.br for symmetry.
- `lab-target/` -- Dockerfile + server.js + up.sh/down.sh for
  `node:22.22.0-alpine`; the patched 22.23.5 and unpatched 26.8.2
  Dockerfiles live on the target host at `/opt/node2shell-lab/` since
  they're trivial swaps of the base image.  `server.js` exposes
  `/decode` (batch) and `/crash` (streaming, no error handler --
  matches syrex1013/server-crash.js shape).

## Open follow-ups

1. Land Option 1 (`bit_pos_` refinement for predicate 2 FP reduction) --
   ~15-LOC BPF change, re-run four-outcome scoreboard.
2. Consider Option 2 if production detect-mode observes meaningful PATH C
   fire rate.
3. The lab target doesn't yet have a Dockerfile for Node 20.20.2 --
   we have Node 20.20.2 as a system binary on the demo target
   (`/usr/bin/node`) and the deriver works on it, but the end-to-end
   detect/block run on a Node 20 container was not performed.  Low
   priority -- the signal shape is the same as Node 22 bundled 1.1.0.
4. If someone does want a real CVE-dependent SIGSEGV for a demo, the
   path is `exploit_v2.py`-shaped: heap-groom 25 x 16 KB prefix
   allocations, spray ~4 MB with a target address in a reachable
   allocation, Node version-pinned.  ~1 week of binary-tuning work per
   Node build; not worth it for sensor validation but worth it for an
   end-to-end "CVE caught end to end" demo.
