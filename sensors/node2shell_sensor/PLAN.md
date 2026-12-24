# node2shell_sensor — PLAN

Detect and block CVE-2026-111497 ("Node2Shell" / "HTTP2Shell" /
"Broccoli2Shell") -- the out-of-bounds write in the Brotli decoder
bundled with Node.js as `deps/brotli`.

Mirrors the architecture of `php2shell_sensor` and `budibase_bypass_sensor`:
one uprobe + optional byte-flip block action + shared accept-map peer
attribution.

## 1. Vulnerability summary

- **CVE-2026-111497** -- OOB write in `c/dec/decode.c` of the bundled
  Brotli decoder.  CVSS 9.2 critical.
- **Root cause**: in `DecodeBlockTypeAndLength` (and its `Literal` /
  `Command` / `Distance` / `Safe*` / `*Internal` wrappers), the condition
  `s->num_block_types[tree_type] <= 1` used to return `BROTLI_FALSE`,
  which the caller interpreted as "need more input" rather than as a
  permanent format error.  The decoder kept appending input bytes past
  an 8-byte internal buffer; a signed-32-bit displacement relative to
  the ring buffer then copied 16 bytes to an attacker-chosen address
  -> code-execution primitive.
- **Fix**: upstream Brotli commit `0ed4268a` adds error constant
  `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` (-17) and returns it on the
  bad branch; the status propagates through the new
  `BROTLI_SAFE_WITH_STATUS` macro.  All wrapper functions changed from
  `BROTLI_BOOL` to `BrotliDecoderErrorCode` return.  A
  `BROTLI_DCHECK(s->meta_block_remaining_len >= 0)` was added inside
  `BrotliDecoderDecompressStream`.
- **Fixed Node.js**: 22.23.4, 24.22.1, 26.12.1.
- **Still vulnerable at time of writing**: Node 20.x and 25.x (EOL),
  Bun <=1.4.3, distribution Node builds relying on a stale system
  Brotli package.  Akamai telemetry: 61% of networks run affected
  versions.

## 2. Reachability -- where the decoder runs on untrusted input

- `zlib.brotliDecompress*` / `zlib.createBrotliDecompress` (node:zlib).
- `fetch()` built-in auto-decompresses Brotli response bodies
  (server-side Node attacked by a malicious URL it fetches -- out of
  scope for a server-side sensor).
- **Express 5 + body-parser 2 auto-decompress request bodies when
  `Content-Encoding: br` is present** (because `inflate: true` is the
  default on `json`, `raw`, `text`, `urlencoded`).  Any unauthenticated
  client can send such a body.  This is the main server-side attack
  surface.
- Bare `http.createServer` does NOT auto-decompress.

## 3. Target scenario for the demo

Express 5 API behind nginx on Node 24.22.0, x86_64.  Attacker POSTs a
Brotli-compressed request body to any `app.use(express.json())` or
`express.raw()` endpoint with `Content-Encoding: br`.  Decompression
happens in body-parser, before the route handler runs, so no auth is
required.  Matches the shape of the real exploit ELLIO observed in-the-
wild 2026-10-26 (94.154.43.7 -> target Node v24.22.0 x86_64, 23 MB
Brotli body).

## 4. PoC harness (demo/attack-node2shell.py)

Reuses the public PoC stream generator -- we do NOT reimplement it.
First 23 MB of the exploit body is byte-for-byte reproducible from
that generator; the last ~1288 bytes carry the stage-1 memory-write
block (1032 B) and the stage-2 displacement block (256 B).  Each Node
build needs its own ROP chain; our demo asserts "reached the vulnerable
code" rather than "landed a shell" because the shell only works on
precisely 24.22.0 x86_64 with the specific binary SHA used upstream.

```python
# demo/attack-node2shell.py (sketch)
#   ./attack-node2shell.py http://target/api/anything
# Pre-reqs:
#   node2shell-poc-prefix.bin  -- cached, from the public PoC generator
#   stage1.bin, stage2.bin     -- harness-provided; shell-landing is
#                                 per-binary and NOT in scope here
```

## 5. Hook candidates (ranked)

| # | target | scope | pros | cons |
|---|---|---|---|---|
| A | uprobe on `BrotliDecoderDecompressStream` in the Node binary | every Brotli decode in-process | version-stable Brotli API (7+ years unchanged); attacker payload is in `*next_in` on entry; clean attribution via accept map | Node statically links Brotli with `-fvisibility=hidden`; symbol resolution may need per-build offset table on stripped builds |
| B | uprobe on `node_zlib` binding C++ methods | before Brotli internals | attribution via Node env easy | Node C++ ABI changes every major; V8 inlines; brittle |
| C | uprobe on `ngx_http_handler` (nginx front) | inbound headers only | cheap, matches budibase_bypass_sensor model | reverse-proxy-dependent; misses bare-Node; mis-blocks legit Brotli uploads |
| D | kernel-side TCP recv hook, HTTP-parse in BPF | all traffic | version-independent | BPF HTTP parsing is painful; redundant with C for the common case |

**Decision: Option A as primary**, Option C as optional secondary for
reverse-proxy-shielded deployments.

## 6. Patch-diff coverage check

Upstream fix commit `0ed4268a` touches these functions in
`c/dec/decode.c`:
- `DecodeBlockTypeAndLength` (the core change -- returns
  `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` when `max_block_type <= 1`)
- `DecodeLiteralBlockSwitchInternal`,  `DecodeLiteralBlockSwitch`,
  `SafeDecodeLiteralBlockSwitch`
- `DecodeCommandBlockSwitchInternal`,  `DecodeCommandBlockSwitch`,
  `SafeDecodeCommandBlockSwitch`
- `DecodeDistanceBlockSwitchInternal`, `DecodeDistanceBlockSwitch`
- `ProcessCommandsInternal` (call-site updates)
Plus a new `BROTLI_SAFE_WITH_STATUS` macro and a `BROTLI_DCHECK` in
`BrotliDecoderDecompressStream`.

Every one of those vulnerable functions is reached from
`BrotliDecoderDecompressStream`, which is the top of the public Brotli
decode API that node:zlib calls.  **Hooking there sees every patched
sub-case** -- literal, command, and distance block-switches each use
the same metablock-header shape in the input stream, so one signature
check at the top covers all three tree-type variants.

### Gap worth calling out

- `fetch()` client attacks (malicious server -> Node client) are
  reachable from the same `BrotliDecoderDecompressStream` on the client
  side, but a server-side sensor doesn't help when Node fetches from an
  attacker-controlled URL on its own.  Scope note, not an engineering
  deficit.
- The fix also lands in Python, Envoy, and .NET where they bundle Brotli.
  Covering those would need per-runtime sensors.  Also scope.

## 7. Hook pseudocode (Option A)

```c
/* node2shell_sensor.bpf.c -- sketch, not final */

/* Signature DB: 16-byte prefixes of known PoC streams, loaded from a
 * BPF_MAP_TYPE_HASH at sensor load time so operators can add new PoC
 * generators without rebuilding.  Start with the public PoC generator's
 * prefix (same bytes ELLIO saw ITW for ~23 MB of body). */
struct sig_key { __u8 bytes[16]; };
struct { __uint(type, BPF_MAP_TYPE_HASH);
         __uint(max_entries, 16);
         __type(key,   struct sig_key);
         __type(value, __u8); } poc_sigs SEC(".maps");

SEC("uprobe")
int BPF_UPROBE(uprobe_BrotliDecoderDecompressStream,
               void *state,
               __u64 *available_in, const __u8 **next_in_pp,
               __u64 *available_out, __u8 **next_out_pp,
               __u64 *total_out)
{
    const __u8 *next_in = NULL;
    __u64 avail = 0;
    bpf_probe_read_user(&next_in, sizeof(next_in), next_in_pp);
    bpf_probe_read_user(&avail,   sizeof(avail),   available_in);
    if (!next_in || avail < 16) return 0;

    struct sig_key k = {};
    bpf_probe_read_user(k.bytes, sizeof(k.bytes), next_in);
    __u8 *hit = bpf_map_lookup_elem(&poc_sigs, &k);
    if (!hit) return 0;

    __u8 mode = current_mode();
    __s32 wret = -1;
    if (mode == 1) {
        /* Block action: corrupt the first byte of *next_in in place.
         * The decoder fails on the header-check within a handful of
         * cycles (invalid WBITS) and returns a format error; Express
         * body-parser surfaces it to the app as "incorrect header
         * check" / HTTP 400.  No worker crash, no SIGKILL, no RCE.  */
        __u8 corrupt = 0xFF;
        wret = (__s32)bpf_probe_write_user(
                   (void *)(unsigned long)next_in, &corrupt, 1);
    }

    /* Emit detection event via ringbuf, with peer attribution from the
     * shared accept map (same pattern as php2shell_sensor). */
    emit_event(mode, wret, k.bytes);
    return 0;
}
```

### Detect mode
- Emits event: peer IP, matched signature id, Node binary path (via
  `/proc/<tgid>/exe`), timestamp.
- No modification of `*next_in`; attack proceeds (useful for IoC
  collection before switching to block).

### Block mode
- `bpf_probe_write_user` flips byte 0 of the Brotli stream to `0xFF`
  pre-decode.
- Decoder fails on WBITS check in the first metablock header and
  returns `BROTLI_DECODER_ERROR_FORMAT_WINDOW_BITS` (or similar).
- Express body-parser's error handler returns HTTP 400 to the client.
- Worker stays alive; next request from the same client is independent.

## 8. Version independence, FPs, FP impact

### Version independence

- Brotli's public API (`BrotliDecoderDecompressStream` argument shape)
  hasn't changed in 7+ years -> the hook signature is stable across
  Node versions that have bundled Brotli.
- Symbol resolution must handle:
  - Debian/Ubuntu `nodejs` packages: usually not stripped; `.symtab`
    has `BrotliDecoderDecompressStream`.  Easy.
  - Official `node` binaries from nodejs.org: more hidden symbols, but
    the Brotli API name is usually still in `.symtab`.
  - Stripped alpine / scratch builds: fall back to an offset table
    keyed by Node version + architecture.  Same approach as
    `php2shell_sensor/symres.c`.
- **Pre-work before BPF**: confirm `BrotliDecoderDecompressStream`
  resolves on one representative Node binary (first test target:
  stock Node 24.22.0 on Ubuntu 24.04).

### False positives

Signature set is PoC-prefix-based -- i.e. a signature-against-known-
tools rule, not a format-level one.  Expected FP rate against
legitimate Brotli-encoded traffic is near-zero because:
- Browsers and standard Brotli encoders use default encoder params that
  produce streams whose 16-byte prefix DOES NOT match the exploit
  generator's prefix.
- The public PoC's prefix carries unusual metablock-header bits (one
  block type per tree_type) rarely seen in legit encodings.

Rollout plan: detect mode for ~1-2 weeks against production traffic,
review logs, promote to block only if no false positives land.
Standard playbook for this project.

### False-positive impact in block mode

- Byte-flip: client's request gets HTTP 400, client retries (next
  request is independent).
- No crash, no cascading failure, no persistent state.
- Matches the "silent defense" criterion other sensors in this project
  use.

## 9. Deliverables

```
setup/defenses/sensors/node2shell_sensor/
  PLAN.md                 (this)
  README.md               user-facing
  node2shell_sensor.bpf.c
  node2shell_sensor.c
  symres.c / symres.h     resolve BrotliDecoderDecompressStream per Node build
  Makefile                mirrors php2shell_sensor
  demo/
    attack-node2shell.py       PoC harness (needs public stream generator)
    node2shell-poc-prefix.bin  cached prefix for the test
    deploy-detect.sh / deploy-block.sh
    cleanup.sh / restore.sh
    verify-111497.sh           fire PoC, check sensor log + Node still alive
    node2shell-exploit-paths.pptx   IDA-style demo slide
```

## 10. Open questions / pre-work

### 10.1 Symbol-resolution empirical results (2026-11-12)

Checked three Node binaries on the demo target:

| binary | version | source (libc, BuildID) | BrotliDecoderDecompressStream |
|---|---|---|---|
| `/usr/bin/node` | 20.20.2 | glibc, apt via nodesource | `.dynsym` at `0x01f56040`, 5441 B |
| `/opt/node-24.22.0/bin/node` | 24.22.0 | glibc, official nodejs.org tarball | `.dynsym` at `0x0238c1a0`, 5374 B |
| `/usr/local/bin/node` inside the Budibase app-service container | 22.22.0 | musl, BuildID `25f339f759667e...` | `.dynsym` at `0x025c7050`, 5861 B |

All three binaries also carry a `.symtab` entry for the same symbol,
and all three are statically linked against Brotli (no `libbrotli.so`
dependency -- `deps/brotli` in Node's source tree).

Uprobe-by-name attachment should work on all three.  No offset table,
no `symres.c`, no pattern-scan needed.  This is far cleaner than the
PHP equivalent where libphp stripping forced the dispatch-based
resolver.

(Caveat: an earlier in-container `readelf` reported zero matches on
the Budibase binary; that was a readelf bug inside the Alpine image.
Host-side `readelf` on the `docker cp`-extracted binary confirms the
symbol is present as above.  When checking symbols on an unknown Node
build, extract the binary and run readelf OUTSIDE the container.)

### 10.2 Remaining pre-work

1. **Express body-parser error handling**: confirm that returning a
   Brotli format error from `BrotliDecoderDecompressStream` surfaces as
   HTTP 400 and not an unhandled promise rejection that could still
   crash the worker.
2. **PoC prefix stability**: the public stream generator's first 16
   bytes are deterministic now -- verify against the public source
   (ELLIO confirmed first 23 MB byte-for-byte for the ITW sample) and
   capture the exact prefix bytes into
   `demo/node2shell-poc-prefix.bin`.
3. **Alternative payload families**: if adversaries re-roll the PoC
   generator with different header-bit choices for the one-block-type
   metablock, our 16-byte prefix no longer matches.  Mitigation: a
   format-level check in BPF (parse enough Brotli bits to see
   `num_block_types[tree_type] == 1` followed by a block-switch).
   Estimated ~500 lines of bit-unpack; defer to a follow-up.
4. ~~Confirm uprobe attach end-to-end~~ **Done 2026-11-12**.

### 10.4 Implementation notes (2026-11-12)

Sensor built and end-to-end verified on the demo target.  Two bugs were
caught during the first verify run and worth capturing so other sensors
in this project can avoid them:

- **Node's main-thread rename.**  `/proc/<pid>/comm` for a `node`
  process can read as `MainThread` (V8 renames the main thread via
  `pthread_setname_np` in some init paths).  Filtering by
  `/proc/<pid>/comm` therefore misses legitimate Node processes.
  Filter by `/proc/<pid>/exe` basename instead.
- **Attach by file-offset fails with "Exec format error" on some PIE
  binaries.**  Our `symres.c` returns `sym.st_value`, which for a PIE
  node binary is the virtual address, not necessarily the right
  offset for `bpf_program__attach_uprobe_opts(..., offset, ...)`.
  Switching the libbpf call to pass `func_name` and `offset=0` lets
  libbpf resolve the correct inode-relative offset itself, matching
  what `bpftrace uprobe:<path>:<sym>` does.  symres is still useful
  as a feasibility pre-check -- if the symbol isn't in `.dynsym`
  or `.symtab` we log a clean SKIP rather than attempting attach.

End-to-end verify result:

    Phase 1 (detect): mode=detect sig_id=1 write_ret=-1 peer=127.0.0.1:... attr=tid
    Phase 2 (block):  mode=block  sig_id=1 write_ret=0  peer=127.0.0.1:... attr=tid
    Phase 3: server pid still running (byte-flip did not crash node)
    Trigger counts: 1 detect, 1 block

### 10.5 Uprobe smoke-test (2026-11-12)

    bpftrace -e 'uprobe:/usr/bin/node:BrotliDecoderDecompressStream {
        printf("HIT pid=%d  next_in_pp=%lx  avail_in_p=%lx\n",
               pid, arg2, arg1); }'

Fired two Node CLI test cases while the probe was attached:

- `zlib.brotliDecompressSync(brotliCompressSync("abc"))`
  -> **1 hit**, args captured.
- Streaming `createBrotliDecompress()` with two concatenated streams
  -> **2 hits** (one per chunk), different per-request pointer
  addresses (as expected for different Buffer backings).

So Option A is viable end-to-end: attach-by-name works, the function
is called per-decode-chunk (not just once per stream), and arg1/arg2
expose the attacker payload via `bpf_probe_read_user` as the design
assumes.  No surprises; the BPF sketch in section 7 is ready to
implement.

## 11. Implementation history + architectural pivots

The sensor evolved through three designs.  Each pivot was driven by
empirical findings that invalidated the previous architecture.

### 11.1 v1: signature-prefix match (2026-11-12 morning)

- Hook: `BrotliDecoderDecompressStream` by name.
- Detection: match first 16 bytes of `*next_in` against a signature DB
  loaded from `demo/node2shell-sigs.hex`.
- Block action: `bpf_probe_write_user` on `*next_in[0] = 0xFF` so the
  decoder fails at WBITS check -> HTTP 400.
- Worked for the "DoS-bomb" demo variant (Brotli stream decompressing
  to 500 MB of zeros under a 128 MB cgroup) because the bomb has a
  deterministic first-16-byte prefix.
- **Architectural problem**: a single hard-coded signature catches only
  the specific generator we knew about.  Attacker-rerolled streams or
  different compressor settings would evade.  Operator rightly
  rejected this as "useless for real importance".

### 11.2 v2: generic state check at BrotliDecoderDecompressStream entry (2026-11-12 afternoon)

- Hook: same (`BrotliDecoderDecompressStream`).
- Detection: at hook entry, read `s->num_block_types[tree]` and
  `s->block_length[tree]` via rodata-injected offsets derived
  statically from `BrotliDecoderStateMetablockBegin` disasm.
- Fire condition: `num_block_types[tree] == 1 && block_length[tree] == 0`.
- Zero FPs on 100 MB real traffic.
- **Two problems surfaced during validation**:
  1. Field offsets were initially wrong because `brotli_reg_t` is
     **`uint64_t` on 64-bit builds**, not `uint32_t` as I first
     guessed.  Array elements are 8 B, not 4 B.  Corrected:
     `block_length[0]` at offset 0x118, `num_block_types[0]` at 0x138
     (both read as `uint64_t`).  Empirically confirmed via `bpftrace`
     dumps of a freshly-initialized decoder.
  2. **The vulnerable state is not observable at hook entry.**
     `BrotliDecoderDecompressStream` enters the vulnerable loop
     internally and never returns on a hanging exploit stream.  Our
     hook fires only at FUNCTION CALL boundaries, before the loop
     starts.  By the time `block_length` reaches 0 and the bug fires,
     we are already deep inside the single call and have no re-entry
     opportunity.

### 11.3 v3: block-switch wrapper hook (2026-11-12 night) -- CURRENT

Operator's suggestion: hook a function called from INSIDE the loop so
we observe the vulnerable moment at a function-call boundary.

- Hook targets: **six `BROTLI_NOINLINE` wrappers**, three trees x
  {non-safe, safe}:
  - `DecodeLiteralBlockSwitch` + `SafeDecodeLiteralBlockSwitch` (tree 0)
  - `DecodeCommandBlockSwitch` + `SafeDecodeCommandBlockSwitch` (tree 1)
  - `DecodeDistanceBlockSwitch` + `SafeDecodeDistanceBlockSwitch` (tree 2)
- Each wrapper is called by `ProcessCommandsInternal` ONLY when
  `block_length[tree]` has just reached 0.  So **`bl[tree] == 0` is a
  function-call invariant**, not a condition we need to check.
- Fire condition: `s->num_block_types[tree] <= 1` -- the exact
  precondition for the buggy `return BROTLI_FALSE` on decode.c line
  1137.
- Block action: `bpf_probe_write_user` on
  `s->num_block_types[tree] = 2` so the inlined
  `DecodeBlockTypeAndLength` takes its normal branch and fails
  cleanly at the next Huffman read.  Express surfaces as HTTP 400.
  No infinite loop, no OOB write.
- GCC/clang IPA-CP sometimes renames the `Safe*` variants to
  `Safe<NAME>.constprop.0` (observed on Budibase's musl Node 22).
  Loader tries both forms for each hook.
- **6/6 hooks attach cleanly** on all three Node builds tested:
  - `/usr/bin/node` v20.20.2 (apt nodesource glibc)
  - `/opt/node-24.22.0/bin/node` v24.22.0 (nodejs.org glibc)
  - Budibase-container `/usr/local/bin/node` v22.22.0 (musl)
- **Zero FPs** across:
  - 100 MB decode of `Buffer.alloc(..., 0x42)` (uniform content)
  - 15 MB decode of random bytes at quality 0 + LGWIN/LGBLOCK=24
  - 18 seconds of ambient Budibase workload
- **No published exploit stream triggers the hook** on our Node
  builds (see §11.4 and §12).

## 12. Trigger-stream construction -- deferred research task

The sensor architecture is correct; the gap is on the PoC side.
We need a Brotli stream that on our Node 22.22.0 (bundled Brotli 1.1.0)
drains `block_length[tree]` to 0 inside a single metablock with
`num_block_types[tree] = 1`, so that `DecodeXBlockSwitch` gets called
with the vulnerable precondition and our hook fires.

### 12.1 Why natural traffic doesn't do it

For a stream declaring `NBLTYPES = 1` for tree X, the Brotli metablock
header parser short-circuits at `decode.c` line 2522 and does NOT
read `block_length[X]` from the stream.  `block_length[X]` stays at
`BROTLI_BLOCK_SIZE_CAP = 1 << 24 = 16 777 216` from
`BrotliDecoderStateMetablockBegin`.  The counter can only reach 0 by
the loop decrementing it 2^24 times inside a single metablock.

The maximum metablock size is `MLEN = 2^24` bytes (24-bit MLEN after
the `+1` convention at decode.c line 301).  So in principle we can
emit exactly `2^24` operations on one tree.  In practice,
general-purpose Brotli encoders (Node's `zlib.brotliCompressSync`,
`python-brotli`, etc.) refuse to:
1. put more than ~65 KB of output in a single metablock (the default
   LGBLOCK), and
2. use the maximum-insert IC code classes that would let us drive
   `block_length[0]` to exactly 0.

Empirical results from our probe (2026-11-12):
- 15 MB random, quality 0, LGWIN/LGBLOCK = 24  ->  2 metablocks,
  `block_length[0]` never reaches 0 at hook entry.
- 16 MB random, same settings            ->  2 metablocks (really 1
  content + 1 empty-terminator), zero block-switch calls.
- Public PoC 13-byte `42008008010020820120000400`  ->  rejected with
  `ERR__ERROR_FORMAT_CL_SPACE` before `ProcessCommands` runs, zero
  block-switch calls.

### 12.2 Structural recipe for a valid trigger stream

A stream that would trigger the hook has to be constructed by hand
at the bit level (no standard encoder produces this shape).  Required
bit layout:

1. **Header**: `WBITS = 16` (1 bit = `0`).
2. **Metablock header**:
   - `ISLAST = 1` (1 bit).
   - `ISLASTEMPTY = 0`.
   - `MNIBBLES = 0b10` (2 bits) -> 24-bit MLEN field.
   - `MLEN - 1 = 2^24 - 1` encoded in 24 bits.  After the parser's
     `++s->meta_block_remaining_len` convention, actual MLEN = `2^24`
     = 16 777 216.
3. **Block-type counts** (via `DecodeVarLenUint8` -> `+1`):
   - `NBLTYPES_L = 1` (1-bit prefix `0`) -> `num_block_types[0] = 1`.
     **This arms the bug for the literal tree.**
   - `NBLTYPES_I = 1` (same encoding).
   - `NBLTYPES_D = 1` (same encoding).
4. **NPOSTFIX**, **NDIRECT**, context modes: minimal.
5. **Context/distance maps**: single-tree entries, i.e. 1-symbol
   simple Huffman codes.
6. **Literal / IC / Distance Huffman trees**: simple-code form
   (`HSKIP = 0b01`, `NSYM-1 = 0b00`, single symbol).  The IC
   symbol must encode insert-length class 23 (24 extra bits,
   covering insert values up to ~16 777 216) with copy = 0 so that
   a SINGLE command can emit the full 2^24 literals and nothing
   else.
7. **Commands**: ONE command with `insert = 2^24 - 1`, `copy = 0`
   (the "last command, insert-only" variant).  The `+1` applied to
   the decoded insert length brings the actual literal count to
   `2^24`, which drains `block_length[0]` to exactly 0.
8. **Literal payload**: 2^24 bytes of anything (the Huffman literal
   code emits a single symbol per bit sequence, so the payload is
   constant bits).
9. After the loop processes the command, `block_length[0] == 0` is
   observed at the top of the next loop iteration, which calls
   `DecodeLiteralBlockSwitch`.  Our hook fires at that call, reads
   `num_block_types[0] == 1`, and matches.

### 12.3 Two implementation paths

#### Path A: Patch the Brotli encoder (upstream v1.1.0)

Source tree is already cloned on the target at
`/opt/brotli-exploit-gen/brotli-src/` (git tag `v1.1.0`, matches
Node 22.22.0's bundled version).

Rough patch surface:
- `c/enc/block_splitter.c` / `c/enc/metablock.c`: add an "always
  single metablock" mode that disables LGBLOCK-based splitting and
  forces `MLEN = input size`.
- `c/enc/encode.c`: add an encoder param `BROTLI_PARAM_FORCE_SINGLE_INSERT_COMMAND`
  that makes the IC chooser emit one insert-only command with class 23.
- `c/enc/brotli_bit_stream.c`: skip block-type/block-length tree
  emission when `NBLTYPES = 1` (already correct; just verify).
- Build as a standalone CLI tool `brotli-exploit-gen` that links
  the patched libbrotlienc.so and reads input from stdin.

Estimated effort: 4-6 hours.  Correctness guarantee: high
(inherits all the Huffman / bit-packing correctness from upstream).

#### Path B: Standalone bit-stream constructor

Write ~200-400 lines of C or Python that emits the exact bits from
the recipe in §12.2 directly.  No encoder involved.

Estimated effort: 3-5 hours.  Correctness: medium (bit-exact
mistakes are easy; iterate against a reference decoder with
`brotli -d`).

### 12.4 Acceptance test

Fire the crafted stream at the demo Node 22.22.0 server with the v3
sensor in detect mode.  Expected output:

```
<ISO-ts> node2shell_sensor uid=0 comm=node tgid=<pid> \
   server=... peer=<ip>:<port> attr=tid \
   mode=detect hook=literal(nonsafe) \
   nbt=[1,1,1] bl=[0,16777216,16777216] write_ret=-1
```

Then rerun with `--mode block`.  Expected:
- Sensor writes `num_block_types[0] = 2`.
- Decoder takes the non-vulnerable path, fails at the next
  Huffman-tree read with `BROTLI_DECODER_ERROR_FORMAT_HUFFMAN_SPACE`
  (or similar).  No hang, no OOB.
- HTTP response: 400, body `{ok:false, err:"ERR__ERROR_FORMAT_HUFFMAN_SPACE"}`.
- Server stays alive (confirm via `ps` after 10 further requests).

### 12.5 Open sub-questions for the follow-up session

1. **What's the exact IC symbol value for insert-class 23, copy 0?**
   Need to walk the symbol table in `common/constants.h` (or inline
   tables in `decode.c`).  Will probably take 30 min of reading.
2. **Does Brotli accept `MLEN - 1 = 2^24 - 1`?**  The decoder reads 24
   nibbles then applies `+1`, so `2^24` is representable.  Confirmed
   by `decode.c` lines 280-302, but double-check by compressing a
   16 MB payload and inspecting the stream header bits.
3. **For the `Safe*` wrapper path**, does the stream need to be
   delivered in small chunks so the decoder enters the safe
   (resumable) code path?  Our hook attaches to both variants so it
   fires either way, but the attack-shape difference might matter
   for demo narration.

## 13. Sensor-source-of-truth reference

Current authoritative files (all under
`setup/defenses/sensors/node2shell_sensor/`):

- `node2shell_sensor.bpf.c` -- v3 BPF program with the six
  block-switch uprobes, `uint64_t` reads, nbt=2 block action.
- `node2shell_sensor.c`     -- v3 loader, derives offsets via
  objdump pattern match on `BrotliDecoderStateMetablockBegin`
  + `BrotliDecoderIsUsed`, attaches all six wrappers (with
  `.constprop.0` fallback), prints log line with hook=tree(variant).
- `symres.c` / `symres.h`   -- ELF lookup for
  `BrotliDecoderDecompressStream` (still used as a "symbols exist
  on this binary" sanity gate before attaching the six wrappers).
- `Makefile`
- `node2shell-exploit-paths.pptx` -- v3 slide with the block-switch
  hook target + indented call graph.  (v1 backup kept as
  `node2shell-exploit-paths.backup-v1.pptx`.)
- `README.md` -- user-facing summary.
- `demo/` -- ancillary; see §13.1 below.

### 13.1 Demo folder status (NEEDS CLEANUP)

- `demo/verify-111497-v1.sh` -- was written for sensor v1; references
  signature-mode PoC + bomb-mode PoC + Phase 0..3 contrast rig.  Still
  useful for proving the OTHER two demo points (zero FPs, legit
  traffic unaffected) but the bomb-crash contrast doesn't apply to
  v3 (bomb is a DoS, not the CVE).  Decide whether to retire,
  refactor, or keep as "v1 historical rig".
- `demo/attack-node2shell.py` -- supports three modes: `signature`,
  `bomb`, `cve`.  Only `cve` is relevant to v3, and the `cve` mode's
  13-byte stream doesn't trigger on our Node builds.  Keep as the
  PoC harness skeleton; replace its payload once the trigger-stream
  constructor from §12 is done.
- `demo/node2shell-sigs.hex` -- OBSOLETE for v3.  Remove on commit.

