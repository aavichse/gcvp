# node2shell_sensor

BPF-based detect/block sensor for CVE-2026-111497 ("Node2Shell"), the
out-of-bounds write in Node.js's bundled Brotli decoder
(`deps/brotli/c/dec/decode.c`, versions 1.0.3 – 1.2.0).  Mirrors the
architecture of `php2shell_sensor` and `budibase_bypass_sensor` —
uprobes + optional in-place state byte-flip + shared accept-map peer
attribution.

See `PLAN.md` for vulnerability background, patch coverage check, the
full implementation history (three design iterations), and the deferred
PoC-stream construction task.

## How it works (v3 — current)

Hooks the **six `BROTLI_NOINLINE` block-switch wrappers** in every Node
binary mapped on the host (including Node processes inside Docker
containers):

```
DecodeLiteralBlockSwitch   SafeDecodeLiteralBlockSwitch
DecodeCommandBlockSwitch   SafeDecodeCommandBlockSwitch
DecodeDistanceBlockSwitch  SafeDecodeDistanceBlockSwitch
```

Each wrapper is called by `ProcessCommandsInternal` **only** when
`block_length[tree]` has just reached 0.  So `bl[tree] == 0` is a
function-call invariant we don't need to check.  At each hook entry
the sensor reads a single `uint64_t` from the `BrotliDecoderState`:

    fire  ⇔  s->num_block_types[tree] ≤ 1

This matches the exact precondition for the buggy `return BROTLI_FALSE`
return at `decode.c` line 1137 — the vulnerability triggers one
instruction after our hook fires.

### Modes

- `--mode detect`: emits a log event (which tree, which variant, peer
  IP, current state values).  No modification.
- `--mode block`: writes `s->num_block_types[tree] = 2` via
  `bpf_probe_write_user` so the inlined `DecodeBlockTypeAndLength`
  takes its normal branch.  The subsequent Huffman-tree read fails
  cleanly (NBLTYPES=1 streams don't actually include block-type trees),
  and the format error propagates up to node:zlib → Express → HTTP 400.
  **No worker crash, no infinite loop, no OOB write.**  The log event
  is still emitted.

### Struct offsets

`BrotliDecoderState` field offsets are derived statically at sensor
startup by `objdump`-ing two tiny Brotli internal functions in one
Node binary and matching compiler-emitted patterns to known Brotli
source semantics.  No hand-maintained offset table; works on any Node
build whose Brotli symbols are in `.symtab` (all three builds tested —
Node 20 apt, Node 24 official, Node 22 Budibase-bundled musl).

Important: `brotli_reg_t` is `uint64_t` on 64-bit targets (not
`uint32_t`), so each array element is 8 bytes.  The derivation handles
this correctly; see PLAN.md §11.2 for how we discovered this.

### Attribution

Peer IP + port come from the shared accept map (same machinery as
`php2shell_sensor` / `php_sensor` / `budibase_bypass_sensor` /
`rce_sensor`).  Log line format:

    <ISO-ts> node2shell_sensor uid=<U> comm=<C> tgid=<T> \
      server=<ancestor_comm>(<ancestor_pid>) peer=<IP>:<PORT> attr=<tid|ancestry|none> \
      mode=<detect|block> hook=<tree>(<variant>) state=0x<X> \
      nbt=[a,b,c] bl=[a,b,c] write_ret=<R>

where `<tree>` is `literal` / `command` / `distance` and `<variant>` is
`nonsafe` / `safe`.

## CLI

    node2shell_sensor
      [--bpf <obj>]                                 default /opt/ai-counter-sec/node2shell_sensor.bpf.o
      [--mode detect|block]                         default detect
      [--log <path>]                                default stdout
      [--node-container-filter <regex>]             default empty (hooks every node)
      (also accepts install.sh standard flags as no-ops;
       --sig-file is silently accepted for CLI compat but unused in v3)

Container filter is a regex matched against
`docker inspect --format '{{.Name}}' <container-id>`.  Example:

    node2shell_sensor --mode block --node-container-filter "api|service"

attaches uprobes only to Node processes inside containers whose docker
name matches `api` or `service`.  Empty filter attaches to every Node.

## Observability properties

- **Zero false positives** measured so far:
  - 100 MB decode of uniform-content buffer: 0 events
  - 15 MB decode of random bytes (quality 0, LGWIN/LGBLOCK=24): 0 events
  - 18 s of ambient Budibase workload: 0 events
- **Wrapper functions are NOT called by standard encoders' output**
  because standard encoders chop into small metablocks and
  `block_length` never drains to 0 within a metablock.  So any hook
  entry is already suspicious; combined with the `nbt ≤ 1` check it
  is zero-FP by construction on well-formed traffic.

## Build

    make

Produces `node2shell_sensor` (userspace) and `node2shell_sensor.bpf.o`
(BPF object).  Depends on `libbpf` and `libelf`, same as the other
sensors.

## Demo status (as of 2026-11-13)

- **No working PoC trigger stream yet.**  The public 13-byte PoC from
  `syrex1013/CVE-2026-111497-node2shell` was tuned for Node 26.8.2 and
  fails earlier format checks on Node 20/22/24's bundled Brotli.
- A hand-crafted trigger stream that drains `block_length[tree]` to 0
  with `NBLTYPES=1` requires either patching the Brotli encoder or
  writing a bit-level stream constructor.  Recipe + two implementation
  paths documented in PLAN.md §12.
- `demo/verify-111497-v1.sh` is the v1 (signature-match sensor) rig
  kept for historical reference and to demonstrate the sensor is
  FP-free on decompression bombs.  **Does not exercise v3's detection
  path** — the bomb isn't the CVE.
- `demo/attack-node2shell.py` is a skeleton PoC harness (signature /
  bomb / cve modes); its `cve` mode's payload doesn't trigger yet
  (see PLAN.md §12).  Keep as the harness to swap the real trigger
  bytes into once §12 is done.

The slide `node2shell-exploit-paths.pptx` is an IDA-style call graph
showing where the sensor sits — matches the style of
`php2shell-exploit-paths.pptx` and `budibase-exploit-paths.pptx`.
`node2shell-exploit-paths.backup-v1.pptx` is the v1-sensor slide,
kept for historical reference.

## Files

| file | role |
|---|---|
| `PLAN.md` | design doc, implementation history (v1→v2→v3), deferred PoC recipe |
| `node2shell_sensor.bpf.c` | BPF program (v3): six block-switch uprobes, uint64 state reads, nbt=2 block action |
| `node2shell_sensor.c` | userspace loader: scan /proc for node binaries, derive offsets via objdump, attach six wrappers per binary (handles `.constprop.0` fallback) |
| `symres.c` / `symres.h` | libelf lookup of `BrotliDecoderDecompressStream` (sanity gate — "Brotli symbols exist on this binary") |
| `Makefile` | mirrors php2shell_sensor and budibase_bypass_sensor |
| `node2shell-exploit-paths.pptx` | v3 slide: call graph with block-switch hook + indented scope |
| `node2shell-exploit-paths.backup-v1.pptx` | v1-sensor slide, historical |
| `demo/attack-node2shell.py` | PoC harness skeleton (signature/bomb/cve modes); replace cve payload when PLAN §12 constructor lands |
| `demo/verify-111497-v1.sh` | v1-sensor 4-phase verify (bomb-crash contrast); useful as FP-free-on-bombs demo |
