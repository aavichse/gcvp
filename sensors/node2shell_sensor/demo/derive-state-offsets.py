#!/usr/bin/env python3
"""derive-state-offsets.py -- recover BrotliDecoderState field offsets
from a Node binary by static analysis of BrotliDecoderStateMetablockBegin,
without pattern-matching a specific compiler's codegen.

How it works
------------
BrotliDecoderStateMetablockBegin (c/dec/state.c:99) writes a distinctive
set of constants to known field offsets:

    s->block_length[0..2]  = BROTLI_BLOCK_SIZE_CAP   /* three 0x1000000 */
    s->num_block_types[0..2] = 1                      /* three 1       */
    s->block_type_rb[0..5] = {1, 0, 1, 0, 1, 0}      /* six values    */

The compiler can emit these as any mix of scalar `movq $imm, OFF(%rdi)` and
vector `movups %xmm, OFF(%rdi)` (with %xmm having been loaded earlier from
the read-only data section). We do NOT care what the mix is -- we just
reconstruct the final map `offset -> value` the function leaves in memory,
then scan that map for the known signature.

Steps:

  1. Run `objdump -d --disassemble=BrotliDecoderStateMetablockBegin BIN`.
  2. Also `objdump -s -j .rodata BIN` to materialise the constant pool.
  3. Walk the function's instructions linearly, tracking a symbolic register
     file (%xmm0..%xmm15 -> 16-byte constant from .rodata; %rax..%r15 ->
     immediate if we can resolve it).
  4. For each store to `OFF(%rdi)`:
        - scalar movq $imm, OFF(%rdi)  -> write imm at OFF (8 bytes)
        - scalar movl $imm, OFF(%rdi)  -> write imm at OFF (4 bytes)
        - scalar movb $imm, OFF(%rdi)  -> write imm at OFF (1 byte)
        - movups %xmmK, OFF(%rdi)      -> write 16-byte const at OFF
        - mov %REG, OFF(%rdi)          -> write resolved reg value at OFF
     Record each write into a sparse `offset -> value, size` dict.
  5. After scanning, build an "after-function" image of the uint64-granular
     field map. For any offset whose 8 bytes are fully covered by our
     collected writes, materialise the uint64 value.
  6. Scan for three consecutive uint64 values of BROTLI_BLOCK_SIZE_CAP at
     8-byte-aligned offsets; that triple is block_length[0..2]. Then look
     0x20 past it for three uint64s of 1 (num_block_types[0..2]). Also
     verify the six-element {1,0,1,0,1,0} ring-buffer pattern right after
     num_block_types; if any of these fail, print a diagnostic and exit 1.

Output on success:

    {"state_offset": <int>, "num_block_types_offset": <int>,
     "block_length_offset": <int>, "block_type_rb_offset": <int>,
     "state_offset_derived_from": "BrotliDecoderIsUsed"|"fallback"}

Both offsets printed in hex in a human-readable summary on stderr.

Usage
-----
    derive-state-offsets.py /path/to/node

Exit codes:
    0 -- success, offsets printed as JSON on stdout
    1 -- couldn't derive (missing symbol, no constant pool match, pattern
         not found); diagnostic on stderr

Author's intent is that the sensor's node2shell_sensor.c `derive_offsets()`
reuses the same approach in C, OR calls out to this script as a fallback
when the inline C version fails on a new compiler codegen.
"""
from __future__ import annotations
import argparse, json, re, struct, subprocess, sys

BL_CAP = 1 << 24  # BROTLI_BLOCK_SIZE_CAP


# --- Register model -------------------------------------------------------

# We track a symbolic reg file: reg name -> ("imm", int)  or  ("xmm_const", bytes[16])
# Unknown or clobbered regs are absent from the dict.

class RegFile:
    __slots__ = ("r",)

    def __init__(self) -> None:
        self.r: dict[str, tuple[str, object]] = {}

    def set_imm(self, name: str, value: int) -> None:
        self.r[name] = ("imm", value)

    def set_xmm(self, name: str, data: bytes) -> None:
        assert len(data) == 16
        self.r[name] = ("xmm", data)

    def clear(self, name: str) -> None:
        self.r.pop(name, None)

    def get_imm(self, name: str) -> int | None:
        v = self.r.get(name)
        return v[1] if (v and v[0] == "imm") else None  # type: ignore

    def get_xmm(self, name: str) -> bytes | None:
        v = self.r.get(name)
        return v[1] if (v and v[0] == "xmm") else None  # type: ignore


# --- objdump helpers ------------------------------------------------------

def run_objdump_disasm(binary: str, symbol: str) -> str:
    cp = subprocess.run(
        ["objdump", "-d", f"--disassemble={symbol}", binary],
        capture_output=True, text=True, check=False)
    if cp.returncode != 0 and not cp.stdout:
        raise RuntimeError(f"objdump -d failed on {symbol}: {cp.stderr[:200]}")
    return cp.stdout


def run_objdump_rodata(binary: str) -> dict[int, int]:
    """Return map: file-offset -> byte value for the .rodata section.

    We dump it with `objdump -s -j .rodata`. The output has lines like:
        1c15040 01000000 00000000 01000000 00000000  ................
    The first hex token is the absolute vaddr; the subsequent 4 tokens are
    four 4-byte LE words. Convert to byte map.
    """
    cp = subprocess.run(
        ["objdump", "-s", "-j", ".rodata", binary],
        capture_output=True, text=True, check=False)
    out: dict[int, int] = {}
    hex_line = re.compile(r"^\s*([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]+ *){1,4})")
    for line in cp.stdout.splitlines():
        m = hex_line.match(line)
        if not m:
            continue
        base = int(m.group(1), 16)
        words = m.group(2).split()
        pos = 0
        for w in words:
            # Each word is up to 4 bytes, little-endian storage of 4 chars.
            if len(w) % 2 != 0:
                continue
            raw = bytes.fromhex(w)
            # objdump prints the bytes in memory order, so raw[0] is at base+pos.
            for i, b in enumerate(raw):
                out[base + pos + i] = b
            pos += len(raw)
    return out


# --- Instruction pattern registry ----------------------------------------

# Each pattern is (regex, handler). The handler receives (match, rip, rf, writes, rodata).

OFF_RDI = r"(?:0x)?([0-9a-fA-F]+)\s*\(%rdi\)"

PAT_MOVQ_IMM_RDI = re.compile(
    r"\bmovq\s+\$0x([0-9a-fA-F]+),\s*" + OFF_RDI)
PAT_MOVL_IMM_RDI = re.compile(
    r"\bmovl\s+\$0x([0-9a-fA-F]+),\s*" + OFF_RDI)
PAT_MOVB_IMM_RDI = re.compile(
    r"\bmovb\s+\$0x([0-9a-fA-F]+),\s*" + OFF_RDI)
PAT_MOVUPS_XMM_RDI = re.compile(
    r"\bmov(?:ups|dqu)\s+%(xmm\d+),\s*" + OFF_RDI)
PAT_MOV_REG_RDI = re.compile(
    r"\bmov[ql]?\s+%(r[0-9a-z]+),\s*" + OFF_RDI)
PAT_MOVDQA_RIP = re.compile(
    r"\bmov(?:dqa|dqu|aps|ups)\s+0x([0-9a-fA-F]+)\(%rip\),\s*%(xmm\d+)")
PAT_MOVQ_IMM_REG = re.compile(
    r"\bmov[ql]?\s+\$0x([0-9a-fA-F]+),\s*%([re][a-z0-9]+)")
# Dec-imal immediate form ("mov $0x1, %eax" or "mov $1, %eax"): both
# appear in different objdump builds.
PAT_MOV_DECIMM_REG = re.compile(
    r"\bmov[ql]?\s+\$(\d+),\s*%([re][a-z0-9]+)")
# Node 26 / clang codegen: build XMM constant in-register instead of
# loading from .rodata.
#   movq %rax, %xmm0            -- xmm0 low 8B = rax, high 8B = 0
#   punpcklqdq %xmm0, %xmm0     -- xmm0 = (low, low)
PAT_MOVQ_GPR_TO_XMM = re.compile(
    r"\bmovq?\s+%(r[0-9a-z]+|e[a-z]+),\s*%(xmm\d+)")
PAT_PUNPCKLQDQ = re.compile(
    r"\bpunpcklqdq\s+%(xmm\d+),\s*%(xmm\d+)")

# Objdump lines look like:
#     25c97a2:  48 c7 87 28 01 00 00    movq   $0x1000000,0x128(%rdi)
# We need the RIP of the instruction (first hex field) to resolve %rip-relative
# addressing. The RIP of the NEXT instruction is what the instruction encoding
# adds the displacement to.

# Keep the whole operand text including the "# <target>" comment -- the
# comment gives us the already-resolved RIP-relative target so we don't
# have to compute it ourselves (which is error-prone for multi-line
# instruction encodings).
LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+\s*(.*?)\s*$")


def parse_disasm(text: str) -> list[tuple[int, str, int]]:
    """Return list of (rip, insn_text, insn_length_guess). insn_length_guess
    is only used to compute RIP-relative addressing for mov-from-rip; we
    conservatively count the hex bytes in the line itself.
    """
    out: list[tuple[int, str, int]] = []
    byte_count_re = re.compile(r"^\s*[0-9a-fA-F]+:\s+((?:[0-9a-fA-F]{2}\s+)+)")
    for line in text.splitlines():
        m = LINE_RE.match(line)
        if not m:
            # objdump wraps some long encodings over two lines; ignore the
            # overflow lines for simplicity -- we only need the operand text
            # of the primary line, which is always present.
            continue
        rip = int(m.group(1), 16)
        insn = m.group(2)
        bc = byte_count_re.match(line)
        n_bytes = 0
        if bc:
            n_bytes = len(bc.group(1).split())
        out.append((rip, insn, n_bytes))
    return out


# --- Main analyser --------------------------------------------------------

def read_u64_le(rodata: dict[int, int], base: int) -> int | None:
    val = 0
    for i in range(8):
        b = rodata.get(base + i)
        if b is None:
            return None
        val |= b << (8 * i)
    return val


def analyze(binary: str) -> dict[str, int]:
    disasm = run_objdump_disasm(binary, "BrotliDecoderStateMetablockBegin")
    rodata = run_objdump_rodata(binary)
    insns = parse_disasm(disasm)
    if not insns:
        raise RuntimeError("no instructions found in MetablockBegin disasm")

    rf = RegFile()
    # writes: offset -> (value_bytes, size_bytes)
    writes: list[tuple[int, bytes]] = []

    for i, (rip, insn, nbytes) in enumerate(insns):
        next_rip = insns[i + 1][0] if i + 1 < len(insns) else rip + nbytes

        # Resolve a xmm load from RIP-relative rodata.
        m = PAT_MOVDQA_RIP.search(insn)
        if m:
            disp = int(m.group(1), 16)
            # objdump already shows the resolved target in the "# <addr>"
            # comment on many builds, but we recompute: target = next_rip + disp.
            # However objdump's displacement is often already "relative to
            # end of instruction" encoded as a positive signed value. Use
            # next_rip + disp (handles both signed small positive and the
            # common unsigned case).
            # Some objdumps print the already-added target; detect and use
            # that if present.
            cm = re.search(r"#\s*([0-9a-fA-F]+)", insn)
            target = int(cm.group(1), 16) if cm else (next_rip + disp)
            data = bytes(rodata.get(target + k, 0) for k in range(16))
            if any(rodata.get(target + k) is not None for k in range(16)):
                rf.set_xmm(m.group(2), data)
            continue

        # Immediate-into-register. Alias the e* and r* halves of the same
        # physical register so later `movq %rax, %xmm0` sees what was stashed
        # in `%eax`.
        def _aliases(name: str) -> list[str]:
            if name.startswith("e"):
                return [name, "r" + name[1:]]
            if name.startswith("r") and len(name) == 3 and name[1] in "abcds":
                return [name, "e" + name[1:]]
            return [name]
        m = PAT_MOVQ_IMM_REG.search(insn)
        if m and "(%rdi)" not in insn:
            v = int(m.group(1), 16)
            for n in _aliases(m.group(2)): rf.set_imm(n, v)
            continue
        m = PAT_MOV_DECIMM_REG.search(insn)
        if m and "(%rdi)" not in insn and "$0x" not in insn:
            v = int(m.group(1))
            for n in _aliases(m.group(2)): rf.set_imm(n, v)
            continue

        # movq %gpr, %xmm -- xmm.lo = gpr (zero-extended 8 bytes), xmm.hi = 0
        m = PAT_MOVQ_GPR_TO_XMM.search(insn)
        if m and "(%rip)" not in insn and "(%rdi)" not in insn:
            src, dst = m.group(1), m.group(2)
            imm = rf.get_imm(src)
            if imm is not None:
                rf.set_xmm(dst, imm.to_bytes(8, "little") + bytes(8))
            continue

        # punpcklqdq %xmmA, %xmmB -- xmmB = (xmmB.lo, xmmA.lo)
        m = PAT_PUNPCKLQDQ.search(insn)
        if m:
            src, dst = m.group(1), m.group(2)
            a = rf.get_xmm(src)
            b = rf.get_xmm(dst)
            if a is not None and b is not None:
                rf.set_xmm(dst, b[0:8] + a[0:8])
            continue

        # Stores to offset(%rdi).
        m = PAT_MOVQ_IMM_RDI.search(insn)
        if m:
            value = int(m.group(1), 16)
            off = int(m.group(2), 16)
            writes.append((off, struct.pack("<Q", value)))
            continue

        m = PAT_MOVL_IMM_RDI.search(insn)
        if m:
            value = int(m.group(1), 16) & 0xFFFFFFFF
            off = int(m.group(2), 16)
            writes.append((off, struct.pack("<I", value)))
            continue

        m = PAT_MOVB_IMM_RDI.search(insn)
        if m:
            value = int(m.group(1), 16) & 0xFF
            off = int(m.group(2), 16)
            writes.append((off, bytes([value])))
            continue

        m = PAT_MOVUPS_XMM_RDI.search(insn)
        if m:
            data = rf.get_xmm(m.group(1))
            if data is not None:
                off = int(m.group(2), 16)
                writes.append((off, data))
            continue

        m = PAT_MOV_REG_RDI.search(insn)
        if m:
            imm = rf.get_imm(m.group(1))
            if imm is not None:
                off = int(m.group(2), 16)
                # Assume 8-byte store for q suffix, 4-byte for l.
                size = 8 if "movq" in insn else 4
                writes.append((off, imm.to_bytes(size, "little")))
            continue

    # Materialise the memory image, latest write wins.
    mem: dict[int, int] = {}
    for off, data in writes:
        for i, b in enumerate(data):
            mem[off + i] = b

    # Scan 8-byte-aligned offsets for CAP triples.
    def u64_at(off: int) -> int | None:
        val = 0
        for i in range(8):
            b = mem.get(off + i)
            if b is None:
                return None
            val |= b << (8 * i)
        return val

    offsets = sorted(set(o & ~7 for o in mem.keys()))
    block_length_offset = None
    for off in offsets:
        if (u64_at(off) == BL_CAP and
                u64_at(off + 8) == BL_CAP and
                u64_at(off + 16) == BL_CAP):
            block_length_offset = off
            break
    if block_length_offset is None:
        raise RuntimeError(
            "could not find three consecutive block_length[*]=0x1000000 "
            "stores in MetablockBegin")

    nbt = block_length_offset + 32  # skip block_length[0..2] + block_length_index
    if not (u64_at(nbt) == 1 and u64_at(nbt + 8) == 1 and u64_at(nbt + 16) == 1):
        raise RuntimeError(
            f"num_block_types[*]==1 triple not found at 0x{nbt:x}; got "
            f"[{u64_at(nbt)}, {u64_at(nbt + 8)}, {u64_at(nbt + 16)}]")

    block_type_rb = nbt + 24
    expect = [1, 0, 1, 0, 1, 0]
    got = [u64_at(block_type_rb + 8 * i) for i in range(6)]
    if got != expect:
        raise RuntimeError(
            f"block_type_rb pattern mismatch at 0x{block_type_rb:x}: "
            f"got {got}, expected {expect}")

    # Try to also derive state_offset from BrotliDecoderIsUsed. The function
    # loads s->state (first field, int); first `mov OFF(%rdi), %eax`-style
    # load gives us its offset. Fallback to 0 (always true for the BrotliDecoderState struct's first member).
    state_offset = 0
    try:
        isu = run_objdump_disasm(binary, "BrotliDecoderIsUsed")
        for line in isu.splitlines():
            m = re.search(r"\bmov[a-z]*\s+0x([0-9a-fA-F]+)\(%rdi\),\s*%(e|r)ax",
                          line)
            if m:
                state_offset = int(m.group(1), 16)
                state_source = "BrotliDecoderIsUsed"
                break
        else:
            state_source = "fallback_0"
    except Exception:
        state_source = "fallback_0"

    return {
        "block_length_offset": block_length_offset,
        "num_block_types_offset": nbt,
        "block_type_rb_offset": block_type_rb,
        "state_offset": state_offset,
        "state_offset_source": state_source,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    ap.add_argument("binary")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    try:
        off = analyze(args.binary)
    except Exception as e:
        print(f"[derive] {args.binary}: FAIL -- {e}", file=sys.stderr)
        return 1
    if not args.quiet:
        print(f"[derive] {args.binary}:", file=sys.stderr)
        for k in ("block_length_offset", "num_block_types_offset",
                  "block_type_rb_offset", "state_offset"):
            print(f"    {k} = 0x{off[k]:x}", file=sys.stderr)
        print(f"    state_offset_source = {off['state_offset_source']}",
              file=sys.stderr)
    print(json.dumps({k: v for k, v in off.items()
                      if k != "state_offset_source"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
