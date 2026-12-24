#!/usr/bin/env python3
"""Build node2shell-attack-paths.pptx -- a one-slide comparison of the
real-world streaming infinite-loop exploit path vs. the "cve-crash" DoS
variant we land on stock Node 22.22.0, with the sensor's current hook
location and predicate coverage marked.

Keeps the visual language of node2shell-exploit-paths.pptx (v4): landscape
16:9, Consolas-ish body, red for corruption-zone arrows, dashed for
inlined-inside-function edges, a small N2S badge at the hook point.
"""
from pptx import Presentation
from pptx.util import Emu, Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.oxml.ns import qn
from lxml import etree

# ── palette ───────────────────────────────────────────────────────────────
BG        = RGBColor(0xFA, 0xFA, 0xFC)
INK       = RGBColor(0x12, 0x14, 0x1A)
FAINT     = RGBColor(0x8B, 0x90, 0x9A)
HOOK      = RGBColor(0x00, 0x66, 0xCC)   # sensor hook anchor
BUG       = RGBColor(0xCB, 0x1F, 0x1F)   # red -- CVE corruption / crash
CATCH     = RGBColor(0x16, 0x7F, 0x4C)   # green -- caught by proposed pred
MISS      = RGBColor(0xC2, 0x73, 0x00)   # amber -- missed by current pred
BOX       = RGBColor(0xFF, 0xFF, 0xFF)
BOX_EDGE  = RGBColor(0xBE, 0xC3, 0xCA)
RAIL      = RGBColor(0x3B, 0x40, 0x4A)

# ── slide ─────────────────────────────────────────────────────────────────
prs = Presentation()
prs.slide_width  = Inches(13.333)
prs.slide_height = Inches(7.5)
slide = prs.slides.add_slide(prs.slide_layouts[6])  # blank

def bg_fill():
    r = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE,
        0, 0, prs.slide_width, prs.slide_height)
    r.fill.solid(); r.fill.fore_color.rgb = BG
    r.line.fill.background()
bg_fill()

def text(x, y, w, h, s, *, size=11, bold=False, color=INK, align="l",
         family="Consolas", anchor="t"):
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.margin_left = Emu(0); tf.margin_right = Emu(0)
    tf.margin_top = Emu(0); tf.margin_bottom = Emu(0)
    tf.word_wrap = True
    tf.vertical_anchor = {"t": MSO_ANCHOR.TOP, "m": MSO_ANCHOR.MIDDLE,
                          "b": MSO_ANCHOR.BOTTOM}[anchor]
    lines = s.split("\n")
    p = tf.paragraphs[0]
    p.alignment = {"l": PP_ALIGN.LEFT, "c": PP_ALIGN.CENTER,
                   "r": PP_ALIGN.RIGHT}[align]
    run = p.add_run(); run.text = lines[0]
    run.font.size = Pt(size); run.font.bold = bold
    run.font.color.rgb = color; run.font.name = family
    for extra in lines[1:]:
        p = tf.add_paragraph()
        p.alignment = {"l": PP_ALIGN.LEFT, "c": PP_ALIGN.CENTER,
                       "r": PP_ALIGN.RIGHT}[align]
        run = p.add_run(); run.text = extra
        run.font.size = Pt(size); run.font.bold = bold
        run.font.color.rgb = color; run.font.name = family
    return tb

def box(x, y, w, h, s, *, size=11, bold=False, fg=INK, edge=BOX_EDGE,
        bg=BOX, align="c", family="Consolas", edge_w=0.75):
    r = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    r.fill.solid(); r.fill.fore_color.rgb = bg
    r.line.color.rgb = edge; r.line.width = Pt(edge_w)
    tf = r.text_frame
    tf.margin_left = Emu(45720); tf.margin_right = Emu(45720)
    tf.margin_top = Emu(27432); tf.margin_bottom = Emu(27432)
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    lines = s.split("\n")
    p = tf.paragraphs[0]
    p.alignment = {"l": PP_ALIGN.LEFT, "c": PP_ALIGN.CENTER,
                   "r": PP_ALIGN.RIGHT}[align]
    run = p.add_run(); run.text = lines[0]
    run.font.size = Pt(size); run.font.bold = bold
    run.font.color.rgb = fg; run.font.name = family
    for extra in lines[1:]:
        p = tf.add_paragraph()
        p.alignment = {"l": PP_ALIGN.LEFT, "c": PP_ALIGN.CENTER,
                       "r": PP_ALIGN.RIGHT}[align]
        run = p.add_run(); run.text = extra
        run.font.size = Pt(size); run.font.bold = bold
        run.font.color.rgb = fg; run.font.name = family
    return r

def arrow(x1, y1, x2, y2, *, color=RAIL, width=1.25, dashed=False,
          head=True):
    conn = slide.shapes.add_connector(1, x1, y1, x2, y2)
    conn.line.color.rgb = color
    conn.line.width = Pt(width)
    if dashed:
        ln = conn.line._get_or_add_ln()
        prst = etree.SubElement(ln, qn("a:prstDash"))
        prst.set("val", "dash")
    if head:
        ln = conn.line._get_or_add_ln()
        tail = etree.SubElement(ln, qn("a:tailEnd"))
        tail.set("type", "triangle"); tail.set("w", "med"); tail.set("len", "med")
    return conn

def badge(x, y, w, h, s, color):
    r = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    r.fill.solid(); r.fill.fore_color.rgb = color
    r.line.fill.background()
    tf = r.text_frame
    tf.margin_left=Emu(0); tf.margin_right=Emu(0)
    tf.margin_top=Emu(0); tf.margin_bottom=Emu(0)
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
    run = p.add_run(); run.text = s
    run.font.size = Pt(10); run.font.bold = True
    run.font.color.rgb = RGBColor(0xFF,0xFF,0xFF)
    run.font.name = "Consolas"

# ── Title bar ─────────────────────────────────────────────────────────────
text(Inches(0.4), Inches(0.2), Inches(12.6), Inches(0.4),
     "Node2Shell  CVE-2026-111497  —  real-vs-crash attack paths, where the sensor hooks, what it catches",
     size=16, bold=True, color=INK, family="Calibri")
text(Inches(0.4), Inches(0.58), Inches(12.6), Inches(0.3),
     "Both paths go through the same six BROTLI_NOINLINE wrappers. Hook location is fine; the current predicate only matches a theoretical branch. Fixes shown in green.",
     size=9.5, color=FAINT, family="Calibri")

# ── Shared stack (top rail, converges to CommandBegin) ────────────────────
# Common chain across top
shared = [
    "POST /…  Content-Encoding: br",
    "nginx proxy_pass      (optional)",
    "Node.js http parser",
    "zlib.createBrotliDecompress",
    "BrotliDecoderDecompressStream",
    "ProcessCommandsInternal",
    "CommandBegin:\n  if (bl[1]==0) BROTLI_SAFE(DecodeCommandBlockSwitch)",
]
y0 = Inches(1.05)
bx = Inches(0.4); bw = Inches(5.3); bh = Inches(0.40); gap = Inches(0.08)
by = y0
for i, s in enumerate(shared[:6]):
    box(bx, by, bw, bh, s, size=10, bg=BOX)
    by_next = by + bh + gap
    arrow(bx + bw/2, by + bh, bx + bw/2, by_next, color=RAIL, width=0.9)
    by = by_next
# Bigger "CommandBegin check + wrapper call" box -- this is the branch point
by_branch = by
box(bx, by_branch, bw, Inches(0.80),
    "CommandBegin:  if (bl[tree]==0) BROTLI_SAFE(SafeDecodeCommandBlockSwitch)\n"
    "wrapper is the ONLY symbol a uprobe can see; the branch inside is inlined",
    size=10, bg=BOX, bold=True)

# N2S badge at the wrapper call (shared hook point)
badge(bx + bw - Inches(0.65), by_branch + Inches(0.10),
      Inches(0.55), Inches(0.26), "N2S", HOOK)
text(bx + bw + Inches(0.1), by_branch + Inches(0.10),
     Inches(2.3), Inches(0.20),
     "← sensor uprobe fires HERE on both paths", size=9, color=HOOK)
text(bx + bw + Inches(0.1), by_branch + Inches(0.32),
     Inches(2.3), Inches(0.40),
     "current predicate: nbt[tree] <= 1 (never true on reachable streams)",
     size=9, color=MISS)
text(bx + bw + Inches(0.1), by_branch + Inches(0.54),
     Inches(2.3), Inches(0.20),
     "proposed add: safe ∧ ret==FALSE ∧ bl[tree]==0 @exit  (catches BOTH)",
     size=9, color=CATCH)

# ── Split into two columns below the branch ────────────────────────────────
y_split = by_branch + Inches(1.00)
col_w = Inches(5.3); col_gap = Inches(0.4)
Lx = Inches(0.4); Rx = Inches(0.4) + col_w + col_gap

# LEFT column header
box(Lx, y_split, col_w, Inches(0.35),
    "REAL-WORLD PATH  (public PoC + streaming decoder)",
    size=10.5, bold=True, bg=HOOK, fg=RGBColor(0xFF,0xFF,0xFF), edge=HOOK)

# RIGHT column header
box(Rx, y_split, col_w, Inches(0.35),
    "OUR cve-crash PATH  (same bytes, no app error handler)",
    size=10.5, bold=True, bg=BUG, fg=RGBColor(0xFF,0xFF,0xFF), edge=BUG)

# Chain in each column
left_steps = [
    ("DecodeBlockTypeAndLength {inlined}\n  reads block-type, block-length Huffman",
     True),
    ("stream is short → ReadSymbol fails\nreturns BROTLI_FALSE", True),
    ("BROTLI_SAFE sees FALSE → sets NEEDS_MORE_INPUT\nSAVES STATE at COMMAND_BEGIN, bl[1] still 0", False),
    ("decoder loops: resume → block_length[1]==0 →\nSafeDecodeCommandBlockSwitch AGAIN (& again…)", False),
    ("brotli 1.2.0 (Node 26.8.2):\n  copy-tail path B overflows buffer.u8 →\n  overwrites ringbuffer with attacker bytes →\n  SIGSEGV / RCE on next ringbuffer[pos] = lit",
     False),
]

right_steps = [
    ("DecodeBlockTypeAndLength {inlined}\n  reads block-type, block-length Huffman",
     True),
    ("stream is short → ReadSymbol fails\nreturns BROTLI_FALSE", True),
    ("BROTLI_SAFE sees FALSE → sets NEEDS_MORE_INPUT\nSAVES STATE at COMMAND_BEGIN, bl[1] still 0", False),
    ("Node consumer: no more body bytes to feed\n  streaming decoder gives up: NEEDS_MORE_INPUT\n  → emits 'error' event on the decompressor",
     False),
    ("application has NO .on('error') on the decomp\n  → uncaughtException → process.exit(137)\n  worker dies, container exits",
     False),
]

def column(xc, steps, trailing_bug_color):
    y = y_split + Inches(0.45)
    for s, inlined in steps:
        h = Inches(0.95)
        is_last = (s is steps[-1][0])
        edge = trailing_bug_color if is_last else BOX_EDGE
        box(xc, y, col_w, h, s, size=9.5,
            edge=edge, edge_w=(2.0 if is_last else 0.75))
        y_next = y + h + Inches(0.06)
        if y_next + Inches(0.3) < Inches(7.3):
            arrow(xc + col_w/2, y + h,
                  xc + col_w/2, y_next,
                  color=RAIL, width=0.9, dashed=inlined)
        y = y_next
    return y

column(Lx, left_steps, BUG)
column(Rx, right_steps, BUG)

# ── Legend / footnote ─────────────────────────────────────────────────────
fy = Inches(7.08)
text(Inches(0.4), fy, Inches(12.6), Inches(0.35),
     "dashed = inlined inside caller   •   solid = state saved/returned to caller   •   N2S badge = where the uprobe fires on both paths (same six wrappers)",
     size=8.5, color=FAINT, family="Calibri")

out = "setup/defenses/sensors/node2shell_sensor/node2shell-attack-paths.pptx"
prs.save(out)
print(f"wrote {out}")
