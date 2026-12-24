// SPDX-License-Identifier: GPL-2.0
/*
 * node2shell_sensor BPF object -- v3: block-switch-wrapper hook.
 *
 * CVE-2026-111497 ("Node2Shell").  The bug lives inside
 * DecodeBlockTypeAndLength:
 *     if (max_block_type <= 1) return BROTLI_FALSE;
 * where max_block_type = s->num_block_types[tree_type].  The caller
 * (ProcessCommandsInternal) reaches this via one of six NOINLINE
 * wrappers -- three trees x {non-safe, safe} -- only when
 * s->block_length[tree_type] has just reached 0.  So bl[tree]==0 is a
 * function-call INVARIANT at wrapper entry.
 *
 * TWO PREDICATES.  The theoretical CVE branch (`nbt[tree] <= 1 ->
 * BROTLI_FALSE`) and the real-world streaming infinite-loop path both
 * reach the same six wrappers.  We fire on either.
 *
 *   Predicate 1 (`sig = 1`, ORIGINAL):
 *      At wrapper entry, read nbt[tree].  If <= 1, this call is about
 *      to take the exact bug branch -- fire.  Block action: write
 *      nbt[tree] = 2 so the branch isn't taken; the decoder reads the
 *      next block type from the stream and fails with a clean Brotli
 *      format error (surfaces to node:zlib -> Express -> HTTP 400).
 *      Empirically never satisfied on reachable streams -- see
 *      demo/TRIGGER-STREAM-STATUS.md algebra proof.  Kept because it
 *      matches the vulnerability's canonical description and is
 *      effectively free to check.
 *
 *   Predicate 2 (`sig = 2`, ADDED 2026-11-17):
 *      SAFE-variant wrapper fired >= N times in rapid succession on
 *      the same TID with the same BrotliDecoderState pointer.  This is
 *      the signature of the CVE's save-state-on-false bug: when
 *      DecodeBlockTypeAndLength returns BROTLI_FALSE from either the
 *      <=1 branch OR a bit-reader truncation, the BROTLI_SAFE macro
 *      misinterprets FALSE as NEEDS_MORE_INPUT, saves state at
 *      COMMAND_BEGIN with bl[tree] still 0, and the next
 *      DecompressStream resume re-enters CommandBegin -> bl[tree]==0 ->
 *      wrapper again.  The real-world public PoC exhibits this and the
 *      current test harness emits ~16 back-to-back calls per request.
 *      Block action: write bl[tree] = 1 so the next CommandBegin check
 *      skips the switch call, the decoder reads the next command
 *      normally, hits whatever format error the real stream has, and
 *      the loop terminates -- no infinite retry, no OOB write.
 *
 * On a PATCHED Node (22.23.4+, 24.22.1+, 26.12.1+) the fix turns
 * BROTLI_FALSE from the <=1 branch into BROTLI_DECODER_ERROR_FORMAT_
 * BLOCK_SWITCH (-17) which BROTLI_SAFE_WITH_STATUS propagates cleanly;
 * no save-state loop, so predicate 2's rate threshold isn't reached.
 * That's the real patched-Node negative control.
 *
 * All six wrappers (3 x non-safe + 3 x safe) are __attribute__((noinline))
 * in brotli, so the compiler must emit them as real symbols -- verified
 * on Node 20.20.2, 22.22.0, 24.22.0, 26.8.2 bundled brotli
 * 1.0.9/1.1.0/1.2.0/1.2.0.  The wrapper's single argument
 * (BrotliDecoderState* s) is in %rdi, i.e. BPF_UPROBE's arg0.
 */
#include "sensor_bpf.h"

char LICENSE[] SEC("license") = "GPL";

/* Set by userspace before load.  num_block_types_offset points at
 * num_block_types[0]; each element is 8 bytes (brotli_reg_t = uint64_t
 * on 64-bit targets).  block_length_offset / state_offset are kept for
 * log context only -- the sensor's decision depends on num_block_types
 * alone. */
const volatile __u32 state_offset             = 0;
const volatile __u32 num_block_types_offset   = 0;
const volatile __u32 block_length_offset      = 0;

SENSOR_DEFINE_SERVER_MAPS()
SENSOR_SERVER_PROGS()

/* Runtime mode: 0 = detect, 1 = block. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} cfg SEC(".maps");

/* Per-match event */
struct node2shell_event {
    __u64 ts_ns;
    __u32 tgid;
    __u32 uid;
    __u8  mode_observed;
    __u8  trigger_tree;       /* 0 = literal, 1 = command, 2 = distance */
    __u8  which_variant;      /* 0 = non-safe wrapper, 1 = safe wrapper */
    __u8  signal;             /* 1 = nbt<=1, 2 = safe-wrapper loop        */
    __s32 write_ret;
    __u32 state_value;
    __u64 num_block_types[3];
    __u64 block_length[3];
    char  comm[TASK_COMM_LEN];
    __u8  has_server;
    __u8  attr_src;
    __u8  _pad1[2];
    __u32 ancestor_pid;
    char  ancestor_comm[TASK_COMM_LEN];
    struct sensor_peer peer;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} events SEC(".maps");

/* Predicate 2 state -- the deterministic save-state-loop signature:
 * a safe-variant wrapper entered, its uretprobe observed that
 * block_length[tree] was STILL 0 at exit (i.e. the wrapper did not
 * read a new block-length -- either took the CVE's <=1 branch or
 * tripped a CheckInputAmount), and then the SAME (state_ptr, tree)
 * triggered another safe-wrapper entry without any successful
 * wrapper call in between.
 *
 * `safe_failed` marks decoder-state instances whose last safe-wrapper
 * fire exited with bl[tree] still 0.  The next entry on the same
 * state_ptr clears the mark AND fires sig=2; a successful wrapper
 * (bl[tree] != 0 at exit) also clears the mark without firing.
 *
 * Key = state_ptr; one entry per decoder instance currently in the
 * stuck path.  TID is NOT part of the key because node:zlib runs the
 * brotli decoder on a libuv worker thread pool and the same decoder
 * state can resume on a different worker across chunks -- what stays
 * constant across the save-state loop is the BrotliDecoderState*
 * pointer itself. */
struct safe_failed_val {
    __u8 tree;
    __u8 fired;            /* 1 once we've emitted an event for this run */
    __u8 _pad[6];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);           /* state_ptr as uint64 */
    __type(value, struct safe_failed_val);
} safe_failed SEC(".maps");

/* Per-task stash so the uretprobe can read back the (state_ptr, tree)
 * it saw at entry.  Keyed by TID because the kernel's uretprobe
 * trampoline fires per-thread; one slot per Safe-variant invocation
 * depth (always 1 for brotli -- the wrappers don't recurse). */
struct safe_entry_ctx {
    __u64 state_ptr;
    __u8  tree;
    __u8  _pad[7];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);           /* tid */
    __type(value, struct safe_entry_ctx);
} safe_ctx SEC(".maps");

static __always_inline __u8 current_mode(void) {
    __u32 k = 0;
    __u8 *v = bpf_map_lookup_elem(&cfg, &k);
    return v ? *v : 0;
}

/* Shared check: at entry to a block-switch wrapper, read the state
 * struct, evaluate both predicates, maybe emit event, maybe block.
 * Returns 1 if the event was emitted, 0 otherwise. */
static __always_inline int check_blockswitch(void *state_ptr,
                                             __u8 tree, __u8 variant)
{
    if (!state_ptr || !num_block_types_offset) return 0;

    __u64 nbt[3] = {}, bl[3] = {};
    __u32 st = 0;
    if (bpf_probe_read_user(&st, sizeof(st),
            (char *)state_ptr + state_offset) < 0) return 0;
    if (bpf_probe_read_user(nbt, sizeof(nbt),
            (char *)state_ptr + num_block_types_offset) < 0) return 0;
    if (bpf_probe_read_user(bl, sizeof(bl),
            (char *)state_ptr + block_length_offset) < 0) return 0;

    __u64 nbt_t;
    if (tree == 0)      nbt_t = nbt[0];
    else if (tree == 1) nbt_t = nbt[1];
    else                nbt_t = nbt[2];

    /* -- Predicate 1: the canonical CVE branch -- */
    __u8 match_p1 = (nbt_t <= 1);

    /* -- Predicate 2: deterministic save-state loop signature.  Only
     * safe variants participate -- the non-safe wrappers run in the
     * fast path and never get re-entered after a failure.  We fire if
     * `safe_failed` carries an entry for this decoder state, meaning
     * the PREVIOUS safe-wrapper fire for the same state left bl[tree]
     * still 0 at exit.  The uretprobe below populates / clears
     * safe_failed based on observed exit-time bl[tree]. */
    __u8 match_p2 = 0;
    if (variant == 1) {
        __u64 sk = (__u64)(unsigned long)state_ptr;
        struct safe_failed_val *sf = bpf_map_lookup_elem(&safe_failed, &sk);
        if (sf && sf->tree == tree && !sf->fired) {
            match_p2 = 1;
            sf->fired = 1;      /* dedup: only ONE event per save-state run */
        }
        /* Stash entry context for the matching uretprobe. */
        __u32 tid = (__u32)(bpf_get_current_pid_tgid() & 0xFFFFFFFF);
        struct safe_entry_ctx ctx = { .state_ptr = sk, .tree = tree };
        bpf_map_update_elem(&safe_ctx, &tid, &ctx, BPF_ANY);
    }

    if (!match_p1 && !match_p2) return 0;

    __u8 mode = current_mode();
    __s32 wret = -1;
    if (mode == 1) {
        if (match_p1) {
            /* Block action for P1: write nbt[tree] = 2 so the
             * inlined DecodeBlockTypeAndLength takes the non-vulnerable
             * path.  Format error propagates to node:zlib -> HTTP 400.
             * No infinite loop, no OOB. */
            __u64 safe = 2;
            wret = (__s32)bpf_probe_write_user(
                (char *)state_ptr + num_block_types_offset +
                    ((__u64)tree * 8),
                &safe, sizeof(safe));
        } else {
            /* Block action for P2: write bl[tree] = 1 so the next
             * CommandBegin check skips the wrapper call entirely.  The
             * decoder reads the next command / command-length pair as
             * normal and hits whatever real format error the stream
             * has, returning the error up to node:zlib.  Loop broken. */
            __u64 one = 1;
            wret = (__s32)bpf_probe_write_user(
                (char *)state_ptr + block_length_offset +
                    ((__u64)tree * 8),
                &one, sizeof(one));
        }
    }

    struct node2shell_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    e->ts_ns = bpf_ktime_get_ns();
    e->tgid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->mode_observed = mode;
    e->trigger_tree = tree;
    e->which_variant = variant;
    e->signal = match_p1 ? 1 : 2;
    e->write_ret = wret;
    e->state_value = st;
    __builtin_memcpy(e->num_block_types, nbt, sizeof(nbt));
    __builtin_memcpy(e->block_length,    bl,  sizeof(bl));
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    /* Peer attribution */
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 anc_pid = 0;
    __u8 attr_src = ATTR_NONE;
    struct sensor_server_info *si =
        sensor_find_server(&server_tids, &server_pids, task,
                           &anc_pid, &attr_src);
    e->attr_src = attr_src;
    if (si) {
        e->has_server = 1;
        e->ancestor_pid = anc_pid;
        __builtin_memcpy(&e->peer, &si->peer, sizeof(e->peer));
        __builtin_memcpy(e->ancestor_comm, si->comm, TASK_COMM_LEN);
    } else {
        e->has_server = 0;
        e->ancestor_pid = 0;
        __builtin_memset(&e->peer, 0, sizeof(e->peer));
        e->ancestor_comm[0] = '\0';
    }
    e->_pad1[0] = e->_pad1[1] = 0;

    bpf_ringbuf_submit(e, 0);
    return 1;
}

/* Six uprobes -- three trees x {non-safe, safe}.  Each wrapper's arg0
 * is BrotliDecoderState* s. */

SEC("uprobe")
int BPF_UPROBE(uprobe_DecodeLiteralBlockSwitch, void *state_ptr) {
    check_blockswitch(state_ptr, 0, 0);
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_SafeDecodeLiteralBlockSwitch, void *state_ptr) {
    check_blockswitch(state_ptr, 0, 1);
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_DecodeCommandBlockSwitch, void *state_ptr) {
    check_blockswitch(state_ptr, 1, 0);
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_SafeDecodeCommandBlockSwitch, void *state_ptr) {
    check_blockswitch(state_ptr, 1, 1);
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_DecodeDistanceBlockSwitch, void *state_ptr) {
    check_blockswitch(state_ptr, 2, 0);
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_SafeDecodeDistanceBlockSwitch, void *state_ptr) {
    check_blockswitch(state_ptr, 2, 1);
    return 0;
}

/* -- Uretprobe exit handlers for the three SAFE variants.  The
 * deterministic CVE signal: wrapper returned 0 AND bl[tree] still 0
 * at exit.  Zero is BROTLI_FALSE on unpatched (BROTLI_BOOL return) and
 * is only emitted when the wrapper failed via either the <=1 branch
 * OR a CheckInputAmount/SafeReadSymbol truncation -- both leave
 * bl[tree] unchanged.  On the PATCHED release the wrapper's return
 * type is BrotliDecoderErrorCode: 0 means BROTLI_DECODER_SUCCESS (bl
 * got updated, so bl[tree] != 0); the CVE's former <=1 branch now
 * returns -17 (FORMAT_BLOCK_SWITCH); truncation returns +2
 * (NEEDS_MORE_INPUT).  So "ret==0 AND bl[tree]==0" is TRUE exclusively
 * on the unpatched decoder's save-state failure.
 *
 * When that pair is observed, mark the decoder state (state_ptr,
 * tree) in safe_failed.  The NEXT safe-wrapper entry on the same
 * state fires sig=2.  A successful wrapper (bl[tree] != 0) OR a
 * non-zero return (patched error code / NEEDS_MORE_INPUT) clears the
 * mark.  Two consecutive ret==0+bl==0 fires on the same state is the
 * save-state infinite-loop signature. */
static __always_inline int update_safe_failed_on_exit(long ret)
{
    if (!block_length_offset) return 0;
    __u32 tid = (__u32)(bpf_get_current_pid_tgid() & 0xFFFFFFFF);
    struct safe_entry_ctx *ctx = bpf_map_lookup_elem(&safe_ctx, &tid);
    if (!ctx) return 0;

    __u64 bl[3] = {};
    if (bpf_probe_read_user(bl, sizeof(bl),
            (char *)(unsigned long)ctx->state_ptr + block_length_offset) < 0) {
        bpf_map_delete_elem(&safe_ctx, &tid);
        return 0;
    }
    __u64 bl_t;
    if      (ctx->tree == 0) bl_t = bl[0];
    else if (ctx->tree == 1) bl_t = bl[1];
    else                     bl_t = bl[2];

    __u64 sk = ctx->state_ptr;
    /* Only (ret==0 AND bl_t==0) marks safe_failed.  Any other combination
     * means either the wrapper succeeded (patched success) or the wrapper
     * returned a proper error code that the caller will NOT retry
     * (patched FORMAT_BLOCK_SWITCH, patched NEEDS_MORE_INPUT with no
     * more input).  Both are non-CVE cases. */
    if (ret == 0 && bl_t == 0) {
        struct safe_failed_val sfv = { .tree = ctx->tree };
        bpf_map_update_elem(&safe_failed, &sk, &sfv, BPF_ANY);
    } else {
        bpf_map_delete_elem(&safe_failed, &sk);
    }
    bpf_map_delete_elem(&safe_ctx, &tid);
    return 0;
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_SafeDecodeLiteralBlockSwitch, long ret) {
    return update_safe_failed_on_exit(ret);
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_SafeDecodeCommandBlockSwitch, long ret) {
    return update_safe_failed_on_exit(ret);
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_SafeDecodeDistanceBlockSwitch, long ret) {
    return update_safe_failed_on_exit(ret);
}
