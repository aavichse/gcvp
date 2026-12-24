/* node2shell_sensor loader.
 *
 * Scans /proc/<pid>/root/<node-exe-path> for every running node process on
 * the host (including those inside Docker containers via the /proc/<pid>/root
 * overlay), resolves BrotliDecoderDecompressStream's file offset in each
 * distinct binary, and attaches a uprobe.  The BPF program inspects the first
 * 16 bytes of each decode input against a signature DB and, in block mode,
 * flips the first byte so the decoder rejects the stream (HTTP 400, no RCE).
 *
 * Signature DB is loaded from a text file (one hex-encoded 16-byte prefix per
 * line, '#'-comments allowed) via --sig-file; defaults to
 * /etc/ai-counter-sec/node2shell-sigs.hex.  A --node-container-filter regex
 * restricts which containers' node binaries get hooked (default: empty =
 * every node).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <ctype.h>
#include <dirent.h>
#include <time.h>
#include <errno.h>
#include <regex.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#include "symres.h"
#include "sensor_abi.h"

#define MAX_BINS 16
#define HOOKS_PER_BIN 6
/* MAX_BINS * HOOKS_PER_BIN uprobe links + up to 8 server-attribution hooks
 * from SENSOR_SERVER_PROGS(). */
static struct bpf_link *links[MAX_BINS * HOOKS_PER_BIN + 8];
static int n_links;
static volatile int stop;
static void on_sig(int s) { (void)s; stop = 1; }

/* Optional container-name regex.  Empty = attach to every node process. */
static regex_t container_filter;
static int container_filter_active;

static int pid_in_allowed_container(int pid)
{
    if (!container_filter_active) return 1;
    char cg_path[64];
    snprintf(cg_path, sizeof(cg_path), "/proc/%d/cgroup", pid);
    FILE *f = fopen(cg_path, "r");
    if (!f) return 0;
    char line[512], cid[128] = {0};
    while (fgets(line, sizeof(line), f)) {
        char *p = strstr(line, "docker");
        if (!p) continue;
        p += 6;
        while (*p == '-' || *p == '/' || *p == '.') p++;
        int i = 0;
        while (i < (int)sizeof(cid) - 1 && isxdigit((unsigned char)p[i])) {
            cid[i] = p[i]; i++;
        }
        cid[i] = 0;
        if (i >= 12) break;
        cid[0] = 0;
    }
    fclose(f);
    if (!cid[0]) return 0;

    char cmd[256], name[256] = {0};
    snprintf(cmd, sizeof(cmd),
             "docker inspect --format '{{.Name}}' %s 2>/dev/null", cid);
    FILE *p = popen(cmd, "r");
    if (!p) return 0;
    if (!fgets(name, sizeof(name), p)) { pclose(p); return 0; }
    pclose(p);
    char *s = name;
    while (*s == '/') s++;
    char *nl = strchr(s, '\n');
    if (nl) *nl = 0;
    if (!*s) return 0;
    return regexec(&container_filter, s, 0, NULL, 0) == 0;
}

/* One node binary to instrument.  Dedupe by host-visible path. */
struct node_target {
    int  pid;
    char path[256];
};

static int already_seen(struct node_target *v, int n, const char *path) {
    for (int i = 0; i < n; i++) if (!strcmp(v[i].path, path)) return 1;
    return 0;
}

/* Walk /proc; for each PID, read /proc/<pid>/exe and keep processes whose
 * executable basename contains "node" (matches /usr/bin/node,
 * /usr/local/bin/node, /opt/node-XXX/bin/node, /usr/bin/nodejs, ...).
 *
 * Filtering on `exe` instead of `comm` is deliberate: Node renames its
 * main thread to "MainThread" via pthread_setname_np in some init paths,
 * so /proc/<pid>/comm is not a reliable indicator of a Node process.
 * The exe path is authoritative. */
/* Accept exactly "node", "nodejs", "node-X[...]" or "node.X[...]".
 * Reject anything else that starts with "node" (like "node2shell_sensor"). */
static int basename_is_node(const char *path)
{
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (strncmp(base, "node", 4) != 0) return 0;
    char c = base[4];
    if (c == 0) return 1;                      /* exactly "node" */
    if (!strcmp(base + 4, "js")) return 1;     /* exactly "nodejs" */
    if (c == '-' || c == '.') return 1;        /* "node-20", "node.v24" */
    return 0;
}

static int scan_node_targets(struct node_target *out)
{
    DIR *proc = opendir("/proc");
    if (!proc) return 0;
    struct dirent *de;
    int n = 0;
    while ((de = readdir(proc)) && n < MAX_BINS) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        int pid = atoi(de->d_name);

        /* Read the exe symlink to find the in-container path. */
        char exe_link[64], exe_target[256];
        snprintf(exe_link, sizeof(exe_link), "/proc/%d/exe", pid);
        ssize_t r = readlink(exe_link, exe_target, sizeof(exe_target) - 1);
        if (r <= 0) continue;
        exe_target[r] = 0;
        /* Some kernels suffix " (deleted)" on removed binaries; strip. */
        char *del = strstr(exe_target, " (deleted)");
        if (del) *del = 0;
        if (!basename_is_node(exe_target)) continue;

        if (!pid_in_allowed_container(pid)) continue;

        /* For host processes, the plain exe path is reachable directly.
         * For container processes, we wrap through /proc/<pid>/root/
         * which the kernel treats as a separate inode -- perf_event_open
         * on that wrapped path returns "Exec format error" for host
         * processes because it can't match the uprobe's inode to the
         * running process's mmap.  So: try the plain path first; fall
         * back to the /proc wrapper only when the plain path isn't
         * reachable from here (i.e., the binary lives inside a
         * container's filesystem that isn't mounted on the host). */
        char host_path[256];
        struct stat st;
        if (stat(exe_target, &st) == 0) {
            snprintf(host_path, sizeof(host_path), "%s", exe_target);
        } else {
            snprintf(host_path, sizeof(host_path),
                     "/proc/%d/root%s", pid, exe_target);
            if (stat(host_path, &st) < 0) continue;
        }

        if (already_seen(out, n, host_path)) continue;
        out[n].pid = pid;
        strncpy(out[n].path, host_path, sizeof(out[n].path) - 1);
        out[n].path[sizeof(out[n].path) - 1] = 0;
        n++;
    }
    closedir(proc);
    return n;
}

/* ---- Event struct MUST match the kernel-side layout ---- */
struct node2shell_event {
    unsigned long long ts_ns;
    unsigned int tgid, uid;
    unsigned char mode_observed;
    unsigned char trigger_tree;
    unsigned char which_variant;
    unsigned char signal;          /* 1 = nbt<=1, 2 = safe-wrapper loop */
    int write_ret;
    unsigned int state_value;
    unsigned long long num_block_types[3];
    unsigned long long block_length[3];
    char comm[16];
    unsigned char has_server;
    unsigned char attr_src;
    unsigned char _pad1[2];
    unsigned int ancestor_pid;
    char ancestor_comm[16];
    struct sensor_peer peer;
};

static void format_peer(const struct sensor_peer *p, char *out, size_t outlen)
{
    snprintf(out, outlen, "?");
    if (p->is_v6) {
        char ip[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, p->addr6, ip, sizeof(ip)))
            snprintf(out, outlen, "[%s]:%u", ip, p->port);
    } else if (p->addr) {
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &p->addr, ip, sizeof(ip));
        snprintf(out, outlen, "%s:%u", ip, p->port);
    }
}

static const char *attr_str(unsigned char a)
{
    switch (a) {
        case ATTR_TID:      return "tid";
        case ATTR_ANCESTRY: return "ancestry";
        default:            return "none";
    }
}

static int handle_event(void *ctx, void *data, size_t sz)
{
    (void)ctx;
    if (sz < sizeof(struct node2shell_event)) return 0;
    struct node2shell_event *e = data;

    char ts[40]; time_t t = time(NULL); struct tm tm; gmtime_r(&t, &tm);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm);
    const char *mstr = e->mode_observed == 1 ? "block" : "detect";

    char peer[64] = "?";
    if (e->has_server) format_peer(&e->peer, peer, sizeof(peer));

    const char *tree_name = e->trigger_tree == 0 ? "literal"
                          : e->trigger_tree == 1 ? "command" : "distance";
    const char *variant = e->which_variant ? "safe" : "nonsafe";
    const char *sig_name = e->signal == 2 ? "safe-loop" : "nbt<=1";
    char p_sig[160];
    snprintf(p_sig, sizeof p_sig,
             "sig=%u(%s) nbt=[%llu,%llu,%llu] bl=[%llu,%llu,%llu]",
             e->signal, sig_name,
             e->num_block_types[0], e->num_block_types[1],
             e->num_block_types[2],
             e->block_length[0], e->block_length[1], e->block_length[2]);
    if (e->has_server) {
        printf("%s node2shell_sensor uid=%u comm=%s tgid=%u "
               "server=%s(%u) peer=%s attr=%s "
               "mode=%s hook=%s(%s) state=0x%x %s write_ret=%d\n",
               ts, e->uid, e->comm, e->tgid,
               e->ancestor_comm, e->ancestor_pid, peer, attr_str(e->attr_src),
               mstr, tree_name, variant, e->state_value,
               p_sig, e->write_ret);
    } else {
        printf("%s node2shell_sensor uid=%u comm=%s tgid=%u "
               "server=? peer=? attr=none "
               "mode=%s hook=%s(%s) state=0x%x %s write_ret=%d\n",
               ts, e->uid, e->comm, e->tgid,
               mstr, tree_name, variant, e->state_value,
               p_sig, e->write_ret);
    }
    fflush(stdout);
    return 0;
}

/* Statically derive BrotliDecoderState field offsets from a Node binary by
 * disassembling two tiny Brotli internal functions and matching the
 * compiler's emitted patterns to known Brotli source semantics.  Returns 0
 * on success.  See demo/derive_offsets.py for the standalone equivalent and
 * PLAN.md §10.1 for the empirical evidence (offsets identical across
 * tested builds). */
struct state_offsets {
    unsigned int state_offset;
    unsigned int num_block_types_offset;
    unsigned int block_length_offset;
};

#include "derive_state_offsets_dyn.h"

/* Wrapper: try the dynamic (CPU-execution) deriver first, then fall
 * back to the static objdump-pattern derive_offsets() below.  Dynamic
 * derivation runs BrotliDecoderStateMetablockBegin in our own process
 * against a scratch buffer and scans the result for a known fingerprint
 * -- compiler-codegen-agnostic by construction.  See
 * derive_state_offsets_dyn.c for the mechanism. */
static int derive_offsets(const char *, struct state_offsets *);

static int derive_offsets_preferred(const char *node_path,
                                    struct state_offsets *o)
{
    struct dyn_state_offsets d;
    char err[256] = {0};
    if (derive_state_offsets_dyn(node_path, &d, err, sizeof err) == 0) {
        o->state_offset             = d.state_offset;
        o->num_block_types_offset   = d.num_block_types_offset;
        o->block_length_offset      = d.block_length_offset;
        fprintf(stderr,
            "  derived offsets (dyn) for %s: state=0x%x nbt=0x%x bl=0x%x\n",
            node_path, o->state_offset,
            o->num_block_types_offset, o->block_length_offset);
        return 0;
    }
    fprintf(stderr, "  dyn deriver failed on %s: %s; trying objdump fallback\n",
            node_path, err);
    return derive_offsets(node_path, o);
}

static int run_objdump(const char *node_path, const char *symbol,
                       char *out, size_t outlen)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "objdump -d --disassemble=%s %s 2>/dev/null", symbol, node_path);
    FILE *p = popen(cmd, "r");
    if (!p) return -1;
    size_t n = fread(out, 1, outlen - 1, p);
    out[n] = 0;
    pclose(p);
    return 0;
}

static int parse_hex(const char *s, unsigned int *out)
{
    unsigned int v = 0;
    int digits = 0;
    while ((*s >= '0' && *s <= '9') ||
           (*s >= 'a' && *s <= 'f') ||
           (*s >= 'A' && *s <= 'F')) {
        char c = *s++;
        unsigned nib = (c >= '0' && c <= '9') ? c - '0' :
                       (c >= 'a' && c <= 'f') ? c - 'a' + 10 :
                                                c - 'A' + 10;
        v = (v << 4) | nib;
        digits++;
        if (digits > 8) return -1;
    }
    if (digits == 0) return -1;
    *out = v;
    return 0;
}

/* Find the first occurrence of "<prefix>0x<HEX>(%rdi)" in buf and return
 * the hex value.  Returns 0 on success, -1 if not found. */
static int find_rdi_offset(const char *buf, const char *prefix, unsigned int *out)
{
    const char *p = buf;
    while ((p = strstr(p, prefix)) != NULL) {
        p += strlen(prefix);
        if (p[0] == '0' && p[1] == 'x') {
            p += 2;
            unsigned int v;
            if (parse_hex(p, &v) == 0) {
                /* Next non-hex char should begin "(%rdi)" */
                const char *q = p;
                while ((*q >= '0' && *q <= '9') ||
                       (*q >= 'a' && *q <= 'f') ||
                       (*q >= 'A' && *q <= 'F')) q++;
                if (!strncmp(q, "(%rdi)", 6)) {
                    *out = v;
                    return 0;
                }
            }
        }
    }
    return -1;
}

static int derive_offsets(const char *node_path, struct state_offsets *o)
{
    static char buf[131072];
    unsigned int off;

    /* BrotliDecoderStateMetablockBegin: locates block_length[2] (last of
     * three uint32_t set to 1<<24) via the distinctive scalar
     *   `movq $0x1000000,<OFF>(%rdi)` instruction. */
    if (run_objdump(node_path, "BrotliDecoderStateMetablockBegin",
                    buf, sizeof(buf)) < 0) return -1;

    if (find_rdi_offset(buf, "movq   $0x1000000,", &off) < 0 &&
        find_rdi_offset(buf, "movq $0x1000000,",   &off) < 0) {
        fprintf(stderr, "  derive_offsets: block_length sentinel not found\n");
        return -1;
    }
    /* The sentinel `movq $0x1000000, 0x128(%rdi)` writes block_length[2] on a
     * 64-bit build.  `brotli_reg_t` is `uint64_t` on 64-bit targets, so each
     * array element is 8 bytes.  Layout per source (c/dec/state.h):
     *   brotli_reg_t block_length[3];      // 3 x 8B
     *   brotli_reg_t block_length_index;   // 8B
     *   brotli_reg_t num_block_types[3];   // 3 x 8B
     * So block_length[0] = sentinel - 16 (two 8B elements before block_length[2]),
     * num_block_types[0] = sentinel + 16 (one element past block_length[2],
     * past block_length_index). */
    o->block_length_offset = off - 16;
    o->num_block_types_offset = off + 16;

    /* BrotliDecoderIsUsed: single read of s->state */
    if (run_objdump(node_path, "BrotliDecoderIsUsed",
                    buf, sizeof(buf)) < 0) return -1;
    /* Pattern: `mov <OFF>(%rdi),%eax` or similar.  find_rdi_offset would
     * match the suffix "(%rdi)", but this is a LOAD not a store -- the
     * offset appears BEFORE "(%rdi)" in the same line.  Scan the buffer
     * for the first "0x<hex>(%rdi)" sequence following a "mov" mnemonic. */
    const char *line = buf;
    o->state_offset = 0xFFFFFFFF;
    while ((line = strchr(line, '\n')) != NULL) {
        line++;
        if (!strstr(line, "mov")) continue;
        const char *pct = strstr(line, "(%rdi)");
        if (!pct) continue;
        /* Walk back from "(%rdi)" to find the hex offset */
        const char *scan = pct - 1;
        while (scan > line && ((*scan >= '0' && *scan <= '9') ||
                                (*scan >= 'a' && *scan <= 'f') ||
                                (*scan >= 'A' && *scan <= 'F')))
            scan--;
        if (scan[0] == 'x' && scan[-1] == '0') {
            unsigned int v;
            if (parse_hex(scan + 1, &v) == 0) {
                o->state_offset = v;
                break;
            }
        }
    }
    if (o->state_offset == 0xFFFFFFFF) {
        fprintf(stderr, "  derive_offsets: state offset pattern not found\n");
        return -1;
    }

    fprintf(stderr, "  derived offsets for %s: state=0x%x nbt=0x%x bl=0x%x\n",
            node_path, o->state_offset, o->num_block_types_offset,
            o->block_length_offset);
    return 0;
}

int main(int argc, char **argv)
{
    const char *bpf_obj  = "/opt/ai-counter-sec/node2shell_sensor.bpf.o";
    const char *log_path = NULL;
    const char *container_re = "";
    int mode_block = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--bpf") && i+1 < argc) bpf_obj = argv[++i];
        else if (!strcmp(argv[i], "--mode") && i+1 < argc)
            mode_block = !strcmp(argv[++i], "block");
        else if (!strcmp(argv[i], "--log") && i+1 < argc) log_path = argv[++i];
        else if (!strcmp(argv[i], "--sig-file") && i+1 < argc) {
            i++;  /* ignored in generic-detection variant */
        }
        else if (!strcmp(argv[i], "--node-container-filter") && i+1 < argc)
            container_re = argv[++i];
        /* install.sh standard flags we silently accept */
        else if ((!strcmp(argv[i], "--warmup") || !strcmp(argv[i], "--rate-proc") ||
                  !strcmp(argv[i], "--rate-pair") || !strcmp(argv[i], "--max-log-bytes") ||
                  !strcmp(argv[i], "--stats-interval") || !strcmp(argv[i], "--ignorelist") ||
                  !strcmp(argv[i], "--bailouts") || !strcmp(argv[i], "--allow-cidrs") ||
                  !strcmp(argv[i], "--allow-ports") || !strcmp(argv[i], "--alert-ports") ||
                  !strcmp(argv[i], "--watch-comms")) && i+1 < argc) {
            i++;
        }
        else if (!strcmp(argv[i], "--no-tid-attribution") ||
                 !strcmp(argv[i], "--bpf-stats") ||
                 !strcmp(argv[i], "--drop-loopback") ||
                 !strcmp(argv[i], "--report-self-reexec") ||
                 !strcmp(argv[i], "--mitigate-oom-bailout")) {
            /* no-op boolean */
        }
        else {
            fprintf(stderr,
                    "usage: %s [--bpf <obj>] [--mode detect|block] [--log <path>]\n"
                    "         [--sig-file <path>] (default: /etc/ai-counter-sec/node2shell-sigs.hex)\n"
                    "         [--node-container-filter <regex>] (default: empty = every node)\n"
                    "         (also accepts install.sh standard flags as no-ops)\n",
                    argv[0]);
            return 2;
        }
    }

    if (container_re && *container_re) {
        if (regcomp(&container_filter, container_re,
                    REG_EXTENDED | REG_NOSUB) != 0) {
            fprintf(stderr, "bad --node-container-filter regex: %s\n", container_re);
            return 1;
        }
        container_filter_active = 1;
        fprintf(stderr, "node2shell_sensor: container filter = %s\n", container_re);
    } else {
        fprintf(stderr, "node2shell_sensor: no container filter (hooks every node)\n");
    }

    if (log_path) {
        FILE *lf = fopen(log_path, "a");
        if (!lf) { perror("open log"); return 1; }
        setvbuf(lf, NULL, _IOLBF, 0);
        if (dup2(fileno(lf), STDOUT_FILENO) < 0) {
            perror("dup2 log"); return 1;
        }
        fclose(lf);
    }

    /* Discover node binaries up-front so we can derive offsets from one of
     * them before the BPF object is loaded (rodata must be set pre-load). */
    struct node_target tgts[MAX_BINS];
    int nt = scan_node_targets(tgts);
    fprintf(stderr, "node2shell_sensor: found %d node binary target(s)\n", nt);
    if (nt == 0) {
        fprintf(stderr, "node2shell_sensor: no node processes running -- nothing to do\n");
        return 1;
    }

    /* Derive BrotliDecoderState field offsets by static disassembly on the
     * first valid binary.  Empirically these offsets are compiler-stable
     * across Node versions (see PLAN.md §10.1).  If a future build differs,
     * we'd need per-binary offsets + multiple BPF program clones -- flagged
     * as TODO. */
    struct state_offsets off;
    int derived = 0;
    for (int i = 0; i < nt && !derived; i++) {
        if (derive_offsets_preferred(tgts[i].path, &off) == 0) derived = 1;
    }
    if (!derived) {
        fprintf(stderr, "node2shell_sensor: could not derive struct offsets from any node\n");
        return 1;
    }

    struct bpf_object *obj = bpf_object__open_file(bpf_obj, NULL);
    if (!obj) { perror("open"); return 1; }

    /* Inject offsets into rodata BEFORE load.  Locate each variable by
     * NAME via BTF -- the BPF compiler can reorder rodata vs source
     * declaration order (typically alphabetical by name), so the old
     * "rodata_data[0..2] matches source order" assumption silently
     * crossed num_block_types_offset and block_length_offset at
     * runtime.  BTF datasec entries carry the real byte offset of each
     * variable; we use that. */
    {
        struct bpf_map *rodata = bpf_object__find_map_by_name(obj, "node2she.rodata");
        if (!rodata) {
            struct bpf_map *m;
            bpf_object__for_each_map(m, obj) {
                const char *n = bpf_map__name(m);
                if (n && strstr(n, "rodata")) { rodata = m; break; }
            }
        }
        if (!rodata) {
            fprintf(stderr, "node2shell_sensor: rodata map not found\n"); return 1;
        }
        size_t rodata_sz = 0;
        __u8 *rodata_bytes = bpf_map__initial_value(rodata, &rodata_sz);
        if (!rodata_bytes || rodata_sz < 12) {
            fprintf(stderr, "node2shell_sensor: rodata buffer too small (%zu)\n",
                    rodata_sz);
            return 1;
        }

        struct btf *btf = bpf_object__btf(obj);
        if (!btf) {
            fprintf(stderr, "node2shell_sensor: no BTF in object\n"); return 1;
        }
        __s32 ds_id = btf__find_by_name_kind(btf, ".rodata", BTF_KIND_DATASEC);
        if (ds_id < 0) {
            fprintf(stderr, "node2shell_sensor: no .rodata datasec in BTF\n");
            return 1;
        }
        const struct btf_type *dt = btf__type_by_id(btf, ds_id);
        const struct btf_var_secinfo *vsi = btf_var_secinfos(dt);
        int n = btf_vlen(dt);

        __u32 st_off_in_ro = (__u32)-1;
        __u32 nbt_off_in_ro = (__u32)-1;
        __u32 bl_off_in_ro = (__u32)-1;
        for (int i = 0; i < n; i++) {
            const struct btf_type *v =
                btf__type_by_id(btf, vsi[i].type);
            if (!v) continue;
            const char *name = btf__name_by_offset(btf, v->name_off);
            if (!name) continue;
            if (!strcmp(name, "state_offset"))
                st_off_in_ro = vsi[i].offset;
            else if (!strcmp(name, "num_block_types_offset"))
                nbt_off_in_ro = vsi[i].offset;
            else if (!strcmp(name, "block_length_offset"))
                bl_off_in_ro = vsi[i].offset;
        }
        if (st_off_in_ro == (__u32)-1 || nbt_off_in_ro == (__u32)-1 ||
            bl_off_in_ro == (__u32)-1) {
            fprintf(stderr, "node2shell_sensor: BTF missing offset vars "
                "(state=%u nbt=%u bl=%u)\n",
                st_off_in_ro, nbt_off_in_ro, bl_off_in_ro);
            return 1;
        }
        *(__u32 *)(rodata_bytes + st_off_in_ro)  = off.state_offset;
        *(__u32 *)(rodata_bytes + nbt_off_in_ro) = off.num_block_types_offset;
        *(__u32 *)(rodata_bytes + bl_off_in_ro)  = off.block_length_offset;
        fprintf(stderr, "node2shell_sensor: rodata set (sz=%zu) "
                "state=0x%x@+%u nbt=0x%x@+%u bl=0x%x@+%u\n",
                rodata_sz,
                off.state_offset, st_off_in_ro,
                off.num_block_types_offset, nbt_off_in_ro,
                off.block_length_offset, bl_off_in_ro);
    }

    if (bpf_object__load(obj)) {
        fprintf(stderr, "load: %s\n", strerror(errno)); return 1;
    }

    struct bpf_map *cfg = bpf_object__find_map_by_name(obj, "cfg");
    unsigned int key = 0; unsigned char val = mode_block ? 1 : 0;
    bpf_map_update_elem(bpf_map__fd(cfg), &key, &val, 0);
    fprintf(stderr, "node2shell_sensor: cfg.mode_block=%u\n", val);

    /* Six BPF uprobe programs, one per block-switch wrapper.
     * Some GCC/clang builds rename a function via -fipa-cp (constant
     * propagation) to "<name>.constprop.0" -- we try both forms. */
    struct hook_spec {
        const char *sym;
        const char *sym_alt;    /* optional fallback symbol name */
        const char *prog_name;
    };
    static const struct hook_spec hooks[] = {
        { "DecodeLiteralBlockSwitch",       NULL,
          "uprobe_DecodeLiteralBlockSwitch" },
        { "SafeDecodeLiteralBlockSwitch",   "SafeDecodeLiteralBlockSwitch.constprop.0",
          "uprobe_SafeDecodeLiteralBlockSwitch" },
        { "DecodeCommandBlockSwitch",       NULL,
          "uprobe_DecodeCommandBlockSwitch" },
        { "SafeDecodeCommandBlockSwitch",   "SafeDecodeCommandBlockSwitch.constprop.0",
          "uprobe_SafeDecodeCommandBlockSwitch" },
        { "DecodeDistanceBlockSwitch",      NULL,
          "uprobe_DecodeDistanceBlockSwitch" },
        { "SafeDecodeDistanceBlockSwitch",  "SafeDecodeDistanceBlockSwitch.constprop.0",
          "uprobe_SafeDecodeDistanceBlockSwitch" },
    };
    /* Uretprobes on the three Safe variants only.  Non-safe wrappers
     * don't form the save-state loop (they run in the fast path, a
     * failure propagates up without a retry), so the exit observation
     * isn't needed there.  Keeps steady-state probe count at 6+3. */
    struct retprobe_spec {
        const char *sym;
        const char *sym_alt;
        const char *prog_name;
    };
    static const struct retprobe_spec retprobes[] = {
        { "SafeDecodeLiteralBlockSwitch",  "SafeDecodeLiteralBlockSwitch.constprop.0",
          "uretprobe_SafeDecodeLiteralBlockSwitch" },
        { "SafeDecodeCommandBlockSwitch",  "SafeDecodeCommandBlockSwitch.constprop.0",
          "uretprobe_SafeDecodeCommandBlockSwitch" },
        { "SafeDecodeDistanceBlockSwitch", "SafeDecodeDistanceBlockSwitch.constprop.0",
          "uretprobe_SafeDecodeDistanceBlockSwitch" },
    };
    const int n_retprobes = (int)(sizeof(retprobes) / sizeof(retprobes[0]));
    struct bpf_program *ret_progs[3] = {0};
    for (int h = 0; h < n_retprobes; h++) {
        ret_progs[h] =
            bpf_object__find_program_by_name(obj, retprobes[h].prog_name);
        if (!ret_progs[h]) {
            fprintf(stderr, "missing uretprobe program: %s\n",
                    retprobes[h].prog_name);
            return 1;
        }
    }
    const int n_hooks = (int)(sizeof(hooks) / sizeof(hooks[0]));
    struct bpf_program *hook_progs[6] = {0};
    for (int h = 0; h < n_hooks; h++) {
        hook_progs[h] = bpf_object__find_program_by_name(obj, hooks[h].prog_name);
        if (!hook_progs[h]) {
            fprintf(stderr, "missing uprobe program: %s\n", hooks[h].prog_name);
            return 1;
        }
    }

    /* Auto-attach SENSOR_SERVER_PROGS() hooks (accept + recvmsg + exit).
     * Skip the manual-attach ones (6 uprobes + 3 uretprobes). */
    {
        struct bpf_program *p;
        bpf_object__for_each_program(p, obj) {
            int is_manual = 0;
            for (int h = 0; h < n_hooks && !is_manual; h++)
                if (p == hook_progs[h]) is_manual = 1;
            for (int h = 0; h < n_retprobes && !is_manual; h++)
                if (p == ret_progs[h]) is_manual = 1;
            if (is_manual) continue;
            const char *sec = bpf_program__section_name(p);
            struct bpf_link *l = bpf_program__attach(p);
            if (l) {
                if (n_links < (int)(sizeof(links)/sizeof(links[0])))
                    links[n_links++] = l;
                fprintf(stderr, "  auto-attached: %s\n", sec ? sec : "?");
            } else {
                fprintf(stderr, "  WARN: couldn't attach %s: %s\n",
                        sec ? sec : "?", strerror(errno));
            }
        }
    }

    /* `tgts` and `nt` were populated before the BPF load.  For each Node
     * binary, attach all six block-switch uprobes by name. */
    for (int i = 0; i < nt; i++) {
        /* Sanity-check the public API is resolvable (same build/strip
         * profile as the internal wrappers).  Clean SKIP if stripped. */
        unsigned long off = resolve_brotli_decompress_stream_offset(tgts[i].path);
        if (!off) {
            fprintf(stderr, "  SKIP %s (no Brotli symbols)\n", tgts[i].path);
            continue;
        }
        int attached_this_bin = 0;
        for (int h = 0; h < n_hooks; h++) {
            struct bpf_link *l = NULL;
            /* Try the primary symbol name, then the `.constprop.0` fallback. */
            const char *names[2] = { hooks[h].sym, hooks[h].sym_alt };
            for (int k = 0; k < 2 && !l; k++) {
                if (!names[k]) continue;
                LIBBPF_OPTS(bpf_uprobe_opts, uo,
                    .retprobe = false,
                    .func_name = names[k]);
                l = bpf_program__attach_uprobe_opts(
                    hook_progs[h], -1, tgts[i].path, 0, &uo);
            }
            if (l) {
                if (n_links < (int)(sizeof(links)/sizeof(links[0])))
                    links[n_links++] = l;
                attached_this_bin++;
            } else {
                fprintf(stderr, "  WARN: attach %s on %s failed: %s\n",
                        hooks[h].sym, tgts[i].path, strerror(errno));
            }
        }
        if (attached_this_bin > 0) {
            fprintf(stderr, "  attached %d/%d block-switch hooks on %s\n",
                    attached_this_bin, n_hooks, tgts[i].path);
        }
        /* Three uretprobes on the Safe variants. */
        int ret_attached = 0;
        for (int h = 0; h < n_retprobes; h++) {
            struct bpf_link *l = NULL;
            const char *names[2] = { retprobes[h].sym, retprobes[h].sym_alt };
            for (int k = 0; k < 2 && !l; k++) {
                if (!names[k]) continue;
                LIBBPF_OPTS(bpf_uprobe_opts, uo,
                    .retprobe = true,
                    .func_name = names[k]);
                l = bpf_program__attach_uprobe_opts(
                    ret_progs[h], -1, tgts[i].path, 0, &uo);
            }
            if (l) {
                if (n_links < (int)(sizeof(links)/sizeof(links[0])))
                    links[n_links++] = l;
                ret_attached++;
            } else {
                fprintf(stderr, "  WARN: attach uretprobe %s on %s failed: %s\n",
                        retprobes[h].sym, tgts[i].path, strerror(errno));
            }
        }
        if (ret_attached > 0) {
            fprintf(stderr, "  attached %d/%d uretprobes on %s\n",
                    ret_attached, n_retprobes, tgts[i].path);
        }
    }

    if (n_links == 0) {
        fprintf(stderr, "no attachments -- nothing to monitor, exiting\n");
        return 1;
    }
    fprintf(stderr, "node2shell_sensor: running %s\n",
            mode_block ? "block" : "detect");

    struct bpf_map *ev = bpf_object__find_map_by_name(obj, "events");
    struct ring_buffer *rb =
        ring_buffer__new(bpf_map__fd(ev), handle_event, NULL, NULL);
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    while (!stop) ring_buffer__poll(rb, 500);
    ring_buffer__free(rb);
    for (int i = 0; i < n_links; i++) bpf_link__destroy(links[i]);
    bpf_object__close(obj);
    if (container_filter_active) regfree(&container_filter);
    return 0;
}
