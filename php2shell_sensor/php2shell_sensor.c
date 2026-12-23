#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <ctype.h>
#include <dirent.h>
#include <time.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "symres.h"
#include "sensor_abi.h"   /* for struct sensor_peer + ATTR_* */

#define MAX_LIBS 8
/* MAX_LIBS * 2 uprobe links + 4 server-attribution hooks (accept + 2x recvmsg +
 * sched_process_exit) from SENSOR_SERVER_PROGS(). */
static struct bpf_link *links[MAX_LIBS * 2 + 8];
static int n_links;
static volatile int stop;
static void on_sig(int s) { (void)s; stop = 1; }

static int already_seen(char p[][256], int n, const char *s) {
    for (int i = 0; i < n; i++) if (!strcmp(p[i], s)) return 1;
    return 0;
}
static int scan_libphp_paths(char paths[][256]) {
    DIR *proc = opendir("/proc"); if (!proc) return 0;
    int n = 0; struct dirent *de;
    while ((de = readdir(proc)) && n < MAX_LIBS) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char mpath[128]; snprintf(mpath, sizeof(mpath), "/proc/%s/maps", de->d_name);
        FILE *f = fopen(mpath, "r"); if (!f) continue;
        char line[512];
        while (fgets(line, sizeof(line), f) && n < MAX_LIBS) {
            char *s = strchr(line, '/'); if (!s) continue;
            char *nl = strchr(s, '\n'); if (nl) *nl = 0;
            /* Trim " (deleted)" suffix (mapping outlived the on-disk file;
             * happens mid-upgrade before service restart).  Still report
             * the base path so the operator can see the stale state. */
            int was_deleted = 0;
            char *del = strstr(s, " (deleted)");
            if (del) { *del = 0; was_deleted = 1; }
            size_t L = strlen(s);
            if (L < 5) continue;
            /* Match any PHP binary that could host php_session_rfc1867_callback:
             *   - libphp*.so                   (mod_php shared module)
             *   - lsphp binary                 (LiteSpeed SAPI, standalone PIE)
             *   - php-fpm* / phpN.X binaries   (future: FPM / CLI SAPI)
             * .so paths MUST end in .so to avoid picking data files like
             * .so.0 locale archives; binaries must have "php" in basename. */
            const char *base = strrchr(s, '/');
            base = base ? base + 1 : s;
            int is_so  = (L > 3) && !strcmp(s + L - 3, ".so");
            int is_bin = (strstr(base, "lsphp") == base) ||     /* lsphp or lsphp85 */
                         (strncmp(base, "php-fpm", 7) == 0) ||
                         (strncmp(base, "php", 3) == 0 && strchr(base, '.') == NULL);
            if (!(is_so && strstr(s, "libphp")) && !is_bin) continue;
            if (already_seen(paths, n, s)) continue;
            if (was_deleted) {
                fprintf(stderr, "  WARN: %s is mapped by pid %s but its "
                        "on-disk file was replaced (deleted).  Restart the "
                        "service that mapped it before (re-)running php2shell_sensor.\n",
                        s, de->d_name);
                continue;   /* can't ELF-parse what isn't on disk */
            }
            strncpy(paths[n], s, 255); paths[n][255] = 0; n++;
        }
        fclose(f);
    }
    closedir(proc); return n;
}

/* MUST match the kernel-side struct layout in php2shell_sensor.bpf.c */
struct php2shell_event {
    unsigned long long ts_ns;
    unsigned int tgid, uid;
    unsigned char kind, mode_observed;
    unsigned short part_count;
    int write_ret;
    char comm[16];
    char observed_name[64];
    /* peer attribution */
    unsigned char has_server;
    unsigned char attr_src;
    unsigned char _pad[2];
    unsigned int ancestor_pid;
    char ancestor_comm[16];
    struct sensor_peer peer;
};

/* Format peer as a.b.c.d:port (or [v6]:port).  Same semantics as
 * common/sensor_proc.c:sensor_peer_str() but inlined to avoid pulling in
 * the whole sensor-runtime library -- php2shell_sensor has a standalone
 * loader by design (see Makefile). */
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

static int handle_event(void *ctx, void *data, size_t sz) {
    (void)ctx;
    if (sz < sizeof(struct php2shell_event)) return 0;
    struct php2shell_event *e = data;
    char ts[40]; time_t t = time(NULL); struct tm tm; gmtime_r(&t, &tm);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm);
    const char *kstr = e->kind == 0 ? "threshold" : "progress-field";
    const char *mstr = e->mode_observed == 1 ? "block" : "detect";

    char peer[64] = "?";
    if (e->has_server)
        format_peer(&e->peer, peer, sizeof(peer));

    if (e->has_server) {
        printf("%s php2shell_sensor uid=%u comm=%s tgid=%u "
               "server=%s(%u) peer=%s attr=%s "
               "kind=%s mode=%s part_count=%u write_ret=%d name=\"%s\"\n",
               ts, e->uid, e->comm, e->tgid,
               e->ancestor_comm, e->ancestor_pid, peer, attr_str(e->attr_src),
               kstr, mstr, e->part_count, e->write_ret, e->observed_name);
    } else {
        /* Fallback: quiet about peer when we have no server attribution yet
         * (e.g. the event fired before accept() ran on the owning socket).
         * Keep the line parseable: still include peer=? attr=none so
         * downstream tools don't have to branch on the field set. */
        printf("%s php2shell_sensor uid=%u comm=%s tgid=%u "
               "server=? peer=? attr=none "
               "kind=%s mode=%s part_count=%u write_ret=%d name=\"%s\"\n",
               ts, e->uid, e->comm, e->tgid,
               kstr, mstr, e->part_count, e->write_ret, e->observed_name);
    }
    fflush(stdout);
    return 0;
}

/* Argument parser: accepts our own flags (--bpf, --mode) PLUS all the standard
 * flags install.sh passes to every sensor (--log, --warmup, --rate-proc, etc.).
 * Flags we don't act on are silently accepted so a shared install.sh works. */
int main(int argc, char **argv) {
    const char *bpf_obj = "/opt/ai-counter-sec/php2shell_sensor.bpf.o";
    const char *log_path = NULL;
    int mode_block = 0;
    for (int i = 1; i < argc; i++) {
        /* our flags */
        if (!strcmp(argv[i], "--bpf") && i+1 < argc) bpf_obj = argv[++i];
        else if (!strcmp(argv[i], "--mode") && i+1 < argc)
            mode_block = !strcmp(argv[++i], "block");
        /* install.sh standard flags we act on */
        else if (!strcmp(argv[i], "--log") && i+1 < argc) log_path = argv[++i];
        /* install.sh standard flags we silently accept (no-op) so this sensor
         * can slot into the shared installer alongside rce/egress/php sensors */
        else if ((!strcmp(argv[i], "--warmup") || !strcmp(argv[i], "--rate-proc") ||
                  !strcmp(argv[i], "--rate-pair") || !strcmp(argv[i], "--max-log-bytes") ||
                  !strcmp(argv[i], "--stats-interval") || !strcmp(argv[i], "--ignorelist") ||
                  !strcmp(argv[i], "--bailouts") || !strcmp(argv[i], "--allow-cidrs") ||
                  !strcmp(argv[i], "--allow-ports") || !strcmp(argv[i], "--alert-ports") ||
                  !strcmp(argv[i], "--watch-comms")) && i+1 < argc) {
            i++;    /* skip value */
        }
        else if (!strcmp(argv[i], "--no-tid-attribution") ||
                 !strcmp(argv[i], "--bpf-stats") ||
                 !strcmp(argv[i], "--drop-loopback") ||
                 !strcmp(argv[i], "--report-self-reexec") ||
                 !strcmp(argv[i], "--mitigate-oom-bailout")) {
            /* no-op boolean */
        }
        else {
            fprintf(stderr, "usage: %s [--bpf <obj>] [--mode detect|block] [--log <path>]\n", argv[0]);
            fprintf(stderr, "       (also accepts install.sh standard flags as no-ops)\n");
            return 2;
        }
    }

    /* Redirect stdout (where events are emitted) to the log file if given.
     * install.sh always passes --log, so this is the production path. */
    if (log_path) {
        FILE *lf = fopen(log_path, "a");
        if (!lf) {
            fprintf(stderr, "cannot open log %s: %s\n", log_path, strerror(errno));
            return 1;
        }
        setvbuf(lf, NULL, _IOLBF, 0);
        if (dup2(fileno(lf), STDOUT_FILENO) < 0) {
            perror("dup2 log"); return 1;
        }
        fclose(lf);
    }

    struct bpf_object *obj = bpf_object__open_file(bpf_obj, NULL);
    if (!obj) { perror("open"); return 1; }
    if (bpf_object__load(obj)) { fprintf(stderr, "load: %s\n", strerror(errno)); return 1; }

    struct bpf_map *cfg = bpf_object__find_map_by_name(obj, "hookd_cfg");
    unsigned int key = 0; unsigned char val = mode_block ? 1 : 0;
    bpf_map_update_elem(bpf_map__fd(cfg), &key, &val, 0);
    fprintf(stderr, "php2shell_sensor: hookd_cfg.mode_block=%u\n", val);

    struct bpf_program *entry = bpf_object__find_program_by_name(obj, "uprobe_rfc1867_cb_entry");
    struct bpf_program *exitp = bpf_object__find_program_by_name(obj, "uretprobe_rfc1867_cb_exit");
    if (!entry || !exitp) { fprintf(stderr, "missing probes\n"); return 1; }

    /* Auto-attach the server-attribution programs instantiated by
     * SENSOR_SERVER_PROGS() in the BPF object.  Their SEC() tags identify them;
     * we attach by iterating and calling bpf_program__attach() which honours
     * the section name.  Skip the two uprobes above, which need manual attach
     * (symbol path resolved at runtime).  Successful attaches are tracked in
     * `links` for cleanup on shutdown. */
    {
        struct bpf_program *p;
        bpf_object__for_each_program(p, obj) {
            const char *sec = bpf_program__section_name(p);
            if (!sec) continue;
            /* These are the two we attach manually below -- skip here. */
            if (p == entry || p == exitp) continue;
            /* kretprobe/inet_csk_accept, fentry/sock_recvmsg, kprobe/sock_recvmsg,
             * tracepoint/sched/sched_process_exit -- all auto-attachable. */
            struct bpf_link *l = bpf_program__attach(p);
            if (l) {
                if (n_links < (int)(sizeof(links)/sizeof(links[0])))
                    links[n_links++] = l;
                fprintf(stderr, "  auto-attached: %s\n", sec);
            } else {
                /* fentry/sock_recvmsg may fail on older kernels without BTF
                 * fentry support; the kprobe variant above will still catch it. */
                fprintf(stderr, "  WARN: couldn't attach %s: %s\n",
                        sec, strerror(errno));
            }
        }
    }

    char paths[MAX_LIBS][256]; int n = scan_libphp_paths(paths);
    fprintf(stderr, "php2shell_sensor: found %d libphp\n", n);
    for (int i = 0; i < n; i++) {
        /* Resolve the callback's file offset.  Prefer direct ELF symbol
         * (unstripped build); fall back to reading the exported dispatch
         * pointer php_rfc1867_callback from a live apache worker's memory
         * (works on stripped sury libphp -- see symres.c for details). */
        unsigned long func_off = resolve_callback_file_offset(paths[i]);
        if (!func_off) {
            fprintf(stderr, "  SKIP %s (no callback resolution)\n", paths[i]);
            continue;
        }
        LIBBPF_OPTS(bpf_uprobe_opts, ue, .retprobe = false);
        LIBBPF_OPTS(bpf_uprobe_opts, ux, .retprobe = true);
        struct bpf_link *l1 = bpf_program__attach_uprobe_opts(entry, -1, paths[i], func_off, &ue);
        struct bpf_link *l2 = bpf_program__attach_uprobe_opts(exitp, -1, paths[i], func_off, &ux);
        if (l1) links[n_links++] = l1;
        if (l2) links[n_links++] = l2;
        fprintf(stderr, "  attached to %s (entry=%p exit=%p)\n", paths[i], (void*)l1, (void*)l2);
    }
    if (!n_links) { fprintf(stderr, "no attachments\n"); return 1; }
    fprintf(stderr, "php2shell_sensor: running %s\n", mode_block ? "block" : "detect");

    struct bpf_map *ev = bpf_object__find_map_by_name(obj, "events");
    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(ev), handle_event, NULL, NULL);
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    while (!stop) ring_buffer__poll(rb, 500);
    ring_buffer__free(rb);
    for (int i = 0; i < n_links; i++) bpf_link__destroy(links[i]);
    bpf_object__close(obj);
    return 0;
}
