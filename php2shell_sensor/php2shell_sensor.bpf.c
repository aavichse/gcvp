// SPDX-License-Identifier: GPL-2.0
/*
 * php2shell_sensor BPF object.
 *
 * Hooks the PHP session upload-progress callback and detects the CVE-2026-109618/
 * 109619 multipart pattern (an attacker-crafted PHP_SESSION_UPLOAD_PROGRESS field
 * plus the 149 t[] packed-array spray that reclaims the freed arData).  In
 * `--mode block`, flips the 'P' of PHP_SESSION_UPLOAD_PROGRESS in-place so
 * php_session_rfc1867_update is never invoked for that request.
 *
 * Peer attribution: uses the shared common/sensor_bpf.h machinery that every
 * other sensor uses.  SENSOR_DEFINE_SERVER_MAPS() instantiates the accept-time
 * tgid/tid attribution maps; SENSOR_SERVER_PROGS() attaches the inet_csk_accept
 * + sock_recvmsg + sched_process_exit hooks that keep them live; and
 * sensor_find_server() resolves the current tgid back to the peer socket.  That
 * gives the userspace log a `peer=a.b.c.d:port` like rce_sensor/php_sensor emit.
 */
#include "sensor_bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define MULTIPART_EVENT_START       0
#define MULTIPART_EVENT_FORMDATA    1
#define FORMDATA_NAME_OFFSET  8
#define MAX_NAME 64
#define PROGRESS_FIELD_LEN 27
#define ARRAY_PART_THRESHOLD 30

SENSOR_DEFINE_SERVER_MAPS()

SENSOR_SERVER_PROGS()

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} hookd_cfg SEC(".maps");

struct per_tgid {
    __u32 progress_seen;
    __u32 array_part_count;
    __u32 rewritten_count;
    __u64 last_wrote_addr;  /* saved for uretprobe to re-check */
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct per_tgid);
} state SEC(".maps");

/* Event struct — now carries peer attribution so userspace can print
 *   peer=<ip>:<port> server=<comm>(<tgid>) attr=<tid|ancestry|none>
 * exactly like the other sensors.  Kernel<->userspace layout MUST match
 * the userspace copy in php2shell_sensor.c. */
struct php2shell_event {
    __u64 ts_ns;
    __u32 tgid;             /* the lsphp/apache worker tgid */
    __u32 uid;
    __u8  kind;             /* 0 = threshold, 1 = progress-field */
    __u8  mode_observed;
    __u16 part_count;
    __s32 write_ret;
    char  comm[TASK_COMM_LEN];        /* lsphp / apache2 */
    char  observed_name[MAX_NAME];
    /* peer attribution (new) */
    __u8  has_server;
    __u8  attr_src;         /* ATTR_TID / ATTR_ANCESTRY / ATTR_NONE */
    __u8  _pad[2];
    __u32 ancestor_pid;     /* server tgid that accepted the client */
    char  ancestor_comm[TASK_COMM_LEN];
    struct sensor_peer peer;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} events SEC(".maps");

static __always_inline __u8 current_mode(void) {
    __u32 k = 0;
    __u8 *v = bpf_map_lookup_elem(&hookd_cfg, &k);
    return v ? *v : 0;
}

static __always_inline int name_is_progress(const char *buf) {
    static const char w[PROGRESS_FIELD_LEN] = "PHP_SESSION_UPLOAD_PROGRESS";
#pragma unroll
    for (int i = 0; i < PROGRESS_FIELD_LEN; i++)
        if (buf[i] != w[i]) return 0;
    return 1;
}

static __always_inline int name_ends_with_brackets(const char *buf) {
#pragma unroll
    for (int i = 0; i < 30; i++)
        if (buf[i] == '[' && buf[i+1] == ']' && buf[i+2] == '\0')
            return 1;
    return 0;
}

static __always_inline void emit_event(__u32 tgid, __u8 kind, __u8 mode,
                                       __u16 part_count, const char *name_buf,
                                       __s32 write_ret) {
    struct php2shell_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return;

    /* Base fields */
    e->ts_ns = bpf_ktime_get_ns();
    e->tgid = tgid;
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->kind = kind;
    e->mode_observed = mode;
    e->part_count = part_count;
    e->write_ret = write_ret;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    __builtin_memcpy(e->observed_name, name_buf, MAX_NAME);

    /* Peer attribution via the shared accept map. */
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
    e->_pad[0] = e->_pad[1] = 0;

    bpf_ringbuf_submit(e, 0);
}

SEC("uprobe")
int BPF_UPROBE(uprobe_rfc1867_cb_entry, unsigned int event, void *event_data)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;

    if (event == MULTIPART_EVENT_START) {
        struct per_tgid zero = {};
        bpf_map_update_elem(&state, &tgid, &zero, BPF_ANY);
        return 0;
    }
    if (event != MULTIPART_EVENT_FORMDATA) return 0;

    char *name_ptr = NULL;
    bpf_probe_read_user(&name_ptr, sizeof(name_ptr),
                        (char *)event_data + FORMDATA_NAME_OFFSET);
    if (!name_ptr) return 0;

    char buf[MAX_NAME] = {};
    bpf_probe_read_user_str(buf, sizeof(buf), name_ptr);

    struct per_tgid *st = bpf_map_lookup_elem(&state, &tgid);
    struct per_tgid fresh = {};
    if (!st) {
        bpf_map_update_elem(&state, &tgid, &fresh, BPF_ANY);
        st = bpf_map_lookup_elem(&state, &tgid);
        if (!st) return 0;
    }

    __u8 mode = current_mode();

    if (name_is_progress(buf)) {
        st->progress_seen = 1;
        __s32 wret = -1;
        if (mode == 1) {
            char x = 'X';
            wret = (__s32)bpf_probe_write_user(name_ptr, &x, 1);
            st->rewritten_count++;
            st->last_wrote_addr = (__u64)(unsigned long)name_ptr;
            /* Immediately re-read right after our write */
            char rb = 0;
            bpf_probe_read_user(&rb, 1, name_ptr);
            bpf_printk("hookD-E: wrote @%lx ret=%d entry-reread=0x%02x",
                       (unsigned long)name_ptr, wret, rb);
        }
        emit_event(tgid, 1, mode, 0, buf, wret);
        return 0;
    }

    if (name_ends_with_brackets(buf)) {
        st->array_part_count++;
        if (st->progress_seen && st->array_part_count == ARRAY_PART_THRESHOLD)
            emit_event(tgid, 0, mode, st->array_part_count, buf, -1);
    }
    return 0;
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_rfc1867_cb_exit)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct per_tgid *st = bpf_map_lookup_elem(&state, &tgid);
    if (!st || !st->last_wrote_addr) return 0;

    char rb = 0;
    bpf_probe_read_user(&rb, 1, (void *)(unsigned long)st->last_wrote_addr);
    bpf_printk("hookD-R: ON-EXIT @%lx now=0x%02x",
               (unsigned long)st->last_wrote_addr, rb);
    /* clear so we only log once per request */
    st->last_wrote_addr = 0;
    return 0;
}
