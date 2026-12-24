// SPDX-License-Identifier: GPL-2.0
// Observation-only fixture for a disposable VM.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

const volatile __u32 vp_monitor_only = 1;

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} stages SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} hits SEC(".maps");

SEC("uprobe")
int dispatch(struct pt_regs *ctx)
{
    bpf_tail_call(ctx, &stages, 0);
    return 0;
}

SEC("uprobe")
int count_call(struct pt_regs *ctx)
{
    __u32 key = 0;
    __u64 *value = bpf_map_lookup_elem(&hits, &key);
    if (value)
        (*value)++;
    return 0;
}

SEC("tc")
int observe_ingress(struct __sk_buff *skb)
{
    return -1; // TCX_NEXT
}

SEC("tracepoint/sched/sched_process_exec")
int observe_exec(void *ctx)
{
    return 0;
}

SEC("uprobe")
int unrelated(struct pt_regs *ctx)
{
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
