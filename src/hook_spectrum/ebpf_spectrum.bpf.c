// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "spectrum_common.h"

#define NR_OPENAT_X86_64 257

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u64);
} cgroup_counts SEC(".maps");

/*
 * global_stats indices:
 *   0: total hits (all tasks)
 *   1: matched target cgroup hits
 *   2: ringbuf events submitted
 *   3: ringbuf events dropped (reserve failed)
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} global_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

static __always_inline int count_cgroup_common(void)
{
	__u64 cgid = bpf_get_current_cgroup_id();
	__u32 idx_all = 0;
	__u64 *all = bpf_map_lookup_elem(&global_stats, &idx_all);
	if (all)
		(*all)++;

	__u64 *cnt = bpf_map_lookup_elem(&cgroup_counts, &cgid);
	if (cnt) {
		(*cnt)++;
		__u32 idx_matched = 1;
		__u64 *matched = bpf_map_lookup_elem(&global_stats, &idx_matched);
		if (matched)
			(*matched)++;
	}
	return 0;
}

/* =========================================================================
 * Part A: Progressive Handler Attribution (all SEC("kprobe"), any sym+off)
 * ========================================================================= */

/* Tier 1: Pure empty handler (isolates trap/trampoline + get_kprobe + bpf_prog_run) */
SEC("kprobe")
int prog_kprobe_empty(struct pt_regs *ctx)
{
	(void)ctx;
	return 0;
}

/* Tier 2: Per-CPU array increment only (no cgroup helper, no hash lookup) */
SEC("kprobe")
int prog_kprobe_array(struct pt_regs *ctx)
{
	(void)ctx;
	__u32 idx_all = 0;
	__u64 *all = bpf_map_lookup_elem(&global_stats, &idx_all);
	if (all)
		(*all)++;
	return 0;
}

/* Tier 3: Container cgroup v2 ID + PERCPU_HASH lookup (baseline production counter) */
SEC("kprobe")
int prog_kprobe_cgroup_hash(struct pt_regs *ctx)
{
	(void)ctx;
	return count_cgroup_common();
}

/* Tier 4: cgroup filter + pt_regs parameter read + ktime + RingBuf event streaming */
SEC("kprobe")
int prog_kprobe_ringbuf(struct pt_regs *ctx)
{
	__u64 cgid = bpf_get_current_cgroup_id();
	__u32 idx_all = 0;
	__u64 *all = bpf_map_lookup_elem(&global_stats, &idx_all);
	if (all)
		(*all)++;

	__u64 *cnt = bpf_map_lookup_elem(&cgroup_counts, &cgid);
	if (!cnt)
		return 0;

	(*cnt)++;
	__u32 idx_matched = 1;
	__u64 *matched = bpf_map_lookup_elem(&global_stats, &idx_matched);
	if (matched)
		(*matched)++;

	struct trace_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		__u32 idx_drop = 3;
		__u64 *drop = bpf_map_lookup_elem(&global_stats, &idx_drop);
		if (drop)
			(*drop)++;
		return 0;
	}

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	ev->cgroup_id = cgid;
	ev->ts_ns = bpf_ktime_get_ns();
	ev->ip = PT_REGS_IP(ctx);
	ev->parm1 = PT_REGS_PARM1(ctx);
	ev->pid = (__u32)pid_tgid;
	ev->tgid = (__u32)(pid_tgid >> 32);

	bpf_ringbuf_submit(ev, 0);

	__u32 idx_sub = 2;
	__u64 *sub = bpf_map_lookup_elem(&global_stats, &idx_sub);
	if (sub)
		(*sub)++;
	return 0;
}

/* =========================================================================
 * Part B: Complete eBPF Hook Spectrum (identical cgroup v2 counting logic)
 * ========================================================================= */

/* Static tracepoint: syscalls/sys_enter_openat */
SEC("tp/syscalls/sys_enter_openat")
int prog_tp_openat(void *ctx)
{
	(void)ctx;
	return count_cgroup_common();
}

/* Raw tracepoint: sys_enter (filter __NR_openat == 257 on x86-64) */
SEC("raw_tp/sys_enter")
int prog_raw_tp_openat(struct bpf_raw_tracepoint_args *ctx)
{
	long id = (long)ctx->args[1];
	if (id != NR_OPENAT_X86_64)
		return 0;
	return count_cgroup_common();
}

/* BTF BPF trampoline (fentry): function entry only (default target do_filp_open) */
SEC("fentry/do_filp_open")
int prog_fentry_open(void *ctx)
{
	(void)ctx;
	return count_cgroup_common();
}

/* fprobe batch attach (kprobe.multi): function entry only */
SEC("kprobe.multi")
int prog_kprobe_multi(struct pt_regs *ctx)
{
	(void)ctx;
	return count_cgroup_common();
}

char LICENSE[] SEC("license") = "GPL";
