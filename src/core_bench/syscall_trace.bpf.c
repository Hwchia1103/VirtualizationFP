// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct pt_regs;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u64);
} cgroup_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} global_stats SEC(".maps");

SEC("kprobe")
int trace_target(struct pt_regs *ctx)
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

char LICENSE[] SEC("license") = "GPL";
