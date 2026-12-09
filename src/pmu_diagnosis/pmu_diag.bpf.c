// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "pmu_common.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pmu_cfg);
} pmu_cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pmu_snap);
} pmu_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pmu_accum);
} pmu_totals SEC(".maps");

#define DEFINE_PMU_MAP(name) \
struct { \
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY); \
	__uint(key_size, sizeof(__u32)); \
	__uint(value_size, sizeof(__u32)); \
} name SEC(".maps")

DEFINE_PMU_MAP(pmu_cycles);
DEFINE_PMU_MAP(pmu_insns);
DEFINE_PMU_MAP(pmu_branches);
DEFINE_PMU_MAP(pmu_brmiss);
DEFINE_PMU_MAP(pmu_l1i);
DEFINE_PMU_MAP(pmu_itlb);

static __always_inline int read_one(void *map, __u32 mask, __u32 idx, __u64 *out)
{
	if (!(mask & (1U << idx))) {
		*out = 0;
		return 0;
	}
	struct bpf_perf_event_value val = {};
	long err = bpf_perf_event_read_value(map, BPF_F_CURRENT_CPU, &val, sizeof(val));
	if (err < 0) {
		*out = 0;
		return -1;
	}
	*out = val.counter;
	return 0;
}

SEC("raw_tp/sys_enter")
int on_sys_enter_pmu(struct bpf_raw_tracepoint_args *ctx)
{
	__u32 zero = 0;
	struct pmu_cfg *cfg = bpf_map_lookup_elem(&pmu_cfg_map, &zero);
	if (!cfg || cfg->target_cgid == 0)
		return 0;

	long id = (long)ctx->args[1];
	if (id != cfg->syscall_nr1 && (cfg->syscall_nr2 < 0 || id != cfg->syscall_nr2))
		return 0;

	if (bpf_get_current_cgroup_id() != cfg->target_cgid)
		return 0;

	struct pmu_snap *snap = bpf_map_lookup_elem(&pmu_start, &zero);
	if (!snap)
		return 0;

	__u32 mask = cfg->enabled_mask;
	snap->active_pid_tgid = bpf_get_current_pid_tgid();
	snap->start_ns = bpf_ktime_get_ns();

	read_one(&pmu_cycles,   mask, PMU_IDX_CYCLES,    &snap->vals[PMU_IDX_CYCLES]);
	read_one(&pmu_insns,    mask, PMU_IDX_INSNS,     &snap->vals[PMU_IDX_INSNS]);
	read_one(&pmu_branches, mask, PMU_IDX_BRANCHES,  &snap->vals[PMU_IDX_BRANCHES]);
	read_one(&pmu_brmiss,   mask, PMU_IDX_BR_MISS,   &snap->vals[PMU_IDX_BR_MISS]);
	read_one(&pmu_l1i,      mask, PMU_IDX_L1I_MISS,  &snap->vals[PMU_IDX_L1I_MISS]);
	read_one(&pmu_itlb,     mask, PMU_IDX_ITLB_MISS, &snap->vals[PMU_IDX_ITLB_MISS]);
	return 0;
}

SEC("raw_tp/sys_exit")
int on_sys_exit_pmu(struct bpf_raw_tracepoint_args *ctx)
{
	(void)ctx;
	__u32 zero = 0;
	struct pmu_snap *snap = bpf_map_lookup_elem(&pmu_start, &zero);
	if (!snap || snap->active_pid_tgid == 0)
		return 0;

	if (bpf_get_current_pid_tgid() != snap->active_pid_tgid)
		return 0;

	struct pmu_cfg *cfg = bpf_map_lookup_elem(&pmu_cfg_map, &zero);
	struct pmu_accum *acc = bpf_map_lookup_elem(&pmu_totals, &zero);
	if (!cfg || !acc) {
		snap->active_pid_tgid = 0;
		return 0;
	}

	__u32 mask = cfg->enabled_mask;
	__u64 end_vals[PMU_NUM_EVENTS] = {};
	int errs[PMU_NUM_EVENTS];

	errs[PMU_IDX_CYCLES]    = read_one(&pmu_cycles,   mask, PMU_IDX_CYCLES,    &end_vals[PMU_IDX_CYCLES]);
	errs[PMU_IDX_INSNS]     = read_one(&pmu_insns,    mask, PMU_IDX_INSNS,     &end_vals[PMU_IDX_INSNS]);
	errs[PMU_IDX_BRANCHES]  = read_one(&pmu_branches, mask, PMU_IDX_BRANCHES,  &end_vals[PMU_IDX_BRANCHES]);
	errs[PMU_IDX_BR_MISS]   = read_one(&pmu_brmiss,   mask, PMU_IDX_BR_MISS,   &end_vals[PMU_IDX_BR_MISS]);
	errs[PMU_IDX_L1I_MISS]  = read_one(&pmu_l1i,      mask, PMU_IDX_L1I_MISS,  &end_vals[PMU_IDX_L1I_MISS]);
	errs[PMU_IDX_ITLB_MISS] = read_one(&pmu_itlb,     mask, PMU_IDX_ITLB_MISS, &end_vals[PMU_IDX_ITLB_MISS]);

	__u64 now = bpf_ktime_get_ns();
	acc->calls++;
	if (now >= snap->start_ns)
		acc->total_ns += (now - snap->start_ns);

	#pragma unroll
	for (int i = 0; i < PMU_NUM_EVENTS; i++) {
		if (errs[i] < 0) {
			acc->read_errors[i]++;
		} else if (end_vals[i] >= snap->vals[i]) {
			acc->totals[i] += (end_vals[i] - snap->vals[i]);
		}
	}

	snap->active_pid_tgid = 0;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
