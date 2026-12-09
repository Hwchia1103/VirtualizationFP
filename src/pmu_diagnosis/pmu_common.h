#ifndef VIRTUALFP_PMU_COMMON_H
#define VIRTUALFP_PMU_COMMON_H

#define PMU_NUM_EVENTS 6

/* Event slot indices */
#define PMU_IDX_CYCLES   0
#define PMU_IDX_INSNS    1
#define PMU_IDX_BRANCHES 2
#define PMU_IDX_BR_MISS  3
#define PMU_IDX_L1I_MISS 4
#define PMU_IDX_ITLB_MISS 5

struct pmu_cfg {
	__u64 target_cgid;
	__s64 syscall_nr1;
	__s64 syscall_nr2;
	__u32 enabled_mask;
	__u32 _pad;
};

struct pmu_snap {
	__u64 active_pid_tgid;
	__u64 start_ns;
	__u64 vals[PMU_NUM_EVENTS];
};

struct pmu_accum {
	__u64 calls;
	__u64 total_ns;
	__u64 totals[PMU_NUM_EVENTS];
	__u64 read_errors[PMU_NUM_EVENTS];
};

#endif /* VIRTUALFP_PMU_COMMON_H */
