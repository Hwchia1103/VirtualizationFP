/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __UNO_VULN_COMMON_H__
#define __UNO_VULN_COMMON_H__

#include <linux/types.h>

#define VULN_TOCTOU_DO_OPT       1
#define VULN_TOCTOU_UNDO_OPT     2
#define VULN_SMAP_AC1            3
#define VULN_BRANCH_BYPASS_SITE  4
#define VULN_TRAMP_RECURSION     5
#define VULN_PROBE_OVERLAP       6

#define VFP_EFLAGS_AC_MASK       (1ULL << 18)

struct guard_cfg {
	__u64 target_cgid;
	__u64 target_probe_addr;
	__u64 tramp_start;
	__u64 tramp_end;
	__u32 dual_layer_mitigate;  /* 1 = fentry fallback covers TOCTOU blind window */
	__u32 smap_guard_enabled;   /* 1 = fail-closed abort when EFLAGS.AC == 1 */
	__u32 _pad;
	__u32 _pad2;
};

struct guard_state {
	__u64 in_do_opt;            /* 1 while inside do_nop_opt() */
	__u64 in_undo_opt;          /* 1 while inside undo_nop_opt() */
	__u64 do_opt_start_ns;
	__u64 undo_opt_start_ns;
	__u64 active_opt_addr;
};

struct guard_stats {
	/* Experiment A: TOCTOU blind window */
	__u64 do_opt_events;
	__u64 do_opt_total_ns;
	__u64 do_opt_min_ns;
	__u64 do_opt_max_ns;

	__u64 undo_opt_events;
	__u64 undo_opt_total_ns;
	__u64 undo_opt_min_ns;
	__u64 undo_opt_max_ns;

	__u64 fentry_total_calls;
	__u64 fentry_during_do_opt;
	__u64 fentry_during_undo_opt;
	__u64 fentry_fallback_captured;

	__u64 kprobe_total_hits;
	__u64 kprobe_during_do_opt;
	__u64 kprobe_during_undo_opt;

	/* Experiment B: SMAP EFLAGS.AC == 1 */
	__u64 smap_probe_hits;
	__u64 smap_ac1_detected;
	__u64 smap_ac0_safe;
	__u64 smap_guard_aborted;

	/* Experiment C: arch_prepare_nop_opt_kprobe / register_kprobe guard */
	__u64 nop_opt_prepare_checks;
	__u64 bypass_site_detected;
	__u64 tramp_recursion_detected;
	__u64 overlap_detected;

	/* RingBuf accounting */
	__u64 alerts_emitted;
	__u64 alerts_dropped;
};

struct vuln_alert {
	__u64 ts_ns;
	__u64 addr;
	__u64 value;     /* duration_ns for TOCTOU, eflags for SMAP, etc. */
	__u32 code;
	__u32 mitigated; /* 1 = mitigated by eBPF guard */
	__u32 pid;
	__u32 _pad;
};

#endif /* __UNO_VULN_COMMON_H__ */
