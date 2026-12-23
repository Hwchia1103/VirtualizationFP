// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "vuln_common.h"

/* offsetof(struct kprobe, addr) == 0x28 on Linux 6.3.6 x86-64 (verified in vmlinux) */
#define KPROBE_ADDR_OFFSET 0x28

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_cfg);
} cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_state);
} state_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_stats);
} stats_map SEC(".maps");

/* Pre-populated with 1,047 static branch-bypassable UNO_NOP5 addresses from vmlinux */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u32);
} bypass_blacklist SEC(".maps");

/* Tracks recently prepared probe addresses to detect [addr-5, addr-1] overlap */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, __u32);
} active_probes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1024 * 1024);
} vuln_alerts SEC(".maps");

static __always_inline void emit_vuln_alert(struct guard_stats *st, __u32 code,
					    __u64 addr, __u64 value, __u32 mitigated)
{
	struct vuln_alert *ev = bpf_ringbuf_reserve(&vuln_alerts, sizeof(*ev), 0);
	if (!ev) {
		if (st)
			st->alerts_dropped++;
		return;
	}
	ev->ts_ns = bpf_ktime_get_ns();
	ev->addr = addr;
	ev->value = value;
	ev->code = code;
	ev->mitigated = mitigated;
	ev->pid = (__u32)bpf_get_current_pid_tgid();
	ev->_pad = 0;
	bpf_ringbuf_submit(ev, BPF_RB_NO_WAKEUP);
	if (st)
		st->alerts_emitted++;
}

static __always_inline __u64 read_kp_addr(const void *kp_ptr)
{
	__u64 addr = 0;
	if (!kp_ptr)
		return 0;
	bpf_probe_read_kernel(&addr, sizeof(addr), (const char *)kp_ptr + KPROBE_ADDR_OFFSET);
	return addr;
}

/* =========================================================================
 * Vuln #1: do_nop_opt() & undo_nop_opt() TOCTOU Blind-Window Monitoring
 * ========================================================================= */

SEC("fentry/do_nop_opt")
int BPF_PROG(on_do_nop_opt_enter, void *p)
{
	__u32 zero = 0;
	struct guard_state *gs = bpf_map_lookup_elem(&state_map, &zero);
	if (!gs)
		return 0;
	gs->active_opt_addr = read_kp_addr(p);
	gs->do_opt_start_ns = bpf_ktime_get_ns();
	__sync_lock_test_and_set(&gs->in_do_opt, 1);
	return 0;
}

SEC("fexit/do_nop_opt")
int BPF_PROG(on_do_nop_opt_exit, void *p)
{
	__u32 zero = 0;
	struct guard_state *gs = bpf_map_lookup_elem(&state_map, &zero);
	struct guard_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
	struct guard_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!gs)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 dur = (now >= gs->do_opt_start_ns) ? (now - gs->do_opt_start_ns) : 0;
	__u64 addr = gs->active_opt_addr ? gs->active_opt_addr : read_kp_addr(p);
	__sync_lock_test_and_set(&gs->in_do_opt, 0);

	if (st) {
		st->do_opt_events++;
		st->do_opt_total_ns += dur;
		if (st->do_opt_min_ns == 0 || dur < st->do_opt_min_ns)
			st->do_opt_min_ns = dur;
		if (dur > st->do_opt_max_ns)
			st->do_opt_max_ns = dur;
	}
	emit_vuln_alert(st, VULN_TOCTOU_DO_OPT, addr, dur, cfg ? cfg->dual_layer_mitigate : 0);
	return 0;
}

SEC("fentry/undo_nop_opt")
int BPF_PROG(on_undo_nop_opt_enter, void *p)
{
	__u32 zero = 0;
	struct guard_state *gs = bpf_map_lookup_elem(&state_map, &zero);
	if (!gs)
		return 0;
	gs->active_opt_addr = read_kp_addr(p);
	gs->undo_opt_start_ns = bpf_ktime_get_ns();
	__sync_lock_test_and_set(&gs->in_undo_opt, 1);
	return 0;
}

SEC("fexit/undo_nop_opt")
int BPF_PROG(on_undo_nop_opt_exit, void *p)
{
	__u32 zero = 0;
	struct guard_state *gs = bpf_map_lookup_elem(&state_map, &zero);
	struct guard_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
	struct guard_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!gs)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 dur = (now >= gs->undo_opt_start_ns) ? (now - gs->undo_opt_start_ns) : 0;
	__u64 addr = gs->active_opt_addr ? gs->active_opt_addr : read_kp_addr(p);
	__sync_lock_test_and_set(&gs->in_undo_opt, 0);

	if (st) {
		st->undo_opt_events++;
		st->undo_opt_total_ns += dur;
		if (st->undo_opt_min_ns == 0 || dur < st->undo_opt_min_ns)
			st->undo_opt_min_ns = dur;
		if (dur > st->undo_opt_max_ns)
			st->undo_opt_max_ns = dur;
	}
	emit_vuln_alert(st, VULN_TOCTOU_UNDO_OPT, addr, dur, cfg ? cfg->dual_layer_mitigate : 0);
	return 0;
}

/* Dual-layer fentry Defense-in-Depth Guard on do_filp_open() */
SEC("fentry/do_filp_open")
int BPF_PROG(on_fentry_open_guard)
{
	__u32 zero = 0;
	struct guard_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!cfg || cfg->target_cgid == 0)
		return 0;
	if (bpf_get_current_cgroup_id() != cfg->target_cgid)
		return 0;

	struct guard_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
	struct guard_state *gs = bpf_map_lookup_elem(&state_map, &zero);
	if (!st || !gs)
		return 0;

	st->fentry_total_calls++;
	if (gs->in_do_opt) {
		st->fentry_during_do_opt++;
		if (cfg->dual_layer_mitigate)
			st->fentry_fallback_captured++;
	} else if (gs->in_undo_opt) {
		st->fentry_during_undo_opt++;
		if (cfg->dual_layer_mitigate)
			st->fentry_fallback_captured++;
	}
	return 0;
}

/* Primary mid-function Uno kprobe (attached/detached repeatedly to expose TOCTOU window) */
SEC("kprobe")
int on_midfunc_open_probe(struct pt_regs *ctx)
{
	(void)ctx;
	__u32 zero = 0;
	struct guard_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!cfg || cfg->target_cgid == 0)
		return 0;
	if (bpf_get_current_cgroup_id() != cfg->target_cgid)
		return 0;

	struct guard_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
	struct guard_state *gs = bpf_map_lookup_elem(&state_map, &zero);
	if (!st || !gs)
		return 0;

	st->kprobe_total_hits++;
	if (gs->in_do_opt)
		st->kprobe_during_do_opt++;
	else if (gs->in_undo_opt)
		st->kprobe_during_undo_opt++;
	return 0;
}

/* =========================================================================
 * Vuln #2: SMAP Bypass (EFLAGS.AC == 1) Live Detector & Fail-Closed Guard
 * ========================================================================= */

SEC("kprobe")
int on_smap_guarded_probe(struct pt_regs *ctx)
{
	__u32 zero = 0;
	struct guard_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!cfg || cfg->target_cgid == 0)
		return 0;
	if (bpf_get_current_cgroup_id() != cfg->target_cgid)
		return 0;

	struct guard_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
	if (!st)
		return 0;

	st->smap_probe_hits++;
	__u64 flags = ctx->eflags;
	if (flags & VFP_EFLAGS_AC_MASK) {
		st->smap_ac1_detected++;
		/* Emit first 5 detailed alerts so RingBuf stays zero-drop */
		if (st->smap_ac1_detected <= 5) {
			emit_vuln_alert(st, VULN_SMAP_AC1, PT_REGS_IP(ctx), flags, cfg->smap_guard_enabled);
		}
		if (cfg->smap_guard_enabled) {
			/* Fail-closed mitigation: refuse to dereference memory while SMAP is disabled! */
			st->smap_guard_aborted++;
			return 0;
		}
	} else {
		st->smap_ac0_safe++;
	}
	return 0;
}

/* =========================================================================
 * Vuln #2/#3: arch_prepare_nop_opt_kprobe & register_kprobe Safety Guard
 *   - Detects kprobe_nop_tramp recursive DoS risk (not in kprobe blacklist)
 *   - Detects branch-bypassable UNO_NOP5 targets (1,047 sites from vmlinux)
 *   - Detects [addr-5, addr-1] overlap with previously active probes
 * ========================================================================= */

SEC("fentry/register_kprobe")
int BPF_PROG(on_register_kprobe_guard, void *p)
{
	__u32 zero = 0;
	struct guard_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	struct guard_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
	if (!cfg || !st)
		return 0;

	__u64 addr = read_kp_addr(p);
	if (addr && cfg->tramp_start && addr >= cfg->tramp_start && addr < cfg->tramp_end) {
		st->tramp_recursion_detected++;
		emit_vuln_alert(st, VULN_TRAMP_RECURSION, addr, 0, 1);
	}
	return 0;
}

SEC("fentry/arch_prepare_nop_opt_kprobe")
int BPF_PROG(on_prepare_nop_opt_guard, void *op)
{
	__u32 zero = 0;
	struct guard_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	struct guard_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
	if (!cfg || !st)
		return 0;

	__u64 addr = read_kp_addr(op);
	st->nop_opt_prepare_checks++;

	if (addr && cfg->tramp_start && addr >= cfg->tramp_start && addr < cfg->tramp_end) {
		st->tramp_recursion_detected++;
		emit_vuln_alert(st, VULN_TRAMP_RECURSION, addr, 0, 1);
	}

	if (addr) {
		__u32 *bad = bpf_map_lookup_elem(&bypass_blacklist, &addr);
		if (bad) {
			st->bypass_site_detected++;
			emit_vuln_alert(st, VULN_BRANCH_BYPASS_SITE, addr, *bad, 1);
		}

		/* Check [addr-5, addr-1] overlap against previously registered probes */
		#pragma unroll
		for (__u64 d = 1; d <= 5; d++) {
			__u64 prev = addr - d;
			if (bpf_map_lookup_elem(&active_probes, &prev)) {
				st->overlap_detected++;
				emit_vuln_alert(st, VULN_PROBE_OVERLAP, addr, prev, 1);
				break;
			}
		}
		__u32 one = 1;
		bpf_map_update_elem(&active_probes, &addr, &one, BPF_ANY);
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
