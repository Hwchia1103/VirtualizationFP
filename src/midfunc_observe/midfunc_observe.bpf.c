// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "midfunc_common.h"

#define INFLIGHT_SLOTS 4096
#define INFLIGHT_MASK  (INFLIGHT_SLOTS - 1)

struct inflight_open {
	__u64 active_pid_tgid;
	__u64 start_ns;
	__u64 cgroup_id;
	__s32 open_flag;
	__s32 lookup_flags;
	__u32 path_mode;
	__u32 _pad;
	char filename[MAX_FILENAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct obs_cfg);
} cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, struct container_obs);
} container_stats SEC(".maps");

/* Lock-free array indexed by (pid & 4095) — avoids htab spinlock in #BP/IST context */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, INFLIGHT_SLOTS);
	__type(key, __u32);
	__type(value, struct inflight_open);
} inflight SEC(".maps");

/*
 * global_counters:
 *   0: total rcu_fast probe hits (all tasks)
 *   1: total ref_fallback probe hits (all tasks)
 *   2: total estale_retry probe hits (all tasks)
 *   3: matched container completed opens
 *   4: ringbuf submitted
 *   5: ringbuf dropped
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 6);
	__type(key, __u32);
	__type(value, __u64);
} global_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

static __always_inline void inc_global(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&global_counters, &idx);
	if (v)
		(*v)++;
}

static __always_inline __u32 log2_u64(__u64 v)
{
	__u32 r = 0;
	if (v >= (1ULL << 16)) { v >>= 16; r += 16; }
	if (v >= (1ULL << 8))  { v >>= 8;  r += 8;  }
	if (v >= (1ULL << 4))  { v >>= 4;  r += 4;  }
	if (v >= (1ULL << 2))  { v >>= 2;  r += 2;  }
	if (v >= (1ULL << 1))  { r += 1; }
	if (r >= HIST_SLOTS)
		r = HIST_SLOTS - 1;
	return r;
}

/* =========================================================================
 * Mode 1: Mid-Function Deep Observability inside do_filp_open()
 *   - on_rcu_fast     : 1st call path_openat(&nd, op, flags | LOOKUP_RCU)
 *   - on_ref_fallback : 2nd call path_openat(&nd, op, flags) [-ECHILD retry]
 *   - on_estale_retry : 3rd call path_openat(&nd, op, flags | LOOKUP_REVAL)
 *   - on_open_ret     : kretprobe/do_filp_open (latency hist + err + RingBuf)
 * ========================================================================= */

SEC("kprobe")
int on_rcu_fast(struct pt_regs *ctx)
{
	inc_global(0);

	__u64 cgid = bpf_get_current_cgroup_id();
	struct container_obs *obs = bpf_map_lookup_elem(&container_stats, &cgid);
	if (!obs)
		return 0;

	__u32 zero = 0;
	struct obs_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	__u32 nd_name_off = cfg ? cfg->nd_name_off : 0xc8;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 slot_idx = (__u32)pid_tgid & INFLIGHT_MASK;
	struct inflight_open *state = bpf_map_lookup_elem(&inflight, &slot_idx);
	if (!state)
		return 0;

	state->active_pid_tgid = pid_tgid;
	state->start_ns = bpf_ktime_get_ns();
	state->cgroup_id = cgid;
	state->path_mode = PATH_MODE_RCU;
	state->open_flag = 0;
	state->lookup_flags = (__s32)PT_REGS_PARM3(ctx);
	state->filename[0] = '\0';

	const void *nd_ptr = (const void *)PT_REGS_PARM1(ctx);
	const void *op_ptr = (const void *)PT_REGS_PARM2(ctx);

	if (op_ptr) {
		__s32 oflag = 0;
		if (bpf_probe_read_kernel(&oflag, sizeof(oflag), op_ptr) == 0)
			state->open_flag = oflag;
	}

	if (nd_ptr) {
		const void *fn_ptr = 0;
		if (bpf_probe_read_kernel(&fn_ptr, sizeof(fn_ptr),
					  (const char *)nd_ptr + nd_name_off) == 0 && fn_ptr) {
			const char *name_ptr = 0;
			/* offsetof(struct filename, name) == 0 */
			if (bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), fn_ptr) == 0 && name_ptr) {
				bpf_probe_read_kernel_str(state->filename, sizeof(state->filename), name_ptr);
			}
		}
	}

	return 0;
}

SEC("kprobe")
int on_ref_fallback(struct pt_regs *ctx)
{
	(void)ctx;
	inc_global(1);

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 slot_idx = (__u32)pid_tgid & INFLIGHT_MASK;
	struct inflight_open *state = bpf_map_lookup_elem(&inflight, &slot_idx);
	if (state && state->active_pid_tgid == pid_tgid)
		state->path_mode = PATH_MODE_REF;
	return 0;
}

SEC("kprobe")
int on_estale_retry(struct pt_regs *ctx)
{
	(void)ctx;
	inc_global(2);

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 slot_idx = (__u32)pid_tgid & INFLIGHT_MASK;
	struct inflight_open *state = bpf_map_lookup_elem(&inflight, &slot_idx);
	if (state && state->active_pid_tgid == pid_tgid)
		state->path_mode = PATH_MODE_ESTALE;
	return 0;
}

SEC("kretprobe")
int on_open_ret(struct pt_regs *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 slot_idx = (__u32)pid_tgid & INFLIGHT_MASK;
	struct inflight_open *state = bpf_map_lookup_elem(&inflight, &slot_idx);
	if (!state || state->active_pid_tgid != pid_tgid)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 lat_ns = (now >= state->start_ns) ? (now - state->start_ns) : 0;

	long ret = (long)PT_REGS_RC(ctx);
	__s32 err_code = 0;
	if ((unsigned long)ret >= (unsigned long)-4095L)
		err_code = (__s32)ret;

	__u64 cgid = state->cgroup_id;
	struct container_obs *obs = bpf_map_lookup_elem(&container_stats, &cgid);
	if (obs) {
		inc_global(3);
		obs->total_opens++;
		if (state->path_mode == PATH_MODE_RCU)
			obs->rcu_fast_opens++;
		else if (state->path_mode == PATH_MODE_REF)
			obs->ref_fallback_opens++;
		else
			obs->estale_retry_opens++;

		if (err_code != 0)
			obs->error_opens++;

		obs->sum_lat_ns += lat_ns;
		if (obs->min_lat_ns == 0 || lat_ns < obs->min_lat_ns)
			obs->min_lat_ns = lat_ns;
		if (lat_ns > obs->max_lat_ns)
			obs->max_lat_ns = lat_ns;

		__u32 slot = log2_u64(lat_ns);
		if (slot < HIST_SLOTS)
			obs->hist_slots[slot]++;

		obs->last_open_flag = state->open_flag;
		obs->last_err_code = err_code;
		__builtin_memcpy(obs->last_filename, state->filename, MAX_FILENAME_LEN);
	}

	__u32 zero = 0;
	struct obs_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	__u32 rb_mode = cfg ? cfg->rb_mode : RB_MODE_NONE;
	if (rb_mode != RB_MODE_NONE) {
		struct open_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
		if (!ev) {
			inc_global(5);
		} else {
			ev->cgroup_id = cgid;
			ev->ts_ns = now;
			ev->latency_ns = lat_ns;
			ev->pid = (__u32)pid_tgid;
			ev->tgid = (__u32)(pid_tgid >> 32);
			ev->open_flag = state->open_flag;
			ev->lookup_flags = state->lookup_flags;
			ev->err_code = err_code;
			ev->path_mode = state->path_mode;
			bpf_get_current_comm(ev->comm, sizeof(ev->comm));
			__builtin_memcpy(ev->filename, state->filename, MAX_FILENAME_LEN);

			__u64 flags = (rb_mode == RB_MODE_BATCHED) ? BPF_RB_NO_WAKEUP : 0;
			bpf_ringbuf_submit(ev, flags);
			inc_global(4);
		}
	}

	state->active_pid_tgid = 0;
	return 0;
}

/* =========================================================================
 * Mode 2: fentry + fexit In-Kernel Latency Histogram (Entry/Exit Baseline)
 *   - Can measure latency + filename/flags,
 *   - CANNOT observe internal RCU fast-path vs. -ECHILD REF-walk fallback!
 * ========================================================================= */

SEC("fentry/do_filp_open")
int BPF_PROG(on_fentry_open, int dfd, void *pathname, void *op)
{
	(void)dfd;
	inc_global(0);

	__u64 cgid = bpf_get_current_cgroup_id();
	struct container_obs *obs = bpf_map_lookup_elem(&container_stats, &cgid);
	if (!obs)
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 slot_idx = (__u32)pid_tgid & INFLIGHT_MASK;
	struct inflight_open *state = bpf_map_lookup_elem(&inflight, &slot_idx);
	if (!state)
		return 0;

	state->active_pid_tgid = pid_tgid;
	state->start_ns = bpf_ktime_get_ns();
	state->cgroup_id = cgid;
	state->path_mode = PATH_MODE_RCU;
	state->open_flag = 0;
	state->filename[0] = '\0';

	if (op) {
		__s32 oflag = 0;
		if (bpf_probe_read_kernel(&oflag, sizeof(oflag), op) == 0)
			state->open_flag = oflag;
	}
	if (pathname) {
		const char *name_ptr = 0;
		if (bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), pathname) == 0 && name_ptr)
			bpf_probe_read_kernel_str(state->filename, sizeof(state->filename), name_ptr);
	}
	return 0;
}

SEC("fexit/do_filp_open")
int BPF_PROG(on_fexit_open)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 slot_idx = (__u32)pid_tgid & INFLIGHT_MASK;
	struct inflight_open *state = bpf_map_lookup_elem(&inflight, &slot_idx);
	if (!state || state->active_pid_tgid != pid_tgid)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 lat_ns = (now >= state->start_ns) ? (now - state->start_ns) : 0;

	__u64 cgid = state->cgroup_id;
	struct container_obs *obs = bpf_map_lookup_elem(&container_stats, &cgid);
	if (obs) {
		inc_global(3);
		obs->total_opens++;
		obs->sum_lat_ns += lat_ns;
		if (obs->min_lat_ns == 0 || lat_ns < obs->min_lat_ns)
			obs->min_lat_ns = lat_ns;
		if (lat_ns > obs->max_lat_ns)
			obs->max_lat_ns = lat_ns;
		__u32 slot = log2_u64(lat_ns);
		if (slot < HIST_SLOTS)
			obs->hist_slots[slot]++;
		obs->last_open_flag = state->open_flag;
		obs->last_err_code = 0;
		__builtin_memcpy(obs->last_filename, state->filename, MAX_FILENAME_LEN);
	}

	state->active_pid_tgid = 0;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
