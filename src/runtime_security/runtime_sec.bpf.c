// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "sec_common.h"

#define ND_NAME_OFFSET_X86 0xc8

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, struct sec_policy);
} sec_policies SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, struct cgroup_sec_stats);
} sec_stats SEC(".maps");

/*
 * global_sec:
 *   0: total alerts emitted
 *   1: alerts dropped
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} global_sec SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 2 * 1024 * 1024);
} sec_alerts SEC(".maps");

static __always_inline void emit_alert(__u64 cgid, __u32 rule_code, __u32 action,
				       __u32 detail_u32, const char *detail_str)
{
	struct sec_alert *ev = bpf_ringbuf_reserve(&sec_alerts, sizeof(*ev), 0);
	if (!ev) {
		__u32 idx = 1;
		__u64 *d = bpf_map_lookup_elem(&global_sec, &idx);
		if (d)
			(*d)++;
		return;
	}
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	ev->cgroup_id = cgid;
	ev->ts_ns = bpf_ktime_get_ns();
	ev->pid = (__u32)pid_tgid;
	ev->tgid = (__u32)(pid_tgid >> 32);
	ev->rule_code = rule_code;
	ev->action = action;
	ev->detail_u32 = detail_u32;
	ev->_pad = 0;
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	if (detail_str) {
		__builtin_memcpy(ev->detail, detail_str, SEC_DETAIL_LEN);
	} else {
		ev->detail[0] = '\0';
	}
	bpf_ringbuf_submit(ev, BPF_RB_NO_WAKEUP);

	__u32 idx = 0;
	__u64 *e = bpf_map_lookup_elem(&global_sec, &idx);
	if (e)
		(*e)++;
}

static __always_inline int is_sensitive_path(const char p[SEC_DETAIL_LEN])
{
	/* Match /etc/shadow, /etc/passwd, or /bench/secret* */
	if (p[0] == '/' && p[1] == 'e' && p[2] == 't' && p[3] == 'c' && p[4] == '/') {
		if ((p[5] == 's' && p[6] == 'h' && p[7] == 'a' && p[8] == 'd' && p[9] == 'o' && p[10] == 'w') ||
		    (p[5] == 'p' && p[6] == 'a' && p[7] == 's' && p[8] == 's' && p[9] == 'w' && p[10] == 'd'))
			return 1;
	}
	if (p[0] == '/' && p[1] == 'b' && p[2] == 'e' && p[3] == 'n' && p[4] == 'c' && p[5] == 'h' &&
	    p[6] == '/' && p[7] == 's' && p[8] == 'e' && p[9] == 'c' && p[10] == 'r' && p[11] == 'e' && p[12] == 't')
		return 1;
	return 0;
}

/* Rule type 1: Mid-function do_filp_open sensitive path inspection */
SEC("kprobe")
int sec_open_inspect(struct pt_regs *ctx)
{
	__u64 cgid = bpf_get_current_cgroup_id();
	struct sec_policy *pol = bpf_map_lookup_elem(&sec_policies, &cgid);
	if (!pol || !pol->monitor_enabled)
		return 0;

	struct cgroup_sec_stats *st = bpf_map_lookup_elem(&sec_stats, &cgid);
	if (!st)
		return 0;
	st->total_rule_hits++;
	st->open_inspected++;

	const void *nd_ptr = (const void *)PT_REGS_PARM1(ctx);
	if (!nd_ptr)
		return 0;

	char fname[SEC_DETAIL_LEN] = {};
	const void *fn_ptr = 0;
	if (bpf_probe_read_kernel(&fn_ptr, sizeof(fn_ptr), (const char *)nd_ptr + ND_NAME_OFFSET_X86) == 0 && fn_ptr) {
		const char *name_ptr = 0;
		if (bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), fn_ptr) == 0 && name_ptr) {
			bpf_probe_read_kernel_str(fname, sizeof(fname), name_ptr);
		}
	}

	if (is_sensitive_path(fname)) {
		st->sensitive_file_alerts++;
		emit_alert(cgid, SEC_RULE_SENSITIVE_OPEN, SEC_ACTION_ALERT, 0, fname);
	}
	return 0;
}

/* Rule type 2: In-kernel silent policy filter (passes benign syscalls without RingBuf) */
SEC("kprobe")
int sec_silent_filter(struct pt_regs *ctx)
{
	(void)ctx;
	__u64 cgid = bpf_get_current_cgroup_id();
	struct sec_policy *pol = bpf_map_lookup_elem(&sec_policies, &cgid);
	if (!pol || !pol->monitor_enabled)
		return 0;
	struct cgroup_sec_stats *st = bpf_map_lookup_elem(&sec_stats, &cgid);
	if (st)
		st->total_rule_hits++;
	return 0;
}

/* Rule type 3: Process execution alert (bprm_execve mid-function) */
SEC("kprobe")
int sec_alert_exec(struct pt_regs *ctx)
{
	(void)ctx;
	__u64 cgid = bpf_get_current_cgroup_id();
	struct sec_policy *pol = bpf_map_lookup_elem(&sec_policies, &cgid);
	if (!pol || !pol->monitor_enabled)
		return 0;
	struct cgroup_sec_stats *st = bpf_map_lookup_elem(&sec_stats, &cgid);
	if (st) {
		st->total_rule_hits++;
		st->exec_alerts++;
	}
	char tag[SEC_DETAIL_LEN] = "bprm_execve_midfunc";
	emit_alert(cgid, SEC_RULE_EXECVE, SEC_ACTION_ALERT, 0, tag);
	return 0;
}

/* Rule type 4: Credential / privilege transition alert (commit_creds mid-function) */
SEC("kprobe")
int sec_alert_priv(struct pt_regs *ctx)
{
	(void)ctx;
	__u64 cgid = bpf_get_current_cgroup_id();
	struct sec_policy *pol = bpf_map_lookup_elem(&sec_policies, &cgid);
	if (!pol || !pol->monitor_enabled)
		return 0;
	struct cgroup_sec_stats *st = bpf_map_lookup_elem(&sec_stats, &cgid);
	if (st) {
		st->total_rule_hits++;
		st->priv_alerts++;
	}
	char tag[SEC_DETAIL_LEN] = "commit_creds_midfunc";
	emit_alert(cgid, SEC_RULE_PRIV_CREDS, SEC_ACTION_ALERT, 0, tag);
	return 0;
}

/* Rule type 5: Container escape alert (path_mount / ksys_unshare / ptrace_attach) */
SEC("kprobe")
int sec_alert_escape(struct pt_regs *ctx)
{
	__u64 cgid = bpf_get_current_cgroup_id();
	struct sec_policy *pol = bpf_map_lookup_elem(&sec_policies, &cgid);
	if (!pol || !pol->monitor_enabled)
		return 0;
	struct cgroup_sec_stats *st = bpf_map_lookup_elem(&sec_stats, &cgid);
	if (st) {
		st->total_rule_hits++;
		st->escape_alerts++;
	}
	char tag[SEC_DETAIL_LEN] = "escape_mount_unshare_ptrace";
	emit_alert(cgid, SEC_RULE_ESCAPE_MOUNT, SEC_ACTION_ALERT, (__u32)PT_REGS_IP(ctx), tag);
	return 0;
}

/* Active Enforcement via CONFIG_CGROUP_BPF: block forbidden IPv4 egress port */
SEC("cgroup/connect4")
int cg_connect4_policy(struct bpf_sock_addr *ctx)
{
	__u64 cgid = bpf_get_current_cgroup_id();
	struct sec_policy *pol = bpf_map_lookup_elem(&sec_policies, &cgid);
	struct cgroup_sec_stats *st = bpf_map_lookup_elem(&sec_stats, &cgid);

	if (pol && pol->block_connect_enabled && pol->blocked_port_be != 0 &&
	    ctx->user_port == pol->blocked_port_be) {
		if (st)
			st->net_connect_blocked++;
		char tag[SEC_DETAIL_LEN] = "cgroup_connect4_blocked";
		emit_alert(cgid, SEC_RULE_NET_CONNECT4, SEC_ACTION_BLOCKED, ctx->user_port, tag);
		return 0; /* Actively reject with -EPERM */
	}

	if (st)
		st->net_connect_allowed++;
	return 1;
}

/* Active Accounting via CONFIG_CGROUP_BPF: per-container egress packet & byte count */
SEC("cgroup_skb/egress")
int cg_skb_egress(struct __sk_buff *skb)
{
	__u64 cgid = bpf_skb_cgroup_id(skb);
	struct cgroup_sec_stats *st = bpf_map_lookup_elem(&sec_stats, &cgid);
	if (st) {
		st->net_egress_pkts++;
		st->net_egress_bytes += skb->len;
	}
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
