#ifndef VIRTUALFP_SEC_COMMON_H
#define VIRTUALFP_SEC_COMMON_H

#define SEC_DETAIL_LEN 64
#define SEC_COMM_LEN   16

#define SEC_ACTION_ALERT   1
#define SEC_ACTION_BLOCKED 2

#define SEC_RULE_SENSITIVE_OPEN 1
#define SEC_RULE_EXECVE         2
#define SEC_RULE_PRIV_CREDS     3
#define SEC_RULE_ESCAPE_MOUNT   4
#define SEC_RULE_ESCAPE_UNSHARE 5
#define SEC_RULE_ESCAPE_PTRACE  6
#define SEC_RULE_NET_CONNECT4   7

struct sec_policy {
	__u32 monitor_enabled;
	__u32 block_connect_enabled;
	__u16 blocked_port_be;
	__u16 _pad;
};

struct cgroup_sec_stats {
	__u64 total_rule_hits;
	__u64 open_inspected;
	__u64 sensitive_file_alerts;
	__u64 exec_alerts;
	__u64 priv_alerts;
	__u64 escape_alerts;
	__u64 net_connect_allowed;
	__u64 net_connect_blocked;
	__u64 net_egress_pkts;
	__u64 net_egress_bytes;
};

struct sec_alert {
	__u64 cgroup_id;
	__u64 ts_ns;
	__u32 pid;
	__u32 tgid;
	__u32 rule_code;
	__u32 action;
	__u32 detail_u32;
	__u32 _pad;
	char comm[SEC_COMM_LEN];
	char detail[SEC_DETAIL_LEN];
};

#endif /* VIRTUALFP_SEC_COMMON_H */
