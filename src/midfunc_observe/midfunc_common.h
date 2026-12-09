#ifndef VIRTUALFP_MIDFUNC_COMMON_H
#define VIRTUALFP_MIDFUNC_COMMON_H

#define HIST_SLOTS 24
#define MAX_FILENAME_LEN 64
#define TASK_COMM_LEN_VFP 16

#define PATH_MODE_RCU    0
#define PATH_MODE_REF    1
#define PATH_MODE_ESTALE 2

#define RB_MODE_NONE    0
#define RB_MODE_BATCHED 1
#define RB_MODE_WAKEUP  2

struct obs_cfg {
	__u32 rb_mode;
	__u32 nd_name_off;
};

struct container_obs {
	__u64 total_opens;
	__u64 rcu_fast_opens;
	__u64 ref_fallback_opens;
	__u64 estale_retry_opens;
	__u64 error_opens;
	__u64 sum_lat_ns;
	__u64 min_lat_ns;
	__u64 max_lat_ns;
	__u64 hist_slots[HIST_SLOTS];
	__s32 last_open_flag;
	__s32 last_err_code;
	char last_filename[MAX_FILENAME_LEN];
};

struct open_event {
	__u64 cgroup_id;
	__u64 ts_ns;
	__u64 latency_ns;
	__u32 pid;
	__u32 tgid;
	__s32 open_flag;
	__s32 lookup_flags;
	__s32 err_code;
	__u32 path_mode;
	char comm[TASK_COMM_LEN_VFP];
	char filename[MAX_FILENAME_LEN];
};

#endif /* VIRTUALFP_MIDFUNC_COMMON_H */
