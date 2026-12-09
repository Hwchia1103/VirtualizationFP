#ifndef VIRTUALFP_SPECTRUM_COMMON_H
#define VIRTUALFP_SPECTRUM_COMMON_H

struct trace_event {
	__u64 cgroup_id;
	__u64 ts_ns;
	__u64 ip;
	__u64 parm1;
	__u32 pid;
	__u32 tgid;
};

#endif /* VIRTUALFP_SPECTRUM_COMMON_H */
