#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <linux/perf_event.h>
#include <linux/types.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "pmu_common.h"

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

static int resolve_cg_id(int pid, uint64_t *out_id)
{
	char p[128], cg_path[512];
	snprintf(p, sizeof(p), "/proc/%d/cgroup", pid);
	FILE *fp = fopen(p, "r");
	if (!fp) return -1;
	char line[512];
	int found = 0;
	while (fgets(line, sizeof(line), fp)) {
		if (strncmp(line, "0::", 3) == 0) {
			char *rel = line + 3;
			size_t len = strlen(rel);
			while (len > 0 && (rel[len - 1] == '\n' || rel[len - 1] == '\r'))
				rel[--len] = '\0';
			snprintf(cg_path, sizeof(cg_path), "/sys/fs/cgroup%s", rel);
			found = 1;
			break;
		}
	}
	fclose(fp);
	if (!found) return -1;

	struct { struct file_handle fh; uint64_t cgid; } h;
	int mid = 0;
	memset(&h, 0, sizeof(h));
	h.fh.handle_bytes = sizeof(h.cgid);
	if (name_to_handle_at(AT_FDCWD, cg_path, &h.fh, &mid, 0) == 0) {
		*out_id = h.cgid;
		return 0;
	}
	struct stat st;
	if (stat(cg_path, &st) == 0) {
		*out_id = (uint64_t)st.st_ino;
		return 0;
	}
	return -1;
}

struct pmu_desc {
	const char *name;
	const char *map_name;
	uint32_t type;
	uint64_t config;
};

static const struct pmu_desc PMU_EVENTS[PMU_NUM_EVENTS] = {
	{"cycles",    "pmu_cycles",   PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES},
	{"insns",     "pmu_insns",    PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS},
	{"branches",  "pmu_branches", PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_INSTRUCTIONS},
	{"br_misses", "pmu_brmiss",   PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_MISSES},
	{
		"l1i_misses", "pmu_l1i", PERF_TYPE_HW_CACHE,
		(PERF_COUNT_HW_CACHE_L1I) |
		(PERF_COUNT_HW_CACHE_OP_READ << 8) |
		(PERF_COUNT_HW_CACHE_RESULT_MISS << 16)
	},
	{
		"itlb_misses", "pmu_itlb", PERF_TYPE_HW_CACHE,
		(PERF_COUNT_HW_CACHE_ITLB) |
		(PERF_COUNT_HW_CACHE_OP_READ << 8) |
		(PERF_COUNT_HW_CACHE_RESULT_MISS << 16)
	},
};

static int open_pmu_counter(uint32_t type, uint64_t config, int cpu)
{
	struct perf_event_attr attr;
	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	attr.type = type;
	attr.config = config;
	attr.exclude_user = 1; /* Measure pure Ring-0 kernel execution inside syscall */
	attr.exclude_hv = 1;
	attr.disabled = 0;

	int fd = (int)syscall(__NR_perf_event_open, &attr, -1, cpu, -1, 0);
	if (fd >= 0) {
		ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
	}
	return fd;
}

int main(int argc, char **argv)
{
	const char *bpf_path = "./pmu_diag.bpf.o";
	int target_pid = -1;
	long nr1 = 257;
	long nr2 = -1;
	int target_cpu = 1;
	const char *ready_file = NULL;
	const char *stop_file = NULL;
	const char *out_json = NULL;

	static const struct option opts[] = {
		{"bpf", required_argument, NULL, 'b'},
		{"pid", required_argument, NULL, 'p'},
		{"nr1", required_argument, NULL, '1'},
		{"nr2", required_argument, NULL, '2'},
		{"cpu", required_argument, NULL, 'c'},
		{"ready-file", required_argument, NULL, 'r'},
		{"stop-file", required_argument, NULL, 't'},
		{"out-json", required_argument, NULL, 'j'},
		{NULL, 0, NULL, 0},
	};
	int opt;
	while ((opt = getopt_long(argc, argv, "b:p:1:2:c:r:t:j:", opts, NULL)) != -1) {
		switch (opt) {
		case 'b': bpf_path = optarg; break;
		case 'p': target_pid = atoi(optarg); break;
		case '1': nr1 = strtol(optarg, NULL, 0); break;
		case '2': nr2 = strtol(optarg, NULL, 0); break;
		case 'c': target_cpu = atoi(optarg); break;
		case 'r': ready_file = optarg; break;
		case 't': stop_file = optarg; break;
		case 'j': out_json = optarg; break;
		default: return 2;
		}
	}

	if (target_pid <= 0) {
		fprintf(stderr, "missing --pid\n");
		return 2;
	}
	uint64_t cgid = 0;
	if (resolve_cg_id(target_pid, &cgid) != 0) {
		fprintf(stderr, "failed to resolve cgid for pid %d\n", target_pid);
		return 1;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	int nr_cpus = libbpf_num_possible_cpus();
	if (nr_cpus <= 0) return 1;

	struct bpf_object *obj = bpf_object__open_file(bpf_path, NULL);
	if (libbpf_get_error(obj)) return 1;
	if (bpf_object__load(obj) != 0) {
		fprintf(stderr, "bpf_object__load failed\n");
		return 1;
	}

	int perf_fds[PMU_NUM_EVENTS][64];
	memset(perf_fds, -1, sizeof(perf_fds));
	uint32_t enabled_mask = 0;

	for (int e = 0; e < PMU_NUM_EVENTS; e++) {
		struct bpf_map *m = bpf_object__find_map_by_name(obj, PMU_EVENTS[e].map_name);
		if (!m) continue;
		int mfd = bpf_map__fd(m);
		bool ok_target_cpu = false;
		for (int c = 0; c < nr_cpus && c < 64; c++) {
			int fd = open_pmu_counter(PMU_EVENTS[e].type, PMU_EVENTS[e].config, c);
			if (fd >= 0) {
				perf_fds[e][c] = fd;
				uint32_t key = (uint32_t)c;
				if (bpf_map_update_elem(mfd, &key, &fd, BPF_ANY) == 0 && c == target_cpu)
					ok_target_cpu = true;
			}
		}
		if (ok_target_cpu)
			enabled_mask |= (1U << e);
	}

	struct bpf_map *cfg_m = bpf_object__find_map_by_name(obj, "pmu_cfg_map");
	struct bpf_map *tot_m = bpf_object__find_map_by_name(obj, "pmu_totals");
	struct bpf_map *st_m  = bpf_object__find_map_by_name(obj, "pmu_start");

	struct pmu_accum *zeros_acc = calloc((size_t)nr_cpus, sizeof(struct pmu_accum));
	struct pmu_accum *vals_acc  = calloc((size_t)nr_cpus, sizeof(struct pmu_accum));
	struct pmu_snap  *zeros_sn  = calloc((size_t)nr_cpus, sizeof(struct pmu_snap));
	uint32_t zero = 0;
	bpf_map_update_elem(bpf_map__fd(tot_m), &zero, zeros_acc, BPF_ANY);
	bpf_map_update_elem(bpf_map__fd(st_m),  &zero, zeros_sn,  BPF_ANY);

	struct pmu_cfg cfg = {
		.target_cgid = cgid,
		.syscall_nr1 = nr1,
		.syscall_nr2 = nr2,
		.enabled_mask = enabled_mask,
	};
	bpf_map_update_elem(bpf_map__fd(cfg_m), &zero, &cfg, BPF_ANY);

	struct bpf_program *p_en = bpf_object__find_program_by_name(obj, "on_sys_enter_pmu");
	struct bpf_program *p_ex = bpf_object__find_program_by_name(obj, "on_sys_exit_pmu");
	struct bpf_link *l_en = bpf_program__attach_raw_tracepoint(p_en, "sys_enter");
	struct bpf_link *l_ex = bpf_program__attach_raw_tracepoint(p_ex, "sys_exit");
	if (libbpf_get_error(l_en) || libbpf_get_error(l_ex)) {
		fprintf(stderr, "attach raw_tp failed\n");
		return 1;
	}

	/* Zero again right after attach */
	bpf_map_update_elem(bpf_map__fd(tot_m), &zero, zeros_acc, BPF_ANY);
	bpf_map_update_elem(bpf_map__fd(st_m),  &zero, zeros_sn,  BPF_ANY);

	if (ready_file) {
		char tmp[512];
		snprintf(tmp, sizeof(tmp), "%s.tmp.%d", ready_file, getpid());
		FILE *rf = fopen(tmp, "w");
		if (rf) { fprintf(rf, "pid=%d\nmask=0x%x\n", getpid(), enabled_mask); fclose(rf); rename(tmp, ready_file); }
	}

	while (!g_stop) {
		if (stop_file && access(stop_file, F_OK) == 0)
			break;
		usleep(2000);
	}

	bpf_link__destroy(l_en);
	bpf_link__destroy(l_ex);

	struct pmu_accum agg;
	memset(&agg, 0, sizeof(agg));
	if (bpf_map_lookup_elem(bpf_map__fd(tot_m), &zero, vals_acc) == 0) {
		for (int c = 0; c < nr_cpus; c++) {
			agg.calls += vals_acc[c].calls;
			agg.total_ns += vals_acc[c].total_ns;
			for (int e = 0; e < PMU_NUM_EVENTS; e++) {
				agg.totals[e] += vals_acc[c].totals[e];
				agg.read_errors[e] += vals_acc[c].read_errors[e];
			}
		}
	}

	for (int e = 0; e < PMU_NUM_EVENTS; e++)
		for (int c = 0; c < nr_cpus && c < 64; c++)
			if (perf_fds[e][c] >= 0) close(perf_fds[e][c]);
	bpf_object__close(obj);

	double denom = agg.calls ? (double)agg.calls : 1.0;
	double cyc_per = (double)agg.totals[PMU_IDX_CYCLES] / denom;
	double ins_per = (double)agg.totals[PMU_IDX_INSNS] / denom;
	double ipc = (cyc_per > 0.0) ? (ins_per / cyc_per) : 0.0;

	FILE *fp = out_json ? fopen(out_json, "w") : stdout;
	if (!fp) fp = stdout;
	fprintf(fp, "{\n");
	fprintf(fp, "  \"cgroup_id\": %" PRIu64 ",\n", cgid);
	fprintf(fp, "  \"syscall_nr1\": %ld,\n", nr1);
	fprintf(fp, "  \"syscall_nr2\": %ld,\n", nr2);
	fprintf(fp, "  \"enabled_mask\": \"0x%x\",\n", enabled_mask);
	fprintf(fp, "  \"calls\": %llu,\n", (unsigned long long)agg.calls);
	fprintf(fp, "  \"avg_kernel_ns\": %.2f,\n", (double)agg.total_ns / denom);
	fprintf(fp, "  \"ipc\": %.4f,\n", ipc);
	fprintf(fp, "  \"per_call\": {\n");
	for (int e = 0; e < PMU_NUM_EVENTS; e++) {
		fprintf(fp, "    \"%s\": %.4f%s\n",
			PMU_EVENTS[e].name, (double)agg.totals[e] / denom,
			(e + 1 < PMU_NUM_EVENTS) ? "," : "");
	}
	fprintf(fp, "  },\n  \"totals\": {\n");
	for (int e = 0; e < PMU_NUM_EVENTS; e++) {
		fprintf(fp, "    \"%s\": %llu%s\n",
			PMU_EVENTS[e].name, (unsigned long long)agg.totals[e],
			(e + 1 < PMU_NUM_EVENTS) ? "," : "");
	}
	fprintf(fp, "  },\n  \"read_errors\": {\n");
	for (int e = 0; e < PMU_NUM_EVENTS; e++) {
		fprintf(fp, "    \"%s\": %llu%s\n",
			PMU_EVENTS[e].name, (unsigned long long)agg.read_errors[e],
			(e + 1 < PMU_NUM_EVENTS) ? "," : "");
	}
	fprintf(fp, "  }\n}\n");

	if (fp != stdout) {
		fclose(fp);
		printf("[pmu_loader] mask=0x%x calls=%llu cyc=%.1f insns=%.1f ipc=%.3f l1i=%.2f itlb=%.3f br_m=%.2f\n",
		       enabled_mask, (unsigned long long)agg.calls,
		       cyc_per, ins_per, ipc,
		       (double)agg.totals[PMU_IDX_L1I_MISS] / denom,
		       (double)agg.totals[PMU_IDX_ITLB_MISS] / denom,
		       (double)agg.totals[PMU_IDX_BR_MISS] / denom);
	}

	free(zeros_acc); free(vals_acc); free(zeros_sn);
	return 0;
}
