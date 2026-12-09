#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_TARGETS 32
#define MAX_PROBES 16

struct probe_spec {
	char symbol[128];
	size_t offset;
	struct bpf_link *link;
	char kprobe_line[512];
};

struct target_entry {
	char label[64];
	int pid;
	char cgroup_path[512];
	uint64_t cgroup_id;
	uint64_t hits;
};

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static int resolve_cgroup_v2_path(int pid, char *out, size_t out_sz)
{
	char proc_path[128];
	snprintf(proc_path, sizeof(proc_path), "/proc/%d/cgroup", pid);

	FILE *fp = fopen(proc_path, "r");
	if (!fp) {
		fprintf(stderr, "fopen(%s) failed: %s\n", proc_path, strerror(errno));
		return -1;
	}

	char line[512];
	int found = 0;
	while (fgets(line, sizeof(line), fp)) {
		if (strncmp(line, "0::", 3) == 0) {
			char *rel = line + 3;
			size_t len = strlen(rel);
			while (len > 0 && (rel[len - 1] == '\n' || rel[len - 1] == '\r'))
				rel[--len] = '\0';
			snprintf(out, out_sz, "/sys/fs/cgroup%s", rel);
			found = 1;
			break;
		}
	}
	fclose(fp);

	if (!found) {
		fprintf(stderr, "no cgroup v2 entry (0::...) found in %s\n", proc_path);
		return -1;
	}
	return 0;
}

static int get_cgroup_id_from_path(const char *path, uint64_t *out_id)
{
	struct {
		struct file_handle fh;
		uint64_t cgid;
	} handle;
	int mount_id = 0;

	memset(&handle, 0, sizeof(handle));
	handle.fh.handle_bytes = sizeof(handle.cgid);

	if (name_to_handle_at(AT_FDCWD, path, &handle.fh, &mount_id, 0) == 0) {
		*out_id = handle.cgid;
		return 0;
	}

	/* Fallback: on cgroup2fs, inode number equals cgroup ID on 64-bit kernels */
	struct stat st;
	if (stat(path, &st) == 0) {
		*out_id = (uint64_t)st.st_ino;
		return 0;
	}

	fprintf(stderr, "failed to get cgroup id for %s: %s\n", path, strerror(errno));
	return -1;
}

static int read_kprobe_list_match(const char *symbol, size_t offset, char *out, size_t out_sz)
{
	out[0] = '\0';
	FILE *fp = fopen("/sys/kernel/debug/kprobes/list", "r");
	if (!fp)
		return -1;

	char needle[192];
	snprintf(needle, sizeof(needle), "%s+0x%zx", symbol, offset);

	char line[512];
	while (fgets(line, sizeof(line), fp)) {
		if (strstr(line, needle) || (offset == 0 && strstr(line, symbol))) {
			size_t len = strlen(line);
			while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
				line[--len] = '\0';
			snprintf(out, out_sz, "%s", line);
			break;
		}
	}
	fclose(fp);
	return (out[0] != '\0') ? 0 : -1;
}

static int parse_probe_spec(const char *arg, struct probe_spec *ps)
{
	memset(ps, 0, sizeof(*ps));
	const char *plus = strchr(arg, '+');
	if (plus) {
		size_t slen = (size_t)(plus - arg);
		if (slen == 0 || slen >= sizeof(ps->symbol))
			return -1;
		memcpy(ps->symbol, arg, slen);
		ps->symbol[slen] = '\0';
		ps->offset = (size_t)strtoull(plus + 1, NULL, 0);
	} else {
		if (arg[0] == '\0' || strlen(arg) >= sizeof(ps->symbol))
			return -1;
		snprintf(ps->symbol, sizeof(ps->symbol), "%s", arg);
		ps->offset = 0;
	}
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  --bpf <obj>            Path to syscall_trace.bpf.o (default: ./syscall_trace.bpf.o)\n"
		"  --symbol <sym>         Kernel symbol to probe (default: do_filp_open)\n"
		"  --offset <off>         Hex or dec byte offset within symbol (default: 0)\n"
		"  --probe <sym+off>      Multi-probe spec, e.g. do_filp_open+0x9a (repeatable, max %d)\n"
		"  --pid <label:pid>      Target guest PID to resolve cgroup v2 ID (repeatable)\n"
		"  --cgroup-id <lbl:id>   Explicit cgroup v2 ID (repeatable)\n"
		"  --wait-opt-ms <ms>     Wait after attach for kprobe optimizer (default: 500)\n"
		"  --ready-file <path>    Write readiness marker after attach+opt+zero\n"
		"  --stop-file <path>     Poll until this file exists, then snapshot & exit\n"
		"  --out-json <path>      Write JSON results to file\n",
		prog, MAX_PROBES);
}

int main(int argc, char **argv)
{
	const char *bpf_path = "./syscall_trace.bpf.o";
	const char *symbol = "do_filp_open";
	size_t offset = 0;
	int wait_opt_ms = 500;
	const char *ready_file = NULL;
	const char *stop_file = NULL;
	const char *out_json = NULL;

	struct target_entry targets[MAX_TARGETS];
	int num_targets = 0;
	memset(targets, 0, sizeof(targets));

	struct probe_spec probes[MAX_PROBES];
	int num_probes = 0;
	memset(probes, 0, sizeof(probes));

	static const struct option long_opts[] = {
		{"bpf", required_argument, NULL, 'b'},
		{"symbol", required_argument, NULL, 's'},
		{"offset", required_argument, NULL, 'o'},
		{"probe", required_argument, NULL, 'P'},
		{"pid", required_argument, NULL, 'p'},
		{"cgroup-id", required_argument, NULL, 'c'},
		{"wait-opt-ms", required_argument, NULL, 'w'},
		{"ready-file", required_argument, NULL, 'r'},
		{"stop-file", required_argument, NULL, 't'},
		{"out-json", required_argument, NULL, 'j'},
		{"help", no_argument, NULL, 'h'},
		{NULL, 0, NULL, 0},
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "b:s:o:P:p:c:w:r:t:j:h", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'b':
			bpf_path = optarg;
			break;
		case 's':
			symbol = optarg;
			break;
		case 'o':
			offset = (size_t)strtoull(optarg, NULL, 0);
			break;
		case 'P':
			if (num_probes >= MAX_PROBES) {
				fprintf(stderr, "too many probes (max %d)\n", MAX_PROBES);
				return 2;
			}
			if (parse_probe_spec(optarg, &probes[num_probes]) != 0) {
				fprintf(stderr, "invalid --probe spec: %s\n", optarg);
				return 2;
			}
			num_probes++;
			break;
		case 'p': {
			if (num_targets >= MAX_TARGETS) {
				fprintf(stderr, "too many targets (max %d)\n", MAX_TARGETS);
				return 2;
			}
			char *colon = strchr(optarg, ':');
			if (!colon) {
				fprintf(stderr, "--pid expects label:pid, got %s\n", optarg);
				return 2;
			}
			size_t llen = (size_t)(colon - optarg);
			if (llen >= sizeof(targets[num_targets].label))
				llen = sizeof(targets[num_targets].label) - 1;
			memcpy(targets[num_targets].label, optarg, llen);
			targets[num_targets].label[llen] = '\0';
			targets[num_targets].pid = atoi(colon + 1);
			if (resolve_cgroup_v2_path(targets[num_targets].pid,
						   targets[num_targets].cgroup_path,
						   sizeof(targets[num_targets].cgroup_path)) != 0)
				return 1;
			if (get_cgroup_id_from_path(targets[num_targets].cgroup_path,
						    &targets[num_targets].cgroup_id) != 0)
				return 1;
			num_targets++;
			break;
		}
		case 'c': {
			if (num_targets >= MAX_TARGETS) {
				fprintf(stderr, "too many targets (max %d)\n", MAX_TARGETS);
				return 2;
			}
			char *colon = strchr(optarg, ':');
			if (!colon) {
				fprintf(stderr, "--cgroup-id expects label:id, got %s\n", optarg);
				return 2;
			}
			size_t llen = (size_t)(colon - optarg);
			if (llen >= sizeof(targets[num_targets].label))
				llen = sizeof(targets[num_targets].label) - 1;
			memcpy(targets[num_targets].label, optarg, llen);
			targets[num_targets].label[llen] = '\0';
			targets[num_targets].pid = -1;
			snprintf(targets[num_targets].cgroup_path,
				 sizeof(targets[num_targets].cgroup_path), "(explicit)");
			targets[num_targets].cgroup_id = strtoull(colon + 1, NULL, 0);
			num_targets++;
			break;
		}
		case 'w':
			wait_opt_ms = atoi(optarg);
			break;
		case 'r':
			ready_file = optarg;
			break;
		case 't':
			stop_file = optarg;
			break;
		case 'j':
			out_json = optarg;
			break;
		case 'h':
		default:
			usage(argv[0]);
			return (opt == 'h') ? 0 : 2;
		}
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	int nr_cpus = libbpf_num_possible_cpus();
	if (nr_cpus <= 0) {
		fprintf(stderr, "libbpf_num_possible_cpus() failed: %d\n", nr_cpus);
		return 1;
	}

	struct bpf_object *obj = bpf_object__open_file(bpf_path, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "bpf_object__open_file(%s) failed\n", bpf_path);
		return 1;
	}

	int err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "bpf_object__load failed: %d (%s)\n", err, strerror(-err));
		bpf_object__close(obj);
		return 1;
	}

	struct bpf_program *prog = bpf_object__find_program_by_name(obj, "trace_target");
	struct bpf_map *cg_map = bpf_object__find_map_by_name(obj, "cgroup_counts");
	struct bpf_map *st_map = bpf_object__find_map_by_name(obj, "global_stats");
	if (!prog || !cg_map || !st_map) {
		fprintf(stderr, "failed to find BPF program or maps\n");
		bpf_object__close(obj);
		return 1;
	}

	if (num_probes == 0) {
		snprintf(probes[0].symbol, sizeof(probes[0].symbol), "%s", symbol);
		probes[0].offset = offset;
		num_probes = 1;
	}

	int cg_map_fd = bpf_map__fd(cg_map);
	int st_map_fd = bpf_map__fd(st_map);

	for (int p = 0; p < num_probes; p++) {
		LIBBPF_OPTS(bpf_kprobe_opts, kopts,
			.offset = probes[p].offset,
			.retprobe = false,
		);
		probes[p].link = bpf_program__attach_kprobe_opts(prog, probes[p].symbol, &kopts);
		if (libbpf_get_error(probes[p].link)) {
			err = (int)libbpf_get_error(probes[p].link);
			fprintf(stderr, "attach_kprobe_opts(%s+0x%zx) failed: %d (%s)\n",
				probes[p].symbol, probes[p].offset, err, strerror(-err));
			for (int k = 0; k < p; k++)
				bpf_link__destroy(probes[k].link);
			bpf_object__close(obj);
			return 1;
		}
	}

	/* Allow delayed kprobe optimizer workqueue (OPTIMIZE_DELAY + RCU) to finish */
	if (wait_opt_ms > 0)
		usleep((useconds_t)wait_opt_ms * 1000U);

	/* Pre-populate per-CPU map keys with zeros AFTER attach & optimization */
	uint64_t *zeros = calloc((size_t)nr_cpus, sizeof(uint64_t));
	uint64_t *vals = calloc((size_t)nr_cpus, sizeof(uint64_t));
	if (!zeros || !vals) {
		fprintf(stderr, "calloc per-CPU arrays failed\n");
		for (int p = 0; p < num_probes; p++)
			bpf_link__destroy(probes[p].link);
		bpf_object__close(obj);
		return 1;
	}

	for (uint32_t idx = 0; idx < 2; idx++)
		bpf_map_update_elem(st_map_fd, &idx, zeros, BPF_ANY);

	for (int i = 0; i < num_targets; i++) {
		if (bpf_map_update_elem(cg_map_fd, &targets[i].cgroup_id, zeros, BPF_ANY) != 0) {
			fprintf(stderr, "bpf_map_update_elem(cgid=%" PRIu64 ") failed: %s\n",
				targets[i].cgroup_id, strerror(errno));
			free(zeros);
			free(vals);
			for (int p = 0; p < num_probes; p++)
				bpf_link__destroy(probes[p].link);
			bpf_object__close(obj);
			return 1;
		}
	}

	for (int p = 0; p < num_probes; p++)
		read_kprobe_list_match(probes[p].symbol, probes[p].offset,
				       probes[p].kprobe_line, sizeof(probes[p].kprobe_line));

	if (ready_file) {
		char tmp_path[512];
		snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", ready_file, getpid());
		FILE *rf = fopen(tmp_path, "w");
		if (rf) {
			fprintf(rf, "pid=%d\nnum_probes=%d\nsymbol=%s\noffset=0x%zx\nkprobe_list=%s\n",
				getpid(), num_probes, probes[0].symbol, probes[0].offset, probes[0].kprobe_line);
			fclose(rf);
			rename(tmp_path, ready_file);
		}
	}

	/* Wait until stop signal or stop-file appears */
	while (!g_stop) {
		if (stop_file && access(stop_file, F_OK) == 0)
			break;
		usleep(2000);
	}

	/* Snapshot kprobe list while still attached */
	for (int p = 0; p < num_probes; p++)
		read_kprobe_list_match(probes[p].symbol, probes[p].offset,
				       probes[p].kprobe_line, sizeof(probes[p].kprobe_line));

	/* Snapshot per-CPU counters and sum across all CPUs */
	uint64_t total_all = 0;
	uint64_t total_matched = 0;
	uint32_t idx0 = 0, idx1 = 1;
	if (bpf_map_lookup_elem(st_map_fd, &idx0, vals) == 0) {
		for (int c = 0; c < nr_cpus; c++)
			total_all += vals[c];
	}
	if (bpf_map_lookup_elem(st_map_fd, &idx1, vals) == 0) {
		for (int c = 0; c < nr_cpus; c++)
			total_matched += vals[c];
	}

	for (int i = 0; i < num_targets; i++) {
		memset(vals, 0, (size_t)nr_cpus * sizeof(uint64_t));
		if (bpf_map_lookup_elem(cg_map_fd, &targets[i].cgroup_id, vals) == 0) {
			uint64_t sum = 0;
			for (int c = 0; c < nr_cpus; c++)
				sum += vals[c];
			targets[i].hits = sum;
		}
	}

	/* Detach before printing/writing final output */
	for (int p = 0; p < num_probes; p++)
		bpf_link__destroy(probes[p].link);
	bpf_object__close(obj);

	FILE *out_fp = stdout;
	if (out_json) {
		out_fp = fopen(out_json, "w");
		if (!out_fp) {
			fprintf(stderr, "failed to open out-json %s: %s\n",
				out_json, strerror(errno));
			out_fp = stdout;
		}
	}

	fprintf(out_fp,
		"{\n"
		"  \"symbol\": \"%s\",\n"
		"  \"offset\": \"0x%zx\",\n"
		"  \"num_probes\": %d,\n"
		"  \"nr_cpus\": %d,\n"
		"  \"kprobe_list\": \"%s\",\n"
		"  \"probes\": [\n",
		probes[0].symbol, probes[0].offset, num_probes, nr_cpus, probes[0].kprobe_line);

	for (int p = 0; p < num_probes; p++) {
		fprintf(out_fp,
			"    {\n"
			"      \"symbol\": \"%s\",\n"
			"      \"offset\": \"0x%zx\",\n"
			"      \"kprobe_list\": \"%s\"\n"
			"    }%s\n",
			probes[p].symbol, probes[p].offset, probes[p].kprobe_line,
			(p + 1 < num_probes) ? "," : "");
	}

	fprintf(out_fp,
		"  ],\n"
		"  \"global_total_hits\": %" PRIu64 ",\n"
		"  \"global_matched_hits\": %" PRIu64 ",\n"
		"  \"targets\": [\n",
		total_all, total_matched);

	for (int i = 0; i < num_targets; i++) {
		fprintf(out_fp,
			"    {\n"
			"      \"label\": \"%s\",\n"
			"      \"pid\": %d,\n"
			"      \"cgroup_path\": \"%s\",\n"
			"      \"cgroup_id\": %" PRIu64 ",\n"
			"      \"bpf_hits\": %" PRIu64 "\n"
			"    }%s\n",
			targets[i].label,
			targets[i].pid,
			targets[i].cgroup_path,
			targets[i].cgroup_id,
			targets[i].hits,
			(i + 1 < num_targets) ? "," : "");
	}
	fprintf(out_fp, "  ]\n}\n");

	if (out_fp != stdout) {
		fclose(out_fp);
		/* Also echo summary to stdout */
		for (int i = 0; i < num_targets; i++) {
			printf("[trace_loader] %s (pid=%d, cgid=%" PRIu64 "): bpf_hits=%" PRIu64 "\n",
			       targets[i].label, targets[i].pid, targets[i].cgroup_id, targets[i].hits);
		}
	}

	free(zeros);
	free(vals);
	return 0;
}
