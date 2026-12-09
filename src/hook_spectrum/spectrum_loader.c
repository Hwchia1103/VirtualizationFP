#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <linux/types.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "spectrum_common.h"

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
static uint64_t g_rb_consumed = 0;

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static int on_ringbuf_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size >= sizeof(struct trace_event)) {
		const struct trace_event *ev = (const struct trace_event *)data;
		(void)ev->ts_ns;
		g_rb_consumed++;
	}
	return 0;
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

static const char *mode_to_prog_name(const char *mode)
{
	if (strcmp(mode, "kprobe_empty") == 0)
		return "prog_kprobe_empty";
	if (strcmp(mode, "kprobe_array") == 0)
		return "prog_kprobe_array";
	if (strcmp(mode, "kprobe_cgroup_hash") == 0)
		return "prog_kprobe_cgroup_hash";
	if (strcmp(mode, "kprobe_ringbuf") == 0)
		return "prog_kprobe_ringbuf";
	if (strcmp(mode, "tp_openat") == 0)
		return "prog_tp_openat";
	if (strcmp(mode, "raw_tp_openat") == 0)
		return "prog_raw_tp_openat";
	if (strcmp(mode, "fentry") == 0)
		return "prog_fentry_open";
	if (strcmp(mode, "kprobe_multi") == 0)
		return "prog_kprobe_multi";
	return NULL;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  --bpf <obj>            Path to ebpf_spectrum.bpf.o (default: ./ebpf_spectrum.bpf.o)\n"
		"  --mode <mode>          One of: kprobe_empty | kprobe_array | kprobe_cgroup_hash |\n"
		"                         kprobe_ringbuf | tp_openat | raw_tp_openat | fentry | kprobe_multi\n"
		"  --probe <sym[+off]>    Probe target (repeatable for kprobe/kprobe_multi, max %d)\n"
		"  --fentry-sym <sym>     Override fentry attach target symbol (default: do_filp_open)\n"
		"  --pid <label:pid>      Target guest PID to resolve cgroup v2 ID (repeatable)\n"
		"  --cgroup-id <lbl:id>   Explicit cgroup v2 ID (repeatable)\n"
		"  --wait-opt-ms <ms>     Wait after attach for kprobe optimizer (default: 600)\n"
		"  --ready-file <path>    Write readiness marker after attach+opt+zero\n"
		"  --stop-file <path>     Poll until this file exists, then snapshot & exit\n"
		"  --out-json <path>      Write JSON results to file\n",
		prog, MAX_PROBES);
}

int main(int argc, char **argv)
{
	const char *bpf_path = "./ebpf_spectrum.bpf.o";
	const char *mode = "kprobe_cgroup_hash";
	const char *fentry_sym = "do_filp_open";
	int wait_opt_ms = 600;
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
		{"mode", required_argument, NULL, 'm'},
		{"probe", required_argument, NULL, 'P'},
		{"fentry-sym", required_argument, NULL, 'f'},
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
	while ((opt = getopt_long(argc, argv, "b:m:P:f:p:c:w:r:t:j:h", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'b':
			bpf_path = optarg;
			break;
		case 'm':
			mode = optarg;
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
		case 'f':
			fentry_sym = optarg;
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

	const char *target_prog_name = mode_to_prog_name(mode);
	if (!target_prog_name) {
		fprintf(stderr, "unknown --mode: %s\n", mode);
		usage(argv[0]);
		return 2;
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

	/* Only autoload the selected program so unrelated hooks are never verified */
	struct bpf_program *p_iter = NULL;
	struct bpf_program *prog = NULL;
	bpf_object__for_each_program(p_iter, obj) {
		const char *nm = bpf_program__name(p_iter);
		if (strcmp(nm, target_prog_name) == 0) {
			bpf_program__set_autoload(p_iter, true);
			prog = p_iter;
		} else {
			bpf_program__set_autoload(p_iter, false);
		}
	}

	if (!prog) {
		fprintf(stderr, "program %s not found in %s\n", target_prog_name, bpf_path);
		bpf_object__close(obj);
		return 1;
	}

	if (strcmp(mode, "fentry") == 0 && fentry_sym && fentry_sym[0] != '\0') {
		int terr = bpf_program__set_attach_target(prog, 0, fentry_sym);
		if (terr) {
			fprintf(stderr, "set_attach_target(%s) failed: %d (%s)\n",
				fentry_sym, terr, strerror(-terr));
			bpf_object__close(obj);
			return 1;
		}
	}

	int err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "bpf_object__load(mode=%s) failed: %d (%s)\n",
			mode, err, strerror(-err));
		bpf_object__close(obj);
		return 1;
	}

	struct bpf_map *cg_map = bpf_object__find_map_by_name(obj, "cgroup_counts");
	struct bpf_map *st_map = bpf_object__find_map_by_name(obj, "global_stats");
	struct bpf_map *ev_map = bpf_object__find_map_by_name(obj, "events");
	if (!cg_map || !st_map) {
		fprintf(stderr, "failed to find BPF maps\n");
		bpf_object__close(obj);
		return 1;
	}
	int cg_map_fd = bpf_map__fd(cg_map);
	int st_map_fd = bpf_map__fd(st_map);

	struct ring_buffer *rb = NULL;
	if (strcmp(mode, "kprobe_ringbuf") == 0) {
		if (!ev_map) {
			fprintf(stderr, "events ringbuf map not found\n");
			bpf_object__close(obj);
			return 1;
		}
		rb = ring_buffer__new(bpf_map__fd(ev_map), on_ringbuf_event, NULL, NULL);
		if (!rb) {
			fprintf(stderr, "ring_buffer__new failed: %s\n", strerror(errno));
			bpf_object__close(obj);
			return 1;
		}
	}

	/* Attach according to mode */
	struct bpf_link *single_link = NULL;
	bool is_kprobe_mode = (strncmp(mode, "kprobe_", 7) == 0 && strcmp(mode, "kprobe_multi") != 0);

	if (is_kprobe_mode) {
		if (num_probes == 0) {
			snprintf(probes[0].symbol, sizeof(probes[0].symbol), "do_filp_open");
			probes[0].offset = 0;
			num_probes = 1;
		}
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
				if (rb)
					ring_buffer__free(rb);
				bpf_object__close(obj);
				return 1;
			}
		}
	} else if (strcmp(mode, "kprobe_multi") == 0) {
		if (num_probes == 0) {
			snprintf(probes[0].symbol, sizeof(probes[0].symbol), "do_filp_open");
			probes[0].offset = 0;
			num_probes = 1;
		}
		const char *syms[MAX_PROBES];
		for (int p = 0; p < num_probes; p++)
			syms[p] = probes[p].symbol;
		LIBBPF_OPTS(bpf_kprobe_multi_opts, mopts,
			.syms = syms,
			.cnt = (size_t)num_probes,
			.retprobe = false,
		);
		single_link = bpf_program__attach_kprobe_multi_opts(prog, NULL, &mopts);
		if (libbpf_get_error(single_link)) {
			err = (int)libbpf_get_error(single_link);
			fprintf(stderr, "attach_kprobe_multi_opts failed: %d (%s)\n",
				err, strerror(-err));
			bpf_object__close(obj);
			return 1;
		}
	} else if (strcmp(mode, "tp_openat") == 0) {
		single_link = bpf_program__attach_tracepoint(prog, "syscalls", "sys_enter_openat");
		if (libbpf_get_error(single_link)) {
			err = (int)libbpf_get_error(single_link);
			fprintf(stderr, "attach_tracepoint failed: %d (%s)\n", err, strerror(-err));
			bpf_object__close(obj);
			return 1;
		}
		num_probes = 1;
		snprintf(probes[0].symbol, sizeof(probes[0].symbol), "tp:syscalls/sys_enter_openat");
	} else if (strcmp(mode, "raw_tp_openat") == 0) {
		single_link = bpf_program__attach_raw_tracepoint(prog, "sys_enter");
		if (libbpf_get_error(single_link)) {
			err = (int)libbpf_get_error(single_link);
			fprintf(stderr, "attach_raw_tracepoint failed: %d (%s)\n", err, strerror(-err));
			bpf_object__close(obj);
			return 1;
		}
		num_probes = 1;
		snprintf(probes[0].symbol, sizeof(probes[0].symbol), "raw_tp:sys_enter");
	} else if (strcmp(mode, "fentry") == 0) {
		single_link = bpf_program__attach_trace(prog);
		if (libbpf_get_error(single_link)) {
			err = (int)libbpf_get_error(single_link);
			fprintf(stderr, "attach_trace(fentry/%s) failed: %d (%s)\n",
				fentry_sym, err, strerror(-err));
			bpf_object__close(obj);
			return 1;
		}
		num_probes = 1;
		snprintf(probes[0].symbol, sizeof(probes[0].symbol), "fentry:%s", fentry_sym);
	}

	/* Allow delayed kprobe optimizer workqueue (OPTIMIZE_DELAY + RCU) to finish */
	if (is_kprobe_mode && wait_opt_ms > 0)
		usleep((useconds_t)wait_opt_ms * 1000U);

	/* Pre-populate and zero per-CPU maps AFTER attach & optimization */
	uint64_t *zeros = calloc((size_t)nr_cpus, sizeof(uint64_t));
	uint64_t *vals = calloc((size_t)nr_cpus, sizeof(uint64_t));
	if (!zeros || !vals) {
		fprintf(stderr, "calloc failed\n");
		return 1;
	}

	for (uint32_t idx = 0; idx < 4; idx++)
		bpf_map_update_elem(st_map_fd, &idx, zeros, BPF_ANY);

	for (int i = 0; i < num_targets; i++) {
		if (bpf_map_update_elem(cg_map_fd, &targets[i].cgroup_id, zeros, BPF_ANY) != 0) {
			fprintf(stderr, "bpf_map_update_elem(cgid=%" PRIu64 ") failed: %s\n",
				targets[i].cgroup_id, strerror(errno));
			return 1;
		}
	}

	if (rb) {
		/* Drain any pre-zero events */
		while (ring_buffer__poll(rb, 0) > 0) {}
		g_rb_consumed = 0;
	}

	if (is_kprobe_mode) {
		for (int p = 0; p < num_probes; p++)
			read_kprobe_list_match(probes[p].symbol, probes[p].offset,
					       probes[p].kprobe_line, sizeof(probes[p].kprobe_line));
	}

	if (ready_file) {
		char tmp_path[512];
		snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", ready_file, getpid());
		FILE *rf = fopen(tmp_path, "w");
		if (rf) {
			fprintf(rf, "pid=%d\nmode=%s\nnum_probes=%d\nsymbol=%s\noffset=0x%zx\nkprobe_list=%s\n",
				getpid(), mode, num_probes, probes[0].symbol, probes[0].offset,
				probes[0].kprobe_line);
			fclose(rf);
			rename(tmp_path, ready_file);
		}
	}

	/* Wait until stop signal or stop-file appears (polling ringbuf if active) */
	while (!g_stop) {
		if (rb) {
			ring_buffer__poll(rb, 1);
		} else {
			usleep(2000);
		}
		if (stop_file && access(stop_file, F_OK) == 0)
			break;
	}

	/* Snapshot kprobe list while still attached */
	if (is_kprobe_mode) {
		for (int p = 0; p < num_probes; p++)
			read_kprobe_list_match(probes[p].symbol, probes[p].offset,
					       probes[p].kprobe_line, sizeof(probes[p].kprobe_line));
	}

	/* Detach links first so no new events arrive while snapshotting */
	if (is_kprobe_mode) {
		for (int p = 0; p < num_probes; p++)
			bpf_link__destroy(probes[p].link);
	} else if (single_link) {
		bpf_link__destroy(single_link);
	}

	if (rb) {
		while (ring_buffer__poll(rb, 0) > 0) {}
		ring_buffer__free(rb);
	}

	/* Snapshot per-CPU stats */
	uint64_t stats[4] = {0, 0, 0, 0};
	for (uint32_t idx = 0; idx < 4; idx++) {
		memset(vals, 0, (size_t)nr_cpus * sizeof(uint64_t));
		if (bpf_map_lookup_elem(st_map_fd, &idx, vals) == 0) {
			for (int c = 0; c < nr_cpus; c++)
				stats[idx] += vals[c];
		}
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

	bpf_object__close(obj);

	FILE *out_fp = stdout;
	if (out_json) {
		out_fp = fopen(out_json, "w");
		if (!out_fp) {
			fprintf(stderr, "failed to open out-json %s: %s\n", out_json, strerror(errno));
			out_fp = stdout;
		}
	}

	fprintf(out_fp,
		"{\n"
		"  \"mode\": \"%s\",\n"
		"  \"symbol\": \"%s\",\n"
		"  \"offset\": \"0x%zx\",\n"
		"  \"num_probes\": %d,\n"
		"  \"nr_cpus\": %d,\n"
		"  \"kprobe_list\": \"%s\",\n"
		"  \"probes\": [\n",
		mode, probes[0].symbol, probes[0].offset, num_probes, nr_cpus, probes[0].kprobe_line);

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
		"  \"ringbuf_submitted\": %" PRIu64 ",\n"
		"  \"ringbuf_dropped\": %" PRIu64 ",\n"
		"  \"ringbuf_consumed\": %" PRIu64 ",\n"
		"  \"targets\": [\n",
		stats[0], stats[1], stats[2], stats[3], g_rb_consumed);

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
		printf("[spectrum_loader] mode=%s total=%" PRIu64 " matched=%" PRIu64
		       " rb_sub=%" PRIu64 " rb_drop=%" PRIu64 " rb_cons=%" PRIu64 "\n",
		       mode, stats[0], stats[1], stats[2], stats[3], g_rb_consumed);
	}

	free(zeros);
	free(vals);
	return 0;
}
