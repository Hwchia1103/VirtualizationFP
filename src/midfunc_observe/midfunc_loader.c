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
#include "midfunc_common.h"

#define MAX_TARGETS 32
#define MAX_SAMPLES 32

struct target_entry {
	char label[64];
	int pid;
	char cgroup_path[512];
	uint64_t cgroup_id;
	struct container_obs agg;
};

static volatile sig_atomic_t g_stop = 0;
static uint64_t g_rb_consumed = 0;
static struct open_event g_samples[MAX_SAMPLES];
static int g_sample_limit = 8;
static int g_sample_count = 0;

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static int on_ringbuf_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size >= sizeof(struct open_event)) {
		const struct open_event *ev = (const struct open_event *)data;
		if (g_sample_count < g_sample_limit && g_sample_count < MAX_SAMPLES) {
			g_samples[g_sample_count++] = *ev;
		}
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
	return found ? 0 : -1;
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
	return -1;
}

static int parse_sym_off(const char *spec, char *sym, size_t sym_sz, size_t *off)
{
	const char *plus = strchr(spec, '+');
	if (!plus) {
		snprintf(sym, sym_sz, "%s", spec);
		*off = 0;
		return 0;
	}
	size_t slen = (size_t)(plus - spec);
	if (slen == 0 || slen >= sym_sz)
		return -1;
	memcpy(sym, spec, slen);
	sym[slen] = '\0';
	*off = (size_t)strtoull(plus + 1, NULL, 0);
	return 0;
}

static int read_kprobe_line(const char *symbol, size_t offset, char *out, size_t out_sz)
{
	out[0] = '\0';
	FILE *fp = fopen("/sys/kernel/debug/kprobes/list", "r");
	if (!fp)
		return -1;
	char needle[192];
	snprintf(needle, sizeof(needle), "%s+0x%zx", symbol, offset);
	char line[512];
	while (fgets(line, sizeof(line), fp)) {
		if (strstr(line, needle)) {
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

static double hist_percentile_ns(const uint64_t slots[HIST_SLOTS], uint64_t total, double pct)
{
	if (total == 0)
		return 0.0;
	double target = (pct / 100.0) * (double)total;
	uint64_t cum = 0;
	for (int i = 0; i < HIST_SLOTS; i++) {
		cum += slots[i];
		if ((double)cum >= target) {
			uint64_t lo = (i == 0) ? 0ULL : (1ULL << i);
			uint64_t hi = (1ULL << (i + 1));
			uint64_t prev = cum - slots[i];
			double frac = (slots[i] > 0) ? ((target - (double)prev) / (double)slots[i]) : 0.5;
			if (frac < 0.0) frac = 0.0;
			if (frac > 1.0) frac = 1.0;
			return (double)lo + frac * (double)(hi - lo);
		}
	}
	return (double)(1ULL << HIST_SLOTS);
}

static void json_escape_str(FILE *fp, const char *s)
{
	fputc('"', fp);
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (*p == '"' || *p == '\\') {
			fputc('\\', fp);
			fputc(*p, fp);
		} else if (*p >= 0x20 && *p <= 0x7e) {
			fputc(*p, fp);
		} else {
			fprintf(fp, "\\u%04x", *p);
		}
	}
	fputc('"', fp);
}

static const char *path_mode_str(uint32_t m)
{
	if (m == PATH_MODE_RCU) return "RCU_FAST";
	if (m == PATH_MODE_REF) return "REF_FALLBACK";
	return "ESTALE_RETRY";
}

int main(int argc, char **argv)
{
	const char *bpf_path = "./midfunc_observe.bpf.o";
	const char *mode = "midfunc";
	const char *rcu_spec = "do_filp_open+0x9c";
	const char *ref_spec = "do_filp_open+0x113";
	const char *estale_spec = "do_filp_open+0x12c";
	const char *rb_mode_str = "none";
	uint32_t nd_name_off = 0xc8;
	uint32_t rb_kb = 4096;
	int poll_ms = 1;
	int wait_opt_ms = 600;
	const char *ready_file = NULL;
	const char *stop_file = NULL;
	const char *out_json = NULL;

	struct target_entry targets[MAX_TARGETS];
	int num_targets = 0;
	memset(targets, 0, sizeof(targets));

	static const struct option long_opts[] = {
		{"bpf", required_argument, NULL, 'b'},
		{"mode", required_argument, NULL, 'm'},
		{"rcu-probe", required_argument, NULL, 'R'},
		{"ref-probe", required_argument, NULL, 'F'},
		{"estale-probe", required_argument, NULL, 'E'},
		{"nd-name-off", required_argument, NULL, 'N'},
		{"rb-mode", required_argument, NULL, 'B'},
		{"rb-kb", required_argument, NULL, 'K'},
		{"poll-ms", required_argument, NULL, 'M'},
		{"sample-events", required_argument, NULL, 'S'},
		{"pid", required_argument, NULL, 'p'},
		{"wait-opt-ms", required_argument, NULL, 'w'},
		{"ready-file", required_argument, NULL, 'r'},
		{"stop-file", required_argument, NULL, 't'},
		{"out-json", required_argument, NULL, 'j'},
		{NULL, 0, NULL, 0},
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "b:m:R:F:E:N:B:K:M:S:p:w:r:t:j:", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'b': bpf_path = optarg; break;
		case 'm': mode = optarg; break;
		case 'R': rcu_spec = optarg; break;
		case 'F': ref_spec = optarg; break;
		case 'E': estale_spec = optarg; break;
		case 'N': nd_name_off = (uint32_t)strtoul(optarg, NULL, 0); break;
		case 'B': rb_mode_str = optarg; break;
		case 'K': rb_kb = (uint32_t)strtoul(optarg, NULL, 0); break;
		case 'M': poll_ms = atoi(optarg); break;
		case 'S': g_sample_limit = atoi(optarg); break;
		case 'w': wait_opt_ms = atoi(optarg); break;
		case 'r': ready_file = optarg; break;
		case 't': stop_file = optarg; break;
		case 'j': out_json = optarg; break;
		case 'p': {
			if (num_targets >= MAX_TARGETS) return 2;
			char *colon = strchr(optarg, ':');
			if (!colon) return 2;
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
		default:
			return 2;
		}
	}

	uint32_t rb_mode = RB_MODE_NONE;
	if (strcmp(rb_mode_str, "batched") == 0) rb_mode = RB_MODE_BATCHED;
	else if (strcmp(rb_mode_str, "wakeup") == 0) rb_mode = RB_MODE_WAKEUP;

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	int nr_cpus = libbpf_num_possible_cpus();
	if (nr_cpus <= 0) return 1;

	struct bpf_object *obj = bpf_object__open_file(bpf_path, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "bpf_object__open_file(%s) failed\n", bpf_path);
		return 1;
	}

	bool is_midfunc = (strcmp(mode, "midfunc") == 0);
	struct bpf_program *p_iter = NULL;
	bpf_object__for_each_program(p_iter, obj) {
		const char *nm = bpf_program__name(p_iter);
		bool en = false;
		if (is_midfunc) {
			en = (strcmp(nm, "on_rcu_fast") == 0 ||
			      strcmp(nm, "on_ref_fallback") == 0 ||
			      strcmp(nm, "on_estale_retry") == 0 ||
			      strcmp(nm, "on_open_ret") == 0);
		} else {
			en = (strcmp(nm, "on_fentry_open") == 0 ||
			      strcmp(nm, "on_fexit_open") == 0);
		}
		bpf_program__set_autoload(p_iter, en);
	}

	struct bpf_map *ev_map = bpf_object__find_map_by_name(obj, "events");
	if (ev_map && rb_kb >= 4) {
		/* RingBuf size must be a power-of-two multiple of page size (4 KiB) */
		uint32_t bytes = rb_kb * 1024U;
		bpf_map__set_max_entries(ev_map, bytes);
	}

	int err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "bpf_object__load(mode=%s) failed: %d (%s)\n",
			mode, err, strerror(-err));
		bpf_object__close(obj);
		return 1;
	}

	struct bpf_map *cfg_m = bpf_object__find_map_by_name(obj, "cfg_map");
	struct bpf_map *st_m = bpf_object__find_map_by_name(obj, "container_stats");
	struct bpf_map *gc_m = bpf_object__find_map_by_name(obj, "global_counters");
	if (!cfg_m || !st_m || !gc_m) {
		fprintf(stderr, "missing maps\n");
		bpf_object__close(obj);
		return 1;
	}

	uint32_t zero_key = 0;
	struct obs_cfg cfg = { .rb_mode = rb_mode, .nd_name_off = nd_name_off };
	bpf_map_update_elem(bpf_map__fd(cfg_m), &zero_key, &cfg, BPF_ANY);

	struct ring_buffer *rb = NULL;
	if (rb_mode != RB_MODE_NONE && ev_map) {
		rb = ring_buffer__new(bpf_map__fd(ev_map), on_ringbuf_event, NULL, NULL);
		if (!rb) {
			fprintf(stderr, "ring_buffer__new failed: %s\n", strerror(errno));
			bpf_object__close(obj);
			return 1;
		}
	}

	struct bpf_link *links[4] = {NULL, NULL, NULL, NULL};
	char kline_rcu[256] = "", kline_ref[256] = "", kline_est[256] = "";
	char sym_rcu[128] = "", sym_ref[128] = "", sym_est[128] = "";
	size_t off_rcu = 0, off_ref = 0, off_est = 0;

	if (is_midfunc) {
		parse_sym_off(rcu_spec, sym_rcu, sizeof(sym_rcu), &off_rcu);
		parse_sym_off(ref_spec, sym_ref, sizeof(sym_ref), &off_ref);
		parse_sym_off(estale_spec, sym_est, sizeof(sym_est), &off_est);

		struct bpf_program *p_rcu = bpf_object__find_program_by_name(obj, "on_rcu_fast");
		struct bpf_program *p_ref = bpf_object__find_program_by_name(obj, "on_ref_fallback");
		struct bpf_program *p_est = bpf_object__find_program_by_name(obj, "on_estale_retry");
		struct bpf_program *p_ret = bpf_object__find_program_by_name(obj, "on_open_ret");

		LIBBPF_OPTS(bpf_kprobe_opts, o_rcu, .offset = off_rcu, .retprobe = false);
		LIBBPF_OPTS(bpf_kprobe_opts, o_ref, .offset = off_ref, .retprobe = false);
		LIBBPF_OPTS(bpf_kprobe_opts, o_est, .offset = off_est, .retprobe = false);
		LIBBPF_OPTS(bpf_kprobe_opts, o_ret, .offset = 0, .retprobe = true);

		links[0] = bpf_program__attach_kprobe_opts(p_rcu, sym_rcu, &o_rcu);
		links[1] = bpf_program__attach_kprobe_opts(p_ref, sym_ref, &o_ref);
		links[2] = bpf_program__attach_kprobe_opts(p_est, sym_est, &o_est);
		links[3] = bpf_program__attach_kprobe_opts(p_ret, sym_rcu, &o_ret);

		for (int i = 0; i < 4; i++) {
			if (libbpf_get_error(links[i])) {
				fprintf(stderr, "attach midfunc link[%d] failed: %ld\n",
					i, libbpf_get_error(links[i]));
				return 1;
			}
		}
		if (wait_opt_ms > 0)
			usleep((useconds_t)wait_opt_ms * 1000U);
	} else {
		struct bpf_program *p_fe = bpf_object__find_program_by_name(obj, "on_fentry_open");
		struct bpf_program *p_fx = bpf_object__find_program_by_name(obj, "on_fexit_open");
		links[0] = bpf_program__attach_trace(p_fe);
		links[1] = bpf_program__attach_trace(p_fx);
		if (libbpf_get_error(links[0]) || libbpf_get_error(links[1])) {
			fprintf(stderr, "attach fentry/fexit failed\n");
			return 1;
		}
	}

	/* Zero per-CPU stats and pre-register target cgroups */
	struct container_obs *zeros_obs = calloc((size_t)nr_cpus, sizeof(struct container_obs));
	struct container_obs *vals_obs = calloc((size_t)nr_cpus, sizeof(struct container_obs));
	uint64_t *zeros_u64 = calloc((size_t)nr_cpus, sizeof(uint64_t));
	uint64_t *vals_u64 = calloc((size_t)nr_cpus, sizeof(uint64_t));
	if (!zeros_obs || !vals_obs || !zeros_u64 || !vals_u64) return 1;

	for (uint32_t i = 0; i < 6; i++)
		bpf_map_update_elem(bpf_map__fd(gc_m), &i, zeros_u64, BPF_ANY);

	for (int i = 0; i < num_targets; i++) {
		if (bpf_map_update_elem(bpf_map__fd(st_m), &targets[i].cgroup_id, zeros_obs, BPF_ANY) != 0) {
			fprintf(stderr, "failed to register cgid %" PRIu64 "\n", targets[i].cgroup_id);
			return 1;
		}
	}

	if (rb) {
		while (ring_buffer__poll(rb, 0) > 0) {}
		g_rb_consumed = 0;
		g_sample_count = 0;
	}

	if (is_midfunc) {
		read_kprobe_line(sym_rcu, off_rcu, kline_rcu, sizeof(kline_rcu));
		read_kprobe_line(sym_ref, off_ref, kline_ref, sizeof(kline_ref));
		read_kprobe_line(sym_est, off_est, kline_est, sizeof(kline_est));
	}

	if (ready_file) {
		char tmp_path[512];
		snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", ready_file, getpid());
		FILE *rf = fopen(tmp_path, "w");
		if (rf) {
			fprintf(rf, "pid=%d\nmode=%s\nrb_mode=%s\nrb_kb=%u\n",
				getpid(), mode, rb_mode_str, rb_kb);
			fclose(rf);
			rename(tmp_path, ready_file);
		}
	}

	/* Event loop: for batched mode, sleep poll_ms then ring_buffer__consume(); for wakeup, ring_buffer__poll() */
	while (!g_stop) {
		if (rb) {
			if (rb_mode == RB_MODE_BATCHED) {
				if (poll_ms > 0)
					usleep((useconds_t)poll_ms * 1000U);
				ring_buffer__consume(rb);
			} else {
				ring_buffer__poll(rb, (poll_ms > 0) ? poll_ms : 1);
			}
		} else {
			usleep(2000);
		}
		if (stop_file && access(stop_file, F_OK) == 0)
			break;
	}

	if (is_midfunc) {
		read_kprobe_line(sym_rcu, off_rcu, kline_rcu, sizeof(kline_rcu));
		read_kprobe_line(sym_ref, off_ref, kline_ref, sizeof(kline_ref));
		read_kprobe_line(sym_est, off_est, kline_est, sizeof(kline_est));
	}

	for (int i = 0; i < 4; i++) {
		if (links[i]) bpf_link__destroy(links[i]);
	}

	if (rb) {
		while (ring_buffer__consume(rb) > 0) {}
		ring_buffer__free(rb);
	}

	uint64_t gcnt[6] = {0};
	for (uint32_t i = 0; i < 6; i++) {
		memset(vals_u64, 0, (size_t)nr_cpus * sizeof(uint64_t));
		if (bpf_map_lookup_elem(bpf_map__fd(gc_m), &i, vals_u64) == 0) {
			for (int c = 0; c < nr_cpus; c++)
				gcnt[i] += vals_u64[c];
		}
	}

	for (int t = 0; t < num_targets; t++) {
		memset(vals_obs, 0, (size_t)nr_cpus * sizeof(struct container_obs));
		if (bpf_map_lookup_elem(bpf_map__fd(st_m), &targets[t].cgroup_id, vals_obs) == 0) {
			struct container_obs *agg = &targets[t].agg;
			memset(agg, 0, sizeof(*agg));
			for (int c = 0; c < nr_cpus; c++) {
				struct container_obs *v = &vals_obs[c];
				if (v->total_opens == 0) continue;
				agg->total_opens += v->total_opens;
				agg->rcu_fast_opens += v->rcu_fast_opens;
				agg->ref_fallback_opens += v->ref_fallback_opens;
				agg->estale_retry_opens += v->estale_retry_opens;
				agg->error_opens += v->error_opens;
				agg->sum_lat_ns += v->sum_lat_ns;
				if (v->min_lat_ns > 0 && (agg->min_lat_ns == 0 || v->min_lat_ns < agg->min_lat_ns))
					agg->min_lat_ns = v->min_lat_ns;
				if (v->max_lat_ns > agg->max_lat_ns)
					agg->max_lat_ns = v->max_lat_ns;
				for (int s = 0; s < HIST_SLOTS; s++)
					agg->hist_slots[s] += v->hist_slots[s];
				if (v->last_filename[0] != '\0') {
					memcpy(agg->last_filename, v->last_filename, MAX_FILENAME_LEN);
					agg->last_open_flag = v->last_open_flag;
					agg->last_err_code = v->last_err_code;
				}
			}
		}
	}

	bpf_object__close(obj);

	FILE *fp = out_json ? fopen(out_json, "w") : stdout;
	if (!fp) fp = stdout;

	uint64_t rb_total_attempt = gcnt[4] + gcnt[5];
	double drop_pct = rb_total_attempt ? (100.0 * (double)gcnt[5] / (double)rb_total_attempt) : 0.0;

	fprintf(fp, "{\n");
	fprintf(fp, "  \"mode\": \"%s\",\n", mode);
	fprintf(fp, "  \"rb_mode\": \"%s\",\n", rb_mode_str);
	fprintf(fp, "  \"rb_kb\": %u,\n", rb_kb);
	fprintf(fp, "  \"poll_ms\": %d,\n", poll_ms);
	fprintf(fp, "  \"kprobes\": {\n");
	fprintf(fp, "    \"rcu_fast\": \"%s\",\n", kline_rcu);
	fprintf(fp, "    \"ref_fallback\": \"%s\",\n", kline_ref);
	fprintf(fp, "    \"estale_retry\": \"%s\"\n", kline_est);
	fprintf(fp, "  },\n");
	fprintf(fp, "  \"global\": {\n");
	fprintf(fp, "    \"rcu_hits\": %" PRIu64 ",\n", gcnt[0]);
	fprintf(fp, "    \"ref_hits\": %" PRIu64 ",\n", gcnt[1]);
	fprintf(fp, "    \"estale_hits\": %" PRIu64 ",\n", gcnt[2]);
	fprintf(fp, "    \"matched_opens\": %" PRIu64 ",\n", gcnt[3]);
	fprintf(fp, "    \"rb_submitted\": %" PRIu64 ",\n", gcnt[4]);
	fprintf(fp, "    \"rb_dropped\": %" PRIu64 ",\n", gcnt[5]);
	fprintf(fp, "    \"rb_consumed\": %" PRIu64 ",\n", g_rb_consumed);
	fprintf(fp, "    \"rb_drop_pct\": %.4f\n", drop_pct);
	fprintf(fp, "  },\n");

	fprintf(fp, "  \"targets\": [\n");
	for (int t = 0; t < num_targets; t++) {
		struct container_obs *a = &targets[t].agg;
		double mean_ns = a->total_opens ? ((double)a->sum_lat_ns / (double)a->total_opens) : 0.0;
		double p50_hist = hist_percentile_ns(a->hist_slots, a->total_opens, 50.0);
		double p95_hist = hist_percentile_ns(a->hist_slots, a->total_opens, 95.0);
		fprintf(fp, "    {\n");
		fprintf(fp, "      \"label\": \"%s\",\n", targets[t].label);
		fprintf(fp, "      \"pid\": %d,\n", targets[t].pid);
		fprintf(fp, "      \"cgroup_id\": %" PRIu64 ",\n", targets[t].cgroup_id);
		fprintf(fp, "      \"total_opens\": %" PRIu64 ",\n", a->total_opens);
		fprintf(fp, "      \"rcu_fast_opens\": %" PRIu64 ",\n", a->rcu_fast_opens);
		fprintf(fp, "      \"ref_fallback_opens\": %" PRIu64 ",\n", a->ref_fallback_opens);
		fprintf(fp, "      \"estale_retry_opens\": %" PRIu64 ",\n", a->estale_retry_opens);
		fprintf(fp, "      \"error_opens\": %" PRIu64 ",\n", a->error_opens);
		fprintf(fp, "      \"kernel_mean_ns\": %.2f,\n", mean_ns);
		fprintf(fp, "      \"kernel_min_ns\": %" PRIu64 ",\n", a->min_lat_ns);
		fprintf(fp, "      \"kernel_max_ns\": %" PRIu64 ",\n", a->max_lat_ns);
		fprintf(fp, "      \"kernel_hist_p50_ns\": %.1f,\n", p50_hist);
		fprintf(fp, "      \"kernel_hist_p95_ns\": %.1f,\n", p95_hist);
		fprintf(fp, "      \"last_open_flag\": %d,\n", a->last_open_flag);
		fprintf(fp, "      \"last_err_code\": %d,\n", a->last_err_code);
		fprintf(fp, "      \"last_filename\": ");
		json_escape_str(fp, a->last_filename);
		fprintf(fp, ",\n");
		fprintf(fp, "      \"hist_slots\": [");
		for (int s = 0; s < HIST_SLOTS; s++)
			fprintf(fp, "%" PRIu64 "%s", a->hist_slots[s], (s + 1 < HIST_SLOTS) ? ", " : "");
		fprintf(fp, "]\n");
		fprintf(fp, "    }%s\n", (t + 1 < num_targets) ? "," : "");
	}
	fprintf(fp, "  ],\n");

	fprintf(fp, "  \"sample_events\": [\n");
	for (int i = 0; i < g_sample_count; i++) {
		struct open_event *ev = &g_samples[i];
		fprintf(fp, "    {\"cgroup_id\": %" PRIu64 ", \"pid\": %u, \"comm\": ",
			ev->cgroup_id, ev->pid);
		json_escape_str(fp, ev->comm);
		fprintf(fp, ", \"filename\": ");
		json_escape_str(fp, ev->filename);
		fprintf(fp, ", \"open_flag\": %d, \"path_mode\": \"%s\", \"err_code\": %d, \"latency_ns\": %" PRIu64 "}%s\n",
			ev->open_flag, path_mode_str(ev->path_mode), ev->err_code, ev->latency_ns,
			(i + 1 < g_sample_count) ? "," : "");
	}
	fprintf(fp, "  ]\n}\n");

	if (fp != stdout) {
		fclose(fp);
		printf("[midfunc_loader] mode=%s rb=%s(%uKB) matched=%" PRIu64
		       " rb_sub=%" PRIu64 " rb_drop=%" PRIu64 " (%.2f%%) rb_cons=%" PRIu64 "\n",
		       mode, rb_mode_str, rb_kb, gcnt[3], gcnt[4], gcnt[5], drop_pct, g_rb_consumed);
	}

	free(zeros_obs);
	free(vals_obs);
	free(zeros_u64);
	free(vals_u64);
	return 0;
}
