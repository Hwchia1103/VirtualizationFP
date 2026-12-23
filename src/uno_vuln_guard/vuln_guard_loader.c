// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "vuln_common.h"

static volatile sig_atomic_t g_stop = 0;

static void handle_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static uint64_t get_cgroup_id_from_pid(pid_t pid)
{
	char path[128];
	snprintf(path, sizeof(path), "/proc/%d/cgroup", pid);
	FILE *f = fopen(path, "r");
	if (!f)
		return 0;
	char line[512];
	char cg_rel[512] = "";
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "0::", 3) == 0) {
			char *nl = strchr(line, '\n');
			if (nl) *nl = '\0';
			snprintf(cg_rel, sizeof(cg_rel), "%s", line + 3);
			break;
		}
	}
	fclose(f);
	if (!cg_rel[0])
		return 0;

	char full[640];
	snprintf(full, sizeof(full), "/sys/fs/cgroup%s", cg_rel);

	struct {
		struct file_handle fh;
		unsigned char f_handle[16];
	} h;
	int mount_id = 0;
	h.fh.handle_bytes = 16;
	if (name_to_handle_at(AT_FDCWD, full, &h.fh, &mount_id, 0) != 0)
		return 0;
	uint64_t cgid = 0;
	memcpy(&cgid, h.fh.f_handle, sizeof(cgid));
	return cgid;
}

static int parse_sym_off(const char *spec, char *sym, size_t sym_sz, size_t *off)
{
	const char *plus = strchr(spec, '+');
	if (!plus) {
		snprintf(sym, sym_sz, "%s", spec);
		*off = 0;
		return 0;
	}
	size_t n = (size_t)(plus - spec);
	if (n >= sym_sz)
		return -1;
	memcpy(sym, spec, n);
	sym[n] = '\0';
	*off = (size_t)strtoull(plus + 1, NULL, 0);
	return 0;
}

static void read_kprobe_line(const char *sym, size_t off, char *out, size_t out_sz)
{
	out[0] = '\0';
	FILE *f = fopen("/sys/kernel/debug/kprobes/list", "r");
	if (!f)
		return;
	char needle[128];
	snprintf(needle, sizeof(needle), "%s+0x%zx", sym, off);
	char line[512];
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, needle)) {
			char *nl = strchr(line, '\n');
			if (nl) *nl = '\0';
			snprintf(out, out_sz, "%s", line);
			break;
		}
	}
	fclose(f);
}

#define MAX_LOG_ALERTS 64
static struct vuln_alert g_alerts[MAX_LOG_ALERTS];
static int g_alert_cnt = 0;
static uint64_t g_alert_total = 0;

static int on_rb_event(void *ctx, void *data, size_t len)
{
	(void)ctx;
	if (len < sizeof(struct vuln_alert))
		return 0;
	g_alert_total++;
	if (g_alert_cnt < MAX_LOG_ALERTS) {
		memcpy(&g_alerts[g_alert_cnt++], data, sizeof(struct vuln_alert));
	}
	return 0;
}

static const char *code_name(uint32_t c)
{
	switch (c) {
	case VULN_TOCTOU_DO_OPT: return "TOCTOU_DO_NOP_OPT";
	case VULN_TOCTOU_UNDO_OPT: return "TOCTOU_UNDO_NOP_OPT";
	case VULN_SMAP_AC1: return "SMAP_EFLAGS_AC1";
	case VULN_BRANCH_BYPASS_SITE: return "BRANCH_BYPASS_SITE";
	case VULN_TRAMP_RECURSION: return "TRAMP_RECURSION";
	case VULN_PROBE_OVERLAP: return "PROBE_OVERLAP";
	default: return "UNKNOWN";
	}
}

static int load_blacklist_file(int map_fd, const char *path)
{
	FILE *f = fopen(path, "r");
	if (!f)
		return 0;
	char line[128];
	int cnt = 0;
	while (fgets(line, sizeof(line), f)) {
		uint64_t addr = strtoull(line, NULL, 0);
		if (addr) {
			uint32_t one = 1;
			if (bpf_map_update_elem(map_fd, &addr, &one, BPF_ANY) == 0)
				cnt++;
		}
	}
	fclose(f);
	return cnt;
}

int main(int argc, char **argv)
{
	const char *bpf_path = "/tmp/uno_vuln_guard.bpf.o";
	const char *mode = "toctou"; /* toctou | smap | bypass_guard | overhead */
	const char *probe_spec = "do_filp_open+0xb0";
	const char *blacklist_file = NULL;
	const char *ready_file = NULL;
	const char *stop_file = NULL;
	const char *out_json = NULL;
	pid_t target_pid = 0;
	int cycles = 12;
	int wait_opt_ms = 650;
	int dual_mitigate = 1;
	int smap_guard = 1;
	uint64_t tramp_start = 0xffffffff81084d10ULL;
	uint64_t tramp_end = 0xffffffff81084d70ULL;

	static struct option opts[] = {
		{"bpf", required_argument, 0, 'b'},
		{"mode", required_argument, 0, 'm'},
		{"probe", required_argument, 0, 'p'},
		{"pid", required_argument, 0, 'P'},
		{"cycles", required_argument, 0, 'c'},
		{"wait-opt-ms", required_argument, 0, 'w'},
		{"blacklist", required_argument, 0, 'B'},
		{"mitigate", required_argument, 0, 'M'},
		{"smap-guard", required_argument, 0, 'S'},
		{"ready-file", required_argument, 0, 'r'},
		{"stop-file", required_argument, 0, 's'},
		{"out-json", required_argument, 0, 'o'},
		{0, 0, 0, 0},
	};
	int ch;
	while ((ch = getopt_long(argc, argv, "b:m:p:P:c:w:B:M:S:r:s:o:", opts, NULL)) != -1) {
		switch (ch) {
		case 'b': bpf_path = optarg; break;
		case 'm': mode = optarg; break;
		case 'p': probe_spec = optarg; break;
		case 'P': target_pid = (pid_t)atoi(optarg); break;
		case 'c': cycles = atoi(optarg); break;
		case 'w': wait_opt_ms = atoi(optarg); break;
		case 'B': blacklist_file = optarg; break;
		case 'M': dual_mitigate = atoi(optarg); break;
		case 'S': smap_guard = atoi(optarg); break;
		case 'r': ready_file = optarg; break;
		case 's': stop_file = optarg; break;
		case 'o': out_json = optarg; break;
		default: return 2;
		}
	}

	signal(SIGINT, handle_sig);
	signal(SIGTERM, handle_sig);

	uint64_t cgid = target_pid ? get_cgroup_id_from_pid(target_pid) : 0;

	struct bpf_object *obj = bpf_object__open_file(bpf_path, NULL);
	if (!obj || libbpf_get_error(obj)) {
		fprintf(stderr, "Failed to open %s\n", bpf_path);
		return 1;
	}

	/* Disable unused fentry/fexit programs depending on mode so baseline-clang16 works in smap mode too */
	bool is_toctou = (strcmp(mode, "toctou") == 0);
	bool is_smap = (strcmp(mode, "smap") == 0);
	bool is_bypass = (strcmp(mode, "bypass_guard") == 0);
	bool is_overhead = (strcmp(mode, "overhead") == 0);

	struct bpf_program *p;
	bpf_object__for_each_program(p, obj) {
		const char *nm = bpf_program__name(p);
		bool load = false;
		if (is_toctou || is_overhead) {
			if (!strcmp(nm, "on_do_nop_opt_enter") || !strcmp(nm, "on_do_nop_opt_exit") ||
			    !strcmp(nm, "on_undo_nop_opt_enter") || !strcmp(nm, "on_undo_nop_opt_exit") ||
			    !strcmp(nm, "on_fentry_open_guard") || !strcmp(nm, "on_midfunc_open_probe"))
				load = true;
		} else if (is_smap) {
			if (!strcmp(nm, "on_smap_guarded_probe"))
				load = true;
		} else if (is_bypass) {
			if (!strcmp(nm, "on_register_kprobe_guard") || !strcmp(nm, "on_prepare_nop_opt_guard") ||
			    !strcmp(nm, "on_midfunc_open_probe"))
				load = true;
		}
		bpf_program__set_autoload(p, load);
	}

	int err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "bpf_object__load failed: %d (%s)\n", err, strerror(-err));
		return 1;
	}

	int cfg_fd = bpf_object__find_map_fd_by_name(obj, "cfg_map");
	int stats_fd = bpf_object__find_map_fd_by_name(obj, "stats_map");
	int bl_fd = bpf_object__find_map_fd_by_name(obj, "bypass_blacklist");
	int rb_fd = bpf_object__find_map_fd_by_name(obj, "vuln_alerts");

	int bl_loaded = 0;
	if (blacklist_file && bl_fd >= 0)
		bl_loaded = load_blacklist_file(bl_fd, blacklist_file);

	uint32_t zero = 0;
	struct guard_cfg cfg = {
		.target_cgid = cgid,
		.target_probe_addr = 0,
		.tramp_start = tramp_start,
		.tramp_end = tramp_end,
		.dual_layer_mitigate = (uint32_t)dual_mitigate,
		.smap_guard_enabled = (uint32_t)smap_guard,
	};
	bpf_map_update_elem(cfg_fd, &zero, &cfg, BPF_ANY);

	struct ring_buffer *rb = ring_buffer__new(rb_fd, on_rb_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "ring_buffer__new failed\n");
		return 1;
	}

	struct bpf_link *links[8] = {0};
	int nlinks = 0;
	char sym[128] = "";
	size_t off = 0;
	parse_sym_off(probe_spec, sym, sizeof(sym), &off);
	char klist_snap[512] = "";
	int ncpus = libbpf_num_possible_cpus();

	if (is_toctou || is_overhead) {
		const char *fnames[] = {
			"on_do_nop_opt_enter", "on_do_nop_opt_exit",
			"on_undo_nop_opt_enter", "on_undo_nop_opt_exit",
			"on_fentry_open_guard",
		};
		for (int i = 0; i < 5; i++) {
			struct bpf_program *pr = bpf_object__find_program_by_name(obj, fnames[i]);
			struct bpf_link *lk = bpf_program__attach_trace(pr);
			if (libbpf_get_error(lk)) {
				fprintf(stderr, "attach_trace(%s) failed\n", fnames[i]);
				return 1;
			}
			links[nlinks++] = lk;
		}
	}

	if (is_toctou) {
		struct bpf_program *kp_prog = bpf_object__find_program_by_name(obj, "on_midfunc_open_probe");
		LIBBPF_OPTS(bpf_kprobe_opts, kopts, .offset = off, .retprobe = false);

		/* Attach initially, wait for optimizer, signal ready, then cycle detach/re-attach! */
		struct bpf_link *kp_lk = bpf_program__attach_kprobe_opts(kp_prog, sym, &kopts);
		if (libbpf_get_error(kp_lk)) {
			fprintf(stderr, "attach_kprobe_opts(%s+0x%zx) failed\n", sym, off);
			return 1;
		}
		usleep((useconds_t)wait_opt_ms * 1000);
		read_kprobe_line(sym, off, klist_snap, sizeof(klist_snap));

		/* Zero stats right before signaling worker to start */
		struct guard_stats *zbuf = calloc((size_t)ncpus, sizeof(*zbuf));
		bpf_map_update_elem(stats_fd, &zero, zbuf, BPF_ANY);
		free(zbuf);
		g_alert_cnt = 0;
		g_alert_total = 0;

		if (ready_file) {
			FILE *rf = fopen(ready_file, "w");
			if (rf) { fprintf(rf, "ready\n"); fclose(rf); }
		}

		/* Rapidly cycle detach (undo_nop_opt) and re-attach + optimize (do_nop_opt) while worker hammers openat()! */
		for (int c = 0; c < cycles && !g_stop; c++) {
			if (stop_file && access(stop_file, F_OK) == 0)
				break;
			/* Detach triggers undo_nop_opt() while openat() is active on CPU 1 */
			bpf_link__destroy(kp_lk);
			kp_lk = NULL;
			ring_buffer__poll(rb, 5);
			usleep(20000);

			if (stop_file && access(stop_file, F_OK) == 0)
				break;
			/* Re-attach and wait for kprobe_optimizer -> triggers do_nop_opt() while openat() is active! */
			kp_lk = bpf_program__attach_kprobe_opts(kp_prog, sym, &kopts);
			if (libbpf_get_error(kp_lk)) {
				fprintf(stderr, "re-attach cycle %d failed\n", c);
				kp_lk = NULL;
				break;
			}
			for (int t = 0; t < wait_opt_ms / 15; t++) {
				ring_buffer__poll(rb, 15);
				if (stop_file && access(stop_file, F_OK) == 0)
					break;
			}
		}
		/* Wait until stop_file appears */
		while (!g_stop && stop_file && access(stop_file, F_OK) != 0) {
			ring_buffer__poll(rb, 10);
		}
		if (kp_lk) {
			read_kprobe_line(sym, off, klist_snap, sizeof(klist_snap));
			bpf_link__destroy(kp_lk);
		}
	} else if (is_smap || is_overhead) {
		const char *kp_name = is_smap ? "on_smap_guarded_probe" : "on_midfunc_open_probe";
		struct bpf_program *kp_prog = bpf_object__find_program_by_name(obj, kp_name);
		LIBBPF_OPTS(bpf_kprobe_opts, kopts, .offset = off, .retprobe = false);
		struct bpf_link *kp_lk = bpf_program__attach_kprobe_opts(kp_prog, sym, &kopts);
		if (libbpf_get_error(kp_lk)) {
			fprintf(stderr, "attach_kprobe_opts(%s+0x%zx) failed\n", sym, off);
			return 1;
		}
		usleep((useconds_t)wait_opt_ms * 1000);
		read_kprobe_line(sym, off, klist_snap, sizeof(klist_snap));

		struct guard_stats *zbuf = calloc((size_t)ncpus, sizeof(*zbuf));
		bpf_map_update_elem(stats_fd, &zero, zbuf, BPF_ANY);
		free(zbuf);
		g_alert_cnt = 0;
		g_alert_total = 0;

		if (ready_file) {
			FILE *rf = fopen(ready_file, "w");
			if (rf) { fprintf(rf, "ready\n"); fclose(rf); }
		}
		while (!g_stop && stop_file && access(stop_file, F_OK) != 0) {
			ring_buffer__poll(rb, 10);
		}
		bpf_link__destroy(kp_lk);
	} else if (is_bypass) {
		struct bpf_program *p1 = bpf_object__find_program_by_name(obj, "on_register_kprobe_guard");
		struct bpf_program *p2 = bpf_object__find_program_by_name(obj, "on_prepare_nop_opt_guard");
		links[nlinks++] = bpf_program__attach_trace(p1);
		links[nlinks++] = bpf_program__attach_trace(p2);

		/* Attach probe to the specified real branch-bypassable UNO_NOP5 site to prove live detection! */
		struct bpf_program *kp_prog = bpf_object__find_program_by_name(obj, "on_midfunc_open_probe");
		LIBBPF_OPTS(bpf_kprobe_opts, kopts, .offset = off, .retprobe = false);
		struct bpf_link *kp_lk = bpf_program__attach_kprobe_opts(kp_prog, sym, &kopts);
		if (libbpf_get_error(kp_lk)) {
			fprintf(stderr, "attach_kprobe_opts(%s+0x%zx) failed\n", sym, off);
			return 1;
		}
		usleep((useconds_t)wait_opt_ms * 1000);
		read_kprobe_line(sym, off, klist_snap, sizeof(klist_snap));
		ring_buffer__poll(rb, 20);
		bpf_link__destroy(kp_lk);
	}

	/* Drain remaining ringbuf events (ring_buffer__consume handles BPF_RB_NO_WAKEUP) */
	for (int i = 0; i < 5; i++) {
		ring_buffer__consume(rb);
		ring_buffer__poll(rb, 2);
	}

	/* Aggregate per-CPU stats */
	struct guard_stats *percpu = calloc((size_t)ncpus, sizeof(*percpu));
	struct guard_stats tot = {0};
	if (bpf_map_lookup_elem(stats_fd, &zero, percpu) == 0) {
		for (int c = 0; c < ncpus; c++) {
			tot.do_opt_events += percpu[c].do_opt_events;
			tot.do_opt_total_ns += percpu[c].do_opt_total_ns;
			if (percpu[c].do_opt_min_ns && (!tot.do_opt_min_ns || percpu[c].do_opt_min_ns < tot.do_opt_min_ns))
				tot.do_opt_min_ns = percpu[c].do_opt_min_ns;
			if (percpu[c].do_opt_max_ns > tot.do_opt_max_ns)
				tot.do_opt_max_ns = percpu[c].do_opt_max_ns;

			tot.undo_opt_events += percpu[c].undo_opt_events;
			tot.undo_opt_total_ns += percpu[c].undo_opt_total_ns;
			if (percpu[c].undo_opt_min_ns && (!tot.undo_opt_min_ns || percpu[c].undo_opt_min_ns < tot.undo_opt_min_ns))
				tot.undo_opt_min_ns = percpu[c].undo_opt_min_ns;
			if (percpu[c].undo_opt_max_ns > tot.undo_opt_max_ns)
				tot.undo_opt_max_ns = percpu[c].undo_opt_max_ns;

			tot.fentry_total_calls += percpu[c].fentry_total_calls;
			tot.fentry_during_do_opt += percpu[c].fentry_during_do_opt;
			tot.fentry_during_undo_opt += percpu[c].fentry_during_undo_opt;
			tot.fentry_fallback_captured += percpu[c].fentry_fallback_captured;

			tot.kprobe_total_hits += percpu[c].kprobe_total_hits;
			tot.kprobe_during_do_opt += percpu[c].kprobe_during_do_opt;
			tot.kprobe_during_undo_opt += percpu[c].kprobe_during_undo_opt;

			tot.smap_probe_hits += percpu[c].smap_probe_hits;
			tot.smap_ac1_detected += percpu[c].smap_ac1_detected;
			tot.smap_ac0_safe += percpu[c].smap_ac0_safe;
			tot.smap_guard_aborted += percpu[c].smap_guard_aborted;

			tot.nop_opt_prepare_checks += percpu[c].nop_opt_prepare_checks;
			tot.bypass_site_detected += percpu[c].bypass_site_detected;
			tot.tramp_recursion_detected += percpu[c].tramp_recursion_detected;
			tot.overlap_detected += percpu[c].overlap_detected;

			tot.alerts_emitted += percpu[c].alerts_emitted;
			tot.alerts_dropped += percpu[c].alerts_dropped;
		}
	}
	free(percpu);

	for (int i = 0; i < nlinks; i++)
		if (links[i]) bpf_link__destroy(links[i]);
	ring_buffer__free(rb);
	bpf_object__close(obj);

	FILE *fp = out_json ? fopen(out_json, "w") : stdout;
	if (!fp) {
		perror("fopen out_json");
		return 1;
	}
	fprintf(fp, "{\n");
	fprintf(fp, "  \"mode\": \"%s\",\n", mode);
	fprintf(fp, "  \"probe_spec\": \"%s\",\n", probe_spec);
	fprintf(fp, "  \"target_cgid\": %llu,\n", (unsigned long long)cgid);
	fprintf(fp, "  \"blacklist_loaded\": %d,\n", bl_loaded);
	fprintf(fp, "  \"kprobe_list\": \"%s\",\n", klist_snap);
	fprintf(fp, "  \"do_opt_events\": %llu,\n", (unsigned long long)tot.do_opt_events);
	fprintf(fp, "  \"do_opt_mean_ns\": %.2f,\n", tot.do_opt_events ? (double)tot.do_opt_total_ns / tot.do_opt_events : 0.0);
	fprintf(fp, "  \"do_opt_min_ns\": %llu,\n", (unsigned long long)tot.do_opt_min_ns);
	fprintf(fp, "  \"do_opt_max_ns\": %llu,\n", (unsigned long long)tot.do_opt_max_ns);
	fprintf(fp, "  \"undo_opt_events\": %llu,\n", (unsigned long long)tot.undo_opt_events);
	fprintf(fp, "  \"undo_opt_mean_ns\": %.2f,\n", tot.undo_opt_events ? (double)tot.undo_opt_total_ns / tot.undo_opt_events : 0.0);
	fprintf(fp, "  \"undo_opt_min_ns\": %llu,\n", (unsigned long long)tot.undo_opt_min_ns);
	fprintf(fp, "  \"undo_opt_max_ns\": %llu,\n", (unsigned long long)tot.undo_opt_max_ns);
	fprintf(fp, "  \"fentry_total_calls\": %llu,\n", (unsigned long long)tot.fentry_total_calls);
	fprintf(fp, "  \"fentry_during_do_opt\": %llu,\n", (unsigned long long)tot.fentry_during_do_opt);
	fprintf(fp, "  \"fentry_during_undo_opt\": %llu,\n", (unsigned long long)tot.fentry_during_undo_opt);
	fprintf(fp, "  \"fentry_fallback_captured\": %llu,\n", (unsigned long long)tot.fentry_fallback_captured);
	fprintf(fp, "  \"kprobe_total_hits\": %llu,\n", (unsigned long long)tot.kprobe_total_hits);
	fprintf(fp, "  \"kprobe_during_do_opt\": %llu,\n", (unsigned long long)tot.kprobe_during_do_opt);
	fprintf(fp, "  \"kprobe_during_undo_opt\": %llu,\n", (unsigned long long)tot.kprobe_during_undo_opt);
	fprintf(fp, "  \"smap_probe_hits\": %llu,\n", (unsigned long long)tot.smap_probe_hits);
	fprintf(fp, "  \"smap_ac1_detected\": %llu,\n", (unsigned long long)tot.smap_ac1_detected);
	fprintf(fp, "  \"smap_ac0_safe\": %llu,\n", (unsigned long long)tot.smap_ac0_safe);
	fprintf(fp, "  \"smap_guard_aborted\": %llu,\n", (unsigned long long)tot.smap_guard_aborted);
	fprintf(fp, "  \"nop_opt_prepare_checks\": %llu,\n", (unsigned long long)tot.nop_opt_prepare_checks);
	fprintf(fp, "  \"bypass_site_detected\": %llu,\n", (unsigned long long)tot.bypass_site_detected);
	fprintf(fp, "  \"tramp_recursion_detected\": %llu,\n", (unsigned long long)tot.tramp_recursion_detected);
	fprintf(fp, "  \"overlap_detected\": %llu,\n", (unsigned long long)tot.overlap_detected);
	fprintf(fp, "  \"alerts_emitted\": %llu,\n", (unsigned long long)tot.alerts_emitted);
	fprintf(fp, "  \"alerts_dropped\": %llu,\n", (unsigned long long)tot.alerts_dropped);
	fprintf(fp, "  \"alerts_consumed\": %llu,\n", (unsigned long long)g_alert_total);
	fprintf(fp, "  \"sample_alerts\": [\n");
	for (int i = 0; i < g_alert_cnt; i++) {
		fprintf(fp, "    {\"code\": \"%s\", \"addr\": \"0x%llx\", \"value\": %llu, \"mitigated\": %u}%s\n",
			code_name(g_alerts[i].code),
			(unsigned long long)g_alerts[i].addr,
			(unsigned long long)g_alerts[i].value,
			g_alerts[i].mitigated,
			(i + 1 < g_alert_cnt) ? "," : "");
	}
	fprintf(fp, "  ]\n");
	fprintf(fp, "}\n");
	if (out_json)
		fclose(fp);
	return 0;
}
