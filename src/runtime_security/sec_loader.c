#define _GNU_SOURCE
#include <arpa/inet.h>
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
#include "sec_common.h"

#define MAX_TARGETS 16
#define MAX_RULES   32
#define MAX_ALERTS  64

struct rule_attach {
	char kind[32];
	char symbol[128];
	size_t offset;
	struct bpf_link *link;
	char kprobe_line[256];
};

struct target_cg {
	char label[64];
	int pid;
	char cgroup_path[512];
	uint64_t cgroup_id;
	uint16_t block_port;
	int cg_fd;
	struct bpf_link *link_conn4;
	struct bpf_link *link_skb;
	struct cgroup_sec_stats agg;
};

static volatile sig_atomic_t g_stop = 0;
static uint64_t g_alerts_consumed = 0;
static struct sec_alert g_alerts[MAX_ALERTS];
static int g_alert_saved = 0;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static int on_sec_alert(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size >= sizeof(struct sec_alert)) {
		if (g_alert_saved < MAX_ALERTS)
			g_alerts[g_alert_saved++] = *(const struct sec_alert *)data;
		g_alerts_consumed++;
	}
	return 0;
}

static int resolve_cg_path(int pid, char *out, size_t sz)
{
	char p[128];
	snprintf(p, sizeof(p), "/proc/%d/cgroup", pid);
	FILE *fp = fopen(p, "r");
	if (!fp) return -1;
	char line[512];
	int ok = 0;
	while (fgets(line, sizeof(line), fp)) {
		if (strncmp(line, "0::", 3) == 0) {
			char *rel = line + 3;
			size_t len = strlen(rel);
			while (len > 0 && (rel[len - 1] == '\n' || rel[len - 1] == '\r'))
				rel[--len] = '\0';
			snprintf(out, sz, "/sys/fs/cgroup%s", rel);
			ok = 1;
			break;
		}
	}
	fclose(fp);
	return ok ? 0 : -1;
}

static int get_cg_id(const char *path, uint64_t *id)
{
	struct { struct file_handle fh; uint64_t cgid; } h;
	int mid = 0;
	memset(&h, 0, sizeof(h));
	h.fh.handle_bytes = sizeof(h.cgid);
	if (name_to_handle_at(AT_FDCWD, path, &h.fh, &mid, 0) == 0) {
		*id = h.cgid;
		return 0;
	}
	struct stat st;
	if (stat(path, &st) == 0) {
		*id = (uint64_t)st.st_ino;
		return 0;
	}
	return -1;
}

static void read_kprobe_line(const char *sym, size_t off, char *out, size_t sz)
{
	out[0] = '\0';
	FILE *fp = fopen("/sys/kernel/debug/kprobes/list", "r");
	if (!fp) return;
	char needle[192];
	snprintf(needle, sizeof(needle), "%s+0x%zx", sym, off);
	char line[512];
	while (fgets(line, sizeof(line), fp)) {
		if (strstr(line, needle)) {
			size_t len = strlen(line);
			while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
				line[--len] = '\0';
			snprintf(out, sz, "%s", line);
			break;
		}
	}
	fclose(fp);
}

static void json_str(FILE *fp, const char *s)
{
	fputc('"', fp);
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (*p == '"' || *p == '\\') { fputc('\\', fp); fputc(*p, fp); }
		else if (*p >= 0x20 && *p <= 0x7e) fputc(*p, fp);
	}
	fputc('"', fp);
}

static const char *rule_name(uint32_t rc)
{
	switch (rc) {
	case SEC_RULE_SENSITIVE_OPEN: return "SENSITIVE_FILE_OPEN";
	case SEC_RULE_EXECVE:         return "PROCESS_EXECVE";
	case SEC_RULE_PRIV_CREDS:     return "CRED_COMMIT_PRIV";
	case SEC_RULE_ESCAPE_MOUNT:   return "CONTAINER_ESCAPE";
	case SEC_RULE_NET_CONNECT4:   return "CGROUP_CONNECT4_BLOCK";
	default:                      return "RULE_HIT";
	}
}

int main(int argc, char **argv)
{
	const char *bpf_path = "./runtime_sec.bpf.o";
	const char *ready_file = NULL;
	const char *stop_file = NULL;
	const char *out_json = NULL;
	int wait_opt_ms = 600;
	bool attach_cgroup_net = false;

	struct rule_attach rules[MAX_RULES];
	int num_rules = 0;
	memset(rules, 0, sizeof(rules));

	struct target_cg targets[MAX_TARGETS];
	int num_targets = 0;
	memset(targets, 0, sizeof(targets));

	static const struct option opts[] = {
		{"bpf", required_argument, NULL, 'b'},
		{"rule", required_argument, NULL, 'R'},       /* kind:sym+off */
		{"pid", required_argument, NULL, 'p'},        /* label:pid[:block_port] */
		{"cgroup-net", no_argument, NULL, 'N'},
		{"wait-opt-ms", required_argument, NULL, 'w'},
		{"ready-file", required_argument, NULL, 'r'},
		{"stop-file", required_argument, NULL, 't'},
		{"out-json", required_argument, NULL, 'j'},
		{NULL, 0, NULL, 0},
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "b:R:p:Nw:r:t:j:", opts, NULL)) != -1) {
		switch (opt) {
		case 'b': bpf_path = optarg; break;
		case 'N': attach_cgroup_net = true; break;
		case 'w': wait_opt_ms = atoi(optarg); break;
		case 'r': ready_file = optarg; break;
		case 't': stop_file = optarg; break;
		case 'j': out_json = optarg; break;
		case 'R': {
			if (num_rules >= MAX_RULES) return 2;
			char *c1 = strchr(optarg, ':');
			if (!c1) return 2;
			size_t klen = (size_t)(c1 - optarg);
			if (klen >= sizeof(rules[num_rules].kind)) klen = sizeof(rules[num_rules].kind) - 1;
			memcpy(rules[num_rules].kind, optarg, klen);
			const char *spec = c1 + 1;
			const char *plus = strchr(spec, '+');
			if (plus) {
				size_t slen = (size_t)(plus - spec);
				memcpy(rules[num_rules].symbol, spec, slen);
				rules[num_rules].offset = (size_t)strtoull(plus + 1, NULL, 0);
			} else {
				snprintf(rules[num_rules].symbol, sizeof(rules[num_rules].symbol), "%s", spec);
				rules[num_rules].offset = 0;
			}
			num_rules++;
			break;
		}
		case 'p': {
			if (num_targets >= MAX_TARGETS) return 2;
			char buf[128];
			snprintf(buf, sizeof(buf), "%s", optarg);
			char *c1 = strchr(buf, ':');
			if (!c1) return 2;
			*c1 = '\0';
			char *c2 = strchr(c1 + 1, ':');
			uint16_t bport = 0;
			if (c2) {
				*c2 = '\0';
				bport = (uint16_t)atoi(c2 + 1);
			}
			snprintf(targets[num_targets].label, sizeof(targets[num_targets].label), "%s", buf);
			targets[num_targets].pid = atoi(c1 + 1);
			targets[num_targets].block_port = bport;
			targets[num_targets].cg_fd = -1;
			if (resolve_cg_path(targets[num_targets].pid,
					    targets[num_targets].cgroup_path,
					    sizeof(targets[num_targets].cgroup_path)) != 0)
				return 1;
			if (get_cg_id(targets[num_targets].cgroup_path, &targets[num_targets].cgroup_id) != 0)
				return 1;
			num_targets++;
			break;
		}
		default:
			return 2;
		}
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	int nr_cpus = libbpf_num_possible_cpus();
	if (nr_cpus <= 0) return 1;

	struct bpf_object *obj = bpf_object__open_file(bpf_path, NULL);
	if (libbpf_get_error(obj)) return 1;

	int err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "bpf_object__load failed: %d (%s)\n", err, strerror(-err));
		return 1;
	}

	struct bpf_map *pol_m = bpf_object__find_map_by_name(obj, "sec_policies");
	struct bpf_map *st_m  = bpf_object__find_map_by_name(obj, "sec_stats");
	struct bpf_map *gl_m  = bpf_object__find_map_by_name(obj, "global_sec");
	struct bpf_map *rb_m  = bpf_object__find_map_by_name(obj, "sec_alerts");

	struct bpf_program *p_open   = bpf_object__find_program_by_name(obj, "sec_open_inspect");
	struct bpf_program *p_silent = bpf_object__find_program_by_name(obj, "sec_silent_filter");
	struct bpf_program *p_exec   = bpf_object__find_program_by_name(obj, "sec_alert_exec");
	struct bpf_program *p_priv   = bpf_object__find_program_by_name(obj, "sec_alert_priv");
	struct bpf_program *p_esc    = bpf_object__find_program_by_name(obj, "sec_alert_escape");
	struct bpf_program *p_conn4  = bpf_object__find_program_by_name(obj, "cg_connect4_policy");
	struct bpf_program *p_skb    = bpf_object__find_program_by_name(obj, "cg_skb_egress");

	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(rb_m), on_sec_alert, NULL, NULL);
	if (!rb) return 1;

	/* Attach all configured mid-function kprobe security rules */
	for (int i = 0; i < num_rules; i++) {
		struct bpf_program *pr = p_silent;
		if (strcmp(rules[i].kind, "open_inspect") == 0) pr = p_open;
		else if (strcmp(rules[i].kind, "exec") == 0) pr = p_exec;
		else if (strcmp(rules[i].kind, "priv") == 0) pr = p_priv;
		else if (strcmp(rules[i].kind, "escape") == 0) pr = p_esc;

		LIBBPF_OPTS(bpf_kprobe_opts, kopts, .offset = rules[i].offset, .retprobe = false);
		rules[i].link = bpf_program__attach_kprobe_opts(pr, rules[i].symbol, &kopts);
		if (libbpf_get_error(rules[i].link)) {
			fprintf(stderr, "attach rule #%d (%s+0x%zx) failed: %ld\n",
				i, rules[i].symbol, rules[i].offset, libbpf_get_error(rules[i].link));
			return 1;
		}
	}

	/* Optionally attach CONFIG_CGROUP_BPF active connect4 & skb_egress enforcement */
	if (attach_cgroup_net) {
		for (int t = 0; t < num_targets; t++) {
			targets[t].cg_fd = open(targets[t].cgroup_path, O_RDONLY);
			if (targets[t].cg_fd < 0) {
				fprintf(stderr, "open cgroup %s failed: %s\n",
					targets[t].cgroup_path, strerror(errno));
				return 1;
			}
			targets[t].link_conn4 = bpf_program__attach_cgroup(p_conn4, targets[t].cg_fd);
			targets[t].link_skb   = bpf_program__attach_cgroup(p_skb, targets[t].cg_fd);
			if (libbpf_get_error(targets[t].link_conn4) || libbpf_get_error(targets[t].link_skb)) {
				fprintf(stderr, "attach_cgroup failed for %s\n", targets[t].label);
				return 1;
			}
		}
	}

	if (num_rules > 0 && wait_opt_ms > 0)
		usleep((useconds_t)wait_opt_ms * 1000U);

	/* Zero maps and activate per-container policies */
	struct cgroup_sec_stats *zeros_st = calloc((size_t)nr_cpus, sizeof(struct cgroup_sec_stats));
	struct cgroup_sec_stats *vals_st  = calloc((size_t)nr_cpus, sizeof(struct cgroup_sec_stats));
	uint64_t *zeros_u64 = calloc((size_t)nr_cpus, sizeof(uint64_t));
	uint64_t *vals_u64  = calloc((size_t)nr_cpus, sizeof(uint64_t));

	for (uint32_t i = 0; i < 2; i++)
		bpf_map_update_elem(bpf_map__fd(gl_m), &i, zeros_u64, BPF_ANY);

	for (int t = 0; t < num_targets; t++) {
		bpf_map_update_elem(bpf_map__fd(st_m), &targets[t].cgroup_id, zeros_st, BPF_ANY);
		struct sec_policy pol = {
			.monitor_enabled = 1,
			.block_connect_enabled = (targets[t].block_port > 0) ? 1U : 0U,
			.blocked_port_be = htons(targets[t].block_port),
		};
		bpf_map_update_elem(bpf_map__fd(pol_m), &targets[t].cgroup_id, &pol, BPF_ANY);
	}

	while (ring_buffer__consume(rb) > 0) {}
	g_alerts_consumed = 0;
	g_alert_saved = 0;

	if (ready_file) {
		char tmp[512];
		snprintf(tmp, sizeof(tmp), "%s.tmp.%d", ready_file, getpid());
		FILE *rf = fopen(tmp, "w");
		if (rf) {
			fprintf(rf, "pid=%d\nnum_rules=%d\n", getpid(), num_rules);
			fclose(rf);
			rename(tmp, ready_file);
		}
	}

	while (!g_stop) {
		usleep(2000);
		ring_buffer__consume(rb);
		if (stop_file && access(stop_file, F_OK) == 0)
			break;
	}

	int opt_cnt = 0;
	for (int i = 0; i < num_rules; i++) {
		read_kprobe_line(rules[i].symbol, rules[i].offset,
				 rules[i].kprobe_line, sizeof(rules[i].kprobe_line));
		if (strstr(rules[i].kprobe_line, "[OPTIMIZED]"))
			opt_cnt++;
	}

	for (int i = 0; i < num_rules; i++)
		bpf_link__destroy(rules[i].link);
	for (int t = 0; t < num_targets; t++) {
		if (targets[t].link_conn4) bpf_link__destroy(targets[t].link_conn4);
		if (targets[t].link_skb)   bpf_link__destroy(targets[t].link_skb);
		if (targets[t].cg_fd >= 0) close(targets[t].cg_fd);
	}

	while (ring_buffer__consume(rb) > 0) {}
	ring_buffer__free(rb);

	uint64_t gsec[2] = {0, 0};
	for (uint32_t i = 0; i < 2; i++) {
		memset(vals_u64, 0, (size_t)nr_cpus * sizeof(uint64_t));
		if (bpf_map_lookup_elem(bpf_map__fd(gl_m), &i, vals_u64) == 0) {
			for (int c = 0; c < nr_cpus; c++) gsec[i] += vals_u64[c];
		}
	}

	for (int t = 0; t < num_targets; t++) {
		memset(vals_st, 0, (size_t)nr_cpus * sizeof(struct cgroup_sec_stats));
		if (bpf_map_lookup_elem(bpf_map__fd(st_m), &targets[t].cgroup_id, vals_st) == 0) {
			struct cgroup_sec_stats *a = &targets[t].agg;
			memset(a, 0, sizeof(*a));
			for (int c = 0; c < nr_cpus; c++) {
				a->total_rule_hits       += vals_st[c].total_rule_hits;
				a->open_inspected        += vals_st[c].open_inspected;
				a->sensitive_file_alerts += vals_st[c].sensitive_file_alerts;
				a->exec_alerts           += vals_st[c].exec_alerts;
				a->priv_alerts           += vals_st[c].priv_alerts;
				a->escape_alerts         += vals_st[c].escape_alerts;
				a->net_connect_allowed   += vals_st[c].net_connect_allowed;
				a->net_connect_blocked   += vals_st[c].net_connect_blocked;
				a->net_egress_pkts       += vals_st[c].net_egress_pkts;
				a->net_egress_bytes      += vals_st[c].net_egress_bytes;
			}
		}
	}

	bpf_object__close(obj);

	FILE *fp = out_json ? fopen(out_json, "w") : stdout;
	if (!fp) fp = stdout;

	fprintf(fp, "{\n");
	fprintf(fp, "  \"num_rules\": %d,\n", num_rules);
	fprintf(fp, "  \"opt_rules\": %d,\n", opt_cnt);
	fprintf(fp, "  \"cgroup_net_attached\": %s,\n", attach_cgroup_net ? "true" : "false");
	fprintf(fp, "  \"alerts_emitted\": %" PRIu64 ",\n", gsec[0]);
	fprintf(fp, "  \"alerts_dropped\": %" PRIu64 ",\n", gsec[1]);
	fprintf(fp, "  \"alerts_consumed\": %" PRIu64 ",\n", g_alerts_consumed);
	fprintf(fp, "  \"targets\": [\n");
	for (int t = 0; t < num_targets; t++) {
		struct cgroup_sec_stats *a = &targets[t].agg;
		fprintf(fp, "    {\"label\": \"%s\", \"pid\": %d, \"cgroup_id\": %" PRIu64 ", "
			    "\"total_rule_hits\": %llu, \"open_inspected\": %llu, "
			    "\"sensitive_file_alerts\": %llu, \"exec_alerts\": %llu, "
			    "\"priv_alerts\": %llu, \"escape_alerts\": %llu, "
			    "\"net_connect_allowed\": %llu, \"net_connect_blocked\": %llu, "
			    "\"net_egress_pkts\": %llu, \"net_egress_bytes\": %llu}%s\n",
			targets[t].label, targets[t].pid, targets[t].cgroup_id,
			(unsigned long long)a->total_rule_hits,
			(unsigned long long)a->open_inspected,
			(unsigned long long)a->sensitive_file_alerts,
			(unsigned long long)a->exec_alerts,
			(unsigned long long)a->priv_alerts,
			(unsigned long long)a->escape_alerts,
			(unsigned long long)a->net_connect_allowed,
			(unsigned long long)a->net_connect_blocked,
			(unsigned long long)a->net_egress_pkts,
			(unsigned long long)a->net_egress_bytes,
			(t + 1 < num_targets) ? "," : "");
	}
	fprintf(fp, "  ],\n  \"sample_alerts\": [\n");
	for (int i = 0; i < g_alert_saved; i++) {
		struct sec_alert *al = &g_alerts[i];
		fprintf(fp, "    {\"cgroup_id\": %llu, \"pid\": %u, \"rule\": \"%s\", \"action\": \"%s\", \"comm\": ",
			(unsigned long long)al->cgroup_id, al->pid,
			rule_name(al->rule_code), (al->action == SEC_ACTION_BLOCKED) ? "BLOCKED" : "ALERT");
		json_str(fp, al->comm);
		fprintf(fp, ", \"detail\": ");
		json_str(fp, al->detail);
		fprintf(fp, "}%s\n", (i + 1 < g_alert_saved) ? "," : "");
	}
	fprintf(fp, "  ]\n}\n");

	if (fp != stdout) {
		fclose(fp);
		printf("[sec_loader] rules=%d opt=%d/%d alerts=%" PRIu64 " drop=%" PRIu64 " cons=%" PRIu64 "\n",
		       num_rules, opt_cnt, num_rules, gsec[0], gsec[1], g_alerts_consumed);
	}
	free(zeros_st); free(vals_st); free(zeros_u64); free(vals_u64);
	return 0;
}
