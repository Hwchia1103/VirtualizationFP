#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum wl_mode {
	WL_RCU = 0,     /* openat existing tmpfs file O_RDONLY -> RCU fast-path */
	WL_REF,         /* openat /proc/self/comm O_RDONLY -> -ECHILD REF-walk fallback */
	WL_ENOENT,      /* openat non-existent path O_RDONLY -> REF-walk + -ENOENT error */
	WL_CREATE,      /* openat O_CREAT|O_RDWR + unlink -> REF-walk file creation */
};

static inline uint64_t ts_to_ns(const struct timespec *ts)
{
	return (uint64_t)ts->tv_sec * 1000000000ULL + (uint64_t)ts->tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t va = *(const uint64_t *)a;
	uint64_t vb = *(const uint64_t *)b;
	return (va > vb) - (va < vb);
}

static uint64_t pct_sorted(const uint64_t *sorted, size_t n, double p)
{
	if (n == 0) return 0;
	size_t idx = (size_t)((p / 100.0) * (double)(n - 1));
	if (idx >= n) idx = n - 1;
	return sorted[idx];
}

int main(int argc, char **argv)
{
	enum wl_mode mode = WL_RCU;
	const char *mode_str = "rcu";
	const char *path = "/bench/fast_target";
	const char *label = "worker";
	uint64_t warmup = 1000;
	uint64_t iters = 10000;
	int cpu = -1;
	const char *ready_file = NULL;
	const char *go_file = NULL;
	const char *done_dir = NULL;
	const char *release_file = NULL;
	const char *summary_out = NULL;

	static const struct option long_opts[] = {
		{"mode", required_argument, NULL, 'm'},
		{"path", required_argument, NULL, 'p'},
		{"label", required_argument, NULL, 'l'},
		{"warmup", required_argument, NULL, 'w'},
		{"iters", required_argument, NULL, 'n'},
		{"cpu", required_argument, NULL, 'c'},
		{"ready-file", required_argument, NULL, 'r'},
		{"go-file", required_argument, NULL, 'g'},
		{"done-dir", required_argument, NULL, 'd'},
		{"release-file", required_argument, NULL, 'e'},
		{"summary-out", required_argument, NULL, 'j'},
		{NULL, 0, NULL, 0},
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "m:p:l:w:n:c:r:g:d:e:j:", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'm':
			mode_str = optarg;
			if (strcmp(optarg, "rcu") == 0) mode = WL_RCU;
			else if (strcmp(optarg, "ref") == 0) mode = WL_REF;
			else if (strcmp(optarg, "enoent") == 0) mode = WL_ENOENT;
			else if (strcmp(optarg, "create") == 0) mode = WL_CREATE;
			else return 2;
			break;
		case 'p': path = optarg; break;
		case 'l': label = optarg; break;
		case 'w': warmup = strtoull(optarg, NULL, 10); break;
		case 'n': iters = strtoull(optarg, NULL, 10); break;
		case 'c': cpu = atoi(optarg); break;
		case 'r': ready_file = optarg; break;
		case 'g': go_file = optarg; break;
		case 'd': done_dir = optarg; break;
		case 'e': release_file = optarg; break;
		case 'j': summary_out = optarg; break;
		default: return 2;
		}
	}

	if (cpu >= 0) {
		cpu_set_t set;
		CPU_ZERO(&set);
		CPU_SET(cpu, &set);
		if (sched_setaffinity(0, sizeof(set), &set) != 0) return 1;
	}

	if (mode == WL_RCU) {
		int fd = open(path, O_CREAT | O_RDWR, 0644);
		if (fd < 0) return 1;
		ssize_t w = write(fd, "virtualfp-rcu\n", 14);
		(void)w;
		close(fd);
	} else if (mode == WL_ENOENT || mode == WL_CREATE) {
		unlink(path);
	}

	FILE *sum_fp = summary_out ? fopen(summary_out, "w") : NULL;
	uint64_t *lats = calloc(iters ? iters : 1, sizeof(uint64_t));
	if (!lats) return 1;
	memset(lats, 0, (iters ? iters : 1) * sizeof(uint64_t));

	for (uint64_t i = 0; i < warmup; i++) {
		if (mode == WL_RCU || mode == WL_REF) {
			long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
			if (fd >= 0) close((int)fd);
		} else if (mode == WL_ENOENT) {
			long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
			if (fd >= 0) close((int)fd);
		} else {
			long fd = syscall(SYS_openat, AT_FDCWD, path, O_CREAT | O_RDWR, 0644);
			if (fd >= 0) close((int)fd);
			unlink(path);
		}
	}

	if (ready_file) {
		char tmp[512];
		snprintf(tmp, sizeof(tmp), "%s.tmp.%d", ready_file, getpid());
		FILE *rf = fopen(tmp, "w");
		if (rf) {
			fprintf(rf, "pid=%d\nlabel=%s\nmode=%s\n", getpid(), label, mode_str);
			fclose(rf);
			rename(tmp, ready_file);
		}
	}

	if (go_file) {
		while (access(go_file, F_OK) != 0)
			usleep(500);
	}

	struct timespec bt0, bt1;
	uint64_t ok_cnt = 0, fail_cnt = 0;
	clock_gettime(CLOCK_MONOTONIC, &bt0);
	for (uint64_t i = 0; i < iters; i++) {
		struct timespec t0, t1;
		long ret;
		if (mode == WL_RCU || mode == WL_REF) {
			clock_gettime(CLOCK_MONOTONIC, &t0);
			ret = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
			clock_gettime(CLOCK_MONOTONIC, &t1);
			if (ret >= 0) {
				ok_cnt++;
				close((int)ret);
			} else {
				fail_cnt++;
			}
		} else if (mode == WL_ENOENT) {
			clock_gettime(CLOCK_MONOTONIC, &t0);
			ret = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
			clock_gettime(CLOCK_MONOTONIC, &t1);
			if (ret < 0 && errno == ENOENT) {
				ok_cnt++;
			} else {
				fail_cnt++;
				if (ret >= 0) close((int)ret);
			}
		} else {
			clock_gettime(CLOCK_MONOTONIC, &t0);
			ret = syscall(SYS_openat, AT_FDCWD, path, O_CREAT | O_RDWR, 0644);
			clock_gettime(CLOCK_MONOTONIC, &t1);
			if (ret >= 0) {
				ok_cnt++;
				close((int)ret);
				unlink(path);
			} else {
				fail_cnt++;
			}
		}
		lats[i] = ts_to_ns(&t1) - ts_to_ns(&t0);
	}
	clock_gettime(CLOCK_MONOTONIC, &bt1);
	uint64_t batch_ns = ts_to_ns(&bt1) - ts_to_ns(&bt0);

	if (done_dir)
		mkdir(done_dir, 0755);
	if (release_file) {
		while (access(release_file, F_OK) != 0)
			usleep(500);
	}

	uint64_t sum = 0;
	for (uint64_t i = 0; i < iters; i++) sum += lats[i];
	if (iters > 0) qsort(lats, iters, sizeof(uint64_t), cmp_u64);

	char jbuf[1024];
	snprintf(jbuf, sizeof(jbuf),
		 "{\n"
		 "  \"label\": \"%s\",\n"
		 "  \"mode\": \"%s\",\n"
		 "  \"path\": \"%s\",\n"
		 "  \"total_calls\": %" PRIu64 ",\n"
		 "  \"ok_calls\": %" PRIu64 ",\n"
		 "  \"fail_calls\": %" PRIu64 ",\n"
		 "  \"batch_ns\": %" PRIu64 ",\n"
		 "  \"mean_ns\": %.2f,\n"
		 "  \"p50_ns\": %" PRIu64 ",\n"
		 "  \"p95_ns\": %" PRIu64 "\n"
		 "}\n",
		 label, mode_str, path, iters, ok_cnt, fail_cnt, batch_ns,
		 iters ? ((double)sum / (double)iters) : 0.0,
		 pct_sorted(lats, iters, 50.0), pct_sorted(lats, iters, 95.0));

	if (sum_fp) {
		fputs(jbuf, sum_fp);
		fclose(sum_fp);
	}
	fputs(jbuf, stdout);
	free(lats);
	return (fail_cnt == 0) ? 0 : 1;
}
