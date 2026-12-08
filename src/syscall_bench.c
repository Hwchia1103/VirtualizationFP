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
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

enum bench_mode {
	MODE_OPENAT = 0,
	MODE_STATX,
	MODE_EVENTFD2,
	MODE_GETPID,
	MODE_READ,
	MODE_WRITE,
	MODE_MMAP_MUNMAP,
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

static uint64_t percentile_sorted(const uint64_t *sorted, size_t n, double p)
{
	if (n == 0)
		return 0;
	double idx = (p / 100.0) * (double)(n - 1);
	size_t lo = (size_t)idx;
	if (lo >= n)
		lo = n - 1;
	return sorted[lo];
}

static int ensure_target_file(const char *path)
{
	int fd = open(path, O_CREAT | O_RDWR, 0644);
	if (fd < 0) {
		fprintf(stderr, "failed to create/open target file %s: %s\n",
			path, strerror(errno));
		return -1;
	}
	const char msg[] = "virtualfp-bench\n";
	ssize_t wr = write(fd, msg, sizeof(msg) - 1);
	(void)wr;
	close(fd);
	return 0;
}

static int pin_cpu(int cpu)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set) != 0) {
		fprintf(stderr, "sched_setaffinity(cpu=%d) failed: %s\n",
			cpu, strerror(errno));
		return -1;
	}
	return 0;
}

static int run_one(enum bench_mode mode, const char *path, int rw_fd, uint64_t *lat_ns)
{
	struct timespec t0, t1;
	long ret;

	if (mode == MODE_OPENAT) {
		clock_gettime(CLOCK_MONOTONIC, &t0);
		ret = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		if (lat_ns)
			*lat_ns = ts_to_ns(&t1) - ts_to_ns(&t0);
		if (ret < 0)
			return -1;
		close((int)ret);
		return 0;
	} else if (mode == MODE_STATX) {
		struct statx stx;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		ret = syscall(SYS_statx, AT_FDCWD, path, 0, STATX_BASIC_STATS, &stx);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		if (lat_ns)
			*lat_ns = ts_to_ns(&t1) - ts_to_ns(&t0);
		return (ret < 0) ? -1 : 0;
	} else if (mode == MODE_EVENTFD2) {
		clock_gettime(CLOCK_MONOTONIC, &t0);
		ret = syscall(SYS_eventfd2, 0, EFD_CLOEXEC);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		if (lat_ns)
			*lat_ns = ts_to_ns(&t1) - ts_to_ns(&t0);
		if (ret < 0)
			return -1;
		close((int)ret);
		return 0;
	} else if (mode == MODE_GETPID) {
		clock_gettime(CLOCK_MONOTONIC, &t0);
		ret = syscall(SYS_getpid);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		if (lat_ns)
			*lat_ns = ts_to_ns(&t1) - ts_to_ns(&t0);
		return (ret <= 0) ? -1 : 0;
	} else if (mode == MODE_READ) {
		char buf[64];
		clock_gettime(CLOCK_MONOTONIC, &t0);
		ssize_t n = pread(rw_fd, buf, sizeof(buf), 0);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		if (lat_ns)
			*lat_ns = ts_to_ns(&t1) - ts_to_ns(&t0);
		return (n < 0) ? -1 : 0;
	} else if (mode == MODE_WRITE) {
		const char buf[64] = "virtualfp-bench-write-payload";
		clock_gettime(CLOCK_MONOTONIC, &t0);
		ssize_t n = pwrite(rw_fd, buf, 16, 0);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		if (lat_ns)
			*lat_ns = ts_to_ns(&t1) - ts_to_ns(&t0);
		return (n < 0) ? -1 : 0;
	} else {
		clock_gettime(CLOCK_MONOTONIC, &t0);
		void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		int u = (p != MAP_FAILED) ? munmap(p, 4096) : -1;
		clock_gettime(CLOCK_MONOTONIC, &t1);
		if (lat_ns)
			*lat_ns = ts_to_ns(&t1) - ts_to_ns(&t0);
		return (p == MAP_FAILED || u != 0) ? -1 : 0;
	}
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  --syscall <openat|statx|eventfd2|getpid|read|write|mmap_munmap>\n"
		"  --path <file>                      Target file on tmpfs (default: /tmp/bench_target)\n"
		"  --warmup <N>                       Warmup iterations (default: 2000)\n"
		"  --iters <N>                        Measured iterations (default: 10000)\n"
		"  --cpu <id>                         Pin process to CPU id (default: -1, unpinned)\n"
		"  --label <name>                     Worker label (default: worker)\n"
		"  --ready-file <path>                Write readiness marker after warmup\n"
		"  --go-file <path>                   Poll (via access) until this file exists\n"
		"  --done-dir <path>                  Create this dir (via mkdir, no openat) after loop\n"
		"  --release-file <path>              Wait (via access) before exiting after loop\n"
		"  --out-csv <path>                   Pre-opened CSV path for raw ns samples\n"
		"  --summary-out <path>               Pre-opened JSON summary path\n",
		prog);
}

int main(int argc, char **argv)
{
	enum bench_mode mode = MODE_OPENAT;
	const char *syscall_name = "openat";
	const char *path = "/tmp/bench_target";
	const char *label = "worker";
	const char *ready_file = NULL;
	const char *go_file = NULL;
	const char *done_dir = NULL;
	const char *release_file = NULL;
	const char *out_csv = NULL;
	const char *summary_out = NULL;
	uint64_t warmup = 2000;
	uint64_t iters = 10000;
	int cpu = -1;

	static const struct option long_opts[] = {
		{"syscall", required_argument, NULL, 's'},
		{"path", required_argument, NULL, 'p'},
		{"warmup", required_argument, NULL, 'w'},
		{"iters", required_argument, NULL, 'n'},
		{"cpu", required_argument, NULL, 'c'},
		{"label", required_argument, NULL, 'l'},
		{"ready-file", required_argument, NULL, 'r'},
		{"go-file", required_argument, NULL, 'g'},
		{"done-dir", required_argument, NULL, 'd'},
		{"release-file", required_argument, NULL, 'e'},
		{"out-csv", required_argument, NULL, 'o'},
		{"summary-out", required_argument, NULL, 'j'},
		{"help", no_argument, NULL, 'h'},
		{NULL, 0, NULL, 0},
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "s:p:w:n:c:l:r:g:d:e:o:j:h", long_opts, NULL)) != -1) {
		switch (opt) {
		case 's':
			syscall_name = optarg;
			if (strcmp(optarg, "openat") == 0)
				mode = MODE_OPENAT;
			else if (strcmp(optarg, "statx") == 0)
				mode = MODE_STATX;
			else if (strcmp(optarg, "eventfd2") == 0)
				mode = MODE_EVENTFD2;
			else if (strcmp(optarg, "getpid") == 0)
				mode = MODE_GETPID;
			else if (strcmp(optarg, "read") == 0)
				mode = MODE_READ;
			else if (strcmp(optarg, "write") == 0)
				mode = MODE_WRITE;
			else if (strcmp(optarg, "mmap_munmap") == 0)
				mode = MODE_MMAP_MUNMAP;
			else {
				fprintf(stderr, "unsupported syscall: %s\n", optarg);
				return 2;
			}
			break;
		case 'p':
			path = optarg;
			break;
		case 'w':
			warmup = strtoull(optarg, NULL, 10);
			break;
		case 'n':
			iters = strtoull(optarg, NULL, 10);
			break;
		case 'c':
			cpu = atoi(optarg);
			break;
		case 'l':
			label = optarg;
			break;
		case 'r':
			ready_file = optarg;
			break;
		case 'g':
			go_file = optarg;
			break;
		case 'd':
			done_dir = optarg;
			break;
		case 'e':
			release_file = optarg;
			break;
		case 'o':
			out_csv = optarg;
			break;
		case 'j':
			summary_out = optarg;
			break;
		case 'h':
		default:
			usage(argv[0]);
			return (opt == 'h') ? 0 : 2;
		}
	}

	if (cpu >= 0 && pin_cpu(cpu) != 0)
		return 1;

	int rw_fd = -1;
	if (mode == MODE_OPENAT || mode == MODE_STATX || mode == MODE_READ || mode == MODE_WRITE) {
		if (ensure_target_file(path) != 0)
			return 1;
	}
	if (mode == MODE_READ || mode == MODE_WRITE) {
		rw_fd = open(path, O_RDWR);
		if (rw_fd < 0) {
			fprintf(stderr, "failed to open rw target %s: %s\n", path, strerror(errno));
			return 1;
		}
	}

	/*
	 * Pre-open all output files BEFORE signaling readiness so that
	 * fopen()/openat() never executes while the kprobe is active.
	 */
	FILE *csv_fp = NULL;
	if (out_csv) {
		csv_fp = fopen(out_csv, "w");
		if (!csv_fp) {
			fprintf(stderr, "failed to open out-csv %s: %s\n",
				out_csv, strerror(errno));
			return 1;
		}
	}

	FILE *sum_fp = NULL;
	if (summary_out) {
		sum_fp = fopen(summary_out, "w");
		if (!sum_fp) {
			fprintf(stderr, "failed to open summary-out %s: %s\n",
				summary_out, strerror(errno));
			if (csv_fp)
				fclose(csv_fp);
			return 1;
		}
	}

	uint64_t *latencies = NULL;
	if (iters > 0) {
		latencies = calloc(iters, sizeof(uint64_t));
		if (!latencies) {
			fprintf(stderr, "calloc(%" PRIu64 ") failed\n", iters);
			return 1;
		}
		/* Prefault pages before measurement */
		memset(latencies, 0, iters * sizeof(uint64_t));
	}

	/* Warmup phase (excluded from measured counts and samples) */
	for (uint64_t i = 0; i < warmup; i++) {
		if (run_one(mode, path, rw_fd, NULL) != 0) {
			fprintf(stderr, "warmup iteration %" PRIu64 " failed: %s\n",
				i, strerror(errno));
			return 1;
		}
	}

	/* Signal readiness after warmup and pre-opening output files */
	if (ready_file) {
		char tmp_path[512];
		snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", ready_file, getpid());
		FILE *rf = fopen(tmp_path, "w");
		if (!rf) {
			fprintf(stderr, "failed to write ready tmp file %s: %s\n",
				tmp_path, strerror(errno));
			return 1;
		}
		fprintf(rf, "pid=%d\nlabel=%s\nsyscall=%s\niters=%" PRIu64 "\nwarmup=%" PRIu64 "\n",
			getpid(), label, syscall_name, iters, warmup);
		fclose(rf);
		if (rename(tmp_path, ready_file) != 0) {
			fprintf(stderr, "rename(%s -> %s) failed: %s\n",
				tmp_path, ready_file, strerror(errno));
			return 1;
		}
	}

	/* Wait for go signal using access() (does not invoke do_filp_open) */
	if (go_file) {
		while (access(go_file, F_OK) != 0) {
			usleep(500);
		}
	}

	/* Measured phase */
	struct timespec batch_t0, batch_t1;
	uint64_t ok_cnt = 0;
	uint64_t fail_cnt = 0;

	clock_gettime(CLOCK_MONOTONIC, &batch_t0);
	for (uint64_t i = 0; i < iters; i++) {
		uint64_t ns = 0;
		if (run_one(mode, path, rw_fd, &ns) == 0)
			ok_cnt++;
		else
			fail_cnt++;
		latencies[i] = ns;
	}
	clock_gettime(CLOCK_MONOTONIC, &batch_t1);
	if (rw_fd >= 0)
		close(rw_fd);
	uint64_t batch_ns = ts_to_ns(&batch_t1) - ts_to_ns(&batch_t0);

	/*
	 * Signal completion using mkdir() (no do_filp_open) and optionally wait
	 * until the orchestrator snapshots the BPF map and detaches the probe.
	 */
	if (done_dir) {
		if (mkdir(done_dir, 0755) != 0 && errno != EEXIST) {
			fprintf(stderr, "mkdir(%s) failed: %s\n", done_dir, strerror(errno));
		}
	}
	if (release_file) {
		while (access(release_file, F_OK) != 0) {
			usleep(500);
		}
	}

	/* Write raw samples to pre-opened CSV */
	if (csv_fp) {
		fprintf(csv_fp, "iter,latency_ns\n");
		for (uint64_t i = 0; i < iters; i++)
			fprintf(csv_fp, "%" PRIu64 ",%" PRIu64 "\n", i, latencies[i]);
		fflush(csv_fp);
		fclose(csv_fp);
	}

	/* Compute summary statistics */
	uint64_t sum_ns = 0;
	for (uint64_t i = 0; i < iters; i++)
		sum_ns += latencies[i];

	if (iters > 0)
		qsort(latencies, iters, sizeof(uint64_t), cmp_u64);

	uint64_t min_ns = (iters > 0) ? latencies[0] : 0;
	uint64_t p50_ns = percentile_sorted(latencies, iters, 50.0);
	uint64_t p95_ns = percentile_sorted(latencies, iters, 95.0);
	uint64_t p99_ns = percentile_sorted(latencies, iters, 99.0);
	uint64_t max_ns = (iters > 0) ? latencies[iters - 1] : 0;
	double mean_ns = (iters > 0) ? ((double)sum_ns / (double)iters) : 0.0;

	char json_buf[1024];
	snprintf(json_buf, sizeof(json_buf),
		 "{\n"
		 "  \"label\": \"%s\",\n"
		 "  \"syscall\": \"%s\",\n"
		 "  \"path\": \"%s\",\n"
		 "  \"cpu\": %d,\n"
		 "  \"warmup\": %" PRIu64 ",\n"
		 "  \"total_calls\": %" PRIu64 ",\n"
		 "  \"ok_calls\": %" PRIu64 ",\n"
		 "  \"fail_calls\": %" PRIu64 ",\n"
		 "  \"batch_ns\": %" PRIu64 ",\n"
		 "  \"mean_ns\": %.2f,\n"
		 "  \"min_ns\": %" PRIu64 ",\n"
		 "  \"p50_ns\": %" PRIu64 ",\n"
		 "  \"p95_ns\": %" PRIu64 ",\n"
		 "  \"p99_ns\": %" PRIu64 ",\n"
		 "  \"max_ns\": %" PRIu64 "\n"
		 "}\n",
		 label, syscall_name, path, cpu, warmup, iters, ok_cnt, fail_cnt,
		 batch_ns, mean_ns, min_ns, p50_ns, p95_ns, p99_ns, max_ns);

	if (sum_fp) {
		fputs(json_buf, sum_fp);
		fflush(sum_fp);
		fclose(sum_fp);
	}
	fputs(json_buf, stdout);
	fflush(stdout);

	free(latencies);
	return (fail_cnt == 0) ? 0 : 1;
}
