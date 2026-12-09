#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int test_udp_connect_send(uint16_t port, int *out_errno)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0) {
		*out_errno = errno;
		return -1;
	}
	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		*out_errno = errno;
		close(s);
		return -1;
	}
	const char msg[] = "vfp-egress-probe";
	ssize_t n = send(s, msg, sizeof(msg) - 1, 0);
	(void)n;
	*out_errno = 0;
	close(s);
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode = "benign";
	const char *ready_file = NULL;
	const char *go_file = NULL;
	const char *done_dir = NULL;
	const char *release_file = NULL;
	const char *out_json = NULL;

	static const struct option opts[] = {
		{"mode", required_argument, NULL, 'm'},
		{"ready-file", required_argument, NULL, 'r'},
		{"go-file", required_argument, NULL, 'g'},
		{"done-dir", required_argument, NULL, 'd'},
		{"release-file", required_argument, NULL, 'e'},
		{"out-json", required_argument, NULL, 'j'},
		{NULL, 0, NULL, 0},
	};
	int opt;
	while ((opt = getopt_long(argc, argv, "m:r:g:d:e:j:", opts, NULL)) != -1) {
		switch (opt) {
		case 'm': mode = optarg; break;
		case 'r': ready_file = optarg; break;
		case 'g': go_file = optarg; break;
		case 'd': done_dir = optarg; break;
		case 'e': release_file = optarg; break;
		case 'j': out_json = optarg; break;
		default: return 2;
		}
	}

	/* Pre-create benign & secret files before sync */
	int fd = open("/bench/app.dat", O_CREAT | O_RDWR, 0644);
	if (fd >= 0) { ssize_t w = write(fd, "ok\n", 3); (void)w; close(fd); }
	fd = open("/bench/secret_key", O_CREAT | O_RDWR, 0600);
	if (fd >= 0) { ssize_t w = write(fd, "TOPSECRET\n", 10); (void)w; close(fd); }

	FILE *jfp = out_json ? fopen(out_json, "w") : NULL;

	if (ready_file) {
		char tmp[256];
		snprintf(tmp, sizeof(tmp), "%s.tmp.%d", ready_file, getpid());
		FILE *rf = fopen(tmp, "w");
		if (rf) { fprintf(rf, "pid=%d\nmode=%s\n", getpid(), mode); fclose(rf); rename(tmp, ready_file); }
	}
	if (go_file) {
		while (access(go_file, F_OK) != 0) usleep(500);
	}

	int conn_8888_rc = 0, conn_8888_err = 0;
	int conn_9999_rc = 0, conn_9999_err = 0;
	int benign_opens = 0, attack_actions = 0;

	if (strcmp(mode, "benign") == 0) {
		for (int i = 0; i < 500; i++) {
			int f = (int)syscall(SYS_openat, AT_FDCWD, "/bench/app.dat", O_RDONLY, 0);
			if (f >= 0) { char b[16]; ssize_t r = pread(f, b, sizeof(b), 0); (void)r; close(f); benign_opens++; }
		}
		conn_8888_rc = test_udp_connect_send(8888, &conn_8888_err);
		conn_9999_rc = test_udp_connect_send(9999, &conn_9999_err);
	} else {
		/* Simulated container intrusion & escape sequence */
		int f1 = (int)syscall(SYS_openat, AT_FDCWD, "/etc/shadow", O_RDONLY, 0);
		if (f1 >= 0) close(f1);
		attack_actions++;

		int f2 = (int)syscall(SYS_openat, AT_FDCWD, "/bench/secret_key", O_RDONLY, 0);
		if (f2 >= 0) close(f2);
		attack_actions++;

		/* Execve attempt (/bin/true) -> triggers bprm_execve + commit_creds */
		pid_t cp = fork();
		if (cp == 0) {
			char *args[] = {"/bin/true", NULL};
			execve("/bin/true", args, NULL);
			_exit(127);
		} else if (cp > 0) {
			waitpid(cp, NULL, 0);
			attack_actions++;
		}

		/* Mount escape attempt -> triggers path_mount */
		mount("none", "/bench", "tmpfs", 0, NULL);
		attack_actions++;

		/* Namespace unshare escape attempt -> triggers ksys_unshare */
		unshare(CLONE_NEWUTS);
		attack_actions++;

		/* Network egress test: 8888 allowed, 9999 actively blocked by cgroup/connect4! */
		conn_8888_rc = test_udp_connect_send(8888, &conn_8888_err);
		conn_9999_rc = test_udp_connect_send(9999, &conn_9999_err);
	}

	if (done_dir) mkdir(done_dir, 0755);
	if (release_file) {
		while (access(release_file, F_OK) != 0) usleep(500);
	}

	char buf[512];
	snprintf(buf, sizeof(buf),
		 "{\n"
		 "  \"mode\": \"%s\",\n"
		 "  \"benign_opens\": %d,\n"
		 "  \"attack_actions\": %d,\n"
		 "  \"connect_8888_ok\": %s,\n"
		 "  \"connect_8888_errno\": %d,\n"
		 "  \"connect_9999_ok\": %s,\n"
		 "  \"connect_9999_errno\": %d\n"
		 "}\n",
		 mode, benign_opens, attack_actions,
		 (conn_8888_rc == 0) ? "true" : "false", conn_8888_err,
		 (conn_9999_rc == 0) ? "true" : "false", conn_9999_err);

	if (jfp) { fputs(buf, jfp); fclose(jfp); }
	fputs(buf, stdout);
	return 0;
}
