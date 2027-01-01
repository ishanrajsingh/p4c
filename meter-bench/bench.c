// Runs the generated XDP program of meters.p4 on several CPUs at once and compares the
// traffic that the meter lets through with its configured rate.
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/bpf.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef unsigned long long u64; typedef unsigned int u32;
#define DIE(...) do { fprintf(stderr, __VA_ARGS__); fprintf(stderr, " (errno %d %s)\n", errno, strerror(errno)); exit(1); } while (0)
#define LEN 1000
static int fd; static u64 end; static u64 passed[64], sent[64];
static u64 now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static void *run(void *arg)
{
	long id = (long)arg; cpu_set_t c; CPU_ZERO(&c); CPU_SET(id, &c); if (sched_setaffinity(0, sizeof(c), &c)) DIE("affinity");
	unsigned char in[LEN] = {2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45}, out[LEN + 256]; u64 p = 0, n = 0;
	while (now() < end) {
		LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = in, .data_size_in = LEN, .data_out = out, .data_size_out = sizeof(out), .repeat = 1);
		if (bpf_prog_test_run_opts(fd, &o)) DIE("test run");
		if (o.retval == XDP_REDIRECT) p++; else if (o.retval != XDP_ABORTED) DIE("unexpected verdict %u", o.retval);
		n++;
	}
	passed[id] = p; sent[id] = n; return 0;
}
int main(int argc, char **argv)
{
	const char *names[] = {"main", "fixed"}; u64 rates[] = {1250000, 12500000}; double sec = 3; int ncpu = libbpf_num_possible_cpus();
	for (int v = 0; v < 2; v++) {
		char file[32]; sprintf(file, "%s.o", names[v]); struct bpf_object *o = bpf_object__open_file(file, 0); if (!o) DIE("open %s", file);
		struct bpf_program *p, *px = 0; struct bpf_map *m; bpf_object__for_each_map(m, o) bpf_map__set_pin_path(m, NULL);
		bpf_object__for_each_program(p, o) { bool x = !strcmp(bpf_program__name(p), "xdp_ingress_func"); bpf_program__set_autoload(p, x);
			if (x) { px = p; bpf_program__set_type(p, BPF_PROG_TYPE_XDP); bpf_program__set_expected_attach_type(p, 0); } }
		if (!px || bpf_object__load(o)) DIE("load %s", file);
		fd = bpf_program__fd(px); int mfd = bpf_object__find_map_fd_by_name(o, "ingress_meter1"), dfd = bpf_object__find_map_fd_by_name(o, "tx_port");
		u32 port = 5; struct bpf_devmap_val dv = {.ifindex = 1}; if (bpf_map_update_elem(dfd, &port, &dv, 0)) DIE("devmap");
		for (int r = 0; r < 2; r++) for (int n = 1; n <= ncpu && n <= 4; n *= 2) {
			/* the same rate conversion as nikss-ctl, with a burst of 10 ms */
			u64 rate = rates[r], period = 1000000000ull / rate, unit = 1, burst = rate / 100; if (period < 100) { unit = (99 + period) / period; period = 1000000000ull * unit / rate; }
			u64 val[11] = {period, unit, period, unit, burst, burst, burst, burst}; unsigned char key = 0;
			if (bpf_map_update_elem(mfd, &key, val, 0)) DIE("meter");
			pthread_t t[4]; end = now() + sec * 1e9; for (long i = 0; i < n; i++) pthread_create(&t[i], 0, run, (void *)i);
			u64 P = 0, S = 0; for (int i = 0; i < n; i++) { pthread_join(t[i], 0); P += passed[i]; S += sent[i]; }
			double lim = (rate * sec + burst) / LEN;
			printf("%-5s limit %5.0f Mbit/s, %d CPU%s: offered %7.0f Mbit/s, let through %7.1f Mbit/s, %6.2f x the limit\n", names[v], rate * 8 / 1e6, n, n > 1 ? "s" : " ",
			       S * LEN * 8 / sec / 1e6, P * LEN * 8 / sec / 1e6, P / lim);
		}
		bpf_object__close(o);
	}
}
