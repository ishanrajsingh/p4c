// Loads generated programs with strict alignment, and checks the verdict and skb->priority.
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/pkt_cls.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int quiet(enum libbpf_print_level l, const char *f, va_list a) { return 0; }
static char lg[2][1 << 20];
static struct bpf_object *load(const char *file, int strict, struct bpf_program **x, struct bpf_program **t)
{
	struct bpf_object *o = bpf_object__open_file(file, 0); struct bpf_program *p; struct bpf_map *m; *x = *t = 0; lg[0][0] = lg[1][0] = 0;
	if (!o) { printf("open %s failed\n", file); exit(2); }
	bpf_object__for_each_map(m, o) bpf_map__set_pin_path(m, NULL);
	bpf_object__for_each_program(p, o) {
		const char *n = bpf_program__name(p); int ix = !strcmp(n, "xdp_func") || !strcmp(n, "xdp_ingress_func"), it = !strcmp(n, "tc_ingress_func");
		bpf_program__set_autoload(p, ix || it); if (!ix && !it) continue;
		bpf_program__set_type(p, ix ? BPF_PROG_TYPE_XDP : BPF_PROG_TYPE_SCHED_CLS); bpf_program__set_expected_attach_type(p, 0);
		bpf_program__set_log_buf(p, lg[it], sizeof(lg[0])); bpf_program__set_log_level(p, 1);
		if (strict) bpf_program__set_flags(p, BPF_F_STRICT_ALIGNMENT);
		if (ix) *x = p; else *t = p;
	}
	if (!*x || !*t) { printf("programs not found in %s\n", file); exit(2); }
	return bpf_object__load(o) ? NULL : o;
}
int main(int argc, char **argv)
{
	libbpf_set_print(quiet); cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(0, &cs); sched_setaffinity(0, sizeof(cs), &cs);
	struct bpf_program *x, *t; const char *f = argv[2];
	if (!strcmp(argv[1], "strict")) {
		struct bpf_object *o = load(f, 1, &x, &t); char *m = strstr(lg[0], "misaligned"); if (!m) m = strstr(lg[1], "misaligned");
		if (m) m[strcspn(m, "\n")] = 0;
		printf("STRICT %-34s %s%s\n", f, o ? "loads" : "REJECTED ", o ? "" : m ? m : "other error"); return 0;
	}
	if (!load(f, 0, &x, &t)) { printf("LOAD FAILED %s\n%s\n%s\n", f, lg[0], lg[1]); return 2; }
	static const char *nm[] = {"unchanged", "MAC rewritten"};
	for (int i = 0; i < 2; i++) {
		unsigned char p[64] = {0}, q[2048], r[2048]; if (i) p[5] = 0x99;
		unsigned char ip[20] = {0x45, 0, 0, 50, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 20, 0, 0, 15}; p[11] = 2; p[12] = 8; memcpy(p + 14, ip, 20);
		LIBBPF_OPTS(bpf_test_run_opts, ox, .data_in = p, .data_size_in = 64, .data_out = q, .data_size_out = sizeof(q), .repeat = 1);
		if (bpf_prog_test_run_opts(bpf_program__fd(x), &ox) || ox.retval != 2) { printf("XDP run failed %d %u\n", errno, ox.retval); return 2; }
		struct __sk_buff c = {.priority = 5}, d = {0};
		LIBBPF_OPTS(bpf_test_run_opts, ot, .data_in = q, .data_size_in = ox.data_size_out, .data_out = r, .data_size_out = sizeof(r), .ctx_in = &c, .ctx_size_in = sizeof(c), .ctx_out = &d, .ctx_size_out = sizeof(d), .repeat = 1);
		if (bpf_prog_test_run_opts(bpf_program__fd(t), &ot)) { printf("TC run failed %d\n", errno); return 2; }
		printf("PRIO %-36s %-14s %s, priority %u, %u bytes\n", f, nm[i], ot.retval == TC_ACT_OK ? "passed up directly" : ot.retval == TC_ACT_REDIRECT ? "redirected" : "OTHER", d.priority, ot.data_size_out);
	}
	return 0;
}
