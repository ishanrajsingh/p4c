// Compares builds of xdp-filter: code size, verifier work and time per packet.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
#define DIE(...) do { fprintf(stderr, __VA_ARGS__); fprintf(stderr, " (errno %d %s)\n", errno, strerror(errno)); exit(1); } while (0)
#define DEV "bb0"
#define ROUNDS 7
static int ifindex, ncpu; static u32 npkts = 400000;

struct build { const char *name, *file, *xdp, *tc; int kind; /* 0 base, 1 C, 2 P4 */
	struct bpf_object *o; struct bpf_program *px, *pt; };
static struct build B[] = {
	{"base_pass", "base.o", "base_pass", 0, 0}, {"base_drop", "base.o", "base_drop", 0, 0},
	{"C", "orig_alw.o", "xdpfilt_alw_all", 0, 1},
	{"tc_old", "old-alw-tc-meta.o", "xdp_func", "tc_ingress_func", 2}, {"tc_new", "new-alw-tc-meta.o", "xdp_func", "tc_ingress_func", 2}, {"tc_new_both", "both-alw-tc-meta.o", "xdp_func", "tc_ingress_func", 2},
	{"xdp_old", "old-alw-xdp-head.o", "xdp_ingress_func", "tc_ingress_func", 2}, {"xdp_new", "new-alw-xdp-head.o", "xdp_ingress_func", "tc_ingress_func", 2}, {"xdp_new_both", "both-alw-xdp-head.o", "xdp_ingress_func", "tc_ingress_func", 2},
};
#define NB (int)(sizeof(B) / sizeof(B[0]))
enum { OTHER4, OTHER6, OWN4, OWN6, DROP_MAC, DROP_IP4, DROP_IP6, DROP_PORT, NS };
#define OWN(s) ((s) == OWN4 || (s) == OWN6)
static const char *SN[] = {"other_mac_ipv4", "other_mac_ipv6", "own_mac_ipv4", "own_mac_ipv6", "drop_mac", "drop_ip4", "drop_ip6", "drop_port"};
#define IS_DROP(s) ((s) >= DROP_MAC)
#define IS_V6(s) ((s) == OTHER6 || (s) == OWN6 || (s) == DROP_IP6)

static u8 DMAC[6] = {2, 0, 0, 0, 0, 0xde}; static const u8 SMAC[6] = {2, 0, 0, 0, 0, 0xcc};
static u8 P4PKT[64], P6PKT[64];
static void packets(void)
{
	u8 *p = P4PKT; memcpy(p, DMAC, 6); memcpy(p + 6, SMAC, 6); p[12] = 8;
	u8 ip[20] = {0x45, 0, 0, 50, 0, 1, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 20, 0, 0, 15};
	u32 c = 0; for (int i = 0; i < 20; i += 2) c += ip[i] << 8 | ip[i + 1];
	c = (c & 0xffff) + (c >> 16); c = ~c; ip[10] = c >> 8; ip[11] = c;
	memcpy(p + 14, ip, 20);
	u8 tcp[20] = {0x04, 0xd2, 0x27, 0x10, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0x20, 0}; memcpy(p + 34, tcp, 20);
	p = P6PKT; memcpy(p, DMAC, 6); memcpy(p + 6, SMAC, 6); p[12] = 0x86; p[13] = 0xdd;
	u8 ip6[40] = {0x60, 0, 0, 0, 0, 10, 17, 64, 0xfc, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0xfc, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15};
	memcpy(p + 14, ip6, 40); u8 udp[8] = {0x04, 0xd2, 0x27, 0x10, 0, 10, 0x12, 0x34}; memcpy(p + 54, udp, 8);
}
static int mapfd(struct build *b, const char *n) { int fd = bpf_object__find_map_fd_by_name(b->o, n); if (fd < 0) DIE("%s: no map %s", b->name, n); return fd; }

/* kind of rule: 0 MAC, 1 IPv4, 2 IPv6, 3 TCP port; all on the destination */
static void rule(struct build *b, int kind, const void *k, bool del)
{
	static const char *cm[] = {"filter_ethernet", "filter_ipv4", "filter_ipv6", "filter_ports"};
	static const char *pm[] = {"ingress_eth_dst", "ingress_ipv4_dst", "ingress_ipv6_dst", "ingress_port_dst"};
	u8 key[16] __attribute__((aligned(8))) = {0}; u64 v[256] = {0}; int r;
	if (b->kind == 1) {
		int fd = mapfd(b, cm[kind]);
		memcpy(key, k, (int[]){6, 4, 16, 2}[kind]);
		for (int i = 0; i < ncpu; i++) v[i] = del ? 0 : kind == 3 ? 2 | 4 : 2;
		r = del && kind != 3 ? bpf_map_delete_elem(fd, key) : bpf_map_update_elem(fd, key, v, 0);
	} else {
		int fd = mapfd(b, pm[kind]); const u8 *q = k;
		if (kind == 0) { u64 m = 0; for (int i = 0; i < 6; i++) m = m << 8 | q[i]; memcpy(key, &m, 8); }
		if (kind == 1) { u32 a = ntohl(*(u32 *)k); memcpy(key, &a, 4); }
		if (kind == 2) memcpy(key, k, 16);
		if (kind == 3) { u16 p = ntohs(*(u16 *)k); memcpy(key, &p, 2); key[2] = 6; }
		*(u32 *)v = 1;
		r = del ? bpf_map_delete_elem(fd, key) : bpf_map_update_elem(fd, key, v, 0);
	}
	if (r) DIE("%s: rule %d del %d", b->name, kind, del);
}
static void setup(struct build *b, int s, bool del)
{
	if (!b->kind) return;
	if (s == DROP_MAC) rule(b, 0, DMAC, del);
	if (s == DROP_IP4) rule(b, 1, P4PKT + 30, del);
	if (s == DROP_IP6) rule(b, 2, P6PKT + 38, del);
	if (s == DROP_PORT) rule(b, 3, P4PKT + 36, del);
}
static u64 verdict(struct build *b, bool drop)
{
	u64 v[2 * 256] = {0}, n = 0; u32 k;
	if (b->kind == 1) { k = drop ? XDP_DROP : XDP_PASS; if (bpf_map_lookup_elem(mapfd(b, "xdp_stats_map"), &k, v)) DIE("stats"); for (int i = 0; i < ncpu; i++) n += v[2 * i]; return n; }
	k = drop ? 1 : 2; if (bpf_map_lookup_elem(mapfd(b, "ingress_verdicts"), &k, v)) DIE("verdicts");
	return v[1]; /* bytes, packets */
}
static u64 otherhost(void)
{
	char buf[16384]; FILE *f = popen("ip -j -s -s link show dev " DEV, "r"); size_t n = fread(buf, 1, sizeof(buf) - 1, f); buf[n] = 0; pclose(f);
	char *p = strstr(buf, "\"otherhost\""); return p ? strtoull(strchr(p, ':') + 1, 0, 10) : 0;
}
/* packets that the IP layer has received */
static u64 received(int v6)
{
	char l[2048], n[64]; u64 v = 0; FILE *f = fopen(v6 ? "/proc/net/snmp6" : "/proc/net/snmp", "r");
	if (v6) while (fgets(l, sizeof(l), f)) { if (sscanf(l, "%63s %llu", n, &v) == 2 && !strcmp(n, "Ip6InReceives")) break; }
	else { fgets(l, sizeof(l), f); fgets(l, sizeof(l), f); sscanf(l, "Ip: %*u %*u %llu", &v); }
	fclose(f); return v;
}
static void ownmac(void)
{
	FILE *f = fopen("/sys/class/net/" DEV "/address", "r"); unsigned m[6]; if (fscanf(f, "%x:%x:%x:%x:%x:%x", m, m + 1, m + 2, m + 3, m + 4, m + 5) != 6) DIE("mac"); fclose(f);
	for (int i = 0; i < 6; i++) DMAC[i] = m[i]; packets();
}
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
static double run(struct build *b, int s, u32 n, int batch)
{
	struct xdp_md c = {.data_end = 64, .ingress_ifindex = ifindex};
	LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = IS_V6(s) ? P6PKT : P4PKT, .data_size_in = 64, .ctx_in = &c, .ctx_size_in = sizeof(c),
		    .repeat = n, .flags = BPF_F_TEST_XDP_LIVE_FRAMES, .batch_size = batch);
	double t = now(); if (bpf_prog_test_run_opts(bpf_program__fd(b->px), &o)) DIE("%s %s: test run", b->name, SN[s]);
	return (now() - t) / n;
}
static void pstat(struct bpf_program *p, u64 *ns, u64 *cnt)
{
	struct bpf_prog_info i = {0}; u32 l = sizeof(i); if (bpf_prog_get_info_by_fd(bpf_program__fd(p), &i, &l)) DIE("info"); *ns = i.run_time_ns; *cnt = i.run_cnt;
}
static void tc(struct build *b, bool on)
{
	if (!b->pt) return;
	LIBBPF_OPTS(bpf_tc_hook, h, .ifindex = ifindex, .attach_point = BPF_TC_INGRESS);
	LIBBPF_OPTS(bpf_tc_opts, o, .handle = 1, .priority = 1);
	if (on) { o.prog_fd = bpf_program__fd(b->pt); if (bpf_tc_attach(&h, &o)) DIE("tc attach"); }
	else if (bpf_tc_detach(&h, &o)) DIE("tc detach");
}
static int cmp(const void *a, const void *b) { double x = *(double *)a, y = *(double *)b; return x < y ? -1 : x > y; }
static double med(double *v) { qsort(v, ROUNDS, sizeof(*v), cmp); return v[ROUNDS / 2]; }
static int quiet(enum libbpf_print_level l, const char *f, va_list a) { return l == LIBBPF_WARN ? vfprintf(stderr, f, a) : 0; }

static void load(struct build *b)
{
	static char lx[1 << 16], lt[1 << 16]; struct bpf_program *p; struct bpf_map *m; lx[0] = lt[0] = 0;
	b->o = bpf_object__open_file(b->file, 0); if (!b->o) DIE("open %s", b->file);
	bpf_object__for_each_map(m, b->o) bpf_map__set_pin_path(m, NULL);
	bpf_object__for_each_program(p, b->o) {
		const char *n = bpf_program__name(p); bool x = !strcmp(n, b->xdp), t = b->tc && !strcmp(n, b->tc);
		bpf_program__set_autoload(p, x || t); if (!x && !t) continue;
		bpf_program__set_type(p, x ? BPF_PROG_TYPE_XDP : BPF_PROG_TYPE_SCHED_CLS); bpf_program__set_expected_attach_type(p, 0);
		bpf_program__set_log_buf(p, x ? lx : lt, sizeof(lx)); bpf_program__set_log_level(p, 4); if (x) b->px = p; else b->pt = p;
	}
	if (bpf_object__load(b->o)) DIE("load %s\n%s\n%s", b->file, lx, lt);
	struct bpf_program *q[] = {b->px, b->pt};
	for (int i = 0; i < 2; i++) if (q[i]) {
		struct bpf_prog_info f = {0}; u32 l = sizeof(f), us = 0, seen = 0; char st[32] = "?"; char *g = i ? lt : lx, *z;
		bpf_prog_get_info_by_fd(bpf_program__fd(q[i]), &f, &l);
		if ((z = strstr(g, "verification time "))) us = atoi(z + 18);
		if ((z = strstr(g, "stack depth "))) sscanf(z + 12, "%31s", st);
		if ((z = strstr(g, "processed "))) seen = atoi(z + 10);
		printf("SIZE %-17s %-17s insns %5zu xlated %5u jited_bytes %6u stack %s verifier_insns %6u verify_us %u\n", b->name, bpf_program__name(q[i]),
		       bpf_program__insn_cnt(q[i]), f.xlated_prog_len / 8, f.jited_prog_len, st, seen, us);
	}
	u64 mem = 0; bpf_object__for_each_map(m, b->o) { char pth[64], ln[256]; sprintf(pth, "/proc/self/fdinfo/%d", bpf_map__fd(m)); FILE *f = fopen(pth, "r"); if (!f) continue;
		while (fgets(ln, 256, f)) if (!strncmp(ln, "memlock:", 8)) mem += strtoull(ln + 8, 0, 10); fclose(f); }
	printf("MEM  %-17s %llu KiB\n", b->name, mem / 1024);
}
int main(int argc, char **argv)
{
	if (argc > 1) npkts = atoi(argv[1]);
	libbpf_set_print(quiet); setvbuf(stdout, 0, _IOLBF, 0); ncpu = libbpf_num_possible_cpus(); packets(); ifindex = if_nametoindex(DEV); if (!ifindex) DIE("no " DEV);
	cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(1, &cs); if (sched_setaffinity(0, sizeof(cs), &cs)) DIE("affinity");
	for (int i = 0; i < NB; i++) load(&B[i]);
	if (bpf_xdp_attach(ifindex, bpf_program__fd(B[0].px), XDP_FLAGS_DRV_MODE, 0)) DIE("xdp attach"); /* registers the receive queue */
	LIBBPF_OPTS(bpf_tc_hook, h, .ifindex = ifindex, .attach_point = BPF_TC_INGRESS); int r = bpf_tc_hook_create(&h); if (r && r != -EEXIST) DIE("tc hook");
	int bad = 0;
	for (int s = 0; s < NS; s++) {
		static double e[NB][ROUNDS], x[NB][ROUNDS], t[NB][ROUNDS]; if (s == OWN4) ownmac();
		for (int i = 0; i < NB; i++) {
			struct build *b = &B[i]; if (!b->kind && !!strstr(b->name, "drop") != IS_DROP(s)) continue;
			setup(b, s, false);
			if (b->kind) { /* every packet must get the expected verdict, and reach the stack if it passes */
				u64 v = verdict(b, IS_DROP(s)), a = OWN(s) ? received(IS_V6(s)) : otherhost(); tc(b, 1); run(b, s, 6400, 64); tc(b, 0); v = verdict(b, IS_DROP(s)) - v; a = (OWN(s) ? received(IS_V6(s)) : otherhost()) - a;
				bool ok = v == 6400 && (IS_DROP(s) ? a == 0 : a >= 6400 && a < 6450); bad += !ok;
				if (!ok) printf("BAD  %s %s verdicts %llu reached the stack %llu of 6400\n", b->name, SN[s], v, a);
			}
		}
		for (int k = 0; k < ROUNDS; k++) for (int j = 0; j < NB; j++) {
			int i = k % 2 ? NB - 1 - j : j; struct build *b = &B[i]; if (!b->kind && !!strstr(b->name, "drop") != IS_DROP(s)) continue;
			tc(b, 1); run(b, s, 20000, 64); e[i][k] = run(b, s, npkts, 64);
			int fd = bpf_enable_stats(BPF_STATS_RUN_TIME); if (fd < 0) DIE("enable stats"); u64 n0, c0, n1, c1; u32 n = npkts / 4;
			pstat(b->px, &n0, &c0); if (b->pt) { u64 a0, d0, a1, d1; pstat(b->pt, &a0, &d0); run(b, s, n, 64); pstat(b->pt, &a1, &d1); t[i][k] = (double)(a1 - a0) / n; } else { t[i][k] = 0; run(b, s, n, 64); }
			pstat(b->px, &n1, &c1); x[i][k] = (double)(n1 - n0) / n; if (c1 - c0 != n) DIE("run count %llu", c1 - c0); close(fd); tc(b, 0);
		}
		for (int i = 0; i < NB; i++) {
			struct build *b = &B[i]; if (!b->kind && !!strstr(b->name, "drop") != IS_DROP(s)) continue; setup(b, s, true);
			double m = med(e[i]); printf("TIME %-16s %-17s total_ns %7.1f (min %.1f max %.1f) xdp_ns %7.1f tc_ns %7.1f\n", SN[s], b->name, m, e[i][0], e[i][ROUNDS - 1], med(x[i]), med(t[i]));
		}
	}
	bpf_xdp_detach(ifindex, XDP_FLAGS_DRV_MODE, 0); h.attach_point = BPF_TC_INGRESS | BPF_TC_EGRESS; bpf_tc_hook_destroy(&h);
	printf("checks failed: %d\n", bad); return bad != 0;
}
