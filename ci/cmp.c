// Sends random packets to the C version of xdp-filter and to the old and new P4 versions, and compares the verdicts.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
#define DIE(...) do { printf(__VA_ARGS__); printf(" (errno %d)\n", errno); exit(2); } while (0)
enum { C, OLD, NEW, NEWTC, NP };
static struct { const char *name; struct bpf_object *o; int x, t, verd; u64 last[3]; } P[NP] = {{"C"}, {"old"}, {"new"}, {"new_tc"}};
static const char *CM[] = {"filter_ethernet", "filter_ipv4", "filter_ipv6", "filter_ports"};
static const char *PM[2][4] = {{"ingress_eth_src", "ingress_ipv4_src", "ingress_ipv6_src", "ingress_port_src"}, {"ingress_eth_dst", "ingress_ipv4_dst", "ingress_ipv6_dst", "ingress_port_dst"}};
static int ncpu, cm[4], pm[NP][2][4];
static u64 st; static u32 rnd(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return st >> 16; }
static u32 R(u32 n) { return rnd() % n; }
static int quiet(enum libbpf_print_level l, const char *f, va_list a) { return 0; }
static void load(int i, const char *file, const char *x, const char *t)
{
	struct bpf_program *p, *px = 0, *pt = 0; struct bpf_map *m; P[i].o = bpf_object__open_file(file, 0); if (!P[i].o) DIE("open %s", file);
	bpf_object__for_each_map(m, P[i].o) bpf_map__set_pin_path(m, NULL);
	bpf_object__for_each_program(p, P[i].o) {
		bool ix = !strcmp(bpf_program__name(p), x), it = t && !strcmp(bpf_program__name(p), t); bpf_program__set_autoload(p, ix || it); if (!ix && !it) continue;
		bpf_program__set_type(p, ix ? BPF_PROG_TYPE_XDP : BPF_PROG_TYPE_SCHED_CLS); bpf_program__set_expected_attach_type(p, 0); if (ix) px = p; else pt = p;
	}
	if (!px || (t && !pt) || bpf_object__load(P[i].o)) DIE("load %s", file);
	P[i].x = bpf_program__fd(px); P[i].t = pt ? bpf_program__fd(pt) : -1;
	if (i) { P[i].verd = bpf_object__find_map_fd_by_name(P[i].o, "ingress_verdicts"); if (P[i].verd < 0) DIE("verdicts"); for (int d = 0; d < 2; d++) for (int k = 0; k < 4; k++) if ((pm[i][d][k] = bpf_object__find_map_fd_by_name(P[i].o, PM[d][k])) < 0) DIE("map %s", PM[d][k]); }
	else for (int k = 0; k < 4; k++) if ((cm[k] = bpf_object__find_map_fd_by_name(P[i].o, CM[k])) < 0) DIE("map %s", CM[k]);
}
/* small pools, so that rules match often */
static void mac(u8 *p, int i) { u8 m[6] = {2, 0, 0, 0, 0, i}; memcpy(p, m, 6); }
static void ip4(u8 *p, int i) { u8 m[4] = {10, 0, 0, i}; memcpy(p, m, 4); }
static void ip6(u8 *p, int i) { memset(p, 0, 16); p[0] = 0xfc; p[15] = i; }
#define PORTN(i) (1000 + (i))
static struct { int kind, dir, idx, proto; } rules[64]; static int nrules; static u8 flags[4][8][2];
static void key(int i, int kind, int idx, int proto, u8 *k)
{
	memset(k, 0, 16);
	if (kind == 0) { u8 m[6]; mac(m, idx); if (!i) memcpy(k, m, 6); else { u64 v = 0; for (int j = 0; j < 6; j++) v = v << 8 | m[j]; memcpy(k, &v, 8); } }
	if (kind == 1) { ip4(k, idx); if (i) { u32 v = ntohl(*(u32 *)k); memcpy(k, &v, 4); } }
	if (kind == 2) ip6(k, idx);
	if (kind == 3) { u16 v = i ? PORTN(idx) : htons(PORTN(idx)); memcpy(k, &v, 2); if (i) k[2] = proto ? 17 : 6; }
}
static void cset(int kind, int idx)
{
	u8 k[16] __attribute__((aligned(8))); static u64 v[512]; int f = kind == 3 ? flags[3][idx][0] | flags[3][idx][1] : flags[kind][idx][0];
	key(0, kind, idx, 0, k); for (int c = 0; c < ncpu; c++) v[c] = f;
	if (f || kind == 3 ? bpf_map_update_elem(cm[kind], k, v, 0) : bpf_map_delete_elem(cm[kind], k) && errno != ENOENT) DIE("C rule %d", kind);
}
static u64 hits;
static void clear(int mode)
{
	for (int r = 0; r < nrules; r++) {
		u8 k[16] __attribute__((aligned(8))), v[2][256] = {{0}}; key(1, rules[r].kind, rules[r].idx, rules[r].proto, k);
		for (int i = OLD; i < NP; i++) { int fd = pm[i][rules[r].dir][rules[r].kind]; if (i <= NEW && bpf_map_lookup_elem(fd, k, v[i - 1])) DIE("lookup"); if (bpf_map_delete_elem(fd, k)) DIE("delete"); }
		if (memcmp(v[0], v[1], 256)) { printf("RULE COUNTERS DIFFER kind %d dir %d idx %d\n", rules[r].kind, rules[r].dir, rules[r].idx); exit(1); }
		hits += *(u64 *)(v[0] + 8);
	}
	memset(flags, 0, sizeof(flags)); for (int k = 0; k < 4; k++) for (int i = 0; i < 4; i++) cset(k, i); nrules = 0;
}
static void newrules(int mode)
{
	clear(mode); int n = R(9);
	while (nrules < n) {
		int kind = R(4), dir = R(2), idx = R(4), proto = kind == 3 ? R(2) : 0; bool dup = false;
		for (int r = 0; r < nrules; r++) dup |= rules[r].kind == kind && rules[r].dir == dir && rules[r].idx == idx && rules[r].proto == proto;
		if (dup) continue;
		if (kind == 3) for (int r = 0; r < nrules; r++) dup |= rules[r].kind == 3 && rules[r].idx == idx; /* one C entry cannot tell dst TCP from src UDP */
		if (dup) { if (R(4) == 0) n--; continue; }
		rules[nrules].kind = kind; rules[nrules].dir = dir; rules[nrules].idx = idx; rules[nrules++].proto = proto;
		flags[kind][idx][0] |= dir ? 2 : 1; if (kind == 3) flags[3][idx][1] |= proto ? 8 : 4; cset(kind, idx);
		u8 k[16] __attribute__((aligned(8))); key(1, kind, idx, proto, k); u64 v[32] = {1}; for (int i = OLD; i < NP; i++) if (bpf_map_update_elem(pm[i][dir][kind], k, v, 0)) DIE("P4 rule");
	}
}
enum { K_OK, K_EXT, K_IHL, K_V6SHORT, K_VLANCUT, K_OTHER, NK }; static const char *KN[] = {"-", "IPv6 extension header", "IPv4 header length below 5", "IPv6 header with a payload below 2 bytes", "cut inside a VLAN tag", "other"};
static u8 pkt[2048]; static int len, known;
static void p16(int o, u16 v) { pkt[o] = v >> 8; pkt[o + 1] = v; }
static void gen(void)
{
	int o = 12, l4 = -1, proto = 0, n = R(4) ? 0 : R(7), v6 = 0, v6end = 0, ihl = 5; memset(pkt, 0, 400); for (int i = 60; i < 400; i += 4) *(u32 *)(pkt + i) = rnd(); known = K_OK;
	mac(pkt, R(8)); mac(pkt + 6, R(8)); for (int i = 0; i < n; i++) { p16(o, R(2) ? 0x8100 : 0x88a8); p16(o + 2, rnd()); o += 4; }
	int vend = o + 2, t = R(20), b = o + 2;
	if (t < 7) {
		p16(o, 0x0800); ihl = R(3) ? 5 : R(16); pkt[b] = 0x40 | ihl; p16(b + 2, rnd()); if (!R(8)) p16(b + 6, rnd()); pkt[b + 8] = 64; proto = R(8) ? (R(2) ? 6 : 17) : R(256); pkt[b + 9] = proto;
		ip4(pkt + b + 12, R(8)); ip4(pkt + b + 16, R(8)); l4 = b + 4 * ihl;
	} else if (t < 10) {
		p16(o, 0x0806); p16(b, 1); p16(b + 2, 0x0800); pkt[b + 4] = 6; pkt[b + 5] = 4; p16(b + 6, R(6) ? 1 + R(2) : R(4)); if (!R(6)) pkt[b + R(6)] = rnd();
		mac(pkt + b + 8, R(8)); ip4(pkt + b + 14, R(8)); mac(pkt + b + 18, R(8)); ip4(pkt + b + 24, R(8)); l4 = b + 28;
	} else if (t < 18) {
		static const u8 ext[] = {0, 43, 44, 51, 60, 135, 139, 140}; p16(o, 0x86dd); pkt[b] = 0x60; p16(b + 4, rnd()); int q = R(10); proto = q < 3 ? 6 : q < 6 ? 17 : q < 9 ? 58 : R(4) ? R(256) : ext[R(8)]; pkt[b + 6] = proto; pkt[b + 7] = 64;
		ip6(pkt + b + 8, R(8)); ip6(pkt + b + 24, R(8)); l4 = b + 40; v6 = 1; v6end = l4; for (int i = 0; i < 8; i++) if (proto == ext[i]) known = K_EXT;
		if (proto == 58) { pkt[l4] = R(4) ? 133 + R(5) : rnd(); pkt[l4 + 1] = R(8) ? 0 : rnd(); ip6(pkt + l4 + 8, R(8)); }
	} else p16(o, t == 18 ? 0x9000 + R(0x1000) : R(1500));
	if (l4 > 0 && proto == 6) { p16(l4, PORTN(R(8))); p16(l4 + 2, PORTN(R(8))); pkt[l4 + 12] = (R(3) ? 5 : R(16)) << 4; }
	if (l4 > 0 && proto == 17) { p16(l4, PORTN(R(8))); p16(l4 + 2, PORTN(R(8))); p16(l4 + 4, R(4) ? 8 + R(100) : R(12)); }
	int full = (l4 > 0 ? l4 : b) + 20 + R(60); len = R(4) ? full : 14 + R(full - 13); if (len < 14) len = 14; if (len > 390) len = 390;
	if (t < 7 && ihl < 5) known = K_IHL; if (v6 && len >= v6end && len < v6end + 2) known = K_V6SHORT; if (n && len < vend) known = K_VLANCUT;
}
static u8 out[NP][4096]; static u32 outlen[NP]; static int tcret[NP];
static int verdict(int i)
{
	LIBBPF_OPTS(bpf_test_run_opts, x, .data_in = pkt, .data_size_in = len, .data_out = out[i], .data_size_out = 2048, .repeat = 1);
	if (bpf_prog_test_run_opts(P[i].x, &x)) DIE("%s xdp run, length %d", P[i].name, len);
	if (!i) return x.retval;
	outlen[i] = x.data_size_out; tcret[i] = -1;
	if (x.retval == 2) { static u8 in[2048]; memcpy(in, out[i], x.data_size_out);
		LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = in, .data_size_in = x.data_size_out, .data_out = out[i], .data_size_out = 2048, .repeat = 1);
		if (bpf_prog_test_run_opts(P[i].t, &t)) DIE("%s tc run", P[i].name); outlen[i] = t.data_size_out; tcret[i] = t.retval; }
	int v = -1; for (u32 k = 0; k < 3; k++) { u64 c[2]; if (bpf_map_lookup_elem(P[i].verd, &k, c)) DIE("verdict"); if (c[1] != P[i].last[k]) { if (v >= 0 || c[1] != P[i].last[k] + 1) DIE("%s counted twice", P[i].name); v = k; P[i].last[k] = c[1]; } }
	return v;
}
static void dump(void) { printf("  len %d:", len); for (int i = 0; i < len && i < 100; i++) printf("%s%02x", i % 16 ? "" : " ", pkt[i]); printf("\n"); }
int main(int argc, char **argv)
{
	int deny = !strcmp(argv[1], "dny"), cpu = atoi(argv[2]); double secs = atof(argv[3]); char f[4][64]; libbpf_set_print(quiet); ncpu = libbpf_num_possible_cpus();
	cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(cpu, &cs); sched_setaffinity(0, sizeof(cs), &cs); st = 88172645463325252ull + 7919 * (cpu + 1) + deny; for (int i = 0; i < 50; i++) rnd();
	sprintf(f[0], "orig_%s.o", argv[1]); sprintf(f[1], "old-%s-xdp-head.o", argv[1]); sprintf(f[2], "new-%s-xdp-head.o", argv[1]); sprintf(f[3], "new-%s-tc-head.o", argv[1]);
	load(C, f[0], deny ? "xdpfilt_dny_all" : "xdpfilt_alw_all", 0); load(OLD, f[1], "xdp_ingress_func", "tc_ingress_func"); load(NEW, f[2], "xdp_ingress_func", "tc_ingress_func"); load(NEWTC, f[3], "xdp_func", "tc_ingress_func");
	u64 n = 0, oldnew = 0, tcdiff = 0, bytes = 0, passed = 0, cdiff[NK] = {0}, vc[3] = {0}; time_t end = time(0) + secs; int shown = 0;
	for (; n % 4096 || time(0) < end; n++) {
		if (n % 500 == 0) newrules(deny);
		gen(); int c = verdict(C), o = verdict(OLD), w = verdict(NEW); vc[w]++;
		if (o != w || tcret[OLD] != tcret[NEW] || (tcret[NEW] >= 0 && (outlen[OLD] != outlen[NEW] || memcmp(out[OLD], out[NEW], outlen[NEW])))) { oldnew++; if (shown++ < 8) { printf("OLD %d NEW %d tc %d %d len %u %u", o, w, tcret[OLD], tcret[NEW], outlen[OLD], outlen[NEW]); dump(); } }
		if (c != w) { cdiff[known ? known : K_OTHER]++; if (!known && shown++ < 8) { printf("C %d NEW %d", c, w); dump(); } }
		if (len >= 40) { int t = verdict(NEWTC); if (t != w) { tcdiff++; if (shown++ < 8) { printf("NEW %d NEWTC %d", w, t); dump(); } }
			if (w == 2) { passed++; for (int i = NEW; i < NP; i++) if (tcret[i] != 7 || outlen[i] != len || memcmp(out[i], pkt, len)) { bytes++; if (shown++ < 8) { printf("%s changed the packet, tc %d len %u", P[i].name, tcret[i], outlen[i]); dump(); } } } }
	}
	clear(deny);
	printf("CMP %s cpu %d: %llu packets (aborted %llu drop %llu pass %llu), rule hits %llu; old and new differ %llu, XDP and TC differ %llu, changed %llu of %llu passed packets\n", argv[1], cpu, n, vc[0], vc[1], vc[2], hits, oldnew, tcdiff, bytes, passed);
	for (int k = 1; k < NK; k++) printf("CMP   differs from C, %s: %llu\n", KN[k], cdiff[k]);
	return oldnew || tcdiff || bytes || cdiff[K_OTHER];
}
