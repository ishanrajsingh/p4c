#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
SEC("xdp") int base_pass(struct xdp_md *ctx) { return XDP_PASS; }
SEC("xdp") int base_drop(struct xdp_md *ctx) { return XDP_DROP; }
char _license[] SEC("license") = "GPL";
