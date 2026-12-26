"""Hand-edited copies of the generated C, to see what possible compiler changes would save."""
def sub(s, a, b):
    assert s.count(a) == 1, (s.count(a), a)
    return s.replace(a, b)
REDIR = "return bpf_redirect(skb->ifindex, BPF_F_INGRESS);"
# Skip the redirect if the kernel already knows the right protocol
OK = """{ void *d_ = (void *)(long)skb->data; if (d_ + 14 <= (void *)(long)skb->data_end && *(__u16 *)(d_ + 12) == skb->protocol) return TC_ACT_OK; }
        """ + REDIR
tc, head = open("gen/tc.c").read(), open("gen/head.c").read()
tc_ok = sub(tc, REDIR, OK)
open("gen/tc_ok.c", "w").write(tc_ok)
# Do not write headers back that the program never changes
i = tc_ok.index("        int outHeaderLength = 0;"); j = tc_ok.index('SEC("classifier/tc-ingress")')
open("gen/tc_ok_nowrite.c", "w").write(tc_ok[:i] + "    }\n    return -1;\n}\n" + tc_ok[j:])
# XDP: pass an unchanged packet directly and mark it for the TC program
h = sub(head, "        if (ostd->clone || ostd->multicast_group != 0 ||", """        if (!ostd->clone && ostd->multicast_group == 0 && !ostd->drop && ostd->egress_port == 0 && !ostd->resubmit) {
            if (bpf_xdp_adjust_meta(skb, -4)) return XDP_ABORTED;
            __u32 *m_ = (void *)(long)skb->data_meta;
            if ((void *)(m_ + 1) > (void *)(long)skb->data) return XDP_ABORTED;
            *m_ = 0x50344f4b;
            return XDP_PASS;
        }
        if (ostd->clone || ostd->multicast_group != 0 ||""")
h = sub(h, "int tc_ingress_func(SK_BUFF *skb) {", """int tc_ingress_func(SK_BUFF *skb) {
    __u32 *m_ = (void *)(long)skb->data_meta;
    if ((void *)(m_ + 1) <= (void *)(long)skb->data && *m_ == 0x50344f4b) return TC_ACT_OK;""")
open("gen/head_direct.c", "w").write(h)
