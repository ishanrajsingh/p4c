// Match on the IPv4 destination address, rewrite both MAC addresses, decrement
// the TTL, update the checksum and select an output port.
#include "headers.p4"

control Pipe(inout headers_t h, inout meta_t m, inout standard_metadata s) {
    action forward(bit<32> port, bit<48> dst, bit<48> src) {
        s.output_action = ubpf_action.REDIRECT;
        s.output_port = port;
        h.eth.dst = dst;
        h.eth.src = src;
        bit<16> old = h.ip.ttl ++ h.ip.protocol;
        h.ip.ttl = h.ip.ttl - 1;
        h.ip.checksum = csum_replace2(h.ip.checksum, old, h.ip.ttl ++ h.ip.protocol);
    }
    action drop(bit<32> port) {
        s.output_action = ubpf_action.REDIRECT;
        s.output_port = port;
        mark_to_drop();
    }
    table fwd {
        key = { h.ip.dst: exact; }
        actions = { forward; drop; NoAction; }
        size = 65535;
    }
    apply {
        if (h.ip.isValid()) {
            if (h.ip.ttl <= 1) mark_to_drop();
            else fwd.apply();
        }
    }
}

ubpf(Prs(), Pipe(), Dep()) main;
