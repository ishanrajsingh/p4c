// Match on the source MAC address, rewrite the destination MAC address and
// select an output port.
#include "headers.p4"

control Pipe(inout headers_t h, inout meta_t m, inout standard_metadata s) {
    action forward(bit<32> port, bit<48> dst) {
        s.output_action = ubpf_action.REDIRECT;
        s.output_port = port;
        h.eth.dst = dst;
    }
    action drop(bit<32> port) {
        // Selecting a port first must not make a difference.
        s.output_action = ubpf_action.REDIRECT;
        s.output_port = port;
        mark_to_drop();
    }
    table fwd {
        key = { h.eth.src: exact; }
        actions = { forward; drop; NoAction; }
        size = 65535;
    }
    apply { fwd.apply(); }
}

ubpf(Prs(), Pipe(), Dep()) main;
