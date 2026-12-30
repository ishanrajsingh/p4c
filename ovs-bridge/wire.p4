// OFP4's two-port example: everything that enters one port leaves the other.
#include "headers.p4"

control Pipe(inout headers_t h, inout meta_t m, inout standard_metadata s) {
    action set_out_port(bit<32> port) {
        s.output_action = ubpf_action.REDIRECT;
        s.output_port = port;
    }
    table map_ports {
        key = { s.input_port: exact; }
        actions = { set_out_port; NoAction; }
    }
    apply { map_ports.apply(); }
}

ubpf(Prs(), Pipe(), Dep()) main;
