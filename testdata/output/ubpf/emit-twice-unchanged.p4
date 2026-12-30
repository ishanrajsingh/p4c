#include <core.p4>
#include <ubpf_model.p4>

header h_t {
    bit<32> data;
}

struct Headers_t {
    h_t first;
    h_t second;
}

struct metadata {
}

parser prs(packet_in p, out Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    state start {
        p.extract(headers.first);
        p.extract(headers.second);
        transition accept;
    }
}

control pipe(inout Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    apply {
    }
}

control dprs(packet_out packet, in Headers_t headers) {
    apply {
        packet.emit(headers.first);
        packet.emit(headers.second);
        packet.emit(headers.second);
    }
}

ubpf(prs(), pipe(), dprs()) main;
