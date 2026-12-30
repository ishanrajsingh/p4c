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
        p.extract<h_t>(headers.first);
        p.extract<h_t>(headers.second);
        transition accept;
    }
}

control pipe(inout Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    apply {
    }
}

control dprs(packet_out packet, in Headers_t headers) {
    @hidden action emittwiceunchanged39() {
        packet.emit<h_t>(headers.first);
        packet.emit<h_t>(headers.second);
        packet.emit<h_t>(headers.second);
    }
    @hidden table tbl_emittwiceunchanged39 {
        actions = {
            emittwiceunchanged39();
        }
        const default_action = emittwiceunchanged39();
    }
    apply {
        tbl_emittwiceunchanged39.apply();
    }
}

ubpf<Headers_t, metadata>(prs(), pipe(), dprs()) main;
