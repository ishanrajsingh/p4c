#include <core.p4>
#include <ubpf_model.p4>

header h_t {
    bit<8>  next;
    bit<24> data;
}

struct Headers_t {
    h_t w;
    h_t x;
    h_t y;
    h_t z;
}

struct metadata {
}

parser prs(packet_in p, out Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    state start {
        p.extract<h_t>(headers.w);
        transition select(headers.w.next) {
            8w1: skip_byte;
            8w2: parse_x;
            8w3: parse_z;
            default: accept;
        }
    }
    state skip_byte {
        p.advance(32w8);
        transition parse_z;
    }
    state parse_x {
        p.extract<h_t>(headers.x);
        transition select(headers.x.next) {
            8w1: parse_y;
            default: parse_z;
        }
    }
    state parse_y {
        p.extract<h_t>(headers.y);
        transition parse_z;
    }
    state parse_z {
        p.extract<h_t>(headers.z);
        transition accept;
    }
}

control pipe(inout Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    apply {
    }
}

control dprs(packet_out packet, in Headers_t headers) {
    @hidden action movedheaders66() {
        packet.emit<h_t>(headers.w);
        packet.emit<h_t>(headers.y);
        packet.emit<h_t>(headers.x);
        packet.emit<h_t>(headers.z);
    }
    @hidden table tbl_movedheaders66 {
        actions = {
            movedheaders66();
        }
        const default_action = movedheaders66();
    }
    apply {
        tbl_movedheaders66.apply();
    }
}

ubpf<Headers_t, metadata>(prs(), pipe(), dprs()) main;
