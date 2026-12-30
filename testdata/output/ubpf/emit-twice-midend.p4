#include <core.p4>
#include <ubpf_model.p4>

header fields_t {
    bit<8>  f8;
    bit<16> f16;
    bit<24> f24;
    bit<32> f32;
    bit<40> f40;
    bit<48> f48;
    bit<56> f56;
    bit<64> f64;
    bit<3>  f3;
    bit<13> f13;
    bit<4>  f4;
    bit<20> f20;
    bit<72> f72;
}

struct Headers_t {
    fields_t fields;
}

struct metadata {
}

parser prs(packet_in p, out Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    state start {
        p.extract<fields_t>(headers.fields);
        transition accept;
    }
}

control pipe(inout Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    @hidden action emittwice45() {
        headers.fields.f16 = headers.fields.f16 + 16w1;
        headers.fields.f24 = headers.fields.f24 + 24w1;
        headers.fields.f32 = headers.fields.f32 + 32w1;
        headers.fields.f40 = headers.fields.f40 + 40w1;
        headers.fields.f48 = headers.fields.f48 + 48w1;
        headers.fields.f56 = headers.fields.f56 + 56w1;
        headers.fields.f64 = headers.fields.f64 + 64w1;
    }
    @hidden table tbl_emittwice45 {
        actions = {
            emittwice45();
        }
        const default_action = emittwice45();
    }
    apply {
        tbl_emittwice45.apply();
    }
}

control dprs(packet_out packet, in Headers_t headers) {
    @hidden action emittwice57() {
        packet.emit<fields_t>(headers.fields);
        packet.emit<fields_t>(headers.fields);
    }
    @hidden table tbl_emittwice57 {
        actions = {
            emittwice57();
        }
        const default_action = emittwice57();
    }
    apply {
        tbl_emittwice57.apply();
    }
}

ubpf<Headers_t, metadata>(prs(), pipe(), dprs()) main;
