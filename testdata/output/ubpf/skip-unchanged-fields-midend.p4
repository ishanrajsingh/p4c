#include <core.p4>
#include <ubpf_model.p4>

header a_t {
    bit<8>  op;
    bit<8>  next;
    bit<16> x;
}

header b_t {
    bit<8>  next;
    bit<24> x;
}

header c_t {
    bit<8>  next;
    bit<4>  hi;
    bit<4>  lo;
    bit<16> x;
}

header d_t {
    bit<16> x;
    bit<16> y;
}

struct Headers_t {
    a_t a;
    b_t b;
    c_t c;
    d_t d;
}

struct metadata {
}

parser prs(packet_in p, out Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    state start {
        p.extract<a_t>(headers.a);
        transition select(headers.a.next) {
            8w0xb: parse_b;
            8w0xc: parse_c;
            default: accept;
        }
    }
    state parse_b {
        p.extract<b_t>(headers.b);
        transition select(headers.b.next) {
            8w0xc: parse_c;
            default: accept;
        }
    }
    state parse_c {
        p.extract<c_t>(headers.c);
        transition select(headers.c.next) {
            8w0xd: parse_d;
            default: accept;
        }
    }
    state parse_d {
        p.extract<d_t>(headers.d);
        transition accept;
    }
}

control pipe(inout Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    @hidden action skipunchangedfields80() {
        headers.b.setValid();
        headers.b.next = headers.a.next;
        headers.b.x = 24w0xb1b2b3;
        headers.a.next = 8w0xb;
    }
    @hidden action skipunchangedfields86() {
        headers.a.next = headers.b.next;
        headers.b.setInvalid();
    }
    @hidden action skipunchangedfields90() {
        headers.c.hi = 4w0xf;
    }
    @hidden action skipunchangedfields92() {
        headers.d.y = 16w0xd1d2;
    }
    @hidden table tbl_skipunchangedfields80 {
        actions = {
            skipunchangedfields80();
        }
        const default_action = skipunchangedfields80();
    }
    @hidden table tbl_skipunchangedfields86 {
        actions = {
            skipunchangedfields86();
        }
        const default_action = skipunchangedfields86();
    }
    @hidden table tbl_skipunchangedfields90 {
        actions = {
            skipunchangedfields90();
        }
        const default_action = skipunchangedfields90();
    }
    @hidden table tbl_skipunchangedfields92 {
        actions = {
            skipunchangedfields92();
        }
        const default_action = skipunchangedfields92();
    }
    apply {
        if (headers.a.op == 8w1) {
            tbl_skipunchangedfields80.apply();
        } else if (headers.a.op == 8w2) {
            tbl_skipunchangedfields86.apply();
        } else if (headers.a.op == 8w3) {
            tbl_skipunchangedfields90.apply();
        } else if (headers.a.op == 8w4) {
            tbl_skipunchangedfields92.apply();
        }
    }
}

control dprs(packet_out packet, in Headers_t headers) {
    @hidden action skipunchangedfields99() {
        packet.emit<a_t>(headers.a);
        packet.emit<b_t>(headers.b);
        packet.emit<c_t>(headers.c);
        packet.emit<d_t>(headers.d);
    }
    @hidden table tbl_skipunchangedfields99 {
        actions = {
            skipunchangedfields99();
        }
        const default_action = skipunchangedfields99();
    }
    apply {
        tbl_skipunchangedfields99.apply();
    }
}

ubpf<Headers_t, metadata>(prs(), pipe(), dprs()) main;
