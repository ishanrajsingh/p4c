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
        p.extract(headers.a);
        transition select(headers.a.next) {
            0xb: parse_b;
            0xc: parse_c;
            default: accept;
        }
    }
    state parse_b {
        p.extract(headers.b);
        transition select(headers.b.next) {
            0xc: parse_c;
            default: accept;
        }
    }
    state parse_c {
        p.extract(headers.c);
        transition select(headers.c.next) {
            0xd: parse_d;
            default: accept;
        }
    }
    state parse_d {
        p.extract(headers.d);
        transition accept;
    }
}

control pipe(inout Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    apply {
        if (headers.a.op == 1) {
            headers.b.setValid();
            headers.b.next = headers.a.next;
            headers.b.x = 0xb1b2b3;
            headers.a.next = 0xb;
        } else if (headers.a.op == 2) {
            headers.a.next = headers.b.next;
            headers.b.setInvalid();
        } else if (headers.a.op == 3) {
            headers.c.hi = 0xf;
        } else if (headers.a.op == 4) {
            headers.d.y = 0xd1d2;
        }
    }
}

control dprs(packet_out packet, in Headers_t headers) {
    apply {
        packet.emit(headers.a);
        packet.emit(headers.b);
        packet.emit(headers.c);
        packet.emit(headers.d);
    }
}

ubpf(prs(), pipe(), dprs()) main;
