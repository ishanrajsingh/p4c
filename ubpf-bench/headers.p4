#include <core.p4>
#include <ubpf_model.p4>

header ethernet_t {
    bit<48> dst;
    bit<48> src;
    bit<16> type;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> total_len;
    bit<16> identification;
    bit<3>  flags;
    bit<13> frag_offset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> checksum;
    bit<32> src;
    bit<32> dst;
}

struct headers_t {
    ethernet_t eth;
    ipv4_t     ip;
}

struct meta_t {}

parser Prs(packet_in p, out headers_t h, inout meta_t m, inout standard_metadata s) {
    state start {
        p.extract(h.eth);
        transition select(h.eth.type) {
            0x800: ipv4;
            default: accept;
        }
    }
    state ipv4 {
        p.extract(h.ip);
        transition accept;
    }
}

control Dep(packet_out p, in headers_t h) {
    apply {
        p.emit(h.eth);
        p.emit(h.ip);
    }
}
