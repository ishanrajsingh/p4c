/*
 * SPDX-FileCopyrightText: 2026 The P4 Language Consortium
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/// The compiler can leave out writes of fields that the program does not change, but only in
/// headers that are still at the same place in the packet. The first byte of the packet selects
/// what happens to the headers. The parser reads them in the order a, b, c, d.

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

struct metadata {}

parser prs(packet_in p, out Headers_t headers, inout metadata meta,
           inout standard_metadata std_meta) {
    state start {
        p.extract(headers.a);
        transition select(headers.a.next) {
            0xB: parse_b;
            0xC: parse_c;
            default: accept;
        }
    }
    state parse_b {
        p.extract(headers.b);
        transition select(headers.b.next) {
            0xC: parse_c;
            default: accept;
        }
    }
    state parse_c {
        p.extract(headers.c);
        transition select(headers.c.next) {
            0xD: parse_d;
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
            // Insert a header.
            headers.b.setValid();
            headers.b.next = headers.a.next;
            headers.b.x = 0xB1B2B3;
            headers.a.next = 0xB;
        } else if (headers.a.op == 2) {
            // Remove a header.
            headers.a.next = headers.b.next;
            headers.b.setInvalid();
        } else if (headers.a.op == 3) {
            // Change a part of a byte.
            headers.c.hi = 0xF;
        } else if (headers.a.op == 4) {
            headers.d.y = 0xD1D2;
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
