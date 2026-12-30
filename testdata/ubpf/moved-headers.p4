/*
 * SPDX-FileCopyrightText: 2026 The P4 Language Consortium
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/// The program changes no field, but the deparser has to write some of them because their headers
/// move: it emits the headers y and x in another order than the parser reads them, and does not
/// emit the byte that the parser skips after w.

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

struct metadata {}

parser prs(packet_in p, out Headers_t headers, inout metadata meta,
           inout standard_metadata std_meta) {
    state start {
        p.extract(headers.w);
        transition select(headers.w.next) {
            1: skip_byte;
            2: parse_x;
            3: parse_z;
            default: accept;
        }
    }
    state skip_byte {
        p.advance(8);
        transition parse_z;
    }
    state parse_x {
        p.extract(headers.x);
        transition select(headers.x.next) {
            1: parse_y;
            default: parse_z;
        }
    }
    state parse_y {
        p.extract(headers.y);
        transition parse_z;
    }
    state parse_z {
        p.extract(headers.z);
        transition accept;
    }
}

control pipe(inout Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    apply {}
}

control dprs(packet_out packet, in Headers_t headers) {
    apply {
        packet.emit(headers.w);
        packet.emit(headers.y);
        packet.emit(headers.x);
        packet.emit(headers.z);
    }
}

ubpf(prs(), pipe(), dprs()) main;
