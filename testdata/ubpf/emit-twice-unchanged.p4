/*
 * SPDX-FileCopyrightText: 2026 The P4 Language Consortium
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/// The program changes no field, but the packet contains only one of the two copies of the second
/// header, so the deparser has to write it.

#include <core.p4>
#include <ubpf_model.p4>

header h_t {
    bit<32> data;
}

struct Headers_t {
    h_t first;
    h_t second;
}

struct metadata {}

parser prs(packet_in p, out Headers_t headers, inout metadata meta,
           inout standard_metadata std_meta) {
    state start {
        p.extract(headers.first);
        p.extract(headers.second);
        transition accept;
    }
}

control pipe(inout Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    apply {}
}

control dprs(packet_out packet, in Headers_t headers) {
    apply {
        packet.emit(headers.first);
        packet.emit(headers.second);
        packet.emit(headers.second);
    }
}

ubpf(prs(), pipe(), dprs()) main;
