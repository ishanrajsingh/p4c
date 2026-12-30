/*
 * SPDX-FileCopyrightText: 2026 The P4 Language Consortium
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/// The deparser emits the same header twice, and both copies must be the same.
/// The fields have all the widths of whole bytes that fit in 64 bits, and some others.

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

struct metadata {}

parser prs(packet_in p, out Headers_t headers, inout metadata meta,
           inout standard_metadata std_meta) {
    state start {
        p.extract(headers.fields);
        transition accept;
    }
}

control pipe(inout Headers_t headers, inout metadata meta, inout standard_metadata std_meta) {
    apply {
        headers.fields.f16 = headers.fields.f16 + 1;
        headers.fields.f24 = headers.fields.f24 + 1;
        headers.fields.f32 = headers.fields.f32 + 1;
        headers.fields.f40 = headers.fields.f40 + 1;
        headers.fields.f48 = headers.fields.f48 + 1;
        headers.fields.f56 = headers.fields.f56 + 1;
        headers.fields.f64 = headers.fields.f64 + 1;
    }
}

control dprs(packet_out packet, in Headers_t headers) {
    apply {
        packet.emit(headers.fields);
        packet.emit(headers.fields);
    }
}

ubpf(prs(), pipe(), dprs()) main;
