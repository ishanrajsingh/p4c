// SPDX-FileCopyrightText: 2024 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include "backends/p4tools/modules/testgen/targets/bmv2/test/gtest_utils.h"

#include <sstream>
#include <string>

#include "absl/strings/substitute.h"
#include "test/gtest/helpers.h"

namespace P4::P4Tools::Test {

using namespace P4::literals;

std::optional<const P4ToolsTestCase> createBmv2V1modelSmallStepExprTest(
    const std::string &hdrFields, const std::string &expr) {
    auto source = P4_SOURCE(P4Headers::V1MODEL, R"(
header H {
  $0
}

struct Headers {
  H h;
}

struct Metadata { }

parser parse(packet_in pkt,
             out Headers hdr,
             inout Metadata metadata,
             inout standard_metadata_t sm) {
  state start {
      pkt.extract(hdr.h);
      transition accept;
  }
}

extern void m<T>(in T data);

control mau(inout Headers hdr, inout Metadata meta, inout standard_metadata_t sm) {
  apply {
    m($1);
  }
}

control deparse(packet_out pkt, in Headers hdr) {
  apply {
    pkt.emit(hdr.h);
  }
}

control verifyChecksum(inout Headers hdr, inout Metadata meta) {
  apply {}
}

control computeChecksum(inout Headers hdr, inout Metadata meta) {
  apply {}
}

V1Switch(parse(), verifyChecksum(), mau(), mau(), computeChecksum(), deparse()) main;)");

    return P4ToolsTestCase::create_16("bmv2", "v1model", absl::Substitute(source, hdrFields, expr));
}

std::string generateTestProgram(const std::string &ingressBlock) {
    std::stringstream templateString;
    templateString << R"p4(
header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

struct Headers {
  ethernet_t eth_hdr;
}

struct Metadata {  }
parser parse(packet_in pkt, out Headers hdr, inout Metadata m, inout standard_metadata_t sm) {
  state start {
      pkt.extract(hdr.eth_hdr);
      transition accept;
  }
}
control ingress(inout Headers hdr, inout Metadata meta, inout standard_metadata_t sm) {)p4"
                   << ingressBlock << R"p4(
}
control egress(inout Headers hdr, inout Metadata meta, inout standard_metadata_t sm) {
  apply {}
}
control deparse(packet_out pkt, in Headers hdr) {
  apply {
    pkt.emit(hdr.eth_hdr);
  }
}
control verifyChecksum(inout Headers hdr, inout Metadata meta) {
  apply {}
}
control computeChecksum(inout Headers hdr, inout Metadata meta) {
  apply {}
}
V1Switch(parse(), verifyChecksum(), ingress(), egress(), computeChecksum(), deparse()) main;
)p4";
    return P4_SOURCE(P4Headers::V1MODEL, templateString.str().c_str());
}

P4Testgen::TestgenOptions &generateDefaultApiTestTestgenOptions() {
    auto &testgenOptions = P4Testgen::TestgenOptions::get();
    testgenOptions.testBackend = "PROTOBUF_IR"_cs;
    testgenOptions.testBaseName = "dummy"_cs;
    testgenOptions.target = "bmv2"_cs;
    testgenOptions.arch = "v1model"_cs;
    testgenOptions.seed = 1;
    testgenOptions.maxTests = 0;
    // Create a bespoke packet for the Ethernet extract call.
    constexpr int kEthHdrBitSize = 112;
    testgenOptions.minPktSize = kEthHdrBitSize;
    testgenOptions.maxPktSize = kEthHdrBitSize;
    return testgenOptions;
}

}  // namespace P4::P4Tools::Test
