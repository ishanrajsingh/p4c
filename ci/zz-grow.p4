#include <core.p4>
#include <psa.p4>
#include "common_headers.p4"

header ipv6_h {
    bit<4> version; bit<8> tc; bit<20> flow; bit<16> len; bit<8> nextHdr; bit<8> hopLimit;
    bit<128> src; bit<128> dst;
}
header opts_t { bit<8> nextHdr; bit<8> len; bit<8> type; bit<8> optLen; bit<1888> data; }
struct metadata {
}
struct headers { ethernet_t ethernet; ipv6_h ipv6; opts_t opts; }

parser IngressParserImpl(
    packet_in buffer,
    out headers parsed_hdr,
    inout metadata user_meta,
    in psa_ingress_parser_input_metadata_t istd,
    in empty_t resubmit_meta,
    in empty_t recirculate_meta)
{
    state start {
        buffer.extract(parsed_hdr.ethernet);
        transition select(parsed_hdr.ethernet.etherType) { 0x86dd: v6; default: accept; }
    }
    state v6 { buffer.extract(parsed_hdr.ipv6); transition accept; }
}

control ingress(inout headers hdr,
                inout metadata user_meta,
                in  psa_ingress_input_metadata_t  istd,
                inout psa_ingress_output_metadata_t ostd)
{
    apply {
        if (hdr.ipv6.isValid()) {
            hdr.opts.setValid();
            hdr.opts.nextHdr = hdr.ipv6.nextHdr;
            hdr.opts.len = 29;
            hdr.opts.type = 1;
            hdr.opts.optLen = 236;
            hdr.ipv6.nextHdr = 60;
            hdr.ipv6.len = hdr.ipv6.len + 240;
        }
        // setting drop=false and egress_port=0 should enforce sending packet up to the kernel stack
        ostd.drop = false;
        // ostd.egress_port left unspecified
    }
}

parser EgressParserImpl(
    packet_in buffer,
    out headers parsed_hdr,
    inout metadata user_meta,
    in psa_egress_parser_input_metadata_t istd,
    in metadata normal_meta,
    in empty_t clone_i2e_meta,
    in empty_t clone_e2e_meta)
{
    state start {
        transition accept;
    }
}

control egress(inout headers hdr,
               inout metadata user_meta,
               in  psa_egress_input_metadata_t  istd,
               inout psa_egress_output_metadata_t ostd)
{
    Counter<bit<32>, bit<32>>(1024, PSA_CounterType_t.PACKETS) eg_packets;

    apply {
        // this counter should not be incremented if packets are not coming from PSA ingress.
        eg_packets.count(0);
    }
}

control IngressDeparserImpl(
    packet_out packet,
    out empty_t clone_i2e_meta,
    out empty_t resubmit_meta,
    out metadata normal_meta,
    inout headers hdr,
    in metadata meta,
    in psa_ingress_output_metadata_t istd)
{
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv6);
        packet.emit(hdr.opts);
    }
}

control EgressDeparserImpl(
    packet_out packet,
    out empty_t clone_e2e_meta,
    out empty_t recirculate_meta,
    inout headers hdr,
    in metadata meta,
    in psa_egress_output_metadata_t istd,
    in psa_egress_deparser_input_metadata_t edstd)
{
    apply {
    }
}

IngressPipeline(IngressParserImpl(),
                ingress(),
                IngressDeparserImpl()) ip;

EgressPipeline(EgressParserImpl(),
               egress(),
               EgressDeparserImpl()) ep;

PSA_Switch(ip, PacketReplicationEngine(), ep, BufferingQueueingEngine()) main;


