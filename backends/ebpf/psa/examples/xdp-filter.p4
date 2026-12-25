/*
 * SPDX-FileCopyrightText: 2026 Ishan Raj Singh
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * This P4 program follows the behavior of xdp-filter, a packet filter for XDP
 * (https://github.com/xdp-project/xdp-tools/tree/main/xdp-filter). A packet is compared with rules
 * on its Ethernet, IPv4 and IPv6 addresses and its TCP and UDP ports. By default, packets that
 * match a rule are dropped and all others go to the kernel stack. If FILT_MODE_DENY is defined,
 * packets that match a rule go to the kernel stack and all others are dropped.
 */

#include <core.p4>
#include <psa.p4>

const bit<8> PROTO_TCP = 6;
const bit<8> PROTO_UDP = 17;
const bit<16> ARP_REQUEST = 1;
const bit<16> ARP_REPLY = 2;
const bit<8> ND_SOLICITATION = 135;
const bit<8> ND_ADVERTISEMENT = 136;

header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

header arp_t {
    bit<16> hw_type;
    bit<16> proto_type;
    bit<8>  hw_len;
    bit<8>  proto_len;
    bit<16> op;
    bit<48> sender_hw;
    bit<32> sender_ip;
    bit<48> target_hw;
    bit<32> target_ip;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  tos;
    bit<16> len;
    bit<16> identification;
    bit<3>  flags;
    bit<13> frag_offset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdr_checksum;
    bit<32> src_addr;
    bit<32> dst_addr;
}

header ipv6_t {
    bit<4>   version;
    bit<8>   traffic_class;
    bit<20>  flow_label;
    bit<16>  len;
    bit<8>   next_header;
    bit<8>   hop_limit;
    bit<128> src_addr;
    bit<128> dst_addr;
}

header icmpv6_t {
    bit<8>  type;
    bit<8>  code;
    bit<16> checksum;
    bit<32> data;
}

header nd_target_t {
    bit<128> addr;
}

// The part that TCP and UDP have in common
header ports_t {
    bit<16> src_port;
    bit<16> dst_port;
}

struct headers_t {
    ethernet_t  ethernet;
    arp_t       arp;
    ipv4_t      ipv4;
    ipv6_t      ipv6;
    icmpv6_t    icmpv6;
    nd_target_t nd_target;
    ports_t     ports;
}

struct metadata_t {
    bit<32>  ipv4_src;
    bit<32>  ipv4_dst;
    bit<128> ipv6_src;
    bit<128> ipv6_dst;
    bit<8>   protocol;
}

struct empty_t {
}

parser ingress_parser(packet_in packet,
                      out headers_t hdr,
                      inout metadata_t meta,
                      in psa_ingress_parser_input_metadata_t istd,
                      in empty_t resubmit_meta,
                      in empty_t recirculate_meta) {
    state start {
        meta.protocol = 0;
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) {
            0x0800: parse_ipv4;
            0x0806: parse_arp;
            0x86dd: parse_ipv6;
            default: accept;
        }
    }

    state parse_arp {
        packet.extract(hdr.arp);
        transition accept;
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        meta.protocol = hdr.ipv4.protocol;
        transition select(hdr.ipv4.protocol) {
            PROTO_TCP: parse_ports;
            PROTO_UDP: parse_ports;
            default: accept;
        }
    }

    state parse_ipv6 {
        packet.extract(hdr.ipv6);
        meta.protocol = hdr.ipv6.next_header;
        transition select(hdr.ipv6.next_header) {
            PROTO_TCP: parse_ports;
            PROTO_UDP: parse_ports;
            58: parse_icmpv6;
            default: accept;
        }
    }

    state parse_icmpv6 {
        packet.extract(hdr.icmpv6);
        transition select(hdr.icmpv6.type) {
            ND_SOLICITATION: parse_nd_target;
            ND_ADVERTISEMENT: parse_nd_target;
            default: accept;
        }
    }

    state parse_nd_target {
        packet.extract(hdr.nd_target);
        transition accept;
    }

    state parse_ports {
        packet.extract(hdr.ports);
        transition accept;
    }
}

// A table with one rule per entry and a counter for every rule
#define FILTER_TABLE(NAME, KEYS, SIZE)                                       \
    DirectCounter<bit<32>>(PSA_CounterType_t.PACKETS) NAME##_hits;           \
    action NAME##_match() { NAME##_hits.count(); }                           \
    table NAME {                                                             \
        key = { KEYS }                                                       \
        actions = { NAME##_match; NoAction; }                                \
        const default_action = NoAction();                                   \
        psa_direct_counter = NAME##_hits;                                    \
        size = SIZE;                                                         \
    }

control ingress(inout headers_t hdr,
                inout metadata_t meta,
                in psa_ingress_input_metadata_t istd,
                inout psa_ingress_output_metadata_t ostd) {
    FILTER_TABLE(eth_dst, hdr.ethernet.dst_addr : exact;, 10000)
    FILTER_TABLE(eth_src, hdr.ethernet.src_addr : exact;, 10000)
    FILTER_TABLE(ipv4_dst, meta.ipv4_dst : exact;, 10000)
    FILTER_TABLE(ipv4_src, meta.ipv4_src : exact;, 10000)
    FILTER_TABLE(ipv6_dst, meta.ipv6_dst : exact;, 10000)
    FILTER_TABLE(ipv6_src, meta.ipv6_src : exact;, 10000)
    FILTER_TABLE(port_dst, hdr.ports.dst_port : exact; meta.protocol : exact;, 65536)
    FILTER_TABLE(port_src, hdr.ports.src_port : exact; meta.protocol : exact;, 65536)

    apply {
        bool match = false;

        if (eth_dst.apply().hit) {
            match = true;
        } else if (eth_src.apply().hit) {
            match = true;
        }

        if (!match) {
            if (hdr.ipv4.isValid()) {
                meta.ipv4_dst = hdr.ipv4.dst_addr;
                meta.ipv4_src = hdr.ipv4.src_addr;
                if (ipv4_dst.apply().hit) {
                    match = true;
                } else if (ipv4_src.apply().hit) {
                    match = true;
                }
            } else if (hdr.arp.isValid()) {
                meta.ipv4_src = hdr.arp.sender_ip;
                if (ipv4_src.apply().hit) {
                    match = true;
                } else if (hdr.arp.op == ARP_REQUEST) {
                    // The sender wants to talk to the target.
                    meta.ipv4_dst = hdr.arp.target_ip;
                    if (ipv4_dst.apply().hit) {
                        match = true;
                    }
                } else if (hdr.arp.op == ARP_REPLY) {
                    // The target address belongs to a host that sends packets.
                    meta.ipv4_src = hdr.arp.target_ip;
                    if (ipv4_src.apply().hit) {
                        match = true;
                    }
                }
            } else if (hdr.ipv6.isValid()) {
                meta.ipv6_dst = hdr.ipv6.dst_addr;
                meta.ipv6_src = hdr.ipv6.src_addr;
                if (ipv6_dst.apply().hit) {
                    match = true;
                } else if (ipv6_src.apply().hit) {
                    match = true;
                } else if (hdr.nd_target.isValid()) {
                    if (hdr.icmpv6.type == ND_SOLICITATION) {
                        meta.ipv6_dst = hdr.nd_target.addr;
                        if (ipv6_dst.apply().hit) {
                            match = true;
                        }
                    } else {
                        meta.ipv6_src = hdr.nd_target.addr;
                        if (ipv6_src.apply().hit) {
                            match = true;
                        }
                    }
                }
            }
        }

        if (!match && hdr.ports.isValid()) {
            if (port_dst.apply().hit) {
                match = true;
            } else if (port_src.apply().hit) {
                match = true;
            }
        }

        // Port 0 stands for the kernel stack.
        ostd.egress_port = (PortId_t) 0;
#ifdef FILT_MODE_DENY
        ostd.drop = !match;
#else
        ostd.drop = match;
#endif
    }
}

control ingress_deparser(packet_out packet,
                         out empty_t clone_i2e_meta,
                         out empty_t resubmit_meta,
                         out empty_t normal_meta,
                         inout headers_t hdr,
                         in metadata_t meta,
                         in psa_ingress_output_metadata_t istd) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.arp);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.ipv6);
        packet.emit(hdr.icmpv6);
        packet.emit(hdr.nd_target);
        packet.emit(hdr.ports);
    }
}

parser egress_parser(packet_in packet,
                     out headers_t hdr,
                     inout metadata_t meta,
                     in psa_egress_parser_input_metadata_t istd,
                     in empty_t normal_meta,
                     in empty_t clone_i2e_meta,
                     in empty_t clone_e2e_meta) {
    state start {
        transition accept;
    }
}

control egress(inout headers_t hdr,
               inout metadata_t meta,
               in psa_egress_input_metadata_t istd,
               inout psa_egress_output_metadata_t ostd) {
    apply { }
}

control egress_deparser(packet_out packet,
                        out empty_t clone_e2e_meta,
                        out empty_t recirculate_meta,
                        inout headers_t hdr,
                        in metadata_t meta,
                        in psa_egress_output_metadata_t istd,
                        in psa_egress_deparser_input_metadata_t edstd) {
    apply { }
}

IngressPipeline(ingress_parser(), ingress(), ingress_deparser()) ip;
EgressPipeline(egress_parser(), egress(), egress_deparser()) ep;
PSA_Switch(ip, PacketReplicationEngine(), ep, BufferingQueueingEngine()) main;
