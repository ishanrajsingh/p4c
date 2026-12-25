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
 *
 * Unlike the original, this program does not look behind IPv6 extension headers, because the eBPF
 * back end cannot skip a header of variable length.
 */

#include <core.p4>
#include <psa.p4>

error {
    UnsupportedArp,
    InvalidIpv4HeaderLength,
    InvalidUdpLength
}

const bit<8> PROTO_TCP = 6;
const bit<8> PROTO_UDP = 17;
const bit<8> PROTO_ICMPV6 = 58;
const bit<16> ARP_REQUEST = 1;
const bit<16> ARP_REPLY = 2;
const bit<8> ND_SOLICITATION = 135;
const bit<8> ND_ADVERTISEMENT = 136;

header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

header vlan_tag_t {
    bit<16> tci;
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

// The length of the options is a multiple of 4 bytes, up to 40 bytes. These headers add up to every
// possible length.
header ipv4_options_4_t {
    bit<32> data;
}

header ipv4_options_8_t {
    bit<64> data;
}

header ipv4_options_16_t {
    bit<128> data;
}

header ipv4_options_32_t {
    bit<128> data1;
    bit<128> data2;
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

header tcp_t {
    bit<16> src_port;
    bit<16> dst_port;
    bit<32> seq_no;
    bit<32> ack_no;
    bit<4>  data_offset;
    bit<4>  res;
    bit<8>  flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgent_ptr;
}

header udp_t {
    bit<16> src_port;
    bit<16> dst_port;
    bit<16> length;
    bit<16> checksum;
}

struct headers_t {
    ethernet_t        ethernet;
    vlan_tag_t        vlan1;
    vlan_tag_t        vlan2;
    vlan_tag_t        vlan3;
    vlan_tag_t        vlan4;
    arp_t             arp;
    ipv4_t            ipv4;
    ipv4_options_32_t ipv4_options_32;
    ipv4_options_16_t ipv4_options_16;
    ipv4_options_8_t  ipv4_options_8;
    ipv4_options_4_t  ipv4_options_4;
    ipv6_t            ipv6;
    icmpv6_t          icmpv6;
    nd_target_t       nd_target;
    tcp_t             tcp;
    udp_t             udp;
}

struct metadata_t {
    bit<32>  ipv4_src;
    bit<32>  ipv4_dst;
    bit<128> ipv6_src;
    bit<128> ipv6_dst;
    bit<8>   protocol;
    bit<16>  src_port;
    bit<16>  dst_port;
    // Length of the IPv4 options in units of 4 bytes
    bit<8>   options_len;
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
        // PSA does not specify the initial values of the metadata.
        meta.protocol = 0;
        meta.src_port = 0;
        meta.dst_port = 0;
        meta.options_len = 0;
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) {
            0x8100: parse_vlan1;
            0x88a8: parse_vlan1;
            0x0800: parse_ipv4;
            0x0806: parse_arp;
            0x86dd: parse_ipv6;
            default: accept;
        }
    }

    state parse_vlan1 {
        packet.extract(hdr.vlan1);
        transition select(hdr.vlan1.ether_type) {
            0x8100: parse_vlan2;
            0x88a8: parse_vlan2;
            0x0800: parse_ipv4;
            0x0806: parse_arp;
            0x86dd: parse_ipv6;
            default: accept;
        }
    }

    state parse_vlan2 {
        packet.extract(hdr.vlan2);
        transition select(hdr.vlan2.ether_type) {
            0x8100: parse_vlan3;
            0x88a8: parse_vlan3;
            0x0800: parse_ipv4;
            0x0806: parse_arp;
            0x86dd: parse_ipv6;
            default: accept;
        }
    }

    state parse_vlan3 {
        packet.extract(hdr.vlan3);
        transition select(hdr.vlan3.ether_type) {
            0x8100: parse_vlan4;
            0x88a8: parse_vlan4;
            0x0800: parse_ipv4;
            0x0806: parse_arp;
            0x86dd: parse_ipv6;
            default: accept;
        }
    }

    state parse_vlan4 {
        packet.extract(hdr.vlan4);
        transition select(hdr.vlan4.ether_type) {
            0x0800: parse_ipv4;
            0x0806: parse_arp;
            0x86dd: parse_ipv6;
            default: accept;
        }
    }

    state parse_arp {
        packet.extract(hdr.arp);
        verify(hdr.arp.hw_type == 1 && hdr.arp.proto_type == 0x0800 &&
               hdr.arp.hw_len == 6 && hdr.arp.proto_len == 4, error.UnsupportedArp);
        transition accept;
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        verify(hdr.ipv4.ihl >= 5, error.InvalidIpv4HeaderLength);
        meta.protocol = hdr.ipv4.protocol;
        meta.options_len = (bit<8>) hdr.ipv4.ihl - 5;
        transition select(meta.options_len) {
            0: parse_l4;
            8 &&& 8: parse_ipv4_options_32;
            4 &&& 4: parse_ipv4_options_16;
            2 &&& 2: parse_ipv4_options_8;
            default: parse_ipv4_options_4;
        }
    }

    state parse_ipv4_options_32 {
        packet.extract(hdr.ipv4_options_32);
        transition select(meta.options_len) {
            8: parse_l4;
            2 &&& 2: parse_ipv4_options_8;
            default: parse_ipv4_options_4;
        }
    }

    state parse_ipv4_options_16 {
        packet.extract(hdr.ipv4_options_16);
        transition select(meta.options_len) {
            4: parse_l4;
            2 &&& 2: parse_ipv4_options_8;
            default: parse_ipv4_options_4;
        }
    }

    state parse_ipv4_options_8 {
        packet.extract(hdr.ipv4_options_8);
        transition select(meta.options_len) {
            1 &&& 1: parse_ipv4_options_4;
            default: parse_l4;
        }
    }

    state parse_ipv4_options_4 {
        packet.extract(hdr.ipv4_options_4);
        transition parse_l4;
    }

    state parse_ipv6 {
        packet.extract(hdr.ipv6);
        meta.protocol = hdr.ipv6.next_header;
        transition select(hdr.ipv6.next_header) {
            PROTO_ICMPV6: parse_icmpv6;
            default: parse_l4;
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

    state parse_l4 {
        transition select(meta.protocol) {
            PROTO_TCP: parse_tcp;
            PROTO_UDP: parse_udp;
            default: accept;
        }
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        meta.src_port = hdr.tcp.src_port;
        meta.dst_port = hdr.tcp.dst_port;
        transition accept;
    }

    state parse_udp {
        packet.extract(hdr.udp);
        verify(hdr.udp.length >= 8, error.InvalidUdpLength);
        meta.src_port = hdr.udp.src_port;
        meta.dst_port = hdr.udp.dst_port;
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
    FILTER_TABLE(port_dst, meta.dst_port : exact; meta.protocol : exact;, 65536)
    FILTER_TABLE(port_src, meta.src_port : exact; meta.protocol : exact;, 65536)

    apply {
        bool match = false;
        bool malformed = istd.parser_error != error.NoError;

        if (eth_dst.apply().hit) {
            match = true;
        } else if (eth_src.apply().hit) {
            match = true;
        }

        if (!match && !malformed) {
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

        if (!match && !malformed && (hdr.tcp.isValid() || hdr.udp.isValid())) {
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
        ostd.drop = match || malformed;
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
        packet.emit(hdr.vlan1);
        packet.emit(hdr.vlan2);
        packet.emit(hdr.vlan3);
        packet.emit(hdr.vlan4);
        packet.emit(hdr.arp);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.ipv4_options_32);
        packet.emit(hdr.ipv4_options_16);
        packet.emit(hdr.ipv4_options_8);
        packet.emit(hdr.ipv4_options_4);
        packet.emit(hdr.ipv6);
        packet.emit(hdr.icmpv6);
        packet.emit(hdr.nd_target);
        packet.emit(hdr.tcp);
        packet.emit(hdr.udp);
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
