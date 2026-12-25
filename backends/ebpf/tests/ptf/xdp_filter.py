#!/usr/bin/env python
# SPDX-FileCopyrightText: 2026 Ishan Raj Singh
# SPDX-License-Identifier: GPL-2.0-only
# Reason-GPL: import-scapy

"""Packet tests for the P4 version of xdp-filter.

The cases follow xdp-filter/tests/test-xdp-filter.sh. A packet that passes the filter goes to the
kernel stack of the switch, which routes it to port 1 or answers ARP and neighbor solicitations. A
packet that is dropped produces nothing.
"""

from common import *
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr, IPv6
from scapy.layers.l2 import ARP, Ether

SWITCH_MAC, HOST_MAC = "00:00:00:00:00:01", "02:00:00:00:00:cc"
SWITCH4, HOST4, REMOTE4 = "10.0.0.1", "10.0.0.2", "20.0.0.15"
SWITCH6, HOST6, REMOTE6 = "fc00:1::1", "fc00:1::2", "fc00:2::15"
NEXT_HOP = "02:00:00:00:00:aa"
PORT = 10000
ETH = Ether(dst=SWITCH_MAC, src=HOST_MAC)


def v4(proto=TCP, dport=PORT, sport=1234):
    return ETH / IP(src=HOST4, dst=REMOTE4) / proto(sport=sport, dport=dport) / ("x" * 40)


def v6(proto=TCP, dport=PORT, sport=1234):
    return ETH / IPv6(src=HOST6, dst=REMOTE6) / proto(sport=sport, dport=dport) / ("x" * 40)


def arp():
    return (
        Ether(dst="ff:ff:ff:ff:ff:ff", src=HOST_MAC)
        / ARP(op=1, hwsrc=HOST_MAC, psrc=HOST4, pdst=SWITCH4)
        / ("\0" * 18)
    )


def nd():
    return (
        Ether(dst="33:33:ff:00:00:01", src=HOST_MAC)
        / IPv6(src=HOST6, dst="ff02::1:ff00:1", hlim=255)
        / ICMPv6ND_NS(tgt=SWITCH6)
        / ICMPv6NDOptSrcLLAddr(lladdr=HOST_MAC)
    )


class XdpFilterTest(P4EbpfTest):
    p4_file_path = "../psa/examples/xdp-filter.p4"
    # True if a packet that matches no rule goes to the kernel stack
    default_pass = True

    def setUp(self):
        super().setUp()
        for cmd in (
            "sysctl -w net.ipv6.conf.all.disable_ipv6=0",
            "sysctl -w net.ipv6.conf.eth0.disable_ipv6=0",
            "sysctl -w net.ipv6.conf.eth1.disable_ipv6=0",
            "sysctl -w net.ipv6.conf.eth0.accept_dad=0",
            "sysctl -w net.ipv6.conf.all.forwarding=1",
            "ip addr replace {}/24 dev eth0".format(SWITCH4),
            "ip addr replace {}/64 dev eth0 nodad".format(SWITCH6),
            "ip route replace {}/32 dev eth1".format(REMOTE4),
            "ip route replace {}/128 dev eth1".format(REMOTE6),
            "ip neigh replace {} lladdr {} dev eth1 nud permanent".format(REMOTE4, NEXT_HOP),
            "ip neigh replace {} lladdr {} dev eth1 nud permanent".format(REMOTE6, NEXT_HOP),
            "ip neigh replace {} lladdr {} dev eth0 nud permanent".format(HOST4, HOST_MAC),
            "ip neigh replace {} lladdr {} dev eth0 nud permanent".format(HOST6, HOST_MAC),
        ):
            self.exec_ns_cmd(cmd, "Cannot configure the switch")

    def tearDown(self):
        self.exec_ns_cmd("ip addr flush dev eth0")
        self.exec_ns_cmd("ip route flush dev eth1")
        self.exec_ns_cmd("ip -6 route flush dev eth1")
        self.exec_ns_cmd("ip neigh flush all nud permanent")
        self.exec_ns_cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
        super().tearDown()

    def passes(self, pkt):
        """Send the packet to port 0 and return whether the kernel stack handled it."""
        pkt = Ether(bytes(pkt))
        if ARP in pkt:
            port, done = PORT0, lambda p: ARP in p and p[ARP].op == 2 and p[ARP].psrc == SWITCH4
        elif ICMPv6ND_NS in pkt:
            port, done = PORT0, lambda p: IPv6 in p and p[IPv6].src == SWITCH6 and p[IPv6].nh == 58
        else:
            l3 = IP if IP in pkt else IPv6

            def done(p):
                return (
                    p.dst == NEXT_HOP and l3 in p and bytes(p[l3].payload) == bytes(pkt[l3].payload)
                )

            port = PORT1
        self.dataplane.flush()
        testutils.send_packet(self, PORT0, pkt)
        deadline = time.time() + 1
        while time.time() < deadline:
            r = testutils.dp_poll(self, port_number=port, timeout=0.3)
            if isinstance(r, self.dataplane.PollSuccess) and done(Ether(r.packet)):
                return True
        return False

    def check(self, name, pkt, matches):
        expected = self.default_pass != matches
        self.assertEqual(self.passes(pkt), expected, "{}: matches={}".format(name, matches))

    def check_rule(self, table, key, matching, others=()):
        """The rule must affect only the matching packets, and only while it is installed."""
        table = "ingress_" + table
        packets = [(p, True) for p in matching] + [(p, False) for p in others]
        for pkt, _ in packets:
            self.check(table + " before", pkt, False)
        self.table_add(table, key=key, action=1)
        for pkt, matches in packets:
            self.check(table + " installed", pkt, matches)
        self.table_verify(
            table, key=key, action=1, counters={table + "_hits": {"packets": len(matching)}}
        )
        self.table_delete(table, key=key)
        for pkt, _ in packets:
            self.check(table + " removed", pkt, False)


class PortRules(XdpFilterTest):
    def runTest(self):
        for proto, number, other in ((TCP, 6, UDP), (UDP, 17, TCP)):
            self.check_rule(
                "port_dst",
                [PORT, number],
                [v4(proto), v6(proto)],
                [v4(proto, PORT + 1), v6(proto, PORT + 1), v4(other), v4(proto, 1234, PORT)],
            )
            self.check_rule("port_src", [1234, number], [v4(proto), v6(proto)], [v4(other)])


class Ipv4Rules(XdpFilterTest):
    def runTest(self):
        self.check_rule("ipv4_dst", [REMOTE4], [v4()], [v6(), arp()])
        self.check_rule("ipv4_src", [HOST4], [v4(), arp()], [v6()])
        # The target of an ARP request counts as a destination.
        self.check_rule("ipv4_dst", [SWITCH4], [arp()], [v4()])


class Ipv6Rules(XdpFilterTest):
    def runTest(self):
        self.check_rule("ipv6_dst", [REMOTE6], [v6()], [v4(), nd()])
        self.check_rule("ipv6_src", [HOST6], [v6(), nd()], [v4()])
        # The target of a neighbor solicitation counts as a destination.
        self.check_rule("ipv6_dst", [SWITCH6], [nd()], [v6()])


class EthernetRules(XdpFilterTest):
    def runTest(self):
        self.check_rule("eth_dst", [SWITCH_MAC], [v4(), v6()], [arp()])
        self.check_rule("eth_src", [HOST_MAC], [v4(), v6(), arp()])


class DenyMode:
    p4c_additional_args = "-DFILT_MODE_DENY"
    default_pass = False


class PortRulesDeny(DenyMode, PortRules):
    pass


class Ipv4RulesDeny(DenyMode, Ipv4Rules):
    pass


class Ipv6RulesDeny(DenyMode, Ipv6Rules):
    pass


class EthernetRulesDeny(DenyMode, EthernetRules):
    pass
