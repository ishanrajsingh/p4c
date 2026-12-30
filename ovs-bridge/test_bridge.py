"""PTF tests for the bridge.

  sudo ptf --test-dir . --interface 1@h1 --interface 2@h2 --interface 3@h3 \
      --test-params "rules='translated';dir='build'"
"""
import os

import ptf
from ptf import testutils
from ptf.base_tests import BaseTest
from scapy.all import ARP, IP, IPv6, TCP, UDP, Dot1Q, Ether, Raw

import bridge

PORTS = (1, 2, 3)


def host(number):
    return f"02:00:00:00:00:{number:02x}"


def payloads():
    data = Raw(bytes(range(256)) * 6)
    yield IP(src="10.0.0.1", dst="10.0.0.2", ttl=64) / UDP(sport=1, dport=2) / Raw(data.load[:18])
    yield IP(src="10.0.0.1", dst="10.0.0.2", ttl=1) / TCP(sport=1, dport=2) / Raw(data.load[:1460])
    yield IPv6(src="fd00::1", dst="fd00::2") / UDP(sport=1, dport=2) / Raw(data.load[:100])
    yield ARP(pdst="10.0.0.2") / Raw(bytes(18))
    yield Dot1Q(vlan=5, prio=3) / IP(dst="10.0.0.2") / UDP() / Raw(data.load[:40])


class BridgeTest(BaseTest):
    def setUp(self):
        BaseTest.setUp(self)
        self.dataplane = ptf.dataplane_instance
        self.dataplane.flush()

    def install(self, name):
        params = testutils.test_params_get()
        bridge.install(os.path.join(params["dir"], f"{name}-{params['rules']}.flows"))

    def check(self, in_port, source, expected, dst="02:cc:00:00:00:01", repeat=2):
        """Sends packets, and expects them on a port with a new destination, or
        nowhere if expected is None. The repeated ones match a cached flow."""
        for payload in payloads():
            for _ in range(repeat):
                packet = Ether(src=source, dst=dst) / payload
                testutils.send_packet(self, in_port, packet)
                if expected is not None:
                    out_port, new_dst = expected
                    wanted = Ether(src=source, dst=new_dst or dst) / payload
                    testutils.verify_packet(self, wanted, out_port)
        testutils.verify_no_other_packets(self)


class WireTest(BridgeTest):
    def runTest(self):
        self.install("wire")
        self.check(1, host(1), (2, None))
        self.check(2, host(4), (1, None))
        self.check(3, host(1), None)


class MacTest(BridgeTest):
    def before(self):
        for port in PORTS:
            self.check(port, host(1), (2, "02:aa:00:00:00:01"))
            self.check(port, host(2), (3, "02:aa:00:00:00:02"))
            # From port 1, this goes back to where it came from.
            self.check(port, host(3), (1, "02:aa:00:00:00:03"))
            # Selects output port 2 before it drops the packet.
            self.check(port, host(4), None)
            self.check(port, host(5), None)
            self.check(port, host(6), None)

    def after(self):
        for port in PORTS:
            self.check(port, host(1), (3, "02:bb:00:00:00:01"))
            self.check(port, host(2), None)
            self.check(port, host(3), (1, "02:aa:00:00:00:03"))
            self.check(port, host(4), (2, "02:bb:00:00:00:04"))
            self.check(port, host(5), None)
            self.check(port, host(6), (2, "02:bb:00:00:00:06"))

    def runTest(self):
        self.install("mac")
        self.before()
        # The bridge has cached flows for all of these packets now.
        self.install("mac-updated")
        self.after()
        self.install("mac")
        self.before()


class MacDestinationTest(BridgeTest):
    """The old destination does not matter, also if it is a group address or
    the same as the new one."""

    def runTest(self):
        self.install("mac")
        for dst in ("ff:ff:ff:ff:ff:ff", "01:80:c2:00:00:00", "33:33:00:00:00:01", "02:aa:00:00:00:01"):
            self.check(1, host(1), (2, "02:aa:00:00:00:01"), dst=dst)
