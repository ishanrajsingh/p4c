

class GrowPSATest(P4EbpfTest):
    """The program inserts a 240-byte Destination Options header"""

    p4_file_path = PSA_PROGRAMS / "zz-grow.p4"

    def runTest(self):
        for cmd in (
            "sysctl -w net.ipv6.conf.all.disable_ipv6=0",
            "sysctl -w net.ipv6.conf.eth0.disable_ipv6=0",
            "sysctl -w net.ipv6.conf.eth1.disable_ipv6=0",
            "sysctl -w net.ipv6.conf.all.forwarding=1",
            "ip addr add fd00:1::1/64 dev eth0 nodad",
            "ip addr add fd00:2::1/64 dev eth1 nodad",
            "ip neigh add fd00:2::2 lladdr 00:00:00:00:00:aa dev eth1 nud permanent",
        ):
            self.exec_ns_cmd(cmd, "Cannot configure the switch")
        pkt = testutils.simple_tcpv6_packet(
            eth_dst="00:00:00:00:00:01", ipv6_src="fd00:1::2", ipv6_dst="fd00:2::2"
        )
        raw = bytes(pkt)
        exp = bytearray(raw[:54] + bytes([6, 29, 1, 236]) + bytes(236) + raw[54:])
        exp[0:12] = bytes.fromhex("0000000000aa000000000002")
        exp[18:20] = (len(raw) - 54 + 240).to_bytes(2, "big")
        exp[20] = 60
        exp[21] = 63
        mask = Mask(Ether(bytes(exp)))
        mask.set_do_not_care(58 * 8, 236 * 8)
        testutils.send_packet(self, PORT0, pkt)
        testutils.verify_packet(self, mask, PORT1)
