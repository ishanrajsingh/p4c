#!/usr/bin/env python3
"""Sends random packets through the bridge with the translated rules, and through
the C code that p4c-ubpf generates for the same program and entries.

  sudo P4INCLUDE="-I ..." RUNTIME=p4c/backends/ubpf/runtime ./compare_compiled.py DIR COUNT [SEED]
"""
import ctypes
import json
import os
import random
import select
import socket
import struct
import subprocess
import sys
import time

import bridge
import p4of

PROGRAMS = (("wire", "wire", "wire.entries"), ("mac", "mac", "mac.entries"),
            ("mac-updated", "mac", "mac-updated.entries"))
ETH_P_ALL = 3
SOL_PACKET, PACKET_AUXDATA = 263, 8


def compile_program(directory, name, p4, entries_file):
    """Builds the generated code together with the entries."""
    with open(f"{directory}/{p4}.json") as file:
        program = p4of.Program(json.load(file))
    with open(entries_file) as file:
        entries, default = p4of.read_entries(program, file)
    table = f"{program.pipe['name']}_{program.table['name']}"

    def value(call):
        action = program.original_name(program.locals[call[0]])
        action = f"{table}_NoAction" if action == "NoAction" else f"{program.pipe['name']}_{action}"
        return f"{{.action = {action}, .u = {{.{action} = {{{', '.join(map(str, call[1]))}}}}}}}"

    with open(f"{directory}/{name}-tables.h", "w") as file:
        rows = "".join(f"    {{{{{', '.join(map(str, key))}}}, {value(call)}}},\n" for key, call in entries.items())
        file.write(f"#define DEFAULT_TABLE {table}_defaultAction\n#define NUM_ENTRIES {len(entries)}\n"
                   f"static struct {{ struct {table}_key key; struct {table}_value value; }} entries[] = {{\n{rows}}};\n"
                   f"static struct {table}_value default_value = {value(default)};\n")
    subprocess.run([os.environ.get("CC", "cc"), "-O1", "-w", "-shared", "-fPIC", "-I", os.environ["RUNTIME"],
                    "-I", directory, f'-DPROGRAM="{p4}.c"', f'-DTABLES="{name}-tables.h"', "compiled.c",
                    "-o", f"{directory}/{name}.so"], check=True)
    return ctypes.CDLL(os.path.abspath(f"{directory}/{name}.so"))


def random_packet(rng, number):
    # Frames that are too short for their headers do not exist on Ethernet.
    length = rng.choice((60, 60, 61, 64, 128, 777, 1514))
    packet = bytearray(rng.randbytes(length))
    new = f"02{rng.choice(('aa', 'bb'))}000000{rng.randrange(1, 7):02x}"
    packet[0:6] = rng.choice((packet[0:6], bytes.fromhex(new), b"\xff" * 6, bytes.fromhex("0180c2000000")))
    packet[6:12] = bytes.fromhex(f"0200000000{rng.randrange(1, 8):02x}")
    if rng.random() < 0.05:
        packet[6:12] = rng.randbytes(6)
    kind = rng.choice((0x0800, 0x0800, 0x86DD, 0x0806, 0x8100, 0x88CC, length - 14, None))
    if kind is not None:
        packet[12:14] = struct.pack("!H", kind)
    if kind == 0x0800 and rng.random() < 0.5:
        packet[14] = 0x45
        packet[16:18] = struct.pack("!H", length - 14)
    packet[-8:] = struct.pack("!Q", number)
    return packet


def clear_dei(packet):
    """OVS does this if it receives the VLAN tag separately from the packet
    (eth_push_vlan), whatever the rules are."""
    if packet[12:14] != b"\x81\x00":
        return packet
    return packet[:14] + bytes([packet[14] & 0xEF]) + packet[15:]


class Host:
    def __init__(self, name):
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.socket.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
        self.socket.bind((name, 0))

    def receive(self):
        data, control, _, address = self.socket.recvmsg(2048, 256)
        if address[2] == socket.PACKET_OUTGOING:
            return None
        for level, kind, value in control:
            if (level, kind) == (SOL_PACKET, PACKET_AUXDATA):
                status, _, _, _, _, tci, tpid = struct.unpack("IIIHHHH", value[:20])
                if status & 0x10:  # Linux has removed the VLAN tag
                    data = data[:12] + struct.pack("!HH", tpid if status & 0x40 else 0x8100, tci) + data[12:]
        return data


def main():
    directory, count = sys.argv[1], int(sys.argv[2])
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    hosts = {port: Host(f"h{port}") for port in (1, 2, 3)}
    failed = 0
    for name, p4, entries_file in PROGRAMS:
        library = compile_program(directory, name, p4, entries_file)
        bridge.install(f"{directory}/{name}-translated.flows")
        rng = random.Random(seed)
        got, expected = {}, {}
        start = time.time()
        for first in range(0, count, 64):
            waiting = 0
            for number in range(first, min(first + 64, count)):
                packet, in_port = random_packet(rng, number), rng.randrange(1, 4)
                hosts[in_port].socket.send(packet)
                buffer = (ctypes.c_ubyte * (len(packet) + 8)).from_buffer(packet + bytearray(8))
                out_port = library.run(buffer, len(packet), in_port)
                expected[number] = [(out_port, bytes(buffer)[:len(packet)])] if out_port else []
                waiting += len(expected[number])
            # Wait a bit longer than needed now and then, to see packets that should not be there.
            deadline = time.time() + 2
            while waiting > 0 and time.time() < deadline:
                waiting -= collect(hosts, got, 0.2)
            collect(hosts, got, 0.002)
        time.sleep(0.2)
        collect(hosts, got, 0.2)
        wrong, dei = [], 0
        for number, want in expected.items():
            packets = got.pop(number, [])
            if packets != want:
                if [(port, clear_dei(data)) for port, data in want] == packets:
                    dei += 1
                else:
                    wrong.append((number, packets, want))
        forwarded = sum(map(bool, expected.values()))
        print(f"{name}: {count} packets, {forwarded} forwarded, {len(wrong)} different, "
              f"{len(got)} unknown, {dei} without the DEI bit of their VLAN tag, {time.time() - start:.1f} s")
        for number, packets, want in wrong[:3]:
            for kind, result in (("OVS", packets), ("compiled", want)):
                print(f"  packet {number}, {kind}: {[(port, data[:40].hex()) for port, data in result]}")
        failed += len(wrong) + len(got)
    sys.exit(failed != 0)


def collect(hosts, got, timeout):
    by_socket = {host.socket: (port, host) for port, host in hosts.items()}
    count = 0
    while True:
        ready = select.select(list(by_socket), [], [], timeout)[0]
        if not ready:
            return count
        timeout = 0
        for sock in ready:
            port, host = by_socket[sock]
            data = host.receive()
            if data is not None:
                got.setdefault(struct.unpack("!Q", data[-8:])[0], []).append((port, data))
                count += 1


if __name__ == "__main__":
    main()
