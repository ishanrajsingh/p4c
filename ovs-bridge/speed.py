#!/usr/bin/env python3
"""Compares the speed of OVS-DPDK and of the compiled program on one core.

Both get the same 64-byte frames from DPDK's pcap driver, which repeats a file
from memory, and send them to its null driver, which drops them. So this does
not include a network card.

  sudo P4FWD=build/p4fwd ./speed.py DIR
"""
import os
import random
import statistics
import struct
import subprocess
import sys
import time

import bridge

PMD_CORE = 2
PACKETS = 65536
SINK = "net_null0,no-rx=1"


def source(i):
    return 0x021100000000 + i  # like in bench.c


def new_destination(i):
    return 0x02AA00000000 + i * 7


def mac(value):
    return ":".join(f"{b:02x}" for b in value.to_bytes(6, "big"))


def write_packets(path, entries, destinations):
    rng = random.Random(1)
    numbers = [i if i < entries else rng.randrange(entries) for i in range(PACKETS)]
    rng.shuffle(numbers)
    with open(path, "wb") as file:
        file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for number, i in enumerate(numbers):
            # The IP address depends on the entry as well. OVS finds its exact match
            # cache entries with a hash of the addresses and ports.
            destination = 0x02CC00000000 + rng.randrange(destinations)
            ip = struct.pack("!BBHHHBBHII", 0x45, 0, 46, 0, 0, 64, 17, 0, 0x0A000000 + i, 0x0B000001)
            frame = destination.to_bytes(6, "big") + source(i).to_bytes(6, "big") + b"\x08\x00" + ip
            frame += struct.pack("!HHHH", 1, 2, 26, 0) + bytes(18)  # 60 bytes, and 4 for the CRC
            file.write(struct.pack("<IIII", 0, number, len(frame), len(frame)) + frame)


def write_rules(directory, entries):
    with open(f"{directory}/speed.entries", "w") as file:
        for i in range(entries):
            file.write(f"table_add fwd forward {mac(source(i))} => 2 {mac(new_destination(i))}\n")
    with open(f"{directory}/speed-translated.flows", "w") as file:
        subprocess.run([sys.executable, "p4of.py", f"{directory}/mac.json", f"{directory}/speed.entries"],
                       check=True, stdout=file)
    with open(f"{directory}/speed-handwritten.flows", "w") as file:
        for i in range(entries):
            file.write(f"dl_src={mac(source(i))} actions=mod_dl_dst:{mac(new_destination(i))},output:2\n")
    with open(f"{directory}/speed-port.flows", "w") as file:
        file.write("in_port=1 actions=output:2\n")


def counters():
    text = bridge.run("ovs-ofctl", "-O", "OpenFlow14", "dump-ports", "br0", "src")
    received = int(text.split("rx pkts=")[1].split(",")[0])
    text = bridge.run("ovs-ofctl", "-O", "OpenFlow14", "dump-ports", "br0", "dst")
    return time.monotonic(), received, int(text.split("tx pkts=")[1].split(",")[0])


def pmd_stats():
    text = bridge.run("ovs-appctl", "dpif-netdev/pmd-stats-show")
    stats = {}
    for line in text[text.index("pmd thread"):].split("main thread")[0].splitlines()[1:]:
        name, value = line.split(":", 1)
        stats[name.strip()] = float(value.split()[0].rstrip("%"))
    return stats


def misses(stats):
    return stats["miss with success upcall"] + stats["miss with failed upcall"]


def steady():
    """Waits until all packets match a cached flow."""
    for second in range(60):
        bridge.run("ovs-appctl", "dpif-netdev/pmd-stats-clear")
        time.sleep(1)
        stats = pmd_stats()
        if stats["packets received"] > 0 and misses(stats) == 0:
            time.sleep(1)
            return
    print("  there are still packets without a cached flow after 60 s")


def measure_ovs(directory, pcap, rules):
    """Millions of packets per second for each set of rules, in turns."""
    bridge.run("ovs-vsctl", "--if-exists", "del-br", "br0")
    bridge.run("ovs-vsctl", "add-br", "br0", "--", "set", "bridge", "br0", "datapath_type=netdev", "fail_mode=secure")
    for number, (name, arguments) in enumerate((("src", f"net_pcap0,rx_pcap={pcap},infinite_rx=1"), ("dst", SINK)), 1):
        # The quotes are for the commas in the database's syntax.
        bridge.run("ovs-vsctl", "add-port", "br0", name, "--", "set", "interface", name, "type=dpdk",
                   f'options:dpdk-devargs="{arguments}"', f"ofport_request={number}")
        error = bridge.run("ovs-vsctl", "get", "interface", name, "error").strip()
        if error != "[]":
            sys.exit(f"{name}: {error}")
    results = {name: [] for name in rules}
    for repeat in range(3):
        for name in rules:
            bridge.install(f"{directory}/speed-{name}.flows")
            # Otherwise OVS keeps the cached flows of the rules before, with new actions.
            bridge.run("ovs-appctl", "revalidator/purge")
            steady()
            bridge.run("ovs-appctl", "dpif-netdev/pmd-stats-clear")
            start = counters()
            time.sleep(3)
            end = counters()
            stats = pmd_stats()
            results[name].append((end[2] - start[2]) / (end[0] - start[0]) / 1e6)
            lost = (end[1] - start[1]) - (end[2] - start[2])
            total = stats["emc hits"] + stats["smc hits"] + stats["megaflow hits"] + misses(stats)
            print(f"  {name}: {results[name][-1]:.2f} Mpps, {stats['avg processing cycles per packet']:.0f} cycles, "
                  f"{100 * stats['emc hits'] / max(total, 1):.0f}% exact match cache, {misses(stats):.0f} misses, "
                  f"{len(bridge.cached_flows().splitlines())} cached flows, {max(lost, 0) / (end[1] - start[1]):.2%} not sent", flush=True)
    bridge.run("ovs-vsctl", "del-br", "br0")
    return results


def main():
    directory = os.path.abspath(sys.argv[1])
    for entries, destinations in ((16, 1), (4096, 1), (4096, 16), (65535, 1)):
        print(f"=== {entries} entries, {destinations} original destinations", flush=True)
        pcap = f"{directory}/speed.pcap"
        write_packets(pcap, entries, destinations)
        write_rules(directory, entries)
        rows = []
        for name, values in measure_ovs(directory, pcap, ("port", "handwritten", "translated")).items():
            rows.append((f"OVS-DPDK {name}", statistics.median(values), min(values), max(values)))
        output = subprocess.run([os.environ["P4FWD"], "-l", str(PMD_CORE), "--no-telemetry", "--log-level=3",
                                 "--file-prefix=p4fwd", "-m", "1024",
                                 f"--vdev=net_pcap0,rx_pcap={pcap},infinite_rx=1", "--vdev=" + SINK,
                                 "--", str(entries)], capture_output=True, text=True, cwd=os.path.dirname(os.environ["P4FWD"]))
        if output.returncode:
            sys.exit(f"p4fwd: {output.stdout}{output.stderr}")
        for line in output.stdout.splitlines():
            if line.startswith("source:"):
                print("  p4fwd: " + line)
            if line.startswith("RESULT"):
                _, name, *values = line.split("|")
                rows.append((name, *map(float, values)))
        baseline = next(row[1] for row in rows if row[0] == "OVS-DPDK handwritten")
        for name, median, low, high in rows:
            print(f"  {name:22} {median:7.2f} Mpps ({low:.2f} to {high:.2f}) {1000 / median:6.1f} ns {median / baseline * 100:5.0f}%", flush=True)


if __name__ == "__main__":
    main()
