#!/usr/bin/env python3
"""Compares what OVS makes of the translated and of the handwritten rules: the
match of the cached flow, and the datapath actions.

  sudo ./compare_rules.py DIR
"""
import sys

import bridge

NAMES = ("wire", "mac", "mac-updated")


def trace(in_port, src, dst):
    text = bridge.run("ovs-appctl", "ofproto/trace", "br0",
                   f"in_port={in_port},dl_src={src},dl_dst={dst},ip,nw_src=10.0.0.1,nw_dst=10.0.0.2")
    lines = dict(line.split(": ", 1) for line in text.splitlines() if ": " in line)
    return lines["Megaflow"], lines["Datapath actions"]


def main():
    different = 0
    for name in NAMES:
        results = {}
        for rules in ("translated", "handwritten"):
            bridge.install(f"{sys.argv[1]}/{name}-{rules}.flows")
            results[rules] = {(port, host, dst): trace(port, f"02:00:00:00:00:{host:02x}", dst)
                              for port in (1, 2, 3) for host in range(1, 8)
                              for dst in ("02:cc:00:00:00:01", "02:aa:00:00:00:01")}
        print(f"{name}: {len(results['translated'])} flows")
        for flow, translated in results["translated"].items():
            handwritten = results["handwritten"][flow]
            if translated != handwritten:
                different += 1
                print(f"  different for {flow}:\n    {translated}\n    {handwritten}")
        for flow in list(results["translated"])[:12:2]:
            match, actions = results["translated"][flow]
            print(f"  {match}  =>  {actions}")
    print("all the same" if not different else f"{different} are different")
    sys.exit(different != 0)


if __name__ == "__main__":
    main()
