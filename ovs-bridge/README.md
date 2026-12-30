# A P4 program on an unmodified Open vSwitch

`p4of.py` translates [`mac.p4`](mac.p4) and its table entries to OpenFlow rules. The program matches on the source MAC address, rewrites the destination MAC address and selects an output port or drops the packet. [`wire.p4`](wire.p4) is OFP4's two-port example. Both use `ubpf_model.p4`, so `p4c-ubpf` can compile the same programs to C.

The translator reads the compiler's JSON from `p4test --toJSON`. It supports one table with exact matches on the input port and the Ethernet addresses, and stops with an error for everything that it cannot translate exactly.

## Checks

`run.sh` runs them on an isolated bridge with three virtual Ethernet ports, with the userspace and the kernel datapath:

- PTF tests for forwarding, rewriting and dropping, before and after table updates, with the translated and with [handwritten](mac-handwritten.flows) rules. One entry selects a port and then calls `mark_to_drop()`.
- The cached flow and the datapath actions are the same for the translated and the handwritten rules (`compare_rules.py`).
- Random packets have the same result with the translated rules as with the C code from `p4c-ubpf` (`compare_compiled.py`).

Differences between P4 and OpenFlow that came up:

- `output:N` does not send a packet back to its input port N. The translated rules clear `in_port` first.
- The userspace datapath clears the DEI bit of VLAN tags on such ports (`eth_push_vlan`). This does not depend on the rules.
- The program does not forward IPv4 packets that are too short for their header, and the rules do. Such frames do not exist on Ethernet.

## Speed

`speed.py` compares OVS-DPDK 3.3 with the compiled program on one core. Both read the same 64-byte frames from memory and send them to a port that drops them, so **this does not include a network card**. [`p4fwd.c`](p4fwd.c) only does what is needed to run the program: it has no statistics and no control plane. So this is an upper limit for a switch that runs the compiled program.

Millions of packets per second, median of 3 (OVS) or 5 (compiled) rounds on an AMD EPYC 9V45, with all OVS flows cached:

| Table entries | 16 | 4096 | 4096 | 65535 |
| --- | --- | --- | --- | --- |
| Original destinations | 1 | 1 | 16 | 1 |
| OVS-DPDK, handwritten rules | 18.8 | 12.0 | 4.0 | 3.4 |
| OVS-DPDK, translated rules | 18.7 | 12.0 | 4.0 | 3.3 |
| Compiled, native, `p4c-ubpf` today | 28.2 | 28.1 | 28.3 | 18.8 |
| Compiled, native, only changed fields written | 33.9 | 35.4 | 35.7 | 26.3 |
| Compiled, uBPF JIT, `p4c-ubpf` today | 15.4 | 16.0 | 16.1 | 12.2 |
| Compiled, uBPF JIT, only changed fields written | 18.6 | 19.1 | 19.2 | 15.9 |

The same on an Intel Xeon 6975P-C:

| Table entries | 16 | 4096 | 4096 | 65535 |
| --- | --- | --- | --- | --- |
| Original destinations | 1 | 1 | 16 | 1 |
| OVS-DPDK, handwritten rules | 14.2 | 7.9 | 3.9 | 5.1 |
| OVS-DPDK, translated rules | 14.2 | 7.7 | 3.7 | 5.0 |
| Compiled, native, `p4c-ubpf` today | 22.0 | 21.2 | 21.6 | 12.9 |
| Compiled, native, only changed fields written | 26.4 | 25.7 | 25.8 | 16.9 |
| Compiled, uBPF JIT, `p4c-ubpf` today | 12.0 | 11.4 | 11.5 | 6.9 |
| Compiled, uBPF JIT, only changed fields written | 14.1 | 13.3 | 13.4 | 7.5 |

For comparison, on the AMD CPU OVS-DPDK forwards 31 million packets per second with a single rule that only selects a port, and `p4fwd.c` 100 million without a program.

A rule that rewrites the destination address also makes OVS match on the original one, so it caches a flow for every pair of source and destination. This is why the number of original destinations matters for OVS, and not for the compiled program.
