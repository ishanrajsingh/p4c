#!/bin/bash
# Creates the bridge br0 with the ports 1 to 3. What is sent on h1 enters port 1.
#   sudo ./bridge.sh netdev|system
set -euo pipefail
ovs-vsctl --if-exists del-br br0
ovs-vsctl add-br br0 -- set bridge br0 datapath_type="$1" fail_mode=secure \
    protocols=OpenFlow10,OpenFlow13,OpenFlow14
for i in 1 2 3; do
    ip link del "h$i" 2>/dev/null || true
    ip link add "h$i" type veth peer name "p$i"
    for name in "h$i" "p$i"; do
        sysctl -qw "net.ipv6.conf.$name.disable_ipv6=1"
        ethtool -K "$name" tx off rxvlan off txvlan off >/dev/null 2>&1 || true
        ip link set "$name" up promisc on
    done
    ovs-vsctl add-port br0 "p$i" -- set interface "p$i" ofport_request="$i"
done
ovs-ofctl -O OpenFlow14 show br0 | grep -E "^ [0-9]"
