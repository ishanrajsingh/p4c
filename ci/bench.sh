#!/bin/bash
set -e
cd /tmp/out; chmod +x bench; ip link add bb0 numtxqueues 1 numrxqueues 1 type veth peer name bb1 numtxqueues 1 numrxqueues 1
sysctl -qw net.ipv6.conf.bb1.disable_ipv6=1 net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
ip addr add 10.0.0.1/24 dev bb0; ip link set bb0 up; ip link set bb1 up; sleep 3
ip addr add fc00:1::1/64 dev bb0 nodad
uname -r; grep -m1 'model name' /proc/cpuinfo; nproc; ./bench 400000
