#!/bin/bash
# usage: run.sh <xdp-tools checkout> <p4c checkout>
set -e
T=$(realpath $1); P=$(realpath $2); cd "$(dirname "$0")"; mkdir -p out inc/install/libbpf/include inc/contrib/bpftool/include/uapi/linux
ln -sfn /usr/include/bpf inc/install/libbpf/include/bpf
for h in bpf.h pkt_cls.h; do ln -sf /usr/include/linux/$h inc/contrib/bpftool/include/uapi/linux/$h; done
CL="clang-18 -target bpf -O2 -g -c -emit-llvm -I/usr/include/x86_64-linux-gnu"; LLC=/usr/lib/llvm-18/bin/llc
llcs() { $LLC -march=bpf -mcpu=generic -filetype=obj -o out/$1.o out/$1.bc; $LLC -march=bpf -mcpu=v3 -filetype=obj -o out/$1_v3.o out/$1.bc; }
$CL -Wall -I$T/headers -I$T/xdp-filter -o out/orig.bc $T/xdp-filter/xdpfilt_alw_all.c; llcs orig
$CL -o out/base.bc base.c; llcs base
python3 proto.py
for v in tc head cpumap tc_ok tc_ok_nowrite head_direct; do $CL -w -D__KERNEL__ -D__ASM_SYSREG_H -DBTF -Iinc -I$P/backends/ebpf/runtime -o out/$v.bc gen/$v.c; llcs $v; done
cc -O2 -Wall -o out/bench bench.c -lbpf
ip link del bb0 2>/dev/null || true; ip link add bb0 numtxqueues 1 numrxqueues 1 type veth peer name bb1 numtxqueues 1 numrxqueues 1
sysctl -qw net.ipv6.conf.bb0.disable_ipv6=1 net.ipv6.conf.bb1.disable_ipv6=1; ip link set bb0 up; ip link set bb1 up
uname -r; grep -m1 'model name' /proc/cpuinfo; nproc; cat /proc/sys/net/core/bpf_jit_enable
cd out; ./bench ${3:-400000}
