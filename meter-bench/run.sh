#!/bin/bash
set -e
cd "$(dirname "$0")"; P=..; mkdir -p inc/install/libbpf/include inc/contrib/bpftool/include/uapi/linux
ln -sfn /usr/include/bpf inc/install/libbpf/include/bpf
for h in bpf.h pkt_cls.h; do ln -sf /usr/include/linux/$h inc/contrib/bpftool/include/uapi/linux/$h; done
for v in main fixed; do clang-18 -target bpf -O2 -g -c -w -mcpu=v3 -D__KERNEL__ -D__ASM_SYSREG_H -DBTF -I/usr/include/x86_64-linux-gnu -Iinc -I$P/backends/ebpf/runtime -o $v.o $v.c; done
cc -O2 -Wall -o bench bench.c -lbpf -lpthread
uname -r; grep -m1 'model name' /proc/cpuinfo; nproc; ./bench
