#!/bin/bash
# Compiles the programs with each version of the compiler. Objects go to /tmp/out.
set -e
mkdir -p /tmp/out /tmp/p4 /tmp/inc/install/libbpf/include /tmp/inc/contrib/bpftool/include/uapi/linux
ln -sfn /usr/include/bpf /tmp/inc/install/libbpf/include/bpf; for h in bpf.h pkt_cls.h; do ln -sf /usr/include/linux/$h /tmp/inc/contrib/bpftool/include/uapi/linux/$h; done
git show a29ac91c10981f5a938935c21de9517a4f0020ef:testdata/ebpf/psa/pass-to-kernel.p4 > testdata/ebpf/psa/zz-orig.p4
cp testdata/ebpf/psa/pass-to-kernel.p4 testdata/ebpf/psa/zz-test.p4
git show a2566208:backends/ebpf/psa/examples/xdp-filter.p4 > backends/ebpf/psa/examples/zz-xf.p4
for v in main=$MAIN before=$VOLD redirect=$VR metadata=$VA both=$VB; do
  n=${v%%=*}; git checkout -q ${v#*=} -- backends/ebpf/psa
  uv run cmake --build build --target p4c-ebpf -- -j $(nproc) > /tmp/build.log 2>&1 || { tail -30 /tmp/build.log; exit 1; }
  P=$(find build -name p4c-ebpf -type f -perm -u+x | head -1)
  for h in tc-meta tc-head tc-cpumap xdp-head xdp-cpumap; do for q in orig:testdata/ebpf/psa/zz-orig.p4 test:testdata/ebpf/psa/zz-test.p4 xf:backends/ebpf/psa/examples/zz-xf.p4; do
    o=${q%%:*}-$n-$h; f=--xdp; [ ${h%-*} = tc ] && f=; $P --arch psa --target kernel $f --xdp2tc=${h#*-} -DPORT1=5 -I build/p4include -I p4include -o /tmp/out/$o.c ${q#*:} 2>/tmp/p4.log || { cat /tmp/p4.log; exit 1; }
    clang-18 -target bpf -O2 -g -c -emit-llvm -w -D__KERNEL__ -D__ASM_SYSREG_H -DBTF -I/usr/include/x86_64-linux-gnu -I/tmp/inc -Ibackends/ebpf/runtime -o /tmp/out/$o.bc /tmp/out/$o.c
    /usr/lib/llvm-18/bin/llc -march=bpf -mcpu=generic -filetype=obj -o /tmp/out/$o.o /tmp/out/$o.bc
  done; done; echo "generated $n"
done
rm /tmp/out/*.bc
clang-18 -target bpf -O2 -g -c -I/usr/include/x86_64-linux-gnu -o /tmp/out/base.o /tmp/ci/base.c
cc -O2 -static -o /tmp/out/chk /tmp/ci/chk.c -lbpf -lelf -lz -lzstd
cc -O2 -static -Wall -o /tmp/out/bench /tmp/ci/bench.c -lbpf -lelf -lz -lzstd
