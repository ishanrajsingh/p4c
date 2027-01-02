#!/bin/bash
# Compiles the C version and the P4 versions of xdp-filter. Objects go to /tmp/out.
set -e
mkdir -p /tmp/out /tmp/inc/install/libbpf/include /tmp/inc/contrib/bpftool/include/uapi/linux
ln -sfn /usr/include/bpf /tmp/inc/install/libbpf/include/bpf; for h in bpf.h pkt_cls.h; do ln -sf /usr/include/linux/$h /tmp/inc/contrib/bpftool/include/uapi/linux/$h; done
CL="clang-18 -target bpf -O2 -g -c -emit-llvm -w -I/usr/include/x86_64-linux-gnu"; LLC="/usr/lib/llvm-18/bin/llc -march=bpf -mcpu=generic -filetype=obj"; E=backends/ebpf/psa/examples
git show 7847341a03945ba2241009860c8e38d66e6f943d:$E/xdp-filter.p4 > /tmp/old.p4; cp $E/xdp-filter.p4 /tmp/new.p4; cp /tmp/old.p4 $E/zz-old.p4; cp /tmp/new.p4 $E/zz-new.p4
one() { # name of the output, program
  for m in alw dny; do d=; [ $m = dny ] && d=-DFILT_MODE_DENY; for h in tc-meta tc-head xdp-head; do f=--xdp; [ ${h%-*} = tc ] && f=; o=$1-$m-$h
    $P --arch psa --target kernel $f --xdp2tc=${h#*-} $d -DPORT1=5 -I p4include -o /tmp/out/$o.c $E/$2.p4 2>/tmp/p4.log || { cat /tmp/p4.log; exit 1; }
    $CL -D__KERNEL__ -D__ASM_SYSREG_H -DBTF -I/tmp/inc -Ibackends/ebpf/runtime -o /tmp/out/$o.bc /tmp/out/$o.c; $LLC -o /tmp/out/$o.o /tmp/out/$o.bc; done; done; echo "generated $1"; }
mk() { git checkout -q $1 -- backends/ebpf/psa/'*.cpp' backends/ebpf/psa/'*.h'; uv run cmake --build build --target p4c-ebpf -- -j $(nproc) > /tmp/build.log 2>&1 || { tail -30 /tmp/build.log; exit 1; }; P=$(find build -name p4c-ebpf -type f -perm -u+x | head -1); }
mk $VX; one old zz-old; one new zz-new; mk $VXB; one both zz-new
for m in alw dny; do $CL -Ixdp-tools/headers -Ixdp-tools/xdp-filter -o /tmp/out/orig_$m.bc xdp-tools/xdp-filter/xdpfilt_${m}_all.c; $LLC -o /tmp/out/orig_$m.o /tmp/out/orig_$m.bc; done
rm /tmp/out/*.bc; clang-18 -target bpf -O2 -g -c -I/usr/include/x86_64-linux-gnu -o /tmp/out/base.o /tmp/ci/base.c
for b in cmp bench; do cc -O2 -static -o /tmp/out/$b /tmp/ci/$b.c -lbpf -lelf -lz -lzstd; done
