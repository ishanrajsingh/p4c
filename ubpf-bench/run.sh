#!/bin/bash
# Compares p4c-ubpf from main (P4C_MAIN) with one that writes whole fields
# (P4C_WHOLE), and with writing only the fields that change (variants.py).
# Needs clang with a BPF target, and uBPF:
#   P4C_MAIN=p4c-ubpf P4C_WHOLE=p4c-ubpf P4INCLUDE="-I ..."
#   RUNTIME=p4c/backends/ubpf/runtime UBPF_INCLUDE="-I ..." UBPF_LIB=libubpf.a
#   BPF_CC="clang -target bpf" ./run.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${CC:=clang}" "${BPF_CC:=clang -target bpf -ffreestanding}" "${CFLAGS:=-O2}"
out=${OUT:-build}
mkdir -p "$out"

build() {
    p=$1
    shift
    (
        cd "$out"
        $P4C_MAIN $P4INCLUDE -o "$p.c" "../$p.p4"
        cp "$p.c" "${p}_main.c"
        cp "$p.h" "${p}_main.h"
        $P4C_WHOLE $P4INCLUDE -o "$p.c" "../$p.p4"
        cp "$p.c" "${p}_whole.c"
        # Both use the same header, apart from the date in the first line.
        diff <(tail -n +2 "${p}_main.h") <(tail -n +2 "$p.h")
        $P4C_CHANGED $P4INCLUDE -o "$p.c" "../$p.p4"
        cp "$p.c" "${p}_changed.c"
        python3 ../variants.py "${p}_whole.c" "${p}_edited.c" "$@"
    )
    objects=
    for v in main whole changed edited; do
        # The function pointers for the helpers become calls into bench.c.
        sed -E 's/ubpf_map_lookup\(&([A-Za-z0-9_]+)/map_lookup(MAP(\1)/
                s/= ubpf_packet_data\(/= packet_data(/
                s/= ubpf_adjust_head\(/= adjust_head(/
                s/^inline /static inline /
                s/^struct ubpf_map_def/static struct ubpf_map_def/
                s/^uint64_t entry\(/uint64_t native_'$v'(/' "$out/${p}_$v.c" > "$out/${p}_${v}_native.c"
        $CC $CFLAGS -w -I "$RUNTIME" -I "$out" -include native.h -c "$out/${p}_${v}_native.c" -o "$out/${p}_${v}_native.o"
        $BPF_CC -mcpu=v3 -O2 -w -I "$RUNTIME" -I "$out" -c "$out/${p}_$v.c" -o "$out/${p}_$v.o"
        objects+=" $out/${p}_${v}_native.o"
    done
    def=
    if [ "$p" = l3 ]; then def=-DL3; fi
    $CC $CFLAGS -Wall $def -DPROGRAM="\"$p\"" -DPROGRAM_H="\"$out/$p.h\"" -I . -I "$RUNTIME" $UBPF_INCLUDE \
        bench.c $objects "$UBPF_LIB" -lm -o "$out/bench_$p"
}

build mac h.eth.dst
build l3 h.eth.dst h.eth.src h.ip.ttl h.ip.checksum
cd "$out"
./bench_mac
echo
./bench_l3
