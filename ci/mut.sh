#!/bin/bash
# The tests must fail for a broken filter. mut.sh HOOK MODE
cd backends/ebpf/tests; P=../psa/examples/xdp-filter.p4; cp $P /tmp/good.p4
m() { sed "$2" /tmp/good.p4 > $P; if cmp -s $P /tmp/good.p4; then echo "no change"; exit 1; fi
  for t in $3; do echo "MUTANT $1 $t"; if sudo -E env PATH="$PATH" uv run ./test.sh --bpf-hook=$H --xdp2tc=$M xdp_filter.$t > /tmp/t.log 2>&1; then echo SURVIVED; exit 1; fi; grep -E "AssertionError|, in check_" /tmp/t.log | head -3; grep -q AssertionError /tmp/t.log || { tail -30 /tmp/t.log; exit 1; }; done; }
H=$1; M=$2
m drop-passes 's/verdicts.count(VERDICT_DROP);/verdicts.count(VERDICT_DROP); send_to_port(ostd, PORT_KERNEL);/' "XdpFilterTest XdpFilterDenyTest"
m malformed-passes 's/verdicts.count(VERDICT_ABORTED);/verdicts.count(VERDICT_ABORTED); send_to_port(ostd, PORT_KERNEL);/' "XdpFilterTest XdpFilterDenyTest"
m all-rules-count 's/if (!match \&\& meta.has_ports)/if (meta.has_ports)/' "XdpFilterTest XdpFilterDenyTest"
