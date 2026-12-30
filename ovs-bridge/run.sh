#!/bin/bash
# Runs all checks on an unmodified Open vSwitch. Needs root, ovs-vswitchd, ptf,
# p4test and p4c-ubpf:
#   P4TEST=p4test P4C_UBPF=p4c-ubpf P4INCLUDE="-I ..." RUNTIME=p4c/backends/ubpf/runtime ./run.sh
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
for p in wire mac; do
    $P4TEST $P4INCLUDE --toJSON build/$p.json $p.p4
    $P4C_UBPF $P4INCLUDE -o build/$p.c $p.p4
done
python3 p4of.py build/wire.json wire.entries > build/wire-translated.flows
for entries in mac mac-updated; do
    python3 p4of.py build/mac.json $entries.entries > build/$entries-translated.flows
done
cp ./*-handwritten.flows build/

python3 -m unittest test_p4of 2>&1 | grep -E "^(Ran|OK|FAILED|ERROR|FAIL)"

for datapath in ${DATAPATHS:-netdev system}; do
    echo "=== $datapath datapath"
    ./bridge.sh "$datapath"
    for rules in translated handwritten; do
        echo "--- PTF, $rules rules"
        ptf --test-dir . --interface 1@h1 --interface 2@h2 --interface 3@h3 \
            --test-params "rules='$rules';dir='build'" 2>&1 | grep -vE "^(\*\*\*|$|Using packet)"
    done
    echo "--- Datapath actions of both"
    python3 compare_rules.py build
    echo "--- Random packets, translated rules and compiled program"
    python3 compare_compiled.py build "${PACKETS:-20000}"
done
