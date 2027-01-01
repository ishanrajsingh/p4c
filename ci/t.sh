#!/bin/bash
# t.sh pass|fail HOOK MODE TEST
cd backends/ebpf/tests
sudo -E env PATH="$PATH" uv run ./test.sh --bpf-hook=$2 --xdp2tc=$3 $4 > /tmp/t.log 2>&1; rc=$?
grep -E '^(FAIL|ERROR|OK|FAILED|Ran)|Error:|line [0-9]+, in' /tmp/t.log
if [ $1 = pass ]; then [ $rc = 0 ] || { tail -60 /tmp/t.log; exit 1; }
else [ $rc != 0 ] && grep -q AssertionError /tmp/t.log || { echo "DID NOT FAIL AS EXPECTED"; tail -60 /tmp/t.log; exit 1; }; fi
