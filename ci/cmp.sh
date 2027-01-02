#!/bin/bash
# cmp.sh alw|dny: one process per CPU for 60 seconds
cd /tmp/out; chmod +x cmp; uname -r; r=0; for c in $(seq 0 $(($(nproc) - 1))); do ./cmp $1 $c 60 > /tmp/cmp$c.log 2>&1 & p[$c]=$!; done
for c in "${!p[@]}"; do wait ${p[$c]} || { r=1; echo "process $c failed"; }; cat /tmp/cmp$c.log; done; exit $r
