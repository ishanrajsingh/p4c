#!/bin/bash
cd /tmp/out; chmod +x chk bench; uname -r
for o in orig test; do for f in $o-*.o; do sudo ./chk strict $f; done; done
for f in orig-*-tc-head.o orig-*-tc-cpumap.o orig-*-xdp-*.o test-*-tc-head.o test-*-tc-cpumap.o test-*-xdp-*.o; do sudo ./chk prio $f; done
