#!/usr/bin/env python3
"""Derives a program that writes only the fields that change.

variants.py INPUT.c OUTPUT.c CHANGED_FIELD...

Removes the writes of all other fields from the deparser in the code that
p4c-ubpf generated. This is only correct for programs that do not add, remove or
reorder headers, which this script does not check.
"""

import re
import sys

source, output, changed = sys.argv[1], sys.argv[2], set(sys.argv[3:])
body, deparser = open(source).read().split("    deparser:\n")
# One block per emitted field, from its first statement to the offset update.
field_block = re.compile(
    r"(?P<code>(?:^ +(?:\{|\}|uint\d+_t ebpf_value|ebpf_byte|write_).*\n)+)"
    r"(?P<offset>^ +packetOffsetInBits \+= \d+;\n)",
    re.M,
)
seen = set()


def keep_if_changed(match):
    field = re.search(r"\bh\.\w+\.\w+", match["code"])[0]
    seen.add(field)
    return match[0] if field in changed else match["offset"]


deparser = field_block.sub(keep_if_changed, deparser)
assert len(seen) == 15, seen
assert changed <= seen, changed - seen
open(output, "w").write(body + "    deparser:\n" + deparser)
