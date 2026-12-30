#!/usr/bin/env python3
"""Tests the translator on variants of mac.p4, most of which it has to refuse.

  P4TEST=p4test P4INCLUDE="-I ..." python3 -m unittest -v test_p4of
"""
import json
import os
import subprocess
import tempfile
import unittest

import p4of

HERE = os.path.dirname(os.path.abspath(__file__))
ENTRY = ["table_add fwd forward 02:00:00:00:00:01 => 2 02:aa:00:00:00:01"]


def translate(changes=(), entries=ENTRY):
    with open(f"{HERE}/headers.p4") as headers, open(f"{HERE}/mac.p4") as program:
        text = program.read().replace('#include "headers.p4"', headers.read())
    for old, new in changes:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    with tempfile.TemporaryDirectory() as directory:
        with open(f"{directory}/p.p4", "w") as file:
            file.write(text)
        subprocess.run([*os.environ["P4TEST"].split(), *os.environ["P4INCLUDE"].split(),
                        "--toJSON", f"{directory}/p.json", f"{directory}/p.p4"], check=True, capture_output=True)
        with open(f"{directory}/p.json") as file:
            return p4of.translate(p4of.Program(json.load(file)), entries)


FORWARD = "        s.output_port = port;\n        h.eth.dst = dst;\n"
MARK = "        mark_to_drop();\n"
APPLY = "apply { fwd.apply(); }"


class TranslatorTest(unittest.TestCase):
    rule = "priority=1,eth_src=02:00:00:00:00:01 actions="

    def test_forward(self):
        self.assertEqual(translate(), ["priority=0 actions=drop", self.rule +
                                       "set_field:02:aa:00:00:00:01->eth_dst,load:0->in_port,output:2"])

    def test_fields_by_position(self):
        # dst and src swap their names, so the program now matches on what is the destination.
        flows = translate([("    bit<48> dst;\n    bit<48> src;", "    bit<48> src;\n    bit<48> dst;")])
        self.assertEqual(flows[1], "priority=1,eth_dst=02:00:00:00:00:01 actions="
                                   "set_field:02:aa:00:00:00:01->eth_src,load:0->in_port,output:2")

    def test_input_port(self):
        entry = ["table_add fwd forward {} => 2 02:aa:00:00:00:01"]
        change = [("h.eth.src: exact", "s.input_port: exact")]
        end = "set_field:02:aa:00:00:00:01->eth_dst,"
        for port, actions in (("1", end + "output:2"), ("2", end + "load:0->in_port,output:2")):
            self.assertEqual(translate(change, [entry[0].format(port)])[1],
                             f"priority=1,in_port={port} actions={actions}")

    def test_statement_order(self):
        # The last value counts, and a dropped packet stays dropped.
        flows = translate([(FORWARD, FORWARD + "        s.output_port = 7;\n")])
        self.assertTrue(flows[1].endswith("output:7"), flows)
        flows = translate([(FORWARD, "        mark_to_drop();\n" + FORWARD)])
        self.assertEqual(flows[1], self.rule + "drop")
        flows = translate([(FORWARD, "        mark_to_drop();\n" + FORWARD + "        mark_to_pass();\n")])
        self.assertTrue(flows[1].endswith("output:2"), flows)

    def test_statements_around_the_table(self):
        flows = translate([(APPLY, "apply { h.eth.dst = 1; fwd.apply(); h.eth.src = 5; }")], ENTRY)
        self.assertEqual(flows[1], self.rule + "set_field:02:aa:00:00:00:01->eth_dst,"
                                               "set_field:00:00:00:00:00:05->eth_src,load:0->in_port,output:2")
        flows = translate([(APPLY, "apply { fwd.apply(); mark_to_drop(); }")])
        self.assertEqual(flows[1], self.rule + "drop")

    def test_default_action(self):
        flows = translate(entries=["table_set_default fwd forward 3 02:aa:00:00:00:09"])
        self.assertEqual(flows, ["priority=0 actions=set_field:02:aa:00:00:00:09->eth_dst,load:0->in_port,output:3"])

    def test_unsupported(self):
        for name, changes in {
            "no ternary match": [("h.eth.src: exact", "h.eth.src: ternary")],
            "no match on the type": [("h.eth.src: exact", "h.eth.type: exact")],
            "no match on a part": [("h.eth.src: exact", "h.eth.src[7:0]: exact")],
            "header is emitted twice": [("p.emit(h.ip);", "p.emit(h.ip);\n        p.emit(h.eth);")],
            "header is not emitted": [("        p.emit(h.ip);\n", "")],
            "headers change places": [("p.emit(h.eth);\n        p.emit(h.ip);", "p.emit(h.ip);\n        p.emit(h.eth);")],
            "bytes are skipped": [("p.extract(h.eth);", "p.advance(8);\n        p.extract(h.eth);")],
            "packets are rejected": [("default: accept;", "")],
            "header is removed": [("h.eth.dst = dst;", "h.ip.setInvalid();")],
            "header is added": [("h.eth.dst = dst;", "h.ip.setValid();")],
            "type is written": [("h.eth.dst = dst;", "h.eth.type = 5;")],
            "calculation": [("h.eth.dst = dst;", "h.eth.dst = h.eth.dst + 1;")],
            "copy": [("h.eth.dst = dst;", "h.eth.dst = h.eth.src;")],
            "condition": [(APPLY, "apply { if (h.ip.isValid()) fwd.apply(); }")],
            "condition on the table": [(APPLY, "apply { if (!fwd.apply().hit) mark_to_drop(); }")],
            "key is written before": [(APPLY, "apply { h.eth.src = 1; fwd.apply(); }")],
            "clone": [("h.eth.dst = dst;", "s.clone = true;")],
            "truncate": [("h.eth.dst = dst;", "truncate(20);")],
        }.items():
            with self.subTest(name):
                with self.assertRaises(p4of.Unsupported) as caught:
                    translate(changes)
                print(f"  {name}: {caught.exception}")

    def test_wrong_entries(self):
        for entry in ("table_add other forward 1 => 2 3", "table_add fwd forward 1 => 2",
                      "table_add fwd forward 1 2 => 2 3", "table_add fwd forward 0x1000000000000 => 2 3",
                      "table_add fwd forward -1 => 2 3", "table_add fwd nothing 1 =>",
                      "table_add fwd forward 1 => 2 3\ntable_add fwd drop 1 => 2", "table_add fwd"):
            with self.subTest(entry), self.assertRaises(ValueError):
                translate(entries=entry.split("\n"))
        for port in (0, 0xFF00, 0xFFFB):  # these have a meaning in OpenFlow
            with self.subTest(port), self.assertRaises(p4of.Unsupported):
                translate(entries=[f"table_add fwd forward 1 => {port} 3"])


if __name__ == "__main__":
    unittest.main()
