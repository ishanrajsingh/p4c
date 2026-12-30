#!/usr/bin/env python3
"""Translates a P4 program for ubpf_model.p4 and its table entries to OpenFlow.

  p4test --toJSON mac.json mac.p4
  p4of.py mac.json mac.entries > mac.flows
  ovs-ofctl -O OpenFlow14 --bundle replace-flows br0 mac.flows

An entries file has one entry per line, in the syntax of the BMv2 CLI:
  table_add fwd forward 02:00:00:00:00:01 => 2 02:aa:00:00:00:01
  table_set_default fwd drop 1

Supported are programs that apply one table with exact matches on the input
port and the Ethernet addresses, rewrite Ethernet addresses, and select an
output port or drop the packet. Everything else is an error, because the switch
would not do the same as the program.
"""
import json
import sys

# The place of a field in the packet decides what it is, not its name.
ETHERNET = {(0, 48): "eth_dst", (48, 48): "eth_src"}
MAX_PORT = 0xFEFF  # OpenFlow reserves the ports above


class Unsupported(Exception):
    pass


class Program:
    def __init__(self, ir):
        self.nodes = {}
        self._index(ir)
        objects = [self.get(o) for o in ir["objects"]["vec"]]
        named = {o["name"]: o for o in objects if isinstance(o.get("name"), str)}
        main = next(o for o in objects if o["Node_Type"] == "Declaration_Instance")
        blocks = [self.path(self.get(a["expression"])["constructedType"])
                  for a in map(self.get, main["arguments"]["vec"])]
        parser, self.pipe, deparser = (named[b] for b in blocks)
        self.headers, self.meta, self.std_meta = (
            self.get(p)["name"] for p in self.pipe["type"]["applyParams"]["parameters"]["vec"])
        self.locals = self.declarations(self.pipe)
        self.fields = self._ethernet_fields(parser, deparser)
        self.table = self._table()

    # The JSON has every node once, and only its ID after that.
    def _index(self, node):
        if isinstance(node, dict):
            if "Node_Type" in node and "Node_ID" in node:
                self.nodes.setdefault(node["Node_ID"], node)
            for value in node.values():
                self._index(value)
        elif isinstance(node, list):
            for value in node:
                self._index(value)

    def get(self, node):
        return self.nodes[node["Node_ID"]]

    def declarations(self, control):
        return {self.get(d)["name"]: self.get(d) for d in control["controlLocals"]["vec"]}

    def properties(self, table):
        return {self.get(p)["name"]: self.get(p) for p in table["properties"]["properties"]["vec"]}

    def statements(self, control, block):
        """The statements of a block in the order in which they run. The compiler
        moves statements into tables without a key, so this looks into them."""
        for statement in map(self.get, self.get(block)["components"]["vec"]):
            if statement["Node_Type"] == "BlockStatement":
                yield from self.statements(control, statement)
                continue
            if statement["Node_Type"] == "MethodCallStatement":
                name = self.path(self.get(statement["methodCall"])["method"])
                table = self.declarations(control).get(name.removesuffix(".apply"))
                if table is not None and table["Node_Type"] == "P4Table":
                    properties = self.properties(table)
                    default = properties["default_action"]
                    if "key" not in properties and default["isConstant"]:
                        action, arguments = self._call(default["value"])
                        if arguments:
                            raise Unsupported("a table without a key")
                        yield from self.statements(control, self.declarations(control)[action]["body"])
                        continue
            yield statement

    def path(self, node):
        """h.eth.src is "h.eth.src"."""
        node = self.get(node)
        if node["Node_Type"] == "Member":
            return self.path(node["expr"]) + "." + node["member"]
        if node["Node_Type"] == "TypeNameExpression":
            return self.path(node["typeName"])
        if "path" in node:
            return self.get(node["path"])["name"]
        raise Unsupported("expression " + node["Node_Type"])

    def original_name(self, declaration):
        for annotation in map(self.get, self.get(declaration["annotations"])["vec"]):
            if annotation["name"] == "name":
                return self.get(annotation["body"]["value"]["vec"][0])["value"].split(".")[-1]
        name = declaration["name"]
        return "NoAction" if name.startswith("NoAction_") else name

    def _ethernet_fields(self, parser, deparser):
        """Finds the Ethernet addresses, and checks that the program neither
        rejects packets nor moves, adds or removes headers."""
        start = parser["type"]["applyParams"]["parameters"]["vec"]
        parsed_name = self.get(start[1])["name"]
        states = {self.get(s)["name"]: self.get(s) for s in parser["states"]["vec"]}
        extracted, types = [], {}

        def visit(name, seen):
            if name == "accept":
                return
            if name == "reject":
                raise Unsupported("a parser that rejects packets")
            if name in seen:
                raise Unsupported("a parser with a loop")
            state = states[name]
            for statement in map(self.get, state["components"]["vec"]):
                call = statement.get("methodCall")
                if call is None or self.path(self.get(call)["method"]).split(".")[-1] != "extract":
                    raise Unsupported("a parser that does more than extract headers")
                argument = self.get(self.get(self.get(call)["arguments"]["vec"][0])["expression"])
                header = self.path(argument).split(".", 1)
                if len(self.get(call)["arguments"]["vec"]) != 1 or header[0] != parsed_name:
                    raise Unsupported("extract(" + ".".join(header) + ")")
                if header[1] not in extracted:
                    extracted.append(header[1])
                types[header[1]] = self.get(argument["type"])
            select = self.get(state["selectExpression"])
            if select["Node_Type"] != "SelectExpression":
                return visit(self.path(select), seen | {name})
            cases = [self.get(c) for c in select["selectCases"]["vec"]]
            if self.get(cases[-1]["keyset"])["Node_Type"] != "DefaultExpression":
                raise Unsupported("a parser that rejects packets")
            for case in cases:
                visit(self.path(case["state"]), seen | {name})

        visit("start", frozenset())
        emitted = []
        for statement in self.statements(deparser, deparser["body"]):
            call = self.get(statement.get("methodCall", statement))
            if "method" not in call or not self.path(call["method"]).endswith(".emit"):
                raise Unsupported("a deparser that does more than emit headers")
            emitted.append(self.path(self.get(call["arguments"]["vec"][0])["expression"]).split(".", 1)[1])
        if not extracted or emitted != extracted:
            raise Unsupported("a deparser that does not emit the headers as they were parsed")
        fields, offset = {}, 0
        for field in map(self.get, types[extracted[0]]["fields"]["vec"]):
            size = self.get(field["type"])["size"]
            if (offset, size) in ETHERNET:
                fields[f"{self.headers}.{extracted[0]}.{field['name']}"] = ETHERNET[offset, size]
            offset += size
        fields[self.std_meta + ".input_port"] = "in_port"
        return fields

    def _table(self):
        tables = [d for d in self.locals.values()
                  if d["Node_Type"] == "P4Table" and "key" in self.properties(d)]
        if len(tables) != 1:
            raise Unsupported(f"a control with {len(tables)} tables")
        properties = self.properties(tables[0])
        table = {"ir_name": tables[0]["name"], "name": self.original_name(tables[0]), "keys": [],
                 "actions": {}}
        for element in map(self.get, self.get(properties["key"]["value"])["keyElements"]["vec"]):
            kind, name = self.path(element["matchType"]), self.path(element["expression"])
            if kind != "exact" or name not in self.fields:
                raise Unsupported(f"the {kind} match on {name}")
            table["keys"].append(name)
        for element in map(self.get, self.get(properties["actions"]["value"])["actionList"]["vec"]):
            action = self.locals[self.path(self.get(element["expression"])["method"])]
            table["actions"][self.original_name(action)] = action
        table["default"] = self._call(properties["default_action"]["value"])
        table["const_default"] = properties["default_action"]["isConstant"]
        if "entries" in properties:
            raise Unsupported("a table with constant entries")
        return table

    def _call(self, value):
        call = self.get(self.get(value)["expression"])
        arguments = [self.get(self.get(a)["expression"]) for a in call["arguments"]["vec"]]
        return self.path(call["method"]), [int(a["value"]) for a in arguments]

    def parameters(self, action):
        return [(self.get(p)["name"], self.get(self.get(p)["type"])["size"])
                for p in action["parameters"]["parameters"]["vec"]]

    def run(self, action, arguments):
        """Runs the control for an entry, and returns what happens to the packet:
        the fields it writes, and the output port or None."""
        state = {"drop": False, "action": "ABORT", "port": 0}
        written = {}
        applied = []

        def execute(block, variables):
            for statement in self.statements(self.pipe, block):
                kind = statement["Node_Type"]
                if kind == "AssignmentStatement":
                    assign(self.path(statement["left"]), self.get(statement["right"]), variables)
                elif kind == "MethodCallStatement":
                    name = self.path(self.get(statement["methodCall"])["method"])
                    if name in ("mark_to_drop", "mark_to_pass"):
                        state["drop"] = name == "mark_to_drop"
                    elif name == self.table["ir_name"] + ".apply" and not applied:
                        applied.append(True)
                        for key in self.table["keys"]:
                            if self.fields[key] in written:
                                raise Unsupported("a match on a field that was written before")
                        names = [name for name, _ in self.parameters(action)]
                        execute(action["body"], dict(zip(names, arguments)))
                    else:
                        raise Unsupported("the call of " + name)
                elif kind != "EmptyStatement":
                    raise Unsupported("statement " + kind)

        def assign(left, right, variables):
            if left == self.std_meta + ".output_action":
                state["action"] = self.path(right).split(".")[-1]
                return
            if right["Node_Type"] == "Constant":
                value = int(right["value"])
            elif right["Node_Type"] == "PathExpression" and self.path(right) in variables:
                value = variables[self.path(right)]
            else:
                raise Unsupported("the value that is assigned to " + left)
            if left == self.std_meta + ".output_port":
                state["port"] = value
            elif self.fields.get(left, "in_port") != "in_port":
                written[self.fields[left]] = value
            else:
                raise Unsupported("writing " + left)

        execute(self.pipe["body"], {})
        if not applied:
            raise Unsupported("a control that does not apply its table")
        # Packets without REDIRECT have no output port, so they do not leave the bridge.
        if state["drop"] or state["action"] != "REDIRECT":
            return {}, None
        if not 1 <= state["port"] <= MAX_PORT:
            raise Unsupported(f"output port {state['port']}")
        return written, state["port"]


def parse_value(text, bits):
    value = int(text.replace(":", ""), 16) if ":" in text else int(text, 0)
    if not 0 <= value < 1 << bits:
        raise ValueError(f"{text} does not fit into {bits} bits")
    return value


def read_entries(program, lines):
    table = program.table
    default = table["default"]
    entries = {}
    widths = {"in_port": 32, "eth_src": 48, "eth_dst": 48}
    for number, line in enumerate(lines, 1):
        words = line.split("#")[0].split()
        if not words:
            continue
        try:
            command, name, action = words[:3]
            if name != table["name"]:
                raise ValueError("unknown table " + name)
            if action not in table["actions"]:
                raise ValueError("unknown action " + action)
            parameters = program.parameters(table["actions"][action])
            keys, values = [], words[3:]
            if command == "table_add":
                split = values.index("=>")
                keys, values = values[:split], values[split + 1:]
                if len(keys) != len(table["keys"]):
                    raise ValueError(f"the table has {len(table['keys'])} keys")
            elif command != "table_set_default":
                raise ValueError("unknown command " + command)
            elif table["const_default"]:
                raise ValueError("the default action of this table is constant")
            if len(values) != len(parameters):
                raise ValueError(f"{action} has {len(parameters)} parameters")
            call = (table["actions"][action]["name"],
                    [parse_value(v, bits) for v, (_, bits) in zip(values, parameters)])
            if command == "table_set_default":
                default = call
                continue
            key = tuple(parse_value(v, widths[program.fields[k]]) for v, k in zip(keys, table["keys"]))
            if key in entries:
                raise ValueError("duplicate entry")
            entries[key] = call
        except ValueError as error:
            raise ValueError(f"line {number}: {error}") from None
    return entries, default


def format_mac(value):
    return ":".join(f"{b:02x}" for b in value.to_bytes(6, "big"))


def translate(program, lines):
    entries, default = read_entries(program, lines)
    fields = [program.fields[k] for k in program.table["keys"]]

    def flow(match, call, in_port=None):
        written, port = program.run(program.locals[call[0]], call[1])
        actions = [f"set_field:{format_mac(v)}->{f}" for f, v in sorted(written.items())]
        if port is None:
            actions = ["drop"]
        else:
            # OpenFlow does not send a packet back to its input port, P4 does.
            if in_port in (None, port):
                actions.append("load:0->in_port")
            actions.append(f"output:{port}")
        return ",".join(match) + " actions=" + ",".join(actions)

    flows = [flow(["priority=0"], default)]
    for key, call in entries.items():
        values = dict(zip(fields, key))
        if values.get("in_port", 1) not in range(1, MAX_PORT + 1):
            continue  # no packet has this port
        match = [f"{f}={v if f == 'in_port' else format_mac(v)}" for f, v in values.items()]
        flows.append(flow(["priority=1"] + match, call, values.get("in_port")))
    return flows


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    with open(sys.argv[1]) as file:
        ir = json.load(file)
    lines = open(sys.argv[2]).readlines() if len(sys.argv) == 3 else []
    try:
        print("\n".join(translate(Program(ir), lines)))
    except Unsupported as error:
        sys.exit(f"{sys.argv[1]}: not supported: {error}")
    except ValueError as error:
        sys.exit(f"{sys.argv[2]}: {error}")


if __name__ == "__main__":
    main()
