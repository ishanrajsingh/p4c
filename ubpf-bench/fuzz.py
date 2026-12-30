"""Random P4 programs: compares p4c-ubpf output with an independent model.

fuzz.py COMPILER REFERENCE_COMPILER FIRST_SEED COUNT [--unaligned]
"""
import ctypes
import os
import random
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

ROOT = os.getcwd()
RT = ROOT + "/backends/ubpf/runtime"
INC = ["-I", ROOT + "/p4include", "-I", ROOT + "/backends/ubpf/p4include"]
HARNESS = r"""
#include <string.h>
#include <stdint.h>
static uint8_t area[4096]; static uint8_t *data; static int size;
static void *h_data(const void *c) { return data; }
static void *h_adjust(const void *c, uint64_t o) {
    int n = (int)o;
    if (n < 0) memset(data, 0xEE, -n);
    data -= n; size += n;
    if (n > 0) memset(data, 0xEE, n);
    return data;
}
static uint32_t h_truncate(const void *c, uint64_t n) { return 0; }
"""
RUN = r"""
int run(const uint8_t *in, int len, uint8_t *out) {
    static struct standard_metadata m; memset(&m, 0, sizeof m);
    memset(area, 0xEE, sizeof area);
    data = area + 2048; size = len; memcpy(data, in, len); m.packet_length = len;
    uint64_t r = entry(0, &m);
    if (r != 1) return -1;
    memcpy(out, data, size); return size;
}
"""


class Program:
    def __init__(self, seed, unaligned):
        r = self.r = random.Random(seed)
        self.types = []
        self.rejected = 0
        for _ in range(r.randint(2, 3)):
            fields = [8]
            if unaligned:
                for _ in range(r.randint(1, 3)):
                    left = 8 * r.randint(1, 4)
                    while left:
                        w = min(left, r.randint(1, 20))
                        fields.append(w)
                        left -= w
            else:
                fields += [r.choice([8, 16, 16, 24, 32, 48, 64, 72]) for _ in range(r.randint(1, 4))]
            self.types.append(fields)
        self.headers = [r.randrange(len(self.types)) for _ in range(r.randint(2, 4))]
        self.make_parser()
        self.pipe = [self.statement() for _ in range(r.randint(0, 4))]
        n = len(self.headers)
        order = list(range(n))
        # Most deparsers follow the parser, as in real programs.
        if r.random() < 0.2:
            r.shuffle(order)
        if r.random() < 0.15:
            order.pop(r.randrange(len(order)))
        if r.random() < 0.15:
            order.insert(r.randrange(len(order) + 1), r.randrange(n))
        self.emits = order

    def width(self, h):
        return sum(self.types[self.headers[h]])

    def fields(self, h):
        return self.types[self.headers[h]]

    def make_parser(self):
        r = self.r
        n = len(self.headers)
        self.states = []
        order = list(range(n))
        if r.random() < 0.15:
            r.shuffle(order)
        for i, h in enumerate(order):
            body = []
            if r.random() < 0.07:
                body.append(("advance", 8 * r.randint(1, 3)))
            body.append(("extract", h))
            if r.random() < 0.07:
                body.append(("extract", r.randrange(n)))
            if r.random() < 0.07:
                body.append(("advance", 8 * r.randint(1, 3)))
            if r.random() < 0.07:
                body.append(self.assign(h))
            targets = ["accept"] + ["s%d" % j for j in range(i + 1, n)] * 2
            if r.random() < 0.07:
                targets.append("s%d" % r.randrange(n))
            cases = [(v, r.choice(targets)) for v in range(3)]
            self.states.append((body, h, cases, r.choice(targets)))

    def assign(self, h):
        r = self.r
        f = r.choice([i for i, w in enumerate(self.fields(h)) if w <= 64])
        w = self.fields(h)[f]
        if r.random() < 0.2 and 4 < w <= 64:
            low = r.randrange(min(w - 1, 30))
            high = r.randrange(low, w)
            return ("slice", h, f, high, low, r.getrandbits(high - low + 1))
        same = [
            (h2, f2)
            for h2 in range(len(self.headers))
            for f2, w2 in enumerate(self.fields(h2))
            if w2 == w
        ]
        if r.random() < 0.3:
            return ("copyfield", h, f) + r.choice([(h, f)] + [s for s in same if s[0] == h])
        return ("const", h, f, r.getrandbits(w))

    def statement(self):
        r = self.r
        h = r.randrange(len(self.headers))
        kind = r.random()
        if kind < 0.6:
            s = ("valid", h, [self.assign(h)])
        elif kind < 0.75:
            s = ("setInvalid", h)
        elif kind < 0.9 and max(self.fields(h)) <= 64:
            s = ("setValid", h, [r.getrandbits(w) for w in self.fields(h)])
        else:
            same = [x for x in range(len(self.headers)) if self.headers[x] == self.headers[h]]
            s = ("copyheader", h, r.choice(same))
        if r.random() < 0.5:
            c = r.randrange(len(self.headers))
            s = ("iffield", c, r.randrange(3), [s])
        return s

    # P4 source
    def text(self, s, ind="        "):
        k = s[0]
        name = lambda h, f: "h.h%d.f%d" % (h, f)
        if k == "advance":
            return "%sp.advance(%d);\n" % (ind, s[1])
        if k == "extract":
            return "%sp.extract(h.h%d);\n" % (ind, s[1])
        if k == "slice":
            return "%s%s[%d:%d] = %d;\n" % (ind, name(s[1], s[2]), s[3], s[4], s[5])
        if k == "copyfield":
            return "%s%s = %s;\n" % (ind, name(s[1], s[2]), name(s[3], s[4]))
        if k == "const":
            return "%s%s = %dw%d;\n" % (ind, name(s[1], s[2]), self.fields(s[1])[s[2]], s[3])
        if k == "valid":
            return "%sif (h.h%d.isValid()) {\n%s%s}\n" % (
                ind, s[1], "".join(self.text(x, ind + "    ") for x in s[2]), ind)
        if k == "iffield":
            return "%sif (h.h%d.isValid()) { if (h.h%d.f0 == %d) {\n%s%s} }\n" % (
                ind, s[1], s[1], s[2], "".join(self.text(x, ind + "    ") for x in s[3]), ind)
        if k == "setInvalid":
            return "%sh.h%d.setInvalid();\n" % (ind, s[1])
        if k == "setValid":
            return "%sh.h%d.setValid();\n" % (ind, s[1]) + "".join(
                self.text(("const", s[1], f, v), ind) for f, v in enumerate(s[2]))
        if k == "copyheader":
            return "%sh.h%d = h.h%d;\n" % (ind, s[1], s[2])
        raise KeyError(k)

    def source(self):
        t = "#include <core.p4>\n#include <ubpf_model.p4>\n"
        for i, fs in enumerate(self.types):
            t += "header t%d {\n%s}\n" % (
                i, "".join("    bit<%d> f%d;\n" % (w, j) for j, w in enumerate(fs)))
        t += "struct H {\n%s}\nstruct M {}\n" % "".join(
            "    t%d h%d;\n" % (x, i) for i, x in enumerate(self.headers))
        t += "parser P(packet_in p, out H h, inout M m, inout standard_metadata s) {\n"
        t += "    state start { transition s0; }\n"
        for i, (body, h, cases, default) in enumerate(self.states):
            t += "    state s%d {\n%s        transition select(h.h%d.f0) {\n%s        }\n    }\n" % (
                i, "".join(self.text(s) for s in body), h,
                "".join("            %d: %s;\n" % c for c in cases) + "            default: %s;\n" % default)
        t += "}\ncontrol C(inout H h, inout M m, inout standard_metadata s) {\n    apply {\n"
        t += "".join(self.text(s) for s in self.pipe)
        t += "    }\n}\ncontrol D(packet_out p, in H h) {\n    apply {\n"
        t += "".join("        p.emit(h.h%d);\n" % h for h in self.emits)
        return t + "    }\n}\nubpf(P(), C(), D()) main;\n"

    # Model
    def execute(self, s, hdr):
        k = s[0]
        if k == "slice":
            _, h, f, hi, lo, v = s
            if hdr[h] is not None:
                mask = ((1 << (hi - lo + 1)) - 1) << lo
                hdr[h][f] = (hdr[h][f] & ~mask) | (v << lo)
        elif k == "copyfield":
            hdr[s[1]][s[2]] = hdr[s[3]][s[4]]
        elif k == "const":
            hdr[s[1]][s[2]] = s[3]
        elif k == "valid":
            if hdr[s[1]] is not None:
                for x in s[2]:
                    self.execute(x, hdr)
        elif k == "iffield":
            if hdr[s[1]] is not None and hdr[s[1]][0] == s[2]:
                for x in s[3]:
                    self.execute(x, hdr)
        elif k == "setInvalid":
            hdr[s[1]] = None
        elif k == "setValid":
            hdr[s[1]] = list(s[2])
        elif k == "copyheader":
            hdr[s[1]] = None if hdr[s[2]] is None else list(hdr[s[2]])

    def model(self, packet):
        bits = int.from_bytes(packet, "big")
        total = 8 * len(packet)
        pos = 0
        hdr = [None] * len(self.headers)
        state = "s0"
        while state != "accept":
            body, sel, cases, default = self.states[int(state[1:])]
            for s in body:
                if s[0] == "advance":
                    pos += s[1]
                    if pos > total:
                        return packet
                elif s[0] == "extract":
                    if pos + self.width(s[1]) > total:
                        self.rejected += 1
                        return packet
                    vals = []
                    for w in self.fields(s[1]):
                        pos += w
                        vals.append((bits >> (total - pos)) & ((1 << w) - 1))
                    hdr[s[1]] = vals
                else:
                    self.execute(s, hdr)
            state = next((t for v, t in cases if v == hdr[sel][0]), default)
        for s in self.pipe:
            self.execute(s, hdr)
        out = b""
        for h in self.emits:
            if hdr[h] is not None:
                v = 0
                for w, x in zip(self.fields(h), hdr[h]):
                    v = (v << w) | x
                out += v.to_bytes(self.width(h) // 8, "big")
        return out + packet[pos // 8:]


def build(compiler, d, tag, seed):
    subprocess.run([compiler, *INC, "-o", f"{d}/{tag}.c", f"{d}/p.p4"], check=True, capture_output=True, text=True)
    c = open(f"{d}/{tag}.c").read()
    writes = len(re.findall(r"^ +write_", c, re.M))
    c = c.replace("= (void *)9;", "= h_data;").replace("= (void *)8;", "= h_adjust;").replace("= (void *)11;", "= h_truncate;")
    c = re.sub(r"^inline ", "static inline ", c, flags=re.M)
    c = re.sub(r"^uint64_t entry\(", "static uint64_t entry(", c, flags=re.M)
    assert "static uint64_t entry(" in c
    open(f"{d}/{tag}.x.c", "w").write(HARNESS + c + RUN.replace("int run(", f"int run_{tag}_{seed}("))
    subprocess.run(["cc", "-c", "-O1", "-w", "-D_FORTIFY_SOURCE=0", "-fPIC", "-I", RT, "-I", d,
                    f"{d}/{tag}.x.c", "-o", f"{d}/{tag}.o"], check=True, capture_output=True, text=True)
    return writes


def runner(lib, tag, seed):
    function = getattr(lib, f"run_{tag}_{seed}")
    out = ctypes.create_string_buffer(4096)

    def run(packet):
        n = function(packet, len(packet), out)
        return None if n < 0 else out.raw[:n]

    return run


def compile_one(seed):
    prog = Program(seed, UNALIGNED)
    d = f"{OUT}/{seed}"
    os.makedirs(d, exist_ok=True)
    open(d + "/p.p4", "w").write(prog.source())
    try:
        return seed, prog, build(NEW, d, "new", seed), build(REF, d, "ref", seed)
    except subprocess.CalledProcessError as e:
        return seed, None, (e.stderr or "")[-400:], 0


def one(lib, seed, prog, new_writes, ref_writes):
    new, ref = runner(lib, "new", seed), runner(lib, "ref", seed)
    r = random.Random(seed ^ 0x5A5A)
    result = Counter(packets=0)
    for _ in range(300):
        p = bytearray(r.getrandbits(8) for _ in range(r.choice([20, 60, 120, 120, 200])))
        # Small values at many places, so that the parser takes all branches.
        for i in range(len(p)):
            if r.random() < 0.5:
                p[i] = r.randrange(4)
        p = bytes(p)
        want, got, old = prog.model(p), new(p), ref(p)
        result["packets"] += 1
        if old != want:
            result["ref_wrong"] += 1
        if got != want:
            result["new_wrong"] += 1
            if old == want:
                result["regression"] += 1
    result["rejected"] = prog.rejected
    result["saved"] = ref_writes - new_writes
    result["skips"] = new_writes < ref_writes
    return result


if __name__ == "__main__":
    NEW, REF, first, count = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    UNALIGNED = "--unaligned" in sys.argv
    OUT = "/tmp/fuzzrun/" + os.path.basename(NEW) + ("-u" if UNALIGNED else "")
    total, bad, builds = Counter(), [], []
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        compiled = list(pool.map(compile_one, range(first, first + count)))
    builds = [(c[0], c[2]) for c in compiled if c[1] is None]
    compiled = [c for c in compiled if c[1]]
    library = f"{OUT}/all-{first}.so"
    objects = [f"{OUT}/{c[0]}/{t}.o" for c in compiled for t in ("new", "ref")]
    subprocess.run(["cc", "-shared", *objects, "-o", library], check=True)
    lib = ctypes.CDLL(library)
    for c in compiled:
        res = one(lib, *c)
        total.update(res)
        total["programs"] += 1
        if res["regression"]:
            bad.append(c[0])
    print(os.path.basename(NEW), dict(total), "regression seeds:", bad[:8], "build failures:", len(builds))
    for b in builds[:2]:
        print(b)
