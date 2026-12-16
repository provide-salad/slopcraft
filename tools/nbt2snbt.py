#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""nbt2snbt.py — the repo's canonical binary-NBT → SNBT reader.

Why this exists: every session that needs to peek inside a captured NBT
blob (the dimension codec, a Join Game packet, later chunk data) is
tempted to re-roll a parser, and re-rolled parsers are exactly where the
endianness bugs and the list-element confusion live. They kept not
working, so now there is ONE tool, and it is tested
(`--selftest`, wired into `make test`) against a synthetic blob covering
all 13 tag types plus the awkward corners. (The selftest used to also
exercise the real 39 KB dimension_codec.bin capture; the blob was
deleted from the tree in c975d7f, and codec fidelity is now guarded by
the golden fingerprints in tests/test_nbt.c and tests/test_m2_login.py.)
Don't write another parser; use this, and if it's wrong, fix it here.

The two NBT facts that keep biting hand-rolled readers (they're encoded
below, don't "simplify" them away):
  1. Compound MEMBERS are full tags: type byte + UTF name + payload.
  2. List ELEMENTS are bare payloads: no type byte, no name. A compound
     inside a list is just its member stream ending in TAG_End.
     Confusing 1 and 2 desyncs the whole blob.
Also: everything is big-endian, and an empty typed list carries element
type 0 (TAG_End) with length 0.

usage:
  python3 tools/nbt2snbt.py dimension_codec.bin            # one line of SNBT
  python3 tools/nbt2snbt.py --pretty dimension_codec.bin   # indented
  python3 tools/nbt2snbt.py --skip 40 joingame_full.bin    # extract from a blob
  cat blob.nbt | python3 tools/nbt2snbt.py -               # stdin
  python3 tools/nbt2snbt.py --hex "0a 00 00 08 00 ..."     # inline hex
  python3 tools/nbt2snbt.py --selftest                     # prove it works

Notes:
  - Only the FIRST NBT tag at the (post-skip) offset is parsed; trailing
    bytes produce a warning, not an error, so --skip can extract a tag
    embedded in a bigger packet/blob.
  - SNBT output keeps type fidelity with explicit suffixes (b/s/L/f/d)
    so a human or tool reading it back can't confuse 1 with 1b with 1L.
  - Non-finite floats (NaN/Inf) have no SNBT literal; they print as
    Python repr best-effort. If you ever see one, the capture is sick.
"""
import argparse
import math
import re
import struct
import sys
from pathlib import Path

# ---------------- binary format ----------------

TAG_END = 0
TAG_BYTE = 1
TAG_SHORT = 2
TAG_INT = 3
TAG_LONG = 4
TAG_FLOAT = 5
TAG_DOUBLE = 6
TAG_BYTE_ARRAY = 7
TAG_STRING = 8
TAG_LIST = 9
TAG_COMPOUND = 10
TAG_INT_ARRAY = 11
TAG_LONG_ARRAY = 12

TAG_NAMES = {
    TAG_END: "End", TAG_BYTE: "Byte", TAG_SHORT: "Short", TAG_INT: "Int",
    TAG_LONG: "Long", TAG_FLOAT: "Float", TAG_DOUBLE: "Double",
    TAG_BYTE_ARRAY: "ByteArray", TAG_STRING: "String", TAG_LIST: "List",
    TAG_COMPOUND: "Compound", TAG_INT_ARRAY: "IntArray",
    TAG_LONG_ARRAY: "LongArray",
}


class NbtError(ValueError):
    """Malformed NBT: truncation, bad tag type, bad UTF-8, ..."""


class _Reader:
    """Big-endian cursor over a bytes blob. Java NBT is big-endian; if a
    parse comes out as garbage integers, this is why not to flip it."""

    __slots__ = ("b", "i")

    def __init__(self, b, i=0):
        self.b = b
        self.i = i

    def remaining(self):
        return len(self.b) - self.i

    def take(self, n):
        if self.remaining() < n:
            raise NbtError(
                f"truncated: want {n} bytes at offset {self.i}, "
                f"only {self.remaining()} left")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u8(self):
        return self.take(1)[0]

    def i8(self):
        return struct.unpack(">b", self.take(1))[0]

    def u16(self):
        return int.from_bytes(self.take(2), "big")

    def i16(self):
        return struct.unpack(">h", self.take(2))[0]

    def i32(self):
        return struct.unpack(">i", self.take(4))[0]

    def i64(self):
        return struct.unpack(">q", self.take(8))[0]

    def f32(self):
        return struct.unpack(">f", self.take(4))[0]

    def f64(self):
        return struct.unpack(">d", self.take(8))[0]

    def string(self):
        n = self.u16()
        try:
            return self.take(n).decode("utf-8")
        except UnicodeDecodeError as e:
            raise NbtError(f"bad UTF-8 in string near offset {self.i}: {e}") from e


# Parsed value shapes (the tag type rides along with every value):
#   scalar                -> int / float / str
#   Byte/Int/LongArray    -> list[int]
#   Compound              -> list[(name, (tag_type, value))]  (pairs: dup keys survive)
#   List                  -> (element_type, [element values])
# Element values are BARE payloads; a compound element is a Compound value.

def read_payload(r, t):
    """Read one bare payload (no type byte, no name) of tag type t."""
    if t == TAG_BYTE:
        return r.i8()
    if t == TAG_SHORT:
        return r.i16()
    if t == TAG_INT:
        return r.i32()
    if t == TAG_LONG:
        return r.i64()
    if t == TAG_FLOAT:
        return r.f32()
    if t == TAG_DOUBLE:
        return r.f64()
    if t == TAG_STRING:
        return r.string()
    if t == TAG_BYTE_ARRAY:
        n = r.i32()
        return [r.i8() for _ in range(n)]
    if t == TAG_INT_ARRAY:
        n = r.i32()
        return [r.i32() for _ in range(n)]
    if t == TAG_LONG_ARRAY:
        n = r.i32()
        return [r.i64() for _ in range(n)]
    if t == TAG_LIST:
        et = r.u8()
        n = r.i32()
        if et == TAG_END:
            if n:
                raise NbtError(
                    f"empty-list marker (TAG_End) with {n} elements "
                    f"near offset {r.i}")
            return (TAG_END, [])
        return (et, [read_payload(r, et) for _ in range(n)])
    if t == TAG_COMPOUND:
        members = []
        while True:
            mt = r.u8()
            if mt == TAG_END:
                return members
            if mt > TAG_LONG_ARRAY:
                raise NbtError(
                    f"bad member tag type 0x{mt:02x} near offset {r.i - 1}")
            mname = r.string()
            # members are full tags: keep the type byte so the writer can
            # re-emit 1 vs 1b vs 1L faithfully
            members.append((mname, (mt, read_payload(r, mt))))
    raise NbtError(f"TAG_End payload near offset {r.i} — corrupt blob?")


def read_tag(r):
    """Read one full named tag (type byte + name + payload)."""
    t = r.u8()
    if t > TAG_LONG_ARRAY:
        raise NbtError(f"bad tag type 0x{t:02x} near offset {r.i - 1}")
    if t == TAG_END:
        raise NbtError(f"TAG_End where a named tag was expected "
                       f"(offset {r.i - 1})")
    name = r.string()
    return name, (t, read_payload(r, t))


def parse_nbt(data, skip=0):
    """Parse the first NBT tag in data[skip:]. Returns (root_name, node,
    trailing_bytes). Raises NbtError on malformed input."""
    if skip:
        if skip > len(data):
            raise NbtError(f"--skip {skip} is past end of {len(data)} bytes")
        data = data[skip:]
    r = _Reader(data)
    name, node = read_tag(r)
    return name, node, r.remaining()


# ---------------- SNBT writer ----------------

# SNBT lets strings go unquoted only inside this character class; we also
# refuse a leading digit/sign/dot so "123" can't read back as a number.
_UNQUOTED_OK = set(
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789_+-.")


def _snbt_string(s):
    if (s and all(c in _UNQUOTED_OK for c in s)
            and s[0] not in "0123456789+-."):
        return s
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _snbt_float(x):
    # Shortest decimal that round-trips through f32, so 0.1f prints as
    # 0.1f and not 0.10000000149011612f.
    if not math.isfinite(x):
        return repr(x) + "f"
    s = "%.9g" % x
    for p in range(1, 10):
        s = f"%.{p}g" % x
        if struct.unpack(">f", struct.pack(">f", float(s)))[0] == x:
            break
    if "." not in s and "e" not in s and "E" not in s:
        s += ".0"
    return s + "f"


def _snbt_double(x):
    # repr() is already shortest-round-trip for f64 and always carries a
    # decimal point or exponent, so type fidelity survives.
    if not math.isfinite(x):
        return repr(x) + "d"
    return repr(x) + "d"


def _snbt_value(t, v):
    if t == TAG_BYTE:
        return f"{v}b"
    if t == TAG_SHORT:
        return f"{v}s"
    if t == TAG_INT:
        return str(v)
    if t == TAG_LONG:
        return f"{v}L"
    if t == TAG_FLOAT:
        return _snbt_float(v)
    if t == TAG_DOUBLE:
        return _snbt_double(v)
    if t == TAG_STRING:
        return _snbt_string(v)
    if t == TAG_BYTE_ARRAY:
        return "[B;" + ",".join(f"{x}b" for x in v) + "]"
    if t == TAG_INT_ARRAY:
        return "[I;" + ",".join(str(x) for x in v) + "]"
    if t == TAG_LONG_ARRAY:
        return "[L;" + ",".join(f"{x}L" for x in v) + "]"
    if t == TAG_LIST:
        et, els = v
        return "[" + ",".join(_snbt_value(et, e) for e in els) + "]"
    if t == TAG_COMPOUND:
        return "{" + ",".join(
            f"{_snbt_string(k)}:{_snbt_value(mt, mv)}" for k, (mt, mv) in v) + "}"
    raise NbtError(f"cannot print tag type {t}")


def _snbt_pretty(t, v, depth):
    """Same as _snbt_value but compounds (and compound lists) break lines.
    `depth` is this node's own nesting level: children get depth+1 indents,
    this node's closer gets depth."""
    pad = "    " * (depth + 1)
    pad0 = "    " * depth
    if t == TAG_COMPOUND:
        if not v:
            return "{}"
        inner = ",\n".join(
            f"{pad}{_snbt_string(k)}: {_snbt_pretty(mt, mv, depth + 1)}"
            for k, (mt, mv) in v)
        return "{\n" + inner + "\n" + pad0 + "}"
    if t == TAG_LIST:
        et, els = v
        if not els:
            return "[]"
        if et == TAG_COMPOUND:
            inner = ",\n".join(pad + _snbt_pretty(et, e, depth + 1)
                               for e in els)
            return "[\n" + inner + "\n" + pad0 + "]"
    return _snbt_value(t, v)


def to_snbt(node, pretty=False):
    t, v = node
    if pretty:
        return _snbt_pretty(t, v, 0)
    return _snbt_value(t, v)


# ---------------- self-test ----------------

def _w_tag(t, name, payload=b""):
    """Self-test's own tiny writer — built independently of the parser on
    purpose, so a shared bug can't make both sides agree."""
    out = bytearray([t])
    nb = name.encode("utf-8")
    out += struct.pack(">H", len(nb)) + nb
    out += payload
    return bytes(out)


def _w_string(s):
    b = s.encode("utf-8")
    return struct.pack(">H", len(b)) + b


def _w_payload(t, v):
    if t == TAG_BYTE:
        return struct.pack(">b", v)
    if t == TAG_SHORT:
        return struct.pack(">h", v)
    if t == TAG_INT:
        return struct.pack(">i", v)
    if t == TAG_LONG:
        return struct.pack(">q", v)
    if t == TAG_FLOAT:
        return struct.pack(">f", v)
    if t == TAG_DOUBLE:
        return struct.pack(">d", v)
    if t == TAG_STRING:
        return _w_string(v)
    if t in (TAG_BYTE_ARRAY, TAG_INT_ARRAY, TAG_LONG_ARRAY):
        fmt, sz = {TAG_BYTE_ARRAY: (">b", 1), TAG_INT_ARRAY: (">i", 4),
                   TAG_LONG_ARRAY: (">q", 8)}[t]
        return struct.pack(">i", len(v)) + b"".join(
            struct.pack(fmt, x) for x in v)
    if t == TAG_LIST:
        et, els = v
        out = bytearray([et]) + struct.pack(">i", len(els))
        for e in els:
            out += _w_payload(et, e)
        return bytes(out)
    if t == TAG_COMPOUND:
        out = bytearray()
        for k, (mt, mv) in v:
            out += _w_tag(mt, k, _w_payload(mt, mv))
        out += b"\x00"
        return bytes(out)
    raise AssertionError(f"writer: bad tag {t}")


def _synthetic_case():
    """One blob exercising all 13 tag types + the awkward corners, with
    the exact SNBT it must produce."""
    members = [
        ("byte", (TAG_BYTE, -8)),
        ("short", (TAG_SHORT, 300)),
        ("int", (TAG_INT, -70000)),
        ("long", (TAG_LONG, 2**40 + 7)),
        ("float", (TAG_FLOAT, 0.1)),
        ("double", (TAG_DOUBLE, -2.5)),
        ("byteArray", (TAG_BYTE_ARRAY, [1, -2, 3])),
        ("emptyByteArray", (TAG_BYTE_ARRAY, [])),
        ("string", (TAG_STRING, "hello world")),       # space -> quoted
        ("stringPlain", (TAG_STRING, "minecraft")),    # safe -> bare
        ("stringNumeric", (TAG_STRING, "123")),        # quoted: reads back as int otherwise
        ("stringColon", (TAG_STRING, "minecraft:overworld")),  # ':' not SNBT-safe
        ("stringQuote", (TAG_STRING, 'a"b\\c')),       # escaping
        ("listStrings", (TAG_LIST, (TAG_STRING, ["a", "b c"]))),
        ("listCompounds",                                   # the killer case:
         (TAG_LIST, (TAG_COMPOUND, [                      # bare payloads that
             [("x", (TAG_INT, 1)), ("y", (TAG_STRING, "z"))],  # are member streams
             [("x", (TAG_INT, 2)), ("y", (TAG_STRING, "w"))],
         ]))),
        ("listEmpty", (TAG_LIST, (TAG_END, []))),        # empty typed list
        ("compound", (TAG_COMPOUND,
                      [("inner", (TAG_BYTE, 1)), ("deeper", (TAG_COMPOUND, []))])),
        ("compoundEmpty", (TAG_COMPOUND, [])),
        ("intArray", (TAG_INT_ARRAY, [1, 2, -3])),
        ("longArray", (TAG_LONG_ARRAY, [2**33, -1])),
    ]
    blob = _w_tag(TAG_COMPOUND, "", _w_payload(TAG_COMPOUND, members))
    want = ("{byte:-8b,short:300s,int:-70000,long:1099511627783L,"
            "float:0.1f,double:-2.5d,byteArray:[B;1b,-2b,3b],"
            "emptyByteArray:[B;],string:\"hello world\",stringPlain:minecraft,"
            "stringNumeric:\"123\",stringColon:\"minecraft:overworld\","
            "stringQuote:\"a\\\"b\\\\c\",listStrings:[a,\"b c\"],"
            "listCompounds:[{x:1,y:z},{x:2,y:w}],listEmpty:[],"
            "compound:{inner:1b,deeper:{}},compoundEmpty:{},"
            "intArray:[I;1,2,-3],longArray:[L;8589934592L,-1L]}")
    name, node, trailing = parse_nbt(blob)
    assert name == "", f"synthetic: root name {name!r}"
    assert trailing == 0, f"synthetic: {trailing} trailing bytes"
    got = to_snbt(node)
    assert got == want, f"synthetic SNBT mismatch:\n got: {got}\nwant: {want}"
    # pretty mode must contain the same tokens, just spread out
    pretty = to_snbt(node, pretty=True)
    assert "{\n    byte: -8b," in pretty, "synthetic: pretty format broken"
    assert "listCompounds: [\n        {" in pretty, "synthetic: pretty list"


def _error_cases():
    def raises(fn, what):
        try:
            fn()
        except NbtError:
            return
        raise AssertionError(f"expected NbtError for {what}")

    good = _w_tag(TAG_COMPOUND, "", _w_payload(TAG_COMPOUND,
                                               [("a", (TAG_INT, 1))]))
    raises(lambda: parse_nbt(good[:-1]), "truncated blob")
    raises(lambda: parse_nbt(b"\x0d\x00\x00"), "bad tag type 0x0d")
    raises(lambda: parse_nbt(b"\x00"), "root TAG_End")
    raises(lambda: parse_nbt(good, skip=len(good) + 5), "skip past end")
    # trailing bytes warn, don't fail (the --skip extraction contract)
    _, _, trailing = parse_nbt(b"\xff\xff" + good + b"\x00\x00", skip=2)
    assert trailing == 2, f"trailing count {trailing}"
    # an empty-list marker lying about its length is corruption. Crafted
    # raw: a List member tag whose element type is TAG_End but claims 3
    # elements.
    raw = (_w_tag(TAG_COMPOUND, "",
                  b"\x09\x00\x00"         # member: List tag, empty name
                  b"\x00"                 # element type: TAG_End
                  + struct.pack(">i", 3)  # ...but claiming 3 elements
                  + b"\x00"))             # compound END terminator
    raises(lambda: parse_nbt(raw), "TAG_End list with elements")


def selftest():
    print("nbt2snbt self-test:")
    for fn in (_synthetic_case, _error_cases):
        fn()
        print(f"  [PASS] {fn.__name__}")
    print("all nbt2snbt self-tests passed")


# ---------------- CLI ----------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="binary NBT -> SNBT (see module docstring)",
        epilog="exit codes: 0 ok, 1 malformed NBT, 2 usage/IO error")
    ap.add_argument("files", nargs="*",
                    help="NBT file(s); '-' or none reads stdin")
    ap.add_argument("--hex", metavar="HEX",
                    help="parse hex text (spaces/colons/0x allowed) instead of files")
    ap.add_argument("--skip", type=int, default=0, metavar="N",
                    help="skip N bytes before the NBT tag (extract from a blob)")
    ap.add_argument("--pretty", action="store_true",
                    help="indent compounds instead of one line")
    ap.add_argument("--selftest", action="store_true",
                    help="run built-in tests and exit")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        return 0

    if args.hex is not None:
        cleaned = re.sub(r"[\s:]", "", args.hex)
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        try:
            sources = [("<hex>", bytes.fromhex(cleaned))]
        except ValueError as e:
            print(f"nbt2snbt: bad --hex input: {e}", file=sys.stderr)
            return 2
    elif args.files and args.files != ["-"]:
        sources = []
        for f in args.files:
            try:
                sources.append((f, Path(f).read_bytes()))
            except OSError as e:
                print(f"nbt2snbt: {e}", file=sys.stderr)
                return 2
    else:
        sources = [("<stdin>", sys.stdin.buffer.read())]

    rc = 0
    for label, data in sources:
        try:
            name, node, trailing = parse_nbt(data, args.skip)
        except NbtError as e:
            print(f"nbt2snbt: {label}: {e}", file=sys.stderr)
            rc = 1
            continue
        if len(sources) > 1:
            print(f"== {label} ==")
        if name:
            print(f"(root tag name: {name!r})", file=sys.stderr)
        if trailing:
            print(f"warning: {trailing} trailing bytes after the root tag "
                  f"(normal with --skip)", file=sys.stderr)
        print(to_snbt(node, args.pretty))
    return rc


if __name__ == "__main__":
    sys.exit(main())