#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""make_nbt_vectors.py — expected-bytes generator for tests/test_nbt.c.

The synthetic blob tests/test_nbt.c builds in C must match a known-good
encoding byte-for-byte. This script produces that encoding with the
Python writer that lives in nbt2snbt.py's selftest — an INDEPENDENT
implementation, which is the whole point: two writers, one byte stream.
If they disagree, one of them is lying, and the test says which side
to believe (the Python one is the reference; the C side is what ships).

If you change the C builder (or this member list), regenerate and paste
the output into tests/test_nbt.c:

    python3 tools/make_nbt_vectors.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from nbt2snbt import (
    TAG_BYTE, TAG_SHORT, TAG_INT, TAG_LONG, TAG_FLOAT, TAG_DOUBLE,
    TAG_BYTE_ARRAY, TAG_STRING, TAG_LIST, TAG_COMPOUND, TAG_INT_ARRAY,
    TAG_LONG_ARRAY, TAG_END,
    _w_tag, _w_payload, parse_nbt, to_snbt,
)

# KEEP IN SYNC with build_synthetic() in tests/test_nbt.c — same members,
# same order, same values. Covers all 13 tag types plus the awkward
# corners: empty collections, quoted/escaping strings, negative numbers,
# a list of lists with an empty inner list, and a list of compounds
# (bare member streams — the thing hand-rolled encoders keep getting
# wrong).
MEMBERS = [
    ("byte", (TAG_BYTE, -8)),
    ("short", (TAG_SHORT, 300)),
    ("int", (TAG_INT, -70000)),
    ("long", (TAG_LONG, 2**40 + 7)),
    ("float", (TAG_FLOAT, 0.1)),
    ("double", (TAG_DOUBLE, -2.5)),
    ("byteArray", (TAG_BYTE_ARRAY, [1, -2, 3])),
    ("emptyByteArray", (TAG_BYTE_ARRAY, [])),
    ("string", (TAG_STRING, "hello world")),
    ("stringPlain", (TAG_STRING, "minecraft")),
    ("stringNumeric", (TAG_STRING, "123")),
    ("stringColon", (TAG_STRING, "minecraft:overworld")),
    ("stringQuote", (TAG_STRING, 'a"b\\c')),
    ("listStrings", (TAG_LIST, (TAG_STRING, ["a", "b c"]))),
    ("listCompounds",                                   # bare payloads that
     (TAG_LIST, (TAG_COMPOUND, [                        # are member streams
         [("x", (TAG_INT, 1)), ("y", (TAG_STRING, "z"))],
         [("x", (TAG_INT, 2)), ("y", (TAG_STRING, "w"))],
     ]))),
    ("listEmpty", (TAG_LIST, (TAG_END, []))),           # empty typed list
    ("listOfLists",                                     # nested lists: the
     (TAG_LIST, (TAG_LIST,                              # count-stack case;
                 [(TAG_INT, [1, 2]),                    # list values are
                  (TAG_INT, []),                        # (elem_type, vals)
                  (TAG_INT, [3]),                       # tuples, parser-side
                  (TAG_END, [])]))),                    # too; last element is
                                                        # a typeless empty list
    ("compound", (TAG_COMPOUND,
                  [("inner", (TAG_BYTE, 1)), ("deeper", (TAG_COMPOUND, []))])),
    ("compoundEmpty", (TAG_COMPOUND, [])),
    ("intArray", (TAG_INT_ARRAY, [1, 2, -3])),
    ("longArray", (TAG_LONG_ARRAY, [2**33, -1])),
]


def main():
    blob = _w_tag(TAG_COMPOUND, "", _w_payload(TAG_COMPOUND, MEMBERS))

    # sanity: the parser must read back what the writer wrote
    name, node, trailing = parse_nbt(blob)
    assert name == "" and trailing == 0
    snbt = to_snbt(node)
    print(f"/* synthetic blob: {len(blob)} bytes, SNBT starts: {snbt[:96]}... */")

    print("static const uint8_t synthetic_expected[] = {")
    line = []
    for i, b in enumerate(blob):
        line.append(f"0x{b:02x},")
        if len(line) == 16:
            print("    " + " ".join(line))
            line = []
    if line:
        print("    " + " ".join(line))
    print("};")


if __name__ == "__main__":
    main()
