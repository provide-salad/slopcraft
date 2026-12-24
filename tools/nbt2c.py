#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""nbt2c.py — binary NBT -> C builder code, byte-exact.

The other half of the NBT story:
  - nbt2snbt.py READS NBT (for humans: blob -> SNBT)
  - src/nbt.c + nbt.h WRITES NBT (for the server: C builder API)
  - this tool GENERATES the C that replays a captured blob through that
    API, so the server never carries opaque hex arrays again. The
    dimension codec is the first (and so far only) customer.

The generated code is fingerprint-checked by the tests: tests/test_nbt.c
and tests/test_m2_login.py compare the encoder's / wire output against
the length + sha256 recorded in the generated file's banner, so a
drifted generated file (or encoder) fails the test suite. `--check` is
the regeneration-time equivalent — it diffs a fresh regeneration
against the committed file, but it needs the capture blob (the tree
copy was deleted in c975d7f — a documented ghost (PLAN.md: the
pre-squash objects are unrecoverable), so it cannot be restored from
git; re-capture it with tools/capture_joingame.py).

usage:
  python3 tools/nbt2c.py dimension_codec.bin
      -> banner + #include + void dimension_codec_build(nbt *n) {...}
         on stdout (defaults: --func <stem>_build, --header <stem>.h)
  python3 tools/nbt2c.py --out src/dimension_codec_gen.c dimension_codec.bin
  python3 tools/nbt2c.py --check src/dimension_codec_gen.c dimension_codec.bin
      -> exit 0 iff the committed file matches regeneration; exit 1 plus
         the first differing line otherwise (regeneration-time check;
         the tests guard drift via the banner fingerprint instead)

Determinism: output contains no timestamps, so regenerating from the
same input is a byte-identical diff. If the sha256 in the banner
changes, the capture changed — that's the point.
"""
import argparse
import hashlib
import math
import struct
import sys
from pathlib import Path

# The script's directory is on sys.path when run as a script, so this
# just works — nbt2snbt is the repo's single NBT parser, we reuse it.
from nbt2snbt import (
    NbtError,
    TAG_BYTE, TAG_SHORT, TAG_INT, TAG_LONG, TAG_FLOAT, TAG_DOUBLE,
    TAG_BYTE_ARRAY, TAG_STRING, TAG_LIST, TAG_COMPOUND, TAG_INT_ARRAY,
    TAG_LONG_ARRAY, TAG_END,
    parse_nbt,
)


class GeneratorError(ValueError):
    """Input that can't be represented as generated C (NaN, range)."""


# ---------------- C literal formatters ----------------

def c_escape(s):
    """Python str -> C string literal, byte-exact through UTF-8.
    Printable ASCII stays readable; quotes/backslashes escape; every
    other byte becomes a 3-digit octal escape (unambiguous, and keeps
    the generated file pure ASCII)."""
    out = ['"']
    for byte in s.encode("utf-8"):
        ch = chr(byte)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0x20 <= byte < 0x7F:
            out.append(ch)
        else:
            out.append("\\%03o" % byte)
    out.append('"')
    return "".join(out)


def c_float(x):
    """Shortest decimal that round-trips through f32, + 'f' suffix —
    same rule nbt2snbt uses for SNBT, so 0.8 prints 0.8f, not
    0.800000011920929f. The C test's memcmp is the real proof."""
    if not math.isfinite(x):
        raise GeneratorError("NaN/Inf float has no plain C literal here; "
                             "the capture is sick, fix it upstream")
    s = None
    for p in range(1, 10):
        cand = f"%.{p}g" % x
        if struct.unpack(">f", struct.pack(">f", float(cand)))[0] == x:
            s = cand
            break
    if s is None:  # can't happen: 9 sig digits always round-trip an f32
        raise GeneratorError(f"float {x!r} didn't round-trip")
    if "." not in s and "e" not in s and "E" not in s:
        s += ".0"
    return s + "f"


def c_double(x):
    if not math.isfinite(x):
        raise GeneratorError("NaN/Inf double has no plain C literal here; "
                             "the capture is sick, fix it upstream")
    return repr(x)  # repr() is shortest-round-trip for f64 and C-legal


def check_range(v, lo, hi, what):
    if not lo <= v <= hi:
        raise GeneratorError(f"{what}: {v} out of range [{lo}, {hi}]")


# ---------------- emitter ----------------

# NBT_* constants from src/nbt.h for list element types
C_TAG_CONST = {
    TAG_BYTE: "NBT_BYTE", TAG_SHORT: "NBT_SHORT", TAG_INT: "NBT_INT",
    TAG_LONG: "NBT_LONG", TAG_FLOAT: "NBT_FLOAT", TAG_DOUBLE: "NBT_DOUBLE",
    TAG_BYTE_ARRAY: "NBT_BYTE_ARRAY", TAG_STRING: "NBT_STRING",
    TAG_LIST: "NBT_LIST", TAG_COMPOUND: "NBT_COMPOUND",
    TAG_INT_ARRAY: "NBT_INT_ARRAY", TAG_LONG_ARRAY: "NBT_LONG_ARRAY",
}


class Emitter:
    def __init__(self):
        self.lines = []

    def line(self, depth, text):
        self.lines.append("    " * depth + text)


def emit_array_lit(c_type, vals, lo, hi):
    """(const intN_t[]){...} compound literal, or NULL for empty."""
    for x in vals:
        check_range(x, lo, hi, f"{c_type} array element")
    if not vals:
        return "NULL", 0
    return f"(const {c_type}[])" + "{" + ",".join(str(x) for x in vals) + "}", len(vals)


def emit_value(em, t, v, depth, name):
    """Emit the C call(s) for one node.
    name is not None -> named tag (root or compound member): nbt_x(n, "name", ...)
    name is None     -> bare payload (list element):           nbt_pl_x(n, ...)
    """
    if t == TAG_COMPOUND:
        if name is None:
            em.line(depth, "nbt_compound_elem_begin(n);")
        else:
            em.line(depth, f"nbt_compound_begin(n, {c_escape(name)});")
        for k, (mt, mv) in v:
            emit_value(em, mt, mv, depth + 1, k)
        em.line(depth, "nbt_compound_end(n);")
        return

    if t == TAG_LIST:
        et, els = v
        if et == TAG_END:  # the empty, typeless list
            if name is None:
                em.line(depth, "nbt_pl_empty_list(n);")
            else:
                em.line(depth, f"nbt_empty_list(n, {c_escape(name)});")
            return
        if et not in C_TAG_CONST:
            raise GeneratorError(f"list with bad element type {et}")
        if name is None:
            em.line(depth, f"nbt_list_begin_elem(n, {C_TAG_CONST[et]});")
        else:
            em.line(depth,
                    f"nbt_list_begin(n, {c_escape(name)}, {C_TAG_CONST[et]});")
        for e in els:
            emit_value(em, et, e, depth + 1, None)  # elements are bare
        em.line(depth, "nbt_list_end(n);")
        return

    if name is None:  # ---- bare payloads ----
        if t == TAG_BYTE:
            check_range(v, -128, 127, "byte")
            em.line(depth, f"nbt_pl_byte(n, {v});")
        elif t == TAG_SHORT:
            check_range(v, -32768, 32767, "short")
            em.line(depth, f"nbt_pl_short(n, {v});")
        elif t == TAG_INT:
            check_range(v, -2**31, 2**31 - 1, "int")
            em.line(depth, f"nbt_pl_int(n, {v});")
        elif t == TAG_LONG:
            check_range(v, -2**63, 2**63 - 1, "long")
            em.line(depth, f"nbt_pl_long(n, {v});")
        elif t == TAG_FLOAT:
            em.line(depth, f"nbt_pl_float(n, {c_float(v)});")
        elif t == TAG_DOUBLE:
            em.line(depth, f"nbt_pl_double(n, {c_double(v)});")
        elif t == TAG_STRING:
            em.line(depth, f"nbt_pl_string(n, {c_escape(v)});")
        elif t == TAG_BYTE_ARRAY:
            lit, n = emit_array_lit("int8_t", v, -128, 127)
            em.line(depth, f"nbt_pl_byte_array(n, {lit}, {n});")
        elif t == TAG_INT_ARRAY:
            lit, n = emit_array_lit("int32_t", v, -2**31, 2**31 - 1)
            em.line(depth, f"nbt_pl_int_array(n, {lit}, {n});")
        elif t == TAG_LONG_ARRAY:
            lit, n = emit_array_lit("int64_t", v, -2**63, 2**63 - 1)
            em.line(depth, f"nbt_pl_long_array(n, {lit}, {n});")
        else:
            raise GeneratorError(f"cannot emit bare tag type {t}")
        return

    # ---- named tags (root + compound members) ----
    nm = c_escape(name)
    if t == TAG_BYTE:
        check_range(v, -128, 127, "byte")
        em.line(depth, f"nbt_byte(n, {nm}, {v});")
    elif t == TAG_SHORT:
        check_range(v, -32768, 32767, "short")
        em.line(depth, f"nbt_short(n, {nm}, {v});")
    elif t == TAG_INT:
        check_range(v, -2**31, 2**31 - 1, "int")
        em.line(depth, f"nbt_int(n, {nm}, {v});")
    elif t == TAG_LONG:
        check_range(v, -2**63, 2**63 - 1, "long")
        em.line(depth, f"nbt_long(n, {nm}, {v});")
    elif t == TAG_FLOAT:
        em.line(depth, f"nbt_float(n, {nm}, {c_float(v)});")
    elif t == TAG_DOUBLE:
        em.line(depth, f"nbt_double(n, {nm}, {c_double(v)});")
    elif t == TAG_STRING:
        em.line(depth, f"nbt_string(n, {nm}, {c_escape(v)});")
    elif t == TAG_BYTE_ARRAY:
        lit, n = emit_array_lit("int8_t", v, -128, 127)
        em.line(depth, f"nbt_byte_array(n, {nm}, {lit}, {n});")
    elif t == TAG_INT_ARRAY:
        lit, n = emit_array_lit("int32_t", v, -2**31, 2**31 - 1)
        em.line(depth, f"nbt_int_array(n, {nm}, {lit}, {n});")
    elif t == TAG_LONG_ARRAY:
        lit, n = emit_array_lit("int64_t", v, -2**63, 2**63 - 1)
        em.line(depth, f"nbt_long_array(n, {nm}, {lit}, {n});")
    else:
        raise GeneratorError(f"cannot emit named tag type {t}")


BANNER = """\
// SPDX-License-Identifier: GPL-3.0-or-later

/* GENERATED FILE — do not hand-edit.
 *
 * Replays a captured NBT blob through the src/nbt.c encoder API, so the
 * server carries readable structured calls instead of an opaque hex
 * array. Byte-exactness is guarded by fingerprint: tests/test_nbt.c and
 * tests/test_m2_login.py compare the encoder/wire output against the
 * length + sha256 recorded below (the capture blob itself may be gone
 * from the tree).
 *
 * Source:   {src} ({src_len} bytes)
 * sha256:   {sha}
 * Rebuild:  python3 tools/nbt2c.py --func {func} --header {header} {src}
 */

#include "{header}"

void {func}(nbt *n)
{{
"""


def generate(src_path, func, header):
    data = Path(src_path).read_bytes()
    try:
        name, node, trailing = parse_nbt(data)
    except NbtError as e:
        raise SystemExit(f"nbt2c: {src_path}: {e}")
    if trailing:
        raise SystemExit(f"nbt2c: {src_path}: {trailing} trailing bytes — "
                         f"nbt2c wants a bare NBT blob (use --skip-aware "
                         f"extraction first, e.g. nbt2snbt.py --skip N)")

    em = Emitter()
    emit_value(em, node[0], node[1], 1, name)  # the root is a named tag

    banner = BANNER.format(
        src=src_path, src_len=len(data),
        sha=hashlib.sha256(data).hexdigest(),
        func=func, header=header,
    )
    body = "\n".join(em.lines)
    return f"{banner}{body}\n}}\n", len(em.lines)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="binary NBT -> C builder function (see module docstring)")
    ap.add_argument("input", help="NBT blob to replay (bare tag, no trailing bytes)")
    ap.add_argument("--func", default=None,
                    help="C function name (default: <stem>_build)")
    ap.add_argument("--header", default=None,
                    help="header the generated file includes + declares the "
                         "function in (default: <stem>.h)")
    ap.add_argument("--out", default=None,
                    help="output file (default: stdout)")
    ap.add_argument("--check", default=None, metavar="FILE",
                    help="generate and compare against FILE instead of "
                         "writing; exit 1 on drift (what `make test` runs)")
    args = ap.parse_args(argv)

    stem = Path(args.input).stem
    func = args.func or f"{stem}_build"
    header = args.header or f"{stem}.h"

    text, n_lines = generate(args.input, func, header)
    if args.check:
        try:
            want = Path(args.check).read_text()
        except OSError as e:
            raise SystemExit(f"nbt2c: cannot read {args.check}: {e}")
        if text == want:
            print(f"nbt2c: {args.check} is up to date")
            return 0
        got, want_l = text.splitlines(), want.splitlines()
        for i in range(max(len(got), len(want_l))):
            g = got[i] if i < len(got) else "<eof>"
            wl = want_l[i] if i < len(want_l) else "<eof>"
            if g != wl:
                print(f"nbt2c: DRIFT in {args.check}, first differing line "
                      f"{i + 1}:\n  committed:   {wl}\n  regenerated: {g}",
                      file=sys.stderr)
                break
        return 1
    if args.out:
        Path(args.out).write_text(text)
        print(f"nbt2c: wrote {args.out} ({n_lines} builder lines, "
              f"{len(text)} bytes)")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
