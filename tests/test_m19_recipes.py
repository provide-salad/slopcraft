# SPDX-License-Identifier: GPL-3.0-or-later

"""M19 recipe registration test: over the wire.

Every scenario spawns its own scratch server (port 25593) running a
temp script; the client is a synthetic vanilla 1.20.1 that logs in. A
script's top-level `declare_*` calls register the server's recipe
registry at load; every joining player is then sent a declare_recipes
(play 0x6d) advertising them.

The wire is the capture-proven shape (protocol-763.json
packet_declare_recipes, decoded byte-exact against pkt_0x6d_head.bin
from vanilla 25599):

    {recipes: [count varint, recipe...]}
    each recipe: {type string, recipeId string, data (switch on type)}

and a slot is {present bool, itemId varint, itemCount i8,
optionalNbt}. The capture shows every no-NBT slot ending in a single
0x00 optionalNbt marker, so v1 (no NBT) emits that byte. v1's four
families and their data layouts:

    shapeless:   {group, category, ingredients[count + ingredient...],
                 result}            — group "", one slot per ingredient
    shaped:      {width, height, group, category,
                 ingredients[width columns][height rows], result,
                 showNotification}  — COLUMN-major: outer index = column,
                 inner index = row; every cell filled, one slot per cell
    smelting:    {group, category, ingredient, result, experience f32,
                 cookTime varint}
    stonecutting:{group, ingredient, result}

Item names resolve through the server's registry (SLP_ITEMS, the /give
vocabulary) to the wire item id; the expected bytes below use those ids
(stone=1, dirt=15, cobblestone=22, sand=44, glass=166).

Byte-exactness is proven TWO ways: an independent Python builder
(assembled from the protocol schema, NOT from the C code) reconstructs
the exact expected body and the actual body is compared byte-for-byte,
AND the actual body is parsed back and its structure asserted.

Scenarios:

  declare      — login: exactly one 0x6d; 4 recipes (one per family);
                 the body equals the independently-built expected bytes.
  vm-declare   — the same against libslpvm.so (the bytecode engine),
                 byte-for-byte with the tree-walker.
  no-declare   — a script that declares nothing sends NO 0x6d (the
                 g_nrecipes > 0 gate keeps a scriptless/no-recipe
                 server's wire exactly as it was before M19).

Usage:  python3 tests/test_m19_recipes.py   (spawns its own servers)
"""
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, packet, check
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO

check = t.check
Fail = t.Fail
PORT = 25593   # free across the suites (m18 uses 25591, m11 up to 25592)

FAILURES = 0

# The item registry ids the wire carries (SLP_ITEMS, the /give vocabulary).
ITEM = {"stone": 1, "grass_block": 14, "dirt": 15, "cobblestone": 22,
        "oak_planks": 23, "sand": 44, "gravel": 48, "oak_log": 110,
        "glass": 166}

# The four declared recipes (one per family), in declaration order.
RECIPES = [
    {"kind": "shapeless", "type": "minecraft:crafting_shapeless",
     "id": "sloop_a", "category": 0, "ingredients": ["stone", "dirt"],
     "result": "glass", "count": 1},
    {"kind": "shaped", "type": "minecraft:crafting_shaped",
     "id": "sloop_b", "category": 1,
     "cells": ["stone", "dirt", "stone", "glass"],   # row-major
     "width": 2, "height": 2, "result": "sand", "count": 1,
     "notif": True},
    {"kind": "smelting", "type": "minecraft:smelting",
     "id": "sloop_c", "category": 2, "ingredient": "sand",
     "result": "glass", "count": 1, "exp": 0.7, "cook": 100},
    {"kind": "stonecutting", "type": "minecraft:stonecutting",
     "id": "sloop_d", "ingredient": "stone",
     "result": "cobblestone", "count": 2},
]

# The observable script: register one recipe of each family at top level.
SCRIPT_DECLARE = """declare_shapeless("sloop_a", 0, "stone dirt", "glass", 1)
declare_shaped("sloop_b", 1, "stone dirt stone glass", 2, 2, "sand", 1, true)
declare_smelting("smelting", "sloop_c", 2, "sand", "glass", 1, 0.7, 100)
declare_stonecutting("sloop_d", "stone", "cobblestone", 2)
"""

# A script that loads but declares nothing: no 0x6d must ride the join.
SCRIPT_NO_DECLARE = """on join(p) { say("hello, no recipes here") }
"""


def passed(what):
    print("[PASS] %s" % what)


# ---------------- independent wire builders ----------------

def w_varint(buf, v):
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            buf.append(b | 0x80)
        else:
            buf.append(b)
            return


def w_string(buf, s):
    sb = s.encode("utf-8")
    w_varint(buf, len(sb))
    buf.extend(sb)


def w_slot(buf, item, count):
    buf.append(1)                 # present
    w_varint(buf, item)           # itemId
    buf.append(count & 0xFF)      # itemCount (i8; 1..64 fits)
    buf.append(0)                 # optionalNbt: absent (capture marker)


def build_expected(recipes):
    """Reconstruct the declare_recipes BODY (packet id excluded — the
    client's read_packet strips it) from the protocol schema. Written
    from protocol-763.json, not from the C encoder — the oracle."""
    buf = bytearray()
    w_varint(buf, len(recipes))
    for r in recipes:
        w_string(buf, r["type"])
        w_string(buf, r["id"])
        if r["kind"] == "shapeless":
            w_string(buf, "")                       # group
            w_varint(buf, r["category"])
            w_varint(buf, len(r["ingredients"]))
            for ing in r["ingredients"]:
                w_varint(buf, 1)                    # one slot
                w_slot(buf, ITEM[ing], 1)
            w_slot(buf, ITEM[r["result"]], r["count"])
        elif r["kind"] == "shaped":
            w_varint(buf, r["width"])
            w_varint(buf, r["height"])
            w_string(buf, "")                       # group
            w_varint(buf, r["category"])
            # column-major: outer = width columns, inner = height rows;
            # the script's cells are ROW-major, so wire[col][row] =
            # cells[row*width + col].
            for col in range(r["width"]):
                for row in range(r["height"]):
                    w_varint(buf, 1)
                    w_slot(buf, ITEM[r["cells"][row * r["width"] + col]], 1)
            w_slot(buf, ITEM[r["result"]], r["count"])
            buf.append(1 if r["notif"] else 0)
        elif r["kind"] == "smelting":
            w_string(buf, "")                       # group
            w_varint(buf, r["category"])
            w_varint(buf, 1)
            w_slot(buf, ITEM[r["ingredient"]], 1)
            w_slot(buf, ITEM[r["result"]], r["count"])
            buf.extend(struct.pack(">f", r["exp"]))  # big-endian f32
            w_varint(buf, r["cook"])
        elif r["kind"] == "stonecutting":
            w_string(buf, "")                       # group
            w_varint(buf, 1)
            w_slot(buf, ITEM[r["ingredient"]], 1)
            w_slot(buf, ITEM[r["result"]], r["count"])
    return bytes(buf)


# ---------------- independent wire parser ----------------

def rd_varint(body, i):
    r = 0
    s = 0
    while True:
        x = body[i]
        r |= (x & 0x7F) << s
        i += 1
        s += 7
        if not (x & 0x80):
            return r, i


def rd_string(body, i):
    n, i = rd_varint(body, i)
    s = body[i:i + n].decode("utf-8")
    return s, i + n


def rd_slot(body, i):
    present = body[i]
    i += 1
    out = {"present": bool(present)}
    if present:
        iid, i = rd_varint(body, i)
        out["itemId"] = iid
        out["count"] = body[i]
        i += 1
        _nbt, i = rd_varint(body, i)   # optionalNbt (absent = 0x00)
    return out, i


def rd_ingredient(body, i):
    n, i = rd_varint(body, i)
    slots = []
    for _ in range(n):
        s, i = rd_slot(body, i)
        slots.append(s)
    return slots, i


def parse_declare(body):
    """A 0x6d body -> list of recipe dicts + consumed offset."""
    i = 0
    ncount, i = rd_varint(body, i)
    recipes = []
    for _ in range(ncount):
        typ, i = rd_string(body, i)
        rid, i = rd_string(body, i)
        rec = {"type": typ, "id": rid}
        if typ == "minecraft:crafting_shapeless":
            rec["group"], i = rd_string(body, i)
            rec["category"], i = rd_varint(body, i)
            n, i = rd_varint(body, i)
            rec["ingredients"] = []
            for _ in range(n):
                ing, i = rd_ingredient(body, i)
                rec["ingredients"].append(ing)
            rec["result"], i = rd_slot(body, i)
        elif typ == "minecraft:crafting_shaped":
            rec["width"], i = rd_varint(body, i)
            rec["height"], i = rd_varint(body, i)
            rec["group"], i = rd_string(body, i)
            rec["category"], i = rd_varint(body, i)
            grid = []
            for _col in range(rec["width"]):
                col = []
                for _row in range(rec["height"]):
                    ing, i = rd_ingredient(body, i)
                    col.append(ing)
                grid.append(col)
            rec["grid"] = grid          # grid[col][row]
            rec["result"], i = rd_slot(body, i)
            rec["notif"] = bool(body[i])
            i += 1
        elif typ in ("minecraft:smelting", "minecraft:blasting",
                     "minecraft:smoking", "minecraft:campfire_cooking"):
            rec["group"], i = rd_string(body, i)
            rec["category"], i = rd_varint(body, i)
            rec["ingredient"], i = rd_ingredient(body, i)
            rec["result"], i = rd_slot(body, i)
            rec["exp"] = struct.unpack_from(">f", body, i)[0]
            i += 4
            rec["cook"], i = rd_varint(body, i)
        elif typ == "minecraft:stonecutting":
            rec["group"], i = rd_string(body, i)
            rec["ingredient"], i = rd_ingredient(body, i)
            rec["result"], i = rd_slot(body, i)
        else:
            raise Fail("unexpected recipe type %r" % typ)
        recipes.append(rec)
    return recipes, i


def collect(c, quiet=1.5, timeout=20.0):
    """Read packets until the stream goes quiet, answering keep-alives.
    Returns the list of 0x6d declare_recipes bodies."""
    declares = []
    deadline = time.monotonic() + timeout
    quiet_until = None
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            if quiet_until is not None and time.monotonic() >= quiet_until:
                break
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        quiet_until = time.monotonic() + quiet
        if pid == 0x6D:
            declares.append(body)
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, chunks, presence, chat): tolerated
    return declares


# ---------------- scenarios ----------------

def new_server(script_text, engine=None):
    fd, script = tempfile.mkstemp(prefix="slopcraft-m19-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def sc_declare(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_DECLARE, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M19Declare")
        declares = collect(a)

        check(len(declares) == 1,
              what_prefix + "declare: exactly one 0x6d", "%d" % len(declares))
        body = declares[0]

        # byte-exact against the independently-built expected body
        expected = build_expected(RECIPES)
        check(body == expected,
              what_prefix + "declare: body is byte-exact vs the schema-built "
              "expected (%d bytes)" % len(expected),
              "got %d bytes" % len(body))

        # parse back and assert the structure
        recipes, consumed = parse_declare(body)
        check(len(recipes) == 4,
              what_prefix + "declare: 4 recipes", "%d" % len(recipes))
        check(consumed == len(body),
              what_prefix + "declare: body fully consumed",
              "%d of %d" % (consumed, len(body)))

        r0 = recipes[0]
        check(r0["type"] == "minecraft:crafting_shapeless" and
              r0["id"] == "sloop_a" and r0["group"] == "" and
              r0["category"] == 0,
              what_prefix + "declare: recipe 0 is shapeless sloop_a", "")
        check([[s["itemId"] for s in ing] for ing in r0["ingredients"]] ==
              [[1], [15]] and all(len(ing) == 1 for ing in r0["ingredients"]),
              what_prefix + "declare: shapeless ingredients are [stone],[dirt]",
              str(r0["ingredients"]))
        check(r0["result"]["itemId"] == ITEM["glass"] and
              r0["result"]["count"] == 1,
              what_prefix + "declare: shapeless result is glass x1", "")

        r1 = recipes[1]
        check(r1["type"] == "minecraft:crafting_shaped" and
              r1["id"] == "sloop_b" and r1["width"] == 2 and
              r1["height"] == 2 and r1["notif"] is True,
              what_prefix + "declare: recipe 1 is shaped sloop_b 2x2", "")
        # column-major grid[col][row]; script cells row-major
        # [stone,dirt,stone,glass] -> col0=[stone,stone], col1=[dirt,glass]
        # each grid[col][row] is a one-slot ingredient list
        flat = [ing[0]["itemId"] for col in r1["grid"] for ing in col]
        check(flat == [ITEM["stone"], ITEM["stone"],
                       ITEM["dirt"], ITEM["glass"]],
              what_prefix + "declare: shaped grid is column-major "
              "(stone,stone | dirt,glass)", str(flat))
        check(r1["result"]["itemId"] == ITEM["sand"] and
              r1["result"]["count"] == 1,
              what_prefix + "declare: shaped result is sand x1", "")

        r2 = recipes[2]
        check(r2["type"] == "minecraft:smelting" and r2["id"] == "sloop_c" and
              r2["category"] == 2 and r2["cook"] == 100 and
              abs(r2["exp"] - 0.7) < 1e-6,
              what_prefix + "declare: recipe 2 is smelting sloop_c "
              "(exp 0.7, cook 100)", "")
        check(r2["ingredient"][0]["itemId"] == ITEM["sand"] and
              r2["result"]["itemId"] == ITEM["glass"],
              what_prefix + "declare: smelting sand -> glass", "")

        r3 = recipes[3]
        check(r3["type"] == "minecraft:stonecutting" and
              r3["id"] == "sloop_d" and
              r3["ingredient"][0]["itemId"] == ITEM["stone"] and
              r3["result"]["itemId"] == ITEM["cobblestone"] and
              r3["result"]["count"] == 2,
              what_prefix + "declare: recipe 3 is stonecutting stone -> "
              "cobblestone x2", "")

        passed(what_prefix + "declare: 0x6d byte-exact (4 recipes, one per "
               "family, column-major shaped grid, schema-built match)")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_no_declare(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_NO_DECLARE, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M19NoDeclare")
        declares = collect(a)
        check(len(declares) == 0,
              what_prefix + "no-declare: a script that declares nothing "
              "sends no 0x6d", "%d" % len(declares))
        passed(what_prefix + "no-declare: no 0x6d (g_nrecipes > 0 gate holds)")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def ensure_engines():
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=m6s.REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout, r.stderr))


def main():
    global FAILURES
    ensure_engines()
    steps = [
        ("declare", sc_declare),
        ("vm-declare", lambda: sc_declare(engine="./libslpvm.so",
                                          what_prefix="vm: ")),
        ("no-declare", sc_no_declare),
    ]
    for name, fn in steps:
        try:
            fn()
        except Fail as e:
            FAILURES += 1
            print("[FAIL] %s: %s" % (name, e))
        except Exception as e:
            FAILURES += 1
            print("[FAIL] %s: unexpected %s: %s" % (name, type(e).__name__, e))
    if FAILURES:
        print("\n%d failure(s)" % FAILURES)
        return 1
    print("\nall M19 wire scenarios passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())