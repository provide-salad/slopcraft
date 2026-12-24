#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""load_vanilla_loot.py — vanilla datapack loot tables -> slopcraft loot registrations.

Roadmap item #6's loader half: reads the vanilla server jar's datapack
(/data/minecraft/loot_tables/blocks/*.json — the 1.20.1 jar is a
bundler, so the tables live in the nested META-INF/versions/<v>/server-<v>.jar;
a direct version jar works too) and GENERATES a .slp script of
declare_loot(...) calls that the server's loot registry consumes at
script load (M33).

The generated script is SERVER-SIDE DATA: protocol-763.json has NO loot
packet, so the loader's output never goes on the wire — it only fills
the registry that break-time drop resolution reads.

V1 evaluator semantics (the documented cuts, mirrored in the M33
registry docs):
  - "minecraft:survives_explosion" conditions PASS (nothing explodes
    here); "minecraft:match_tool" with an enchantment predicate and
    "minecraft:table_bonus" FAIL (v1 held items carry no enchantment
    NBT — those branches could never fire anyway). Unknown conditions
    FAIL (loud log).
  - "minecraft:alternatives" entries resolve to their FIRST child that
    yields a drop (vanilla's first-match order).
  - pools must roll exactly 1.0 with bonus_rolls 0.0; anything else is
    skipped loudly (rolls ranges / bonus rolls are not representable).
  - entry "chance" fields are skipped loudly (no chance support);
    counts come from the constant "count" field or a
    "minecraft:set_count" function (constant or {min,max} range).
    Missing count = 1.
  - only blocks AND items in the server's vocabulary (SLP_ITEMS, the
    /give table in src/packets.c) are emitted — declare_loot refuses
    unknown names loudly, so one unresolvable name would make the whole
    generated script FATAL. The vocabulary is parsed from packets.c so
    the tool tracks it automatically (it fails loudly if the table
    moves); blocks outside it are filtered (counted, not logged one by
    one).

usage:
  python3 tools/load_vanilla_loot.py                 # default jar + out
  python3 tools/load_vanilla_loot.py --jar testserver/server.jar \\
      --out scripts/vanilla_loot.slp
  python3 tools/load_vanilla_loot.py --selftest      # evaluate known tables

Exit codes: 0 = success (or selftest passed), 1 = failure (loud).
"""
import argparse
import io
import json
import os
import re
import sys
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_JAR = os.path.join(REPO, "testserver", "server.jar")
DEFAULT_OUT = os.path.join(REPO, "scripts", "vanilla_loot.slp")
PACKETS_C = os.path.join(REPO, "src", "packets.c")

LOOT_PREFIX = "data/minecraft/loot_tables/blocks/"


def fail(msg):
    print("load_vanilla_loot: %s" % msg, file=sys.stderr)
    sys.exit(1)


# ---------------------------------------------------------------- jar input

def open_loot_jar(jar_path):
    """Return a ZipFile over the jar that carries data/minecraft/loot_tables.

    The 1.20.1 server.jar is a bundler: the game resources live in the
    nested META-INF/versions/<v>/server-<v>.jar. A direct version jar
    (testserver/versions/<v>/server-<v>.jar) is opened as-is.
    """
    if not os.path.exists(jar_path):
        fail("jar not found: %s" % jar_path)
    try:
        outer = zipfile.ZipFile(jar_path)
    except zipfile.BadZipFile:
        fail("%s is not a zip jar" % jar_path)
    names = outer.namelist()
    if any(n.startswith(LOOT_PREFIX) for n in names):
        return outer, jar_path
    nested = [n for n in names
              if re.match(r"META-INF/versions/[^/]+/server-[^/]+\.jar$", n)]
    if not nested:
        fail("%s carries no loot_tables and no nested version jar "
             "(META-INF/versions/*/server-*.jar)" % jar_path)
    # The 1.20.1 bundler carries exactly one version jar.
    if len(nested) > 1:
        fail("%s carries %d nested version jars — ambiguous"
             % (jar_path, len(nested)))
    try:
        inner = zipfile.ZipFile(io.BytesIO(outer.read(nested[0])))
    except zipfile.BadZipFile:
        fail("nested %s is not a zip jar" % nested[0])
    if not any(n.startswith(LOOT_PREFIX) for n in inner.namelist()):
        fail("nested %s carries no loot_tables" % nested[0])
    print("loot source: %s -> %s" % (jar_path, nested[0]))
    return inner, nested[0]


# ---------------------------------------------------------------- vocabulary

def load_vocabulary():
    """Parse SLP_ITEMS from src/packets.c -> {name: item_id}.

    The registry is the single source of truth for names the clients can
    resolve; declare_loot refuses anything outside it, so the loader can
    only emit what is in it. Fails loudly if the table is not where the
    tool expects (a moved table must not silently empty the output).
    """
    if not os.path.exists(PACKETS_C):
        fail("packets.c not found: %s" % PACKETS_C)
    with open(PACKETS_C, "r", encoding="utf-8") as f:
        src = f.read()
    m = re.search(r"static const slp_item SLP_ITEMS\[\] = \{(.*?)\};",
                  src, re.S)
    if not m:
        fail("could not find 'static const slp_item SLP_ITEMS[]' in %s"
             % PACKETS_C)
    vocab = {}
    # Each row: { "name", item_id, BLOCK_STATE }
    row = re.compile(r'\{\s*"([^"]+)"\s*,\s*(\d+)\s*,')
    for name, item in row.findall(m.group(1)):
        if name in vocab:
            fail("duplicate vocabulary name %r" % name)
        vocab[name] = int(item)
    if not vocab:
        fail("SLP_ITEMS parsed to an empty vocabulary")
    return vocab


# ---------------------------------------------------------------- evaluator

class Skipped(Exception):
    """A table/pool/entry the v1 evaluator cannot represent (loud log)."""


def eval_conditions(conds):
    """True when every condition passes under v1 semantics.

    survives_explosion passes; enchantment-gated branches (match_tool
    with enchantments, table_bonus) fail — v1 held items carry no
    enchantment NBT. Unknown conditions fail.
    """
    for c in conds or []:
        name = c.get("condition")
        if name == "minecraft:survives_explosion":
            continue
        if name in ("minecraft:match_tool", "minecraft:table_bonus"):
            return False
        raise Skipped("unknown condition %r" % name)
    return True


def parse_count(entry):
    """(min, max) for an item entry's count, or raise Skipped.

    Sources, in order: the set_count function, the constant/dict
    "count" field. A missing count is 1 (vanilla's default).
    """
    for fn in entry.get("functions", []):
        if fn.get("function") == "minecraft:set_count":
            return count_spec(fn.get("count"))
    if "count" in entry:
        return count_spec(entry["count"])
    return (1, 1)


def count_spec(spec):
    if isinstance(spec, int):
        return (spec, spec)
    if isinstance(spec, dict):
        mn = spec.get("min")
        mx = spec.get("max", mn)
        if isinstance(mn, int) and isinstance(mx, int):
            return (mn, mx)
    raise Skipped("unrepresentable count %r" % spec)


def eval_entry(entry, vocab):
    """Resolve one pool entry -> list of (item_name, min, max) or [].

    Raises Skipped for anything the v1 evaluator cannot represent.
    """
    etype = entry.get("type")
    if etype == "minecraft:empty":
        return []
    if etype == "minecraft:item":
        if not eval_conditions(entry.get("conditions")):
            return []
        if "chance" in entry:
            raise Skipped("entry chance (no chance support)")
        name = entry.get("name", "")
        short = name.split(":", 1)[1] if ":" in name else name
        if short not in vocab:
            raise Skipped("item %r outside the server vocabulary" % name)
        mn, mx = parse_count(entry)
        if not (1 <= mn <= 64 and 1 <= mx <= 64 and mn <= mx):
            raise Skipped("count range %d..%d outside 1..64" % (mn, mx))
        return [(short, mn, mx)]
    if etype == "minecraft:alternatives":
        for child in entry.get("children", []):
            try:
                got = eval_entry(child, vocab)
            except Skipped as e:
                # A child the evaluator cannot represent does not sink
                # the alternatives — vanilla would pick another branch;
                # log and move on (loud, not fatal).
                print("  note: alternatives child skipped: %s" % e)
                continue
            if got:
                return got
        return []
    raise Skipped("entry type %r" % etype)


def eval_table(table, vocab):
    """A whole loot table -> list of (item_name, min, max), or [].

    Raises Skipped when a pool cannot be represented at all.
    """
    drops = []
    for pool in table.get("pools", []):
        if not eval_conditions(pool.get("conditions")):
            continue
        rolls = pool.get("rolls")
        if not (isinstance(rolls, float) and rolls == 1.0):
            raise Skipped("rolls %r (v1 rolls exactly 1.0)" % rolls)
        if pool.get("bonus_rolls", 0.0) != 0.0:
            raise Skipped("bonus_rolls %r (v1 supports 0.0)"
                          % pool.get("bonus_rolls"))
        pool_drops = []
        for entry in pool.get("entries", []):
            try:
                pool_drops.extend(eval_entry(entry, vocab))
            except Skipped as e:
                print("  note: pool entry skipped: %s" % e)
        drops.extend(pool_drops)
    return drops


# ---------------------------------------------------------------- generation

HEADER = """# SPDX-License-Identifier: GPL-3.0-or-later
# vanilla_loot.slp — GENERATED by tools/load_vanilla_loot.py from the
# vanilla datapack (/data/minecraft/loot_tables/blocks/ in the server
# jar). Do NOT edit by hand — regenerate with:
#
#     python3 tools/load_vanilla_loot.py
#
# These declare_loot calls fill the server's loot registry (M33): when
# a survival player breaks a block, the server rolls its table's drops
# and spawns them as item entities (spawn_entity 0x01 type 54 +
# entity_metadata 0x52 item_stack; collect 0x67; removal 0x3e). Loot
# tables are server-side — protocol-763.json has NO loot packet, so
# nothing here goes on the wire.
#
# v1 cuts (see src/packets.c's M33 registry docs): count ranges only
# (uniform roll in [min,max]); no chance/weight pools, no enchantment
# conditions (silk touch / fortune — v1 held items carry no enchantment
# NBT), no roll ranges; drops land at the block center with zeroed
# velocity; no despawn timer; no partial-stack pickup.
"""


def generate(jar_path, out_path, vocab):
    zf, _ = open_loot_jar(jar_path)
    names = sorted(n for n in zf.namelist() if n.startswith(LOOT_PREFIX))
    lines = [HEADER]
    registered = 0
    in_vocab = 0
    no_drops = 0
    for n in names:
        block = os.path.basename(n)[: -len(".json")]
        if block not in vocab:
            continue  # filtered: outside the server vocabulary
        in_vocab += 1
        try:
            table = json.loads(zf.read(n))
        except json.JSONDecodeError as e:
            print("  note: %s is not valid JSON (%s) — skipped" % (block, e))
            continue
        try:
            drops = eval_table(table, vocab)
        except Skipped as e:
            print("  note: %s skipped: %s" % (block, e))
            continue
        if not drops:
            no_drops += 1
            print("  note: %s has no representable drops" % block)
            continue
        tokens = " ".join("%s:%d:%d" % (item, mn, mx)
                          for item, mn, mx in drops)
        lines.append('declare_loot("%s", "minecraft:%s", "%s")'
                     % (block, block, tokens))
        registered += 1
    if not registered:
        fail("no loot tables registered — vocabulary or jar problem?")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("scanned %d block loot tables" % len(names))
    print("  in vocabulary: %d   registered: %d   no-drops: %d"
          % (in_vocab, registered, no_drops))
    print("  filtered (outside vocabulary): %d" % (len(names) - in_vocab))
    print("wrote %s" % out_path)
    return registered


# ---------------------------------------------------------------- selftest

# The capture-confirmed expectations for the nine vocabulary blocks
# (vanilla_gm dig ground truth + the jar's tables, 2026-12-22):
# grass_block drops DIRT (the captured drop was dirt id 15), stone drops
# cobblestone, glass drops nothing (its pool is silk-touch gated).
SELFTEST_EXPECT = {
    "dirt":         [("dirt", 1, 1)],
    "stone":        [("cobblestone", 1, 1)],
    "grass_block":  [("dirt", 1, 1)],
    "cobblestone":  [("cobblestone", 1, 1)],
    "oak_planks":   [("oak_planks", 1, 1)],
    "sand":         [("sand", 1, 1)],
    "gravel":       [("gravel", 1, 1)],
    "oak_log":      [("oak_log", 1, 1)],
    "glass":        [],
}


def selftest(jar_path):
    vocab = load_vocabulary()
    zf, _ = open_loot_jar(jar_path)
    ok = True
    for block, expect in SELFTEST_EXPECT.items():
        n = LOOT_PREFIX + block + ".json"
        if n not in zf.namelist():
            print("[FAIL] %s: table missing from jar" % block)
            ok = False
            continue
        try:
            got = eval_table(json.loads(zf.read(n)), vocab)
        except Skipped as e:
            print("[FAIL] %s: %s" % (block, e))
            ok = False
            continue
        if got != expect:
            print("[FAIL] %s: got %r, expected %r" % (block, got, expect))
            ok = False
        else:
            print("[PASS] %s -> %r" % (block, got))
    # vocabulary sanity: the nine names + ids the wire tests pin
    for name, item in (("stone", 1), ("grass_block", 14), ("dirt", 15),
                       ("cobblestone", 22), ("oak_planks", 23),
                       ("sand", 44), ("gravel", 48), ("oak_log", 110),
                       ("glass", 166)):
        if vocab.get(name) != item:
            print("[FAIL] vocabulary %s = %r, expected %d"
                  % (name, vocab.get(name), item))
            ok = False
    if ok:
        print("selftest passed")
        return 0
    print("selftest FAILED")
    return 1


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jar", default=DEFAULT_JAR,
                    help="server jar (bundler or direct version jar)")
    ap.add_argument("--out", default=DEFAULT_OUT,
                    help="output .slp script")
    ap.add_argument("--selftest", action="store_true",
                    help="evaluate the known tables and exit")
    args = ap.parse_args()
    if args.selftest:
        sys.exit(selftest(args.jar))
    vocab = load_vocabulary()
    print("vocabulary: %d names from src/packets.c" % len(vocab))
    generate(args.jar, args.out, vocab)


if __name__ == "__main__":
    main()