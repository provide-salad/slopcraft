#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""load_vanilla_recipes.py — vanilla datapack recipes -> slopcraft recipe
registrations.

Roadmap item #7's loader half: reads the vanilla server jar's datapack
(/data/minecraft/recipes/*.json — the 1.20.1 jar is a bundler, so the
tables live in the nested META-INF/versions/<v>/server-<v>.jar; a direct
version jar works too) and GENERATES a .slp script of declare_*(...) calls
that the server's recipe registry consumes at script load (M19). Every
joining player is then sent a declare_recipes (play 0x6d) advertising them.

The generated script is SERVER-SIDE registration data: the declare_recipes
wire (0x6d) is built by the M19 registry from these registrations, so the
loader's output DOES ride the wire (unlike loot, which is server-side only).

V1 evaluator semantics (the documented cuts, mirroring the M19 registry
docs in src/packets.c):
  - the four capture-proven families only: crafting_shapeless,
    crafting_shaped, the smelting family (smelting/blasting/smoking/
    campfire_cooking), stonecutting. Everything else (smithing, the
    crafting_special_* / decorated_pot types) is skipped.
  - every ingredient / cell is a SINGLE item: {"item": "minecraft:x"}.
    Tag ingredients, array "alternatives" ingredients, and ingredient
    "count" fields are NOT representable (the wire's multi-slot
    alternatives form is a follow-up) and are skipped loudly.
  - shaped patterns must be FULLY filled (no space cells): the capture
    head has no empty cells, so an empty-cell encoding is not yet
    ground-truth. Patterns with spaces are skipped.
  - only items in the server's vocabulary (SLP_ITEMS, the /give table in
    src/packets.c) are emitted — the declare_* builtins resolve names
    through that table and refuse unknown names loudly, so one
    unresolvable name would make the whole generated script FATAL. The
    vocabulary is parsed from packets.c so the tool tracks it
    automatically (it fails loudly if the table moves).
  - the recipe `group` is always "" (the M19 wire encoder hardcodes it;
    a script-controllable group is a follow-up).

Category mapping (CAPTURE-PROVEN ground truth — decoded byte-exact from
the declare_recipes packet vanilla 25599 sends on join, 2026-12-22):
the wire `category` varint is a function of the recipe TYPE FAMILY and the
datapack `category` string, NOT of the string alone:
    crafting (shaped/shapeless):  building=0  redstone=1  equipment=2  misc=3
    furnace  (smelting family):   food=0      blocks=1    misc=2
    stonecutting: no category field on the wire (the builtin omits it).
An unknown (family, category) pair is skipped loudly — never guessed.

usage:
  python3 tools/load_vanilla_recipes.py                 # default jar + out
  python3 tools/load_vanilla_recipes.py --jar testserver/server.jar \\
      --out scripts/vanilla_recipes.slp
  python3 tools/load_vanilla_recipes.py --selftest      # evaluate known recipes

Exit codes: 0 = success (or selftest passed), 1 = failure (loud).
"""
import argparse
import collections
import io
import json
import os
import re
import sys
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_JAR = os.path.join(REPO, "testserver", "server.jar")
DEFAULT_OUT = os.path.join(REPO, "scripts", "vanilla_recipes.slp")
PACKETS_C = os.path.join(REPO, "src", "packets.c")

RECIPE_PREFIX = "data/minecraft/recipes/"

# Capture-proven wire category mapping (see the module docstring).
CRAFTING_CAT = {"building": 0, "redstone": 1, "equipment": 2, "misc": 3}
FURNACE_CAT = {"food": 0, "blocks": 1, "misc": 2}
FURNACE_KINDS = ("smelting", "blasting", "smoking", "campfire_cooking")
CRAFTING_TYPES = ("minecraft:crafting_shaped", "minecraft:crafting_shapeless")


def fail(msg):
    print("load_vanilla_recipes: %s" % msg, file=sys.stderr)
    sys.exit(1)


# ---------------------------------------------------------------- jar input

def open_recipe_jar(jar_path):
    """Return a ZipFile over the jar that carries data/minecraft/recipes.

    The 1.20.1 server.jar is a bundler: the game resources live in the
    nested META-INF/versions/<v>/server-<v>.jar. A direct version jar is
    opened as-is.
    """
    if not os.path.exists(jar_path):
        fail("jar not found: %s" % jar_path)
    try:
        outer = zipfile.ZipFile(jar_path)
    except zipfile.BadZipFile:
        fail("%s is not a zip jar" % jar_path)
    names = outer.namelist()
    if any(n.startswith(RECIPE_PREFIX) for n in names):
        return outer, jar_path
    nested = [n for n in names
              if re.match(r"META-INF/versions/[^/]+/server-[^/]+\.jar$", n)]
    if not nested:
        fail("%s carries no recipes and no nested version jar "
             "(META-INF/versions/*/server-*.jar)" % jar_path)
    if len(nested) > 1:
        fail("%s carries %d nested version jars — ambiguous"
             % (jar_path, len(nested)))
    try:
        inner = zipfile.ZipFile(io.BytesIO(outer.read(nested[0])))
    except zipfile.BadZipFile:
        fail("nested %s is not a zip jar" % nested[0])
    if not any(n.startswith(RECIPE_PREFIX) for n in inner.namelist()):
        fail("nested %s carries no recipes" % nested[0])
    print("recipe source: %s -> %s" % (jar_path, nested[0]))
    return inner, nested[0]


# ---------------------------------------------------------------- vocabulary

def load_vocabulary():
    """Parse SLP_ITEMS from src/packets.c -> {name: item_id}.

    The registry is the single source of truth for names the clients can
    resolve; the declare_* builtins refuse anything outside it, so the
    loader can only emit what is in it. Fails loudly if the table is not
    where the tool expects (a moved table must not silently empty the
    output).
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


def bare(name):
    """Strip a leading 'minecraft:' namespace from an item name."""
    return name[len("minecraft:"):] if name.startswith("minecraft:") else name


# ---------------------------------------------------------------- evaluator

class Skipped(Exception):
    """A recipe the v1 evaluator cannot represent (loud log).

    `kind` is a coarse category for the generate() summary; the message
    carries the detail.
    """

    def __init__(self, kind, msg):
        super().__init__(msg)
        self.kind = kind


def eval_result(res, vocab):
    """(bare_name, count) for a recipe result, or raise Skipped.

    Accepts the plain-string form ("minecraft:stone", count 1) and the
    {"item": ..., "count": ...} form; count must be an int in 1..64.
    """
    if isinstance(res, str):
        nm = bare(res)
        if nm not in vocab:
            raise Skipped("out-of-vocab",
                          "result %r outside the server vocabulary" % res)
        return nm, 1
    if isinstance(res, dict):
        if not (set(res.keys()) <= {"item", "count"} and "item" in res
                and isinstance(res["item"], str)):
            raise Skipped("result-form",
                          "result is not a plain item (got %r)" % res)
        nm = bare(res["item"])
        if nm not in vocab:
            raise Skipped("out-of-vocab",
                          "result %r outside the server vocabulary" % res["item"])
        c = res.get("count", 1)
        if not isinstance(c, int) or isinstance(c, bool) or not (1 <= c <= 64):
            raise Skipped("result-count",
                          "result count %r outside 1..64" % c)
        return nm, c
    raise Skipped("result-form", "result is not a plain item (got %r)" % res)


def eval_single_item(obj, vocab, what):
    """A single {"item": ...} ingredient -> bare vocab name, or Skipped."""
    if not (isinstance(obj, dict) and set(obj.keys()) == {"item"}
            and isinstance(obj["item"], str)):
        raise Skipped("ingredient-form",
                      "%s is not a single {\"item\": ...} (got %r)" % (what, obj))
    nm = bare(obj["item"])
    if nm not in vocab:
        raise Skipped("out-of-vocab",
                      "%s item %r outside the server vocabulary" % (what, obj["item"]))
    return nm


def eval_recipe(t, vocab, recipe_id):
    """One datapack recipe -> a declare_*(...) line, or raise Skipped."""
    ty = t.get("type")

    # The result is shared by every family.
    res_name, res_count = eval_result(t.get("result"), vocab)

    if ty in CRAFTING_TYPES:
        return eval_crafting(t, vocab, recipe_id, ty, res_name, res_count)
    if ty == "minecraft:stonecutting":
        ing = eval_single_item(t.get("ingredient"), vocab, "ingredient")
        return 'declare_stonecutting("%s", "%s", "%s", %d)' % (
            recipe_id, ing, res_name, res_count)
    kind = ty.split(":", 1)[1] if ":" in ty else ty
    if ty.startswith("minecraft:") and kind in FURNACE_KINDS:
        return eval_furnace(t, vocab, recipe_id, kind, res_name, res_count)
    raise Skipped("unsupported-type", "recipe type %r is not v1-representable" % ty)


def eval_crafting(t, vocab, recipe_id, ty, res_name, res_count):
    cat = CRAFTING_CAT.get(t.get("category"))
    if cat is None:
        raise Skipped("unknown-category",
                      "unknown crafting category %r" % t.get("category"))
    if ty == "minecraft:crafting_shapeless":
        ings = t.get("ingredients")
        if not isinstance(ings, list):
            raise Skipped("ingredient-form", "ingredients is not a list")
        names = [eval_single_item(i, vocab, "ingredient") for i in ings]
        return 'declare_shapeless("%s", %d, "%s", "%s", %d)' % (
            recipe_id, cat, " ".join(names), res_name, res_count)
    # crafting_shaped
    pat = t.get("pattern")
    key = t.get("key")
    if not isinstance(pat, list) or not pat or not all(isinstance(r, str) for r in pat):
        raise Skipped("pattern-form", "pattern is not a list of strings")
    w = len(pat[0])
    h = len(pat)
    if not (1 <= w <= 3 and 1 <= h <= 3):
        raise Skipped("pattern-size", "pattern is %dx%d (v1 wants 1..3)" % (w, h))
    if any(len(r) != w for r in pat):
        raise Skipped("pattern-form", "pattern rows are ragged")
    if any(ch == " " for r in pat for ch in r):
        raise Skipped("empty-cells",
                      "pattern has empty cells (v1 requires every cell filled)")
    if not isinstance(key, dict):
        raise Skipped("key-form", "key is not an object")
    cells = []
    for r in pat:
        for ch in r:
            if ch not in key:
                raise Skipped("key-form", "pattern char %r has no key entry" % ch)
            cells.append(eval_single_item(key[ch], vocab, "key %r" % ch))
    notif = t.get("show_notification", True)
    if not isinstance(notif, bool):
        raise Skipped("notif-form", "show_notification is not a bool")
    return 'declare_shaped("%s", %d, "%s", %d, %d, "%s", %d, %s)' % (
        recipe_id, cat, " ".join(cells), w, h, res_name, res_count,
        "true" if notif else "false")


def eval_furnace(t, vocab, recipe_id, kind, res_name, res_count):
    cat = FURNACE_CAT.get(t.get("category"))
    if cat is None:
        raise Skipped("unknown-category",
                      "unknown furnace category %r" % t.get("category"))
    ing = eval_single_item(t.get("ingredient"), vocab, "ingredient")
    exp = t.get("experience", 0.0)
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp < 0:
        raise Skipped("experience", "experience %r is not a number >= 0" % exp)
    cook = t.get("cookingtime", t.get("cook_time", 0))
    if isinstance(cook, bool) or not isinstance(cook, int) or cook < 0:
        raise Skipped("cooktime", "cookingtime %r is not a whole number >= 0" % cook)
    return 'declare_smelting("%s", "%s", %d, "%s", "%s", %d, %s, %d)' % (
        kind, recipe_id, cat, ing, res_name, res_count, num_lit(exp), cook)


def num_lit(x):
    """A slp-parseable number literal for a float experience value.

    repr() gives the shortest round-trip form (0.1 -> "0.1", 1.0 -> "1.0");
    the slp number parser accepts both. The host casts to f32, matching
    vanilla's f32 experience on the wire.
    """
    if isinstance(x, int):
        return str(x)
    return repr(x)


# ---------------------------------------------------------------- generation

HEADER = """# SPDX-License-Identifier: GPL-3.0-or-later
# vanilla_recipes.slp — GENERATED by tools/load_vanilla_recipes.py from the
# vanilla datapack (/data/minecraft/recipes/ in the server jar). Do NOT edit
# by hand — regenerate with:
#
#     python3 tools/load_vanilla_recipes.py
#
# These declare_* calls fill the server's recipe registry (M19): every
# joining player is sent a declare_recipes (play 0x6d) advertising them.
#
# v1 cuts (see src/packets.c's M19 registry docs): the four capture-proven
# families only (crafting shaped/shapeless, the smelting family,
# stonecutting); every ingredient/cell is a SINGLE item (no tag, no
# "alternatives" array, no ingredient count); shaped patterns must be fully
# filled (no empty cells); the recipe group is always ""; and only items in
# the /give vocabulary (SLP_ITEMS) are emitted.
#
# Wire category mapping — capture-proven from vanilla 25599's declare_recipes
# (a function of type family + datapack category, not the string alone):
#   crafting: building=0 redstone=1 equipment=2 misc=3
#   furnace:  food=0 blocks=1 misc=2
"""


def generate(jar_path, out_path, vocab):
    zf, _ = open_recipe_jar(jar_path)
    names = sorted(n for n in zf.namelist() if n.startswith(RECIPE_PREFIX))
    lines = [HEADER]
    registered = 0
    skip_kinds = collections.Counter()
    bad_json = 0
    for n in names:
        recipe_id = "minecraft:" + os.path.basename(n)[: -len(".json")]
        try:
            t = json.loads(zf.read(n))
        except json.JSONDecodeError as e:
            bad_json += 1
            print("  note: %s is not valid JSON (%s) — skipped" % (recipe_id, e))
            continue
        try:
            lines.append(eval_recipe(t, vocab, recipe_id))
            registered += 1
        except Skipped as e:
            skip_kinds[e.kind] += 1
    if not registered:
        fail("no recipes registered — vocabulary or jar problem?")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("scanned %d recipe files" % len(names))
    print("  registered: %d   skipped: %d   bad JSON: %d"
          % (registered, sum(skip_kinds.values()), bad_json))
    for kind, c in sorted(skip_kinds.items(), key=lambda kv: -kv[1]):
        print("    skip %-18s %d" % (kind, c))
    print("wrote %s" % out_path)
    return registered


# ---------------------------------------------------------------- selftest

# The capture-proven expectations for the recipe loader. The vanilla
# datapack (1.20.1 jar) has exactly ONE recipe whose every item is in the
# current 9-item /give vocabulary: minecraft:stone (smelting cobblestone ->
# stone). The rest of the fixtures are synthetic, exercising the evaluator's
# category mapping and skip logic directly.
SELFTEST_REAL = {
    # recipe_id: (type, expected declare_* line)
    "minecraft:stone": (
        "minecraft:smelting",
        'declare_smelting("smelting", "minecraft:stone", 1, "cobblestone", '
        '"stone", 1, 0.1, 200)'),
}

# Synthetic fixtures: (label, recipe_dict, expected_line_or_None).
# expected None means the recipe must be skipped (loud).
SELFTEST_SYNTH = [
    # category mapping — crafting family
    ("crafting building shapeless",
     {"type": "minecraft:crafting_shapeless", "category": "building",
      "ingredients": [{"item": "minecraft:oak_log"}],
      "result": {"item": "minecraft:oak_planks", "count": 1}},
     'declare_shapeless("minecraft:x", 0, "oak_log", "oak_planks", 1)'),
    ("crafting misc shaped",
     {"type": "minecraft:crafting_shaped", "category": "misc",
      "key": {"#": {"item": "minecraft:stone"}},
      "pattern": ["#"], "result": {"item": "minecraft:dirt"}},
     'declare_shaped("minecraft:x", 3, "stone", 1, 1, "dirt", 1, true)'),
    # category mapping — furnace family
    ("furnace food smoking",
     {"type": "minecraft:smoking", "category": "food",
      "ingredient": {"item": "minecraft:dirt"},
      "result": "minecraft:glass", "experience": 0.1, "cookingtime": 100},
     'declare_smelting("smoking", "minecraft:x", 0, "dirt", "glass", 1, 0.1, 100)'),
    ("furnace misc smelting",
     {"type": "minecraft:smelting", "category": "misc",
      "ingredient": {"item": "minecraft:gravel"},
      "result": {"item": "minecraft:sand", "count": 1},
      "experience": 1, "cookingtime": 200},
     'declare_smelting("smelting", "minecraft:x", 2, "gravel", "sand", 1, 1, 200)'),
    # stonecutting — no category on the wire
    ("stonecutting",
     {"type": "minecraft:stonecutting",
      "ingredient": {"item": "minecraft:stone"},
      "result": {"item": "minecraft:cobblestone", "count": 2}},
     'declare_stonecutting("minecraft:x", "stone", "cobblestone", 2)'),
    # skips
    ("tag ingredient",
     {"type": "minecraft:smelting", "category": "blocks",
      "ingredient": {"tag": "minecraft:smelts_to_glass"},
      "result": "minecraft:glass"}, None),
    ("array/alternatives ingredient",
     {"type": "minecraft:crafting_shapeless", "category": "misc",
      "ingredients": [["minecraft:stone", "minecraft:dirt"]],
      "result": "minecraft:glass"}, None),
    ("shaped empty cells",
     {"type": "minecraft:crafting_shaped", "category": "building",
      "key": {"#": {"item": "minecraft:stone"}},
      "pattern": ["# ", " #"], "result": "minecraft:dirt"}, None),
    ("out-of-vocab item",
     {"type": "minecraft:smelting", "category": "blocks",
      "ingredient": {"item": "minecraft:iron_ingot"},
      "result": "minecraft:stone"}, None),
    ("unknown category",
     {"type": "minecraft:crafting_shapeless", "category": "nonsense",
      "ingredients": [{"item": "minecraft:stone"}],
      "result": "minecraft:dirt"}, None),
    ("unsupported type (smithing)",
     {"type": "minecraft:smithing_trim",
      "ingredient": {"item": "minecraft:stone"},
      "result": "minecraft:dirt"}, None),
]


def selftest(jar_path):
    vocab = load_vocabulary()
    ok = True

    # vocabulary sanity: the nine names + ids the wire tests pin
    for name, item in (("stone", 1), ("grass_block", 14), ("dirt", 15),
                       ("cobblestone", 22), ("oak_planks", 23),
                       ("sand", 44), ("gravel", 48), ("oak_log", 110),
                       ("glass", 166)):
        if vocab.get(name) != item:
            print("[FAIL] vocabulary %s = %r, expected %d"
                  % (name, vocab.get(name), item))
            ok = False

    # real-jar check: the one representable recipe must emit the expected line
    zf, _ = open_recipe_jar(jar_path)
    for recipe_id, (ty, expect) in SELFTEST_REAL.items():
        n = RECIPE_PREFIX + recipe_id.split(":", 1)[1] + ".json"
        if n not in zf.namelist():
            print("[FAIL] %s: recipe missing from jar" % recipe_id)
            ok = False
            continue
        try:
            t = json.loads(zf.read(n))
        except json.JSONDecodeError as e:
            print("[FAIL] %s: bad JSON (%s)" % (recipe_id, e))
            ok = False
            continue
        if t.get("type") != ty:
            print("[FAIL] %s: type %r, expected %r"
                  % (recipe_id, t.get("type"), ty))
            ok = False
            continue
        try:
            got = eval_recipe(t, vocab, recipe_id)
        except Skipped as e:
            print("[FAIL] %s: skipped (%s)" % (recipe_id, e))
            ok = False
            continue
        if got != expect:
            print("[FAIL] %s: got %r, expected %r" % (recipe_id, got, expect))
            ok = False
        else:
            print("[PASS] %s -> %s" % (recipe_id, got))

    # synthetic fixtures: category mapping + skip logic
    for label, recipe, expect in SELFTEST_SYNTH:
        try:
            got = eval_recipe(recipe, vocab, "minecraft:x")
        except Skipped:
            got = None
        if got != expect:
            print("[FAIL] synth %s: got %r, expected %r" % (label, got, expect))
            ok = False
        else:
            print("[PASS] synth %s" % label)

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
                    help="evaluate the known recipes and exit")
    args = ap.parse_args()
    if args.selftest:
        sys.exit(selftest(args.jar))
    vocab = load_vocabulary()
    print("vocabulary: %d names from src/packets.c" % len(vocab))
    generate(args.jar, args.out, vocab)


if __name__ == "__main__":
    main()