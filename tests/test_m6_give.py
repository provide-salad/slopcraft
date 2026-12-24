#!/usr/bin/env python3
"""M6 give suite: /give + the per-connection inventory on the wire.
Since M10 the commands live in scripts/commands.slp — this suite
REQUIRES a server with the script loaded (`make run-scripted`); a
scriptless server fails the preflight loudly.

Runs against the dev server (TARGET_PORT, default 25565). Every shape
below was captured from vanilla 1.20.1 on 25599 (cap_give5/6/7/8) —
including the RAW success component, whose exact brace layout the
first implementation got wrong (a missing closing brace made the
component invalid JSON and the real client dropped the connection;
sc_success now pins the component byte-exactly against a literal
transcribed from the vanilla capture).

Scenarios (edits are global but none of these touch the world except
the scratch-server scenario, which gets its own instance):

  success  — the happy path, byte-exact: "give <me> sand 3" -> one
             0x14 SetSlot (stateId 2, slot 41, sand 44 x3 — the kit
             hotbar 36..40 is full, so new stacks land hotbar-first)
             + the success component pinned against the raw vanilla
             literal. Then: merge (sand 2 -> count 5, stateId 3),
             hotbar fill across slots (stone 100 -> 42 x64 + 43 x36,
             stateId +1 PER PACKET), and the count-1 item component
             with the count key OMITTED (glass 1 -> slot 44, stateId 6).
  a_selector — "@a sand 3": both players get the 0x14; the actor gets
             the success with the target COUNT as a string ("2") and
             the key still "single" (vanilla 1.20.1 quirk); the other
             player gets no 0x64 at all.
  equipment  — a give into a player's HELD slot re-syncs their
             SetEquipment (0x55) to everyone else (captured); a give
             that misses the held slot sends none.
  errors   — every captured error shape: incomplete (bare /give,
             missing item — including for an UNRESOLVED name target,
             which proves resolution happens at execution), notfound
             single (case-sensitive name), invalid pair (>16-char
             name — parse-stage), item.id.invalid prefix rule, count
             parse errors, the 6400 ceiling single, extra-argument
             pair (prefix = typed-to-token, NO appended space), @z /
             @e selector shapes.
  survival — on a scratch survival instance: placement consumes the
             held stack silently; an emptied stack places NOTHING
             (empty hand); a following give MERGES into the emptied
             slot (count 2, not 5) — the observable proof of
             consumption.
"""

import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_m2_login as m2  # noqa: E402  (offline_uuid)
import test_m4_blocks as tb  # noqa: E402  (Conn, login, placement readers)
import test_m6_survival as m6s  # noqa: E402  (ScratchServer)

check, Fail = tb.check, tb.Fail
DEV_PORT = tb.PORT  # 25565 by default


# ---------------- wire helpers ----------------

def cmd(c, s):
    """c2s 0x04 chat_command (same tail as the real client's)."""
    m = s.encode("utf-8")
    body = tb.varint(len(m)) + m
    body += struct.pack(">q", 0) + struct.pack(">q", 0)
    body += tb.varint(0) + b"\x00" * 4
    c.send(tb.packet(0x04, body))


def preflight():
    """M10: the six commands live in scripts/commands.slp — this suite
    REQUIRES a server with the script loaded (`make run-scripted`). A
    scriptless server answers /list with the unknown-command pair;
    say so loudly here instead of failing shape checks by the dozen."""
    c = tb.Conn()
    try:
        tb.login_to_play(c, "Preflight")
        cmd(c, "list")
        blob = ""
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                pid, body = c.read_packet(timeout=1.0)
            except (ConnectionError, TimeoutError):
                break
            if pid == 0x64:
                blob += body.decode("utf-8", "replace")
                if ("commands.list.players" in blob or
                        "command.unknown.command" in blob):
                    break
        if "command.unknown.command" in blob:
            raise Fail("server has NO SCRIPT loaded — the six commands "
                       "live in scripts/commands.slp; restart it with "
                       "'make run-scripted' (M10)")
        if "commands.list.players" not in blob:
            raise Fail("preflight: /list got no scripted reply — is "
                       "scripts/commands.slp loaded at all?")
        print("[PASS] preflight: the server runs scripts/commands.slp")
    finally:
        c.close()


def read_vi(body, i):
    num = shift = 0
    while True:
        b = body[i]
        i += 1
        num |= (b & 0x7F) << shift
        if not b & 0x80:
            return num, i
        shift += 7


def raw64(body):
    """The 0x64 component STRING, un-parsed (for byte-exact pins)."""
    n, i = read_vi(body, 0)
    return body[i:i + n].decode("utf-8")


def comp64(body):
    return json.loads(raw64(body))


def parse_set_slot(body):
    """0x14 -> (stateId, slot, item, count); item None when emptied."""
    check(body[0] == 0, "SetSlot windowId 0", body[0])
    state, i = read_vi(body, 1)
    slot = struct.unpack_from(">h", body, i)[0]
    i += 2
    present = body[i]
    i += 1
    if not present:
        return (state, slot, None, None)
    item, i = read_vi(body, i)
    count = body[i]
    i += 1
    nbt, i = read_vi(body, i)
    check(nbt == 0, "SetSlot NBT empty", nbt)
    return (state, slot, item, count)


def parse_equipment(body):
    """0x55 -> (entity, slot, item, count); item None = empty hand."""
    ent, i = read_vi(body, 0)
    slot, i = read_vi(body, i)
    present = body[i]
    i += 1
    if not present:
        return (ent, slot, None, None)
    item, i = read_vi(body, i)
    count = body[i]
    i += 1
    nbt, i = read_vi(body, i)
    check(nbt == 0, "SetEquipment NBT empty", nbt)
    return (ent, slot, item, count)


def collect(c, seconds, pids):
    """[(pid, body)] for the given packet ids in the window."""
    out = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = tb._pump(c, "give-suite")
        if got is None:
            continue
        if got[0] in pids:
            out.append(got)
    return out


def chats(c, seconds):
    """Every 0x64 component OBJECT in the window."""
    return [comp64(b) for _, b in collect(c, seconds, (0x64,))]


def drain(c, seconds):
    collect(c, seconds, ())


def dashed_uuid(raw):
    h = raw.hex()
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


# ---------------- expected-shape builders ----------------
# Transcribed from the vanilla captures (cap_give5..8), NOT from the
# server source — sc_success additionally pins the raw string.

def first(key, with_=None):
    if with_ is None:
        return {"color": "red", "extra": [{"translate": key}], "text": ""}
    return {"color": "red",
            "extra": [{"translate": key, "with": with_}], "text": ""}


def pcomp(prefix):
    """The prefix component: whole <= 10 chars, else "..." + last 10
    (the vanilla exception-display rule, re-verified on /time query)."""
    if len(prefix) <= 10:
        return {"text": prefix}
    return [{"text": "..."}, {"text": prefix[-10:]}]


def _pre_list(prefix):
    """pcomp() as a flat list (the server inlines the one-or-two
    components directly into extra — captured shapes are flat)."""
    p = pcomp(prefix)
    return p if isinstance(p, list) else [p]


def pair2(typed, prefix, bad):
    """The bad-argument pair's second message."""
    return {"color": "red", "extra": [{"color": "gray",
            "clickEvent": {"action": "suggest_command",
                           "value": "/" + typed},
            "extra": _pre_list(prefix)
                     + [{"underlined": True, "color": "red", "text": bad},
                        {"italic": True, "color": "red",
                         "translate": "command.context.here"}],
            "text": ""}], "text": ""}


def whole2(typed):
    """The whole-input pair's second message (unknown command, @e)."""
    return {"color": "red", "extra": [{"color": "gray",
            "clickEvent": {"action": "suggest_command",
                           "value": "/" + typed},
            "extra": [{"text": ""},
                      {"underlined": True, "color": "red", "text": typed},
                      {"italic": True, "color": "red",
                       "translate": "command.context.here"}],
            "text": ""}], "text": ""}


def inc2(typed, prefix):
    """The incomplete pair's second message (bare prefix, no underline,
    no leading empty)."""
    return {"color": "red", "extra": [{"color": "gray",
            "clickEvent": {"action": "suggest_command",
                           "value": "/" + typed},
            "extra": _pre_list(prefix)
                     + [{"italic": True, "color": "red",
                         "translate": "command.context.here"}],
            "text": ""}], "text": ""}


# The success component, transcribed from the RAW vanilla capture
# (cap_give8: "give CapEmpty glass 2" on 25599) with the name/item/
# count/uuid substituted. The brace layout IS the pin: the first
# implementation put the card's closing brace in the wrong place and
# the real client got kicked on receipt.
SUCCESS_TEMPLATE = (
    '{"translate":"commands.give.success.single","with":["%s",'
    '{"color":"white","hoverEvent":{"action":"show_item","contents":'
    '{"id":"minecraft:%s"%s}},"translate":"chat.square_brackets",'
    '"with":[{"extra":[{"translate":"block.minecraft.%s"}],"text":""}]},'
    '{"insertion":"%s","clickEvent":{"action":"suggest_command",'
    '"value":"/tell %s "},"hoverEvent":{"action":"show_entity",'
    '"contents":{"type":"minecraft:player","id":"%s",'
    '"name":{"text":"%s"}}},"text":"%s"}]}'
)


def success_raw(count, name, item_name, uuid_str):
    """The exact success component string for a single target."""
    cnt = "" if count == 1 else ',"count":%d' % count
    return SUCCESS_TEMPLATE % (count, item_name, cnt, item_name,
                               name, name, uuid_str, name, name)


# ---------------- scenarios ----------------

def sc_success():
    a = tb.Conn()
    try:
        tb.login_to_play(a, "GiveOne")
        drain(a, 2.5)

        # kit: hotbar 36..40 full (stone/cobble/dirt/planks/glass x64),
        # so sand 3 lands in the FIRST EMPTY hotbar slot, 41.
        cmd(a, "give GiveOne sand 3")
        got = collect(a, 1.5, (0x14, 0x64))
        slots = [parse_set_slot(b) for p, b in got if p == 0x14]
        check(slots == [(2, 41, 44, 3)], "sand 3 -> slot 41 x3, state 2",
              slots)
        raws = [raw64(b) for p, b in got if p == 0x64]
        check(len(raws) == 1, "one success message", len(raws))
        uuid_str = dashed_uuid(m2.offline_uuid("GiveOne"))
        want = success_raw(3, "GiveOne", "sand", uuid_str)
        check(raws[0] == want, "success component byte-exact",
              "\n got: %s\nwant: %s" % (raws[0], want))
        json.loads(raws[0])  # and it PARSES (the kick bug's signature)

        # merge into the existing sand stack
        cmd(a, "give GiveOne sand 2")
        slots = [parse_set_slot(b) for p, b in collect(a, 1.2, (0x14,))]
        check(slots == [(3, 41, 44, 5)], "sand 2 merges to x5, state 3",
              slots)

        # hotbar full -> stone 100 fills 42 (64) then 43 (36), stateId
        # increments PER PACKET
        cmd(a, "give GiveOne stone 100")
        slots = [parse_set_slot(b) for p, b in collect(a, 1.2, (0x14,))]
        check(slots == [(4, 42, 1, 64), (5, 43, 1, 36)],
              "stone 100 -> 42 x64 + 43 x36, states 4-5", slots)

        # count 1: the item component OMITS the count key (byte-exact)
        cmd(a, "give GiveOne glass 1")
        got = collect(a, 1.2, (0x14, 0x64))
        slots = [parse_set_slot(b) for p, b in got if p == 0x14]
        check(slots == [(6, 44, 166, 1)], "glass 1 -> slot 44, state 6",
              slots)
        raws = [raw64(b) for p, b in got if p == 0x64]
        want = success_raw(1, "GiveOne", "glass", uuid_str)
        check(len(raws) == 1 and raws[0] == want,
              "count-1 success byte-exact (no count key)", raws)
        print("[PASS] success: byte-exact component, merge, hotbar-then-"
              "main allocation, per-packet stateId, count-1 omission")
    finally:
        a.close()


def sc_a_selector():
    a = tb.Conn()
    b = tb.Conn()
    try:
        tb.login_to_play(a, "SelA")
        drain(a, 2.5)
        tb.login_to_play(b, "SelB")
        drain(b, 2.5)
        drain(a, 1.5)  # SelB's join notices

        cmd(a, "give @a sand 3")
        ga = collect(a, 1.5, (0x14, 0x64))
        gb = collect(b, 1.5, (0x14, 0x64, 0x55))
        sa = [parse_set_slot(x) for p, x in ga if p == 0x14]
        sb = [parse_set_slot(x) for p, x in gb if p == 0x14]
        check(sa == [(2, 41, 44, 3)], "@a: actor's delta", sa)
        check(sb == [(2, 41, 44, 3)], "@a: other player's delta", sb)
        ma = [comp64(x) for p, x in ga if p == 0x64]
        check(len(ma) == 1, "@a: actor gets one success", len(ma))
        check(ma[0]["translate"] == "commands.give.success.single"
              and ma[0]["with"][0] == "3"
              and ma[0]["with"][2] == "2",
              "@a: target count as string, key stays single", ma[0])
        check(not [x for p, x in gb if p in (0x64, 0x55)],
              "@a: the other player gets no message", gb)
        print("[PASS] @a: both deltas, success 'single' with \"2\", "
              "privacy")
    finally:
        a.close()
        b.close()


def sc_equipment_resync():
    a = tb.Conn()
    b = tb.Conn()
    try:
        tb.login_to_play(a, "EqA")
        drain(a, 2.5)
        tb.login_to_play(b, "EqB")
        drain(b, 2.5)
        drain(a, 1.5)

        # B holds hotbar slot 5 (wire 41, empty): the 0x28 relays an
        # empty-hand 0x55 to A. Drain it.
        b.set_carried(5)
        got = collect(a, 1.0, (0x55,))
        check(len(got) == 1
              and parse_equipment(got[0][1]) == (b.entity_id, 0, None, None),
              "hotbar switch relays empty-hand 0x55", got)

        # a give into B's HELD slot re-syncs B's equipment to A (and
        # only A — B is the source). A's own held slot is untouched,
        # so A sends none.
        cmd(a, "give @a sand 3")
        ga = collect(a, 1.5, (0x14, 0x55, 0x64))
        gb = collect(b, 1.5, (0x14, 0x55, 0x64))
        sa = [parse_set_slot(x) for p, x in ga if p == 0x14]
        check(sa == [(2, 41, 44, 3)], "actor's delta", sa)
        eq = [parse_equipment(x) for p, x in ga if p == 0x55]
        check(eq == [(b.entity_id, 0, 44, 3)],
              "held-slot give re-syncs B's equipment to A", eq)
        ma = [comp64(x) for p, x in ga if p == 0x64]
        check(len(ma) == 1 and ma[0]["with"][2] == "2",
              "success with target count", ma)
        sb = [parse_set_slot(x) for p, x in gb if p == 0x14]
        check(sb == [(2, 41, 44, 3)], "B's delta", sb)
        check(not [x for p, x in gb if p in (0x55, 0x64)],
              "B gets no 0x55 (source) and no success", gb)
        print("[PASS] equipment: give into a held slot re-syncs 0x55 to "
              "others only")
    finally:
        a.close()
        b.close()


def sc_errors():
    a = tb.Conn()
    try:
        tb.login_to_play(a, "GiveErr")
        drain(a, 2.5)

        NOTFOUND = first("argument.entity.notfound.player")
        cases = [
            # (input, [expected 0x64 components])
            ("give",
             [first("command.unknown.command"), inc2("give", "give")]),
            ("give GiveErr",
             [first("command.unknown.command"),
              inc2("give GiveErr", "give GiveErr")]),
            # an UNRESOLVED name target still gives the INCOMPLETE
            # shape when the item is missing — resolution happens at
            # execution, after the parse
            ("give Nobody",
             [first("command.unknown.command"),
              inc2("give Nobody", "give Nobody")]),
            ("give giveerr",
             [first("command.unknown.command"),
              inc2("give giveerr", "give giveerr")]),
            # ...and with a full command: single notfound, no pair
            # (case-sensitive: "giveerr" != "GiveErr")
            ("give Nobody stone", [NOTFOUND]),
            ("give giveerr stone", [NOTFOUND]),
            # >16 chars: PARSE-stage invalid pair, even with no item —
            # prefix = typed-to-token verbatim ("give "), bad = token
            # to end
            ("give abcdefghijklmnopqr",
             [first("argument.entity.invalid"),
              pair2("give abcdefghijklmnopqr", "give ",
                    "abcdefghijklmnopqr")]),
            ("give abcdefghijklmnopqr stone",
             [first("argument.entity.invalid"),
              pair2("give abcdefghijklmnopqr stone", "give ",
                    "abcdefghijklmnopqr stone")]),
            ("give Toolongname123456",
             [first("argument.entity.invalid"),
              pair2("give Toolongname123456", "give ",
                    "Toolongname123456")]),
            # item vocabulary: the valid-prefix rule (uppercase ends
            # the prefix; "stOne" keeps "st")
            ("give GiveErr SToNe",
             [first("argument.item.id.invalid", ["minecraft:"]),
              pair2("give GiveErr SToNe", "give GiveErr ", "SToNe")]),
            ("give GiveErr stOne",
             [first("argument.item.id.invalid", ["minecraft:st"]),
              pair2("give GiveErr stOne", "give GiveErr ", "stOne")]),
            # count parse errors fire BEFORE name resolution
            ("give Nobody stone abc",
             [first("parsing.int.expected"),
              pair2("give Nobody stone abc", "give Nobody stone ", "abc")]),
            ("give GiveErr stone abc",
             [first("parsing.int.expected"),
              pair2("give GiveErr stone abc", "give GiveErr stone ", "abc")]),
            ("give GiveErr stone 1.5",
             [first("parsing.int.invalid", ["1.5"]),
              pair2("give GiveErr stone 1.5", "give GiveErr stone ", "1.5")]),
            ("give GiveErr stone 0",
             [first("argument.integer.low", ["1", "0"]),
              pair2("give GiveErr stone 0", "give GiveErr stone ", "0")]),
            # the 6400 ceiling: SINGLE failure message
            ("give GiveErr stone 6401",
             [first("commands.give.failed.toomanyitems",
                    ["6400", {"color": "white",
                              "hoverEvent": {"action": "show_item",
                                             "contents": {"id":
                                              "minecraft:stone",
                                              "count": 6401}},
                              "translate": "chat.square_brackets",
                              "with": [{"extra": [{"translate":
                                       "block.minecraft.stone"}],
                                       "text": ""}]}])]),
            # extra tokens: prefix = typed-to-token verbatim (NO
            # appended space — the first implementation doubled it and
            # truncated to the wrong tail)
            ("give GiveErr stone 5 x",
             [first("command.unknown.argument"),
              pair2("give GiveErr stone 5 x", "give GiveErr stone 5 ", "x")]),
            # selector shapes
            ("give @z",
             [first("argument.entity.selector.unknown", ["@z"]),
              pair2("give @z", "give @", "z")]),
            ("give @e",
             [first("argument.player.entities"),
              whole2("give @e")]),
        ]

        for typed, expected in cases:
            drain(a, 0.6)
            cmd(a, typed)
            got = chats(a, 1.0)
            check(got == expected, "shapes for '/%s'" % typed,
                  "\n got: %s\nwant: %s" % (json.dumps(got),
                                            json.dumps(expected)))
        print("[PASS] errors: %d captured shapes byte-exact" % len(cases))
    finally:
        a.close()


def sc_survival_consumption():
    # M10: the commands live in the script — this scratch server needs
    # it too, or /give answers with the unknown-command pair.
    srv = m6s.ScratchServer("gamemode = survival\n"
                            "script = scripts/commands.slp\n",
                            m6s.SCRATCH_PORT)
    tb.PORT = srv.port
    a = tb.Conn()
    try:
        tb.login_to_play(a, "SurvGive")
        drain(a, 2.5)

        # kit hotbar full -> sand 3 lands in slot 41; hold it
        cmd(a, "give SurvGive sand 3")
        slots = [parse_set_slot(b)
                 for p, b in collect(a, 1.2, (0x14,))]
        check(slots == [(2, 41, 44, 3)], "survival: sand 3 -> slot 41",
              slots)
        a.set_carried(5)
        drain(a, 1.0)

        # place a 3-block tower, one block per stack unit: each click
        # lands the sand on top of the previous one
        for y in (65, 66, 67):
            a.use_item_on(10, y - 1, 8, face=1, click=(0.5, 1.0, 0.5))
            tb.wait_bu(a, (10, y, 8), 112, what="sand placement y=%d" % y)

        # the stack is EMPTY now: a fourth placement is silent (empty
        # hand — the old code's stone fallback is gone)
        a.use_item_on(10, 67, 8, face=1, click=(0.5, 1.0, 0.5))
        tb.expect_no_bu(a, 2.0, "empty-hand placement")

        # and the observable proof of consumption: a give of 2 MERGES
        # into the emptied slot (count 2). Without consumption the
        # slot would still hold 3 and the merge would show 5.
        cmd(a, "give SurvGive sand 2")
        slots = [parse_set_slot(b)
                 for p, b in collect(a, 1.2, (0x14,))]
        check(slots == [(3, 41, 44, 2)],
              "placement consumed the stack (merge shows 2)", slots)
        print("[PASS] survival: placement consumes silently, empty hand "
              "places nothing, merge proves the count")
    finally:
        a.close()
        tb.PORT = DEV_PORT
        srv.stop()


def main():
    try:
        preflight()
    except (Fail, ConnectionError, TimeoutError) as e:
        print("[FAIL] (preflight) %s" % e)
        sys.exit(1)
    scenarios = [("success", sc_success), ("a_selector", sc_a_selector),
                 ("equipment", sc_equipment_resync), ("errors", sc_errors),
                 ("survival_consumption", sc_survival_consumption)]
    print("--- M6 give suite: %d scenarios (port %d) ---"
          % (len(scenarios), DEV_PORT))
    failed = 0
    for name, fn in scenarios:
        try:
            fn()
        except Fail as e:
            failed += 1
            print("[FAIL] (%s) %s" % (name, e))
        except ConnectionError as e:
            failed += 1
            print("[FAIL] (%s) connection: %s" % (name, e))
    if failed:
        print("\n%d scenario(s) failed" % failed)
        sys.exit(1)
    print("\nall M6 give checks passed")


if __name__ == "__main__":
    main()
