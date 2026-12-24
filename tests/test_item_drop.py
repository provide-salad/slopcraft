# SPDX-License-Identifier: GPL-3.0-or-later

"""Workload item 4 — player item drops over the wire.

Every scenario spawns its own scratch server (port 25620); the client
is a synthetic vanilla 1.20.1 that logs in. The join kit seeds five
hotbar stacks — including dirt x64 in slot 38 (inv_seed_kit) — and a
window_click mode 4 (dropClick) drops from them. The mechanism is
capture-proven on vanilla_gm (fresh username dropprobe8, 2026-12-23,
tools/mf_player_drop_probe7.js):

    window_click (play 0x0b, c2s): {windowId u8, stateId varint,
      slot i16, mouseButton i8, mode varint, changedSlots[],
      cursorItem slot}. mode 4 = dropClick:
      button 0 (Q)      -> spawn_entity 0x01 (type 54) at the player's
                           feet + 1.32, entity_metadata 0x52 (item_stack
                           count 1), SetSlot 0x14 with the DECREMENTED
                           stack, stateId +1 (server slot decremented:
                           /give discriminator x5 -> x4).
      button 1 (Ctrl+Q) -> spawn + metadata; the server slot is CLEARED
                           but NO SetSlot rides — the client predicts the
                           empty slot (discriminator: give 1 -> x1).
                           stateId unchanged (no packet => no bump).
    mode 0 + slot -999 (dropSelectedItem) is a vanilla NO-OP.

The spawn's pitch/yaw/headPitch/objectData/velocity are ZEROED (the i16
velocity scale is UNRESOLVED — protocol/1.20.1-entities.md — the same v1
cut M33's loot drops ship). A player drop carries PICKUP_IMMUNITY_MS
(1000 ms) of pickup immunity — slopcraft item entities have no
server-side physics, so without the window a fresh drop at the player's
own feet would be instantly re-collected on the next move packet; the
window is the v1 stand-in for vanilla's thrown-item behaviour. Loot
drops carry immunity 0 (M33 pins immediate collection).

Entity ids are deterministic: the joining player takes id 1, the first
drop id 2 (test_m17b_spawn convention). The objectUUID is 16 random
bytes — checked for length, wildcarded in the byte-exact comparison.
The flat-world spawn is slot 0: (8, 65, 8); the drop rides at
(8, 66.32, 8).

Scenarios:

  drop-one    — Q on the kit's dirt x64 (slot 38): spawn (eid 2, type
                54, pos (8, 66.32, 8), zeroed rotation/velocity, 52-byte
                body, byte-exact with UUID wildcarded) + byte-exact
                metadata (dirt x1) + SetSlot dirt x63 stateId 2.
  vm-drop-one — the same against libslpvm.so (the bytecode engine),
                byte-for-byte with the tree-walker.
  drop-whole  — Ctrl+Q on the same stack: spawn + metadata (dirt x64),
                NO SetSlot (client predicts), stateId stays 1. Then the
                discriminator: past the immunity window the position
                packet re-collects the x64 into the CLEARED slot —
                SetSlot dirt x64 proves the server-side clear.
  immunity    — Q drop, then a position packet IMMEDIATELY: no 0x67
                within the window (the fresh drop is not re-collected).
                Past 1000 ms a position packet collects it: 0x67 + 0x3e
                + SetSlot dirt x64 (63 merged back to 64).
  no-op       — mode 0 slot -999 (dropSelectedItem), mode 4 button 2
                (unknown button), and mode 4 on an EMPTY slot: all
                silent — no spawn, no SetSlot.
  window-id   — windowId 1 (not the player container): ignored, silent.
  malformed   — a truncated window_click body: logged and dropped, the
                connection SURVIVES (a real drop still works after).

Usage:  python3 tests/test_item_drop.py   (spawns its own server)
"""
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, packet, check
import test_m6_survival as m6s    # noqa: E402  ScratchServer
import test_m33_loot as m33       # noqa: E402  wire parsers (the oracle)

check = t.check
Fail = t.Fail

PORT = 25620   # free across the suites (m33 uses 25619, m36 25623)

# The join kit's dirt stack: slot 38 (hotbar #2), x64 (inv_seed_kit
# seeds every kit slot at 64). Registry id 15 = dirt (the SLP_ITEMS
# vocabulary test_m33 pins).
KIT_SLOT = 38
KIT_ITEM = 15

# Flat-world spawn slot 0 (first join on a fresh scratch server): feet
# at (8, 65, 8). The drop rides at feet + DROP_SPAWN_Y_OFFSET 1.32 —
# capture-proven (probe 7: both buttons spawned at feet + 1.32, x/z
# exactly the player's).
SPAWN_X, SPAWN_Y, SPAWN_Z = 8.0, 65.0, 8.0
DROP_Y = SPAWN_Y + 1.32


def passed(what):
    print("[PASS] %s" % what)


# ---------------- scenario plumbing ----------------

def new_server(conf_extra, engine=None):
    conf = conf_extra
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv


def window_click(window_id, state_id, slot, button, mode):
    """A full, real-shaped window_click body: the five fields the drop
    logic reads plus the client's own prediction tail (changedSlots
    empty, cursorItem empty). The server reads the head and stops — the
    tail is ignored (the dispatcher does not require full consumption).
    """
    body = bytes([window_id])
    body += t.varint(state_id)
    body += struct.pack(">h", slot)
    body += struct.pack(">b", button)
    body += t.varint(mode)
    body += t.varint(0)              # changedSlots: none
    body += b"\x00"                  # cursorItem: empty slot
    return t.packet(0x0B, body)


def position_packet(x, y, z):
    """c2s 0x14 position {f64 x, f64 y, f64 z, bool on_ground}."""
    return t.packet(0x14, struct.pack(">ddd", x, y, z) + bytes([1]))


def parse_setslot(body):
    """Decode a SetSlot BODY -> {window, stateId, slot, present, item,
    count, consumed} (the {u8 window, varint stateId, i16 slot, slot}
    shape test_m33's pickup check decodes inline)."""
    window = body[0]
    i = 1
    state, i = m33.rd_varint(body, i)
    slot = struct.unpack_from(">h", body, i)[0]
    i += 2
    present = body[i]
    i += 1
    if not present:
        return {"window": window, "stateId": state, "slot": slot,
                "present": False, "item": None, "count": None,
                "consumed": i}
    item, i = m33.rd_varint(body, i)
    count = body[i]
    i += 1
    _nbt, i = m33.rd_varint(body, i)
    return {"window": window, "stateId": state, "slot": slot,
            "present": True, "item": item, "count": count, "consumed": i}


def expect_spawn_drop(c, sb, prefix, count):
    """The spawn + metadata bundle a player drop must ride: type 54 at
    (SPAWN_X, DROP_Y, SPAWN_Z), zeroed rotation/velocity/objectData,
    52-byte body byte-exact (UUID wildcarded), metadata item_stack of
    the given count."""
    sp = m33.parse_spawn(sb)
    check(sp["eid"] == 2,
          prefix + "spawn entityId is 2 (player=1, first drop=2)",
          sp["eid"])
    check(len(sp["uuid"]) == 16,
          prefix + "spawn UUID is 16 bytes", len(sp["uuid"]))
    check(sp["type"] == 54, prefix + "spawn type is 54 (item)",
          sp["type"])
    check((sp["x"], sp["y"], sp["z"]) == (SPAWN_X, DROP_Y, SPAWN_Z),
          prefix + "spawn position is the player's feet + 1.32",
          (sp["x"], sp["y"], sp["z"]))
    check(sp["pitch"] == 0 and sp["yaw"] == 0 and sp["head"] == 0,
          prefix + "spawn rotation zeroed (v1 cut)",
          (sp["pitch"], sp["yaw"], sp["head"]))
    check(sp["objectData"] == 0,
          prefix + "spawn objectData zeroed", sp["objectData"])
    check((sp["vx"], sp["vy"], sp["vz"]) == (0, 0, 0),
          prefix + "spawn velocity zeroed (v1 cut)",
          (sp["vx"], sp["vy"], sp["vz"]))
    check(sp["consumed"] == len(sb) and len(sb) == 52,
          prefix + "spawn body is 52 bytes, fully consumed",
          "%d of %d" % (sp["consumed"], len(sb)))
    exp = bytearray()
    m33.w_varint(exp, 2)
    exp.extend(b"\x00" * 16)          # UUID placeholder
    m33.w_varint(exp, 54)
    exp.extend(struct.pack(">ddd", SPAWN_X, DROP_Y, SPAWN_Z))
    exp.extend(b"\x00\x00\x00")       # pitch/yaw/headPitch
    m33.w_varint(exp, 0)              # objectData
    exp.extend(struct.pack(">hhh", 0, 0, 0))
    check(sb[:1] == exp[:1] and sb[17:] == exp[17:],
          prefix + "spawn body byte-exact (UUID wildcarded)", sb.hex())

    _, mb = t.read_until(c, lambda p, b: p == 0x52,
                         what=prefix + "item metadata")
    exp_meta = bytes([0x02, 0x08, 0x07, 0x01, KIT_ITEM, count, 0x00,
                      0xFF])
    check(mb == exp_meta,
          prefix + "metadata byte-exact (dirt x%d, eid 2)" % count,
          mb.hex())
    eid2, entries, consumed = m33.parse_metadata(mb)
    check(eid2 == 2 and len(entries) == 1 and
          entries[0] == (8, "item_stack",
                        {"present": True, "itemId": KIT_ITEM,
                         "count": count}),
          prefix + "metadata parses to one item_stack dirt x%d" % count,
          str(entries))
    check(consumed == len(mb),
          prefix + "metadata fully consumed",
          "%d of %d" % (consumed, len(mb)))


def sc_drop_one(engine=None, prefix=""):
    srv = new_server("gamemode = survival\nmotd = item drop\n", engine)
    try:
        c = t.Conn()
        try:
            m33.join_world(c, "ItemDropOne", 0)
            # Q on the kit's dirt x64: mode 4, button 0
            c.send(window_click(0, 1, KIT_SLOT, 0, 4))
            _, sb = t.read_until(c, lambda p, b: p == 0x01,
                                 what=prefix + "item spawn")
            expect_spawn_drop(c, sb, prefix, 1)
            # SetSlot: stateId 1 -> 2, slot 38, dirt x63
            _, ib = t.read_until(c, lambda p, b: p == 0x14,
                                 what=prefix + "SetSlot")
            ss = parse_setslot(ib)
            check(ss["window"] == 0 and ss["stateId"] == 2 and
                  ss["slot"] == KIT_SLOT and ss["present"] and
                  ss["item"] == KIT_ITEM and ss["count"] == 63,
                  prefix + "SetSlot is dirt x63 stateId 2 (server slot "
                  "decremented)", str(ss))
            exp_ss = bytes([0x00, 0x02, 0x00, 0x26, 0x01, 0x0F, 0x3F,
                            0x00])
            check(ib == exp_ss,
                  prefix + "SetSlot byte-exact", ib.hex())
        finally:
            c.close()
        passed(prefix + "drop-one: Q -> spawn(feet+1.32) + metadata + "
               "SetSlot dirt x63 stateId 2")
    finally:
        srv.stop()


def sc_drop_whole():
    srv = new_server("gamemode = survival\nmotd = item drop whole\n")
    try:
        c = t.Conn()
        try:
            m33.join_world(c, "ItemDropWhole", 0)
            # Ctrl+Q on the kit's dirt x64: mode 4, button 1
            c.send(window_click(0, 1, KIT_SLOT, 1, 4))
            _, sb = t.read_until(c, lambda p, b: p == 0x01,
                                 what="item spawn")
            expect_spawn_drop(c, sb, "", 64)
            # NO SetSlot rides — the client predicts the empty slot
            # (capture-proven). Assert silence for 1.0 s.
            win = m33.collect_window(c, 1.0)
            sets = [p for p, _ in win if p == 0x14]
            check(not sets, "drop-whole: NO SetSlot (client predicts the "
                  "clear)", str(sets))
            # Discriminator: past the 1000 ms immunity window a position
            # packet re-collects the x64 into the CLEARED slot — the
            # SetSlot dirt x64 proves the server-side clear (a slot that
            # still held x64 would refuse the merge).
            time.sleep(0.3)
            c.send(position_packet(SPAWN_X, SPAWN_Y, SPAWN_Z))
            _, cb = t.read_until(c, lambda p, b: p == 0x67,
                                 what="collect")
            check(cb == bytes([0x02, 0x01, 0x40]),
                  "drop-whole: collect byte-exact (eid 2, collector 1, "
                  "count 64)", cb.hex())
            _, db = t.read_until(c, lambda p, b: p == 0x3E,
                                 what="destroy")
            check(db == bytes([0x01, 0x02]),
                  "drop-whole: destroy byte-exact (one id, eid 2)",
                  db.hex())
            _, ib = t.read_until(c, lambda p, b: p == 0x14,
                                 what="SetSlot")
            ss = parse_setslot(ib)
            check(ss["window"] == 0 and ss["stateId"] == 2 and
                  ss["slot"] == KIT_SLOT and ss["present"] and
                  ss["item"] == KIT_ITEM and ss["count"] == 64,
                  "drop-whole: SetSlot dirt x64 stateId 2 — the x64 came "
                  "back into the CLEARED slot", str(ss))
        finally:
            c.close()
        passed("drop-whole: Ctrl+Q -> spawn + metadata dirt x64, NO "
               "SetSlot; re-collect proves the server-side clear")
    finally:
        srv.stop()


def sc_immunity():
    srv = new_server("gamemode = survival\nmotd = item drop immunity\n")
    try:
        c = t.Conn()
        try:
            m33.join_world(c, "ItemDropImmunity", 0)
            c.send(window_click(0, 1, KIT_SLOT, 0, 4))
            _, sb = t.read_until(c, lambda p, b: p == 0x01,
                                 what="item spawn")
            check(m33.parse_spawn(sb)["eid"] == 2,
                  "immunity: spawn eid 2",
                  m33.parse_spawn(sb)["eid"])
            t.read_until(c, lambda p, b: p == 0x52,
                         what="item metadata")
            _, ib = t.read_until(c, lambda p, b: p == 0x14,
                                 what="SetSlot")
            check(parse_setslot(ib)["count"] == 63,
                  "immunity: drop-one left dirt x63",
                  parse_setslot(ib)["count"])
            # IMMEDIATELY move: the fresh drop is immune — no collect.
            c.send(position_packet(SPAWN_X, SPAWN_Y, SPAWN_Z))
            win = m33.collect_window(c, 0.5)
            cols = [p for p, _ in win if p == 0x67]
            check(not cols, "immunity: no collect inside the 1000 ms "
                  "window (the fresh drop is not re-collected)",
                  str(cols))
            # Past the window: the position packet collects it.
            time.sleep(0.8)
            c.send(position_packet(SPAWN_X, SPAWN_Y, SPAWN_Z))
            _, cb = t.read_until(c, lambda p, b: p == 0x67,
                                 what="collect")
            check(cb == bytes([0x02, 0x01, 0x01]),
                  "immunity: collect byte-exact (eid 2, collector 1, "
                  "count 1)", cb.hex())
            _, db = t.read_until(c, lambda p, b: p == 0x3E,
                                 what="destroy")
            check(db == bytes([0x01, 0x02]),
                  "immunity: destroy byte-exact (one id, eid 2)",
                  db.hex())
            _, ib2 = t.read_until(c, lambda p, b: p == 0x14,
                                  what="SetSlot")
            ss = parse_setslot(ib2)
            check(ss["stateId"] == 3 and ss["slot"] == KIT_SLOT and
                  ss["present"] and ss["item"] == KIT_ITEM and
                  ss["count"] == 64,
                  "immunity: SetSlot dirt x64 stateId 3 (63 merged back "
                  "to 64)", str(ss))
        finally:
            c.close()
        passed("immunity: fresh drop is not re-collected for 1000 ms, "
               "then collects (63 -> 64)")
    finally:
        srv.stop()


def sc_noop():
    srv = new_server("gamemode = survival\nmotd = item drop noop\n")
    try:
        c = t.Conn()
        try:
            m33.join_world(c, "ItemDropNoop", 0)
            # mode 0 + slot -999 (dropSelectedItem): vanilla NO-OP
            c.send(window_click(0, 1, -999, 0, 0))
            # mode 4 with an unknown button (2): no drop
            c.send(window_click(0, 1, KIT_SLOT, 2, 4))
            # mode 4 on an EMPTY slot (41): nothing to drop
            c.send(window_click(0, 1, 41, 0, 4))
            win = m33.collect_window(c, 1.5)
            bad = [p for p, _ in win if p in (0x01, 0x14, 0x67)]
            check(not bad, "no-op: dropSelectedItem / unknown button / "
                  "empty slot are all silent", str(bad))
        finally:
            c.close()
        passed("no-op: mode 0 slot -999, unknown button, empty slot — "
               "all silent")
    finally:
        srv.stop()


def sc_window_id():
    srv = new_server("gamemode = survival\nmotd = item drop windowid\n")
    try:
        c = t.Conn()
        try:
            m33.join_world(c, "ItemDropWid", 0)
            # windowId 1 is not the player container: ignored
            c.send(window_click(1, 1, KIT_SLOT, 0, 4))
            win = m33.collect_window(c, 1.5)
            bad = [p for p, _ in win if p in (0x01, 0x14, 0x67)]
            check(not bad, "window-id: a click on window 1 drops "
                  "nothing", str(bad))
        finally:
            c.close()
        passed("window-id: windowId != 0 ignored, silent")
    finally:
        srv.stop()


def sc_malformed():
    srv = new_server("gamemode = survival\nmotd = item drop malformed\n")
    try:
        c = t.Conn()
        try:
            m33.join_world(c, "ItemDropBadFmt", 0)
            # truncated window_click: windowId + stateId only — the
            # handler logs "malformed" and drops it; NO kick.
            c.send(t.packet(0x0B, b"\x00" + t.varint(1)))
            # the connection survives: a real drop still works
            c.send(window_click(0, 1, KIT_SLOT, 0, 4))
            _, sb = t.read_until(c, lambda p, b: p == 0x01,
                                 what="spawn after malformed")
            check(m33.parse_spawn(sb)["type"] == 54,
                  "malformed: a real drop works after a truncated "
                  "window_click (no kick)",
                  m33.parse_spawn(sb)["type"])
        finally:
            c.close()
        passed("malformed: truncated window_click dropped, connection "
               "survives")
    finally:
        srv.stop()


def main():
    scenarios = [
        ("drop-one", lambda: sc_drop_one(None, "")),
        ("vm-drop-one", lambda: sc_drop_one("./libslpvm.so", "vm-")),
        ("drop-whole", sc_drop_whole),
        ("immunity", sc_immunity),
        ("no-op", sc_noop),
        ("window-id", sc_window_id),
        ("malformed", sc_malformed),
    ]
    for name, fn in scenarios:
        try:
            fn()
        except Fail as e:
            print("FAIL %s: %s" % (name, e))
            sys.exit(1)
    print("all item-drop checks passed")


if __name__ == "__main__":
    main()