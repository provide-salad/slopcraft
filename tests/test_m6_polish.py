# SPDX-License-Identifier: GPL-3.0-or-later

"""M6 polish test: join/leave notices, held-item relay (SetEquipment),
world clock (UpdateTime progression).

Scenarios:

  join_notice  — A is in the world; B joins: A receives the 0x64
                 notice in vanilla's captured form:
                 {"color":"yellow","translate":"multiplayer.player.joined",
                  "with":[{...name..., hover card with B's offline UUID,
                  click-to-/tell}]}. B never hears its OWN join notice.
  leave_notice — B quits: A receives the same component with
                 "multiplayer.player.left".
  equipment    — SetEquipment (s2c 0x55 {varint entityId, varint slot,
                 ItemStack?}) — format capture-pinned against vanilla
                 2026-12-16: 91 02 00 01 01 40 00 = entity, slot 0,
                 present, item 1 (stone), count 64, no NBT.
                   - B joins: A receives B's initial held item (stone);
                     B receives A's initial held item.
                   - B switches hotbar slot (0x28): A receives one 0x55
                     per switch — slot 2 -> dirt (item 15), slot 5
                     (empty) -> present=0, back to 0 -> stone.
                   - The actor never receives their own 0x55.
  time         — ClientboundUpdate_time (s2c 0x5e {i64 age, i64
                 time_of_day}, the fixed-long form of the batch's own
                 0x5e): the join batch still carries {0,0} (test_m2
                 pins it), then the server broadcasts the world clock
                 ~1/s at 20 ticks/s with time_of_day = age % 24000.

Usage:  ./slopcraft &   then   python3 tests/test_m6_polish.py
"""
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t  # noqa: E402  (Conn, login, 0x64 parsing)
import test_m2_login as m2  # noqa: E402  (offline_uuid)

check = t.check

NOTICE_TRANSLATES = ("multiplayer.player.joined", "multiplayer.player.left")


def dashed_uuid(raw):
    """16 bytes -> vanilla's dashed lowercase string form."""
    h = raw.hex()
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


def collect_system_chats(c, seconds, what):
    """Every 0x64 component object in the window (keep-alives and
    chunks handled by the pump; kicks are failures)."""
    objs = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = t._pump(c, what)
        if got is None:
            continue
        if got[0] == 0x64:
            obj, bar = t.parse_system_chat(got[1])
            check(bar == 0, "%s: system chat is not an action bar" % what, bar)
            objs.append(obj)
    return objs


def decode_equipment(body):
    """0x55 {varint entityId, varint slot, stack?} ->
    (entityId, slot, (itemId, count, nbt) | None)."""
    i = 0

    def rv():
        nonlocal i
        n = shift = 0
        while True:
            b = body[i]
            i += 1
            n |= (b & 0x7F) << shift
            if not b & 0x80:
                return n
            shift += 7

    eid = rv()
    slot = rv()
    present = body[i]
    i += 1
    if not present:
        return eid, slot, None
    item = rv()
    count = body[i]
    i += 1
    nbtlen = rv()
    nbt = body[i:i + nbtlen]
    check(i + nbtlen == len(body), "0x55 fully consumed", len(body))
    return eid, slot, (item, count, nbt)


def collect_equipment(c, seconds, what):
    out = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = t._pump(c, what)
        if got is None:
            continue
        if got[0] == 0x55:
            out.append(decode_equipment(got[1]))
    return out


def login_with_entity(c, name):
    """login_to_play + remember the Join Game entityId."""
    t.handshake_login(c, name)
    entity_id = None
    pids = []
    for _ in range(2):
        pid, body = c.read_packet(timeout=10)
        pids.append(pid)
        if pid == 0x28:
            entity_id = struct.unpack_from(">i", body, 0)[0]
    # Set Compression omitted at threshold -1 — vanilla parity.
    check(pids == [0x02, 0x28], "login flow (no Set Compression at -1)",
          str(pids))
    check(entity_id is not None and entity_id > 0, "Join Game entityId",
          entity_id)
    c.send(t.packet(0x00, t.varint(1)))  # teleport_confirm
    return entity_id


def assert_notice(obj, who_name, joined):
    """The notice component matches vanilla's captured shape exactly."""
    check(obj.get("color") == "yellow", "notice is yellow", obj)
    check(obj.get("translate") ==
          ("multiplayer.player.joined" if joined
           else "multiplayer.player.left"),
          "notice translate key", obj)
    entry = obj.get("with", [None])[0]
    check(isinstance(entry, dict), "notice has a with[] entry", obj)
    check(entry.get("text") == who_name, "notice names the player", entry)
    check(entry.get("insertion") == who_name, "notice insertion", entry)
    check(entry.get("clickEvent", {}).get("value") == "/tell %s " % who_name,
          "notice click-to-/tell", entry)
    hover = entry.get("hoverEvent", {})
    check(hover.get("action") == "show_entity", "notice hover is a card",
          hover)
    contents = hover.get("contents", {})
    check(contents.get("type") == "minecraft:player", "hover card type",
          contents)
    check(contents.get("id") == dashed_uuid(m2.offline_uuid(who_name)),
          "hover card carries the offline UUID", contents)
    check(contents.get("name", {}).get("text") == who_name,
          "hover card name", contents)


# ---------------- scenarios ----------------

def sc_join_notice():
    a, b = t.Conn(), t.Conn()
    try:
        t.login_to_play(a, "Anchor")
        t.drain_welcome(a, "join_notice/A")
        t.login_to_play(b, "Newcomer")
        objs = collect_system_chats(a, 2.0, "join_notice/A")
        notices = [o for o in objs if o.get("translate") in NOTICE_TRANSLATES]
        check(len(notices) == 1, "join_notice: exactly one notice", objs)
        assert_notice(notices[0], "Newcomer", joined=True)
        # B's own stream: its welcome may ride, but NEVER its own join
        # notice (the audience predicate excludes the actor).
        b_objs = collect_system_chats(b, 2.0, "join_notice/B")
        check(not any(o.get("translate") in NOTICE_TRANSLATES
                      for o in b_objs),
              "join_notice: B does not hear itself join", b_objs)
        print("[PASS] join_notice: vanilla-shaped joined component to "
              "the world, not to the joiner")
    finally:
        a.close()
        b.close()


def sc_leave_notice():
    a, b = t.Conn(), t.Conn()
    try:
        t.login_to_play(a, "Anchor")
        t.drain_welcome(a, "leave_notice/A")
        t.login_to_play(b, "Newcomer")
        collect_system_chats(a, 1.0, "leave_notice/drain-join")
        b.close()
        objs = collect_system_chats(a, 2.0, "leave_notice/A")
        notices = [o for o in objs if o.get("translate") in NOTICE_TRANSLATES]
        check(len(notices) == 1, "leave_notice: exactly one notice", objs)
        assert_notice(notices[0], "Newcomer", joined=False)
        print("[PASS] leave_notice: vanilla-shaped left component to "
              "the world")
    finally:
        a.close()


def sc_equipment():
    a, b = t.Conn(), t.Conn()
    try:
        ea = login_with_entity(a, "Anchor")
        eb = login_with_entity(b, "Holder2")

        # B joined: A hears B's initial equipment (slot 0 = stone, the
        # inventory's first stack); B hears A's.
        equips_a = collect_equipment(a, 2.0, "equipment/A-join")
        check((eb, 0, (1, 64, b"")) in equips_a,
              "equipment: A sees B's initial held stone", equips_a)
        equips_b = collect_equipment(b, 1.5, "equipment/B-join")
        check((ea, 0, (1, 64, b"")) in equips_b,
              "equipment: B sees A's initial held stone", equips_b)

        # B switches to slot 2 (dirt, item 15): one 0x55 per switch.
        b.send(t.packet(0x28, struct.pack(">h", 2)))
        equips_a = collect_equipment(a, 1.5, "equipment/A-slot2")
        check((eb, 0, (15, 64, b"")) in equips_a,
              "equipment: slot 2 -> dirt broadcast", equips_a)

        # B switches to slot 5 — outside the held table, empty hand:
        # present=0 with nothing after it (vanilla's writeOptional).
        b.send(t.packet(0x28, struct.pack(">h", 5)))
        equips_a = collect_equipment(a, 1.5, "equipment/A-slot5")
        check((eb, 0, None) in equips_a,
              "equipment: empty slot -> present=0", equips_a)

        # Back to stone.
        b.send(t.packet(0x28, struct.pack(">h", 0)))
        equips_a = collect_equipment(a, 1.5, "equipment/A-slot0")
        check((eb, 0, (1, 64, b"")) in equips_a,
              "equipment: back to stone", equips_a)

        # The actor never hears their own 0x55.
        b.send(t.packet(0x28, struct.pack(">h", 1)))
        equips_b = collect_equipment(b, 1.5, "equipment/B-self")
        check(equips_b == [], "equipment: actor hears no self 0x55",
              equips_b)
        print("[PASS] equipment: join sync + per-switch relay + empty "
              "hand + no self-echo, all capture-pinned")
    finally:
        a.close()
        b.close()


def sc_time():
    """The world clock: batch 0x5e stays {0,0} (test_m2 pins it), then
    periodic 0x5e {i64 age, i64 time_of_day} at ~1 Hz / 20 ticks/s."""
    a = t.Conn()
    try:
        t.login_to_play(a, "TimeWatch")
        updates = []  # (mono_ts, age, time_of_day)
        deadline = time.monotonic() + 4.5
        while time.monotonic() < deadline:
            got = t._pump(a, "time")
            if got is None:
                continue
            pid, body = got
            if pid == 0x5e:
                check(len(body) == 16,
                      "0x5e is two fixed 64-bit longs", len(body))
                age, tod = struct.unpack_from(">QQ", body, 0)
                updates.append((time.monotonic(), age, tod))
        check(len(updates) >= 4,
              "batch + at least 3 periodic updates in 4.5 s",
              len(updates))
        check(updates[0][1] == 0 and updates[0][2] == 0,
              "the join batch's UpdateTime is still {0,0}", updates[0])
        # periodic updates: 1 Hz grid, 20 ticks/s. dayTime and age
        # advance together (both from 0) — the DELTA is the invariant,
        # not the absolute: a /time on this server between suite runs
        # offsets dayTime from age, but consecutive updates still move
        # both by the same tick count.
        prev = None
        for ts, age, tod in updates[1:]:
            if prev is not None:
                dt = ts - prev[0]
                d_age = age - prev[1]
                d_tod = tod - prev[2]
                check(0.9 <= dt <= 1.6, "periodic updates ~1/s apart",
                      dt)
                check(15 <= d_age <= 27, "~20 ticks per second", d_age)
                check(d_tod == d_age, "dayTime advances with age",
                      (d_age, d_tod))
            prev = (ts, age, tod)
        print("[PASS] time: batch {0,0} intact, then ~1 Hz UpdateTime "
              "at 20 ticks/s with dayTime locked to age's pace")
    finally:
        a.close()


def main():
    scenarios = [("join_notice", sc_join_notice),
                 ("leave_notice", sc_leave_notice),
                 ("equipment", sc_equipment),
                 ("time", sc_time)]
    failed = 0
    print("--- M6 polish suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (t.Fail, AssertionError) as e:
            failed += 1
            print("[FAIL] (%s) %s" % (name, e))
    if failed:
        print("\n%d scenario(s) failed" % failed)
        sys.exit(1)
    print("\nall M6 polish checks passed")


if __name__ == "__main__":
    main()