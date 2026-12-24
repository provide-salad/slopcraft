# SPDX-License-Identifier: GPL-3.0-or-later

"""M36 fake-player test: over the wire.

Every scenario spawns its own scratch server running a temp script; the
client is a synthetic vanilla 1.20.1 that logs in. The join-event fires
LAST in the join flow, so a handler's spawn rides in behind the join
batch — clean to observe byte-for-byte.

The M36 surface tested here is the fake-player primitive: a script-owned
"minecraft:player" entity with NO client attached. The ground truth is
the 2026-12-22 two-client capture against vanilla 25599: a joining
player NEVER rides spawn_entity 0x01 — players arrive via the presence
path (PlayerInfoUpdate 0x3a + AddPlayer 0x03 + the companion trio
Entity Metadata 0x52 / Update Attributes 0x6a / initial MoveEntity 0x2b),
the exact sequence send_player_present_desc builds for real players. The
fake player rides that SAME wire, so every client renders it as a player.

Scenarios:

  spawn      — login: the presence sequence for fake player "Bot" at
               (10.5, 70, -20.25), yaw/pitch 0: 0x3a (action 63, uuid =
               offline_uuid("Bot"), name "Bot", gamemode 1, listed),
               0x03 AddPlayer (eid 2 — the player took 1 — uuid, pos,
               zero rotation bytes), 0x52 (index 9, type 3, 20.0), 0x6a
               (movement_speed), 0x2b (zero deltas + onGround).
  vm-spawn   — the same against libslpvm.so (the bytecode engine).
  move       — spawn then move to (11.5, 70, -20.25), yaw 90: MoveEntity
               PosRot 0x2c {eid 2, dx 4096, dy 0, dz 0, yawQ 64, pitchQ 0,
               onGround 1} + the paired Entity Head Rotation 0x42 {eid 2,
               yawQ 64}.
  set_hand   — spawn then set_hand("stone", 1): SetEquipment 0x55 {eid 2,
               slot 0, present 1, itemId 1, count 1, nbtLen 0}.
  despawn    — spawn then despawn: PlayerInfoRemove 0x39 {count 1, uuid}
               + RemoveEntities 0x3e {count 1, eid 2}.
  late_join  — Alice's handler spawns "Bot"; Bob joins AFTER and receives
               Bot's presence re-send (the fake_players_resend_to path) —
               AddPlayer eid 2 with Bot's uuid + position, while Bob's own
               handler (name != Alice) spawns nothing.

Usage:  python3 tests/test_m36_fake_players.py   (spawns its own servers)
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, check, Fail, packet
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO
import test_m3_chunks as m3       # noqa: E402  uvarint, Fail
import test_m4_presence as m4p    # noqa: E402  presence parsers, read_until

check = t.check
Fail = t.Fail

PORT = 25623   # self-spawning suites run one at a time (m17b uses 25590)

FAILURES = 0

# The fake player: name "Bot" at an exactly representable position, yaw /
# pitch 0. The offline UUID is computed the same way md5.c does it
# (java.util.UUID.nameUUIDFromBytes): MD5("OfflinePlayer:"+name) with the
# version-3 + RFC-4122-variant bits — verified against test_md5.c's four
# vectors (Notch/notch/jeb_/Dinnerbone).
FP_NAME = "Bot"
FP_X, FP_Y, FP_Z = 10.5, 70.0, -20.25


def offline_uuid(name):
    """md5.c's offline_uuid, in Python (byte order verified against the
    test_md5.c vectors)."""
    d = bytearray(hashlib.md5(("OfflinePlayer:" + name).encode("utf-8")).digest())
    d[6] = (d[6] & 0x0F) | 0x30   # version 3 (name-based MD5)
    d[8] = (d[8] & 0x3F) | 0x80   # RFC 4122 variant
    return bytes(d)


# The observable scripts. Each runs entirely inside the join handler so
# spawn + manipulation ride in order behind the join batch.
SCRIPT_SPAWN = """on join(p) {
  spawn_fake_player("Bot", 10.5, 70, -20.25, 0, 0)
}
"""

SCRIPT_MOVE = """on join(p) {
  eid = spawn_fake_player("Bot", 10.5, 70, -20.25, 0, 0)
  fake_player_move(eid, 11.5, 70, -20.25, 90, 0)
}
"""

SCRIPT_SET_HAND = """on join(p) {
  eid = spawn_fake_player("Bot", 10.5, 70, -20.25, 0, 0)
  fake_player_set_hand(eid, "stone", 1)
}
"""

SCRIPT_DESPAWN = """on join(p) {
  eid = spawn_fake_player("Bot", 10.5, 70, -20.25, 0, 0)
  fake_player_despawn(eid)
}
"""

# late_join: only Alice's handler spawns, so Bob sees the re-send and
# spawns nothing of his own (no duplicate-UUID confusion).
SCRIPT_LATE_JOIN = """on join(p) {
  if (p.name == "Alice") {
    spawn_fake_player("Bot", 10.5, 70, -20.25, 0, 0)
  }
}
"""

# late_join_hand: Alice spawns Bot AND fills its hand — Bob's re-send
# must carry BOTH the presence sequence and the held item (the
# fake_players_resend_to 0x55 branch, held_item >= 0).
SCRIPT_LATE_JOIN_HAND = """on join(p) {
  if (p.name == "Alice") {
    eid = spawn_fake_player("Bot", 10.5, 70, -20.25, 0, 0)
    fake_player_set_hand(eid, "stone", 1)
  }
}
"""


def passed(what):
    print("[PASS] %s" % what)


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m36-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


# ---------------- presence parsing ----------------

def parse_player_info(body):
    """A 0x3a body -> (action, count, uuid, name, gamemode, listed).
    Wire: {i8 action, varint count, [UUID[16], string name, varint
    propCount, bool chatSession, varint gamemode, bool listed, varint
    latency, bool displayName]}."""
    action = struct.unpack_from(">b", body, 0)[0]
    count, off = m4p.read_varint_at(body, 1)
    uuid = body[off:off + 16]
    off += 16
    nlen, off = m4p.read_varint_at(body, off)
    name = body[off:off + nlen].decode("utf-8")
    off += nlen
    # zero properties
    _, off = m4p.read_varint_at(body, off)
    chat = body[off]; off += 1
    gamemode, off = m4p.read_varint_at(body, off)
    listed = body[off]; off += 1
    return action, count, uuid, name, gamemode, listed


def parse_metadata(body):
    """A 0x52 body -> (eid, [(index, type, value)...], end). Minimal:
    reads the first entry + the 0xff end marker."""
    eid, off = m4p.read_varint_at(body, 0)
    idx, off = m4p.read_varint_at(body, off)
    typ = body[off]; off += 1
    if typ == 3:                      # 4-byte float
        val = struct.unpack_from(">f", body, off)[0]
        off += 4
    else:
        val = None
    end = body[off] if off < len(body) else None
    return eid, (idx, typ, val), end


def parse_attributes(body):
    """A 0x6a body -> (eid, count, first_attr_name, base, modCount)."""
    eid, off = m4p.read_varint_at(body, 0)
    count, off = m4p.read_varint_at(body, off)
    nlen, off = m4p.read_varint_at(body, off)
    name = body[off:off + nlen].decode("utf-8")
    off += nlen
    base = struct.unpack_from(">d", body, off)[0]
    off += 8
    mod, off = m4p.read_varint_at(body, off)
    return eid, count, name, base, mod


def parse_set_equipment(body):
    """A 0x55 body -> (eid, slot, present, item, count, nbtLen).
    Wire: {varint eid, varint slot, u8 present, [varint item, u8 count,
    varint nbtLen]}."""
    eid, off = m4p.read_varint_at(body, 0)
    slot, off = m4p.read_varint_at(body, off)
    present = body[off]; off += 1
    if present:
        item, off = m4p.read_varint_at(body, off)
        count = body[off]; off += 1
        nbt, off = m4p.read_varint_at(body, off)
        return eid, slot, present, item, count, nbt
    return eid, slot, present, None, None, None


def read_presence(c, what_prefix=""):
    """Read the fake player's five presence packets in order; return the
    parsed parts.

    The joiner FIRST receives its OWN presence — broadcast_player_join
    announces the joiner to every conn in the world, which includes the
    joiner itself (observed: the first 0x3a on the stream carries the
    joiner's own uuid). So every read filters by the FAKE player: 0x3a by
    Bot's uuid, the four companions by eid 2 (the joiner took eid 1)."""
    want_uuid = offline_uuid(FP_NAME)
    pid, pi = m4p.read_until(c, lambda pid, b: pid == 0x3a and
                             m4p.pi_update_uuid(b) == want_uuid,
                             what=what_prefix + "player_info 0x3a (Bot)")
    action, count, uuid, name, gm, listed = parse_player_info(pi)
    pid, ap = m4p.read_until(c, lambda pid, b: pid == 0x03 and
                             m4p.add_player(b)[0] == 2,
                             what=what_prefix + "AddPlayer 0x03 (eid 2)")
    eid_a, uuid_a, pos_a, rot_a = m4p.add_player(ap)
    pid, md = m4p.read_until(c, lambda pid, b: pid == 0x52 and
                             m4p.read_varint_at(b, 0)[0] == 2,
                             what=what_prefix + "metadata 0x52 (eid 2)")
    pid, at = m4p.read_until(c, lambda pid, b: pid == 0x6a and
                             m4p.read_varint_at(b, 0)[0] == 2,
                             what=what_prefix + "attributes 0x6a (eid 2)")
    pid, mv = m4p.read_until(c, lambda pid, b: pid == 0x2b and
                             m4p.move_pos(b)[0] == 2,
                             what=what_prefix + "initial move 0x2b (eid 2)")
    return (action, count, uuid, name, gm, listed,
            eid_a, uuid_a, pos_a, rot_a, md, at, mv)


# ---------------- scenarios ----------------

def sc_spawn(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_SPAWN, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M36Spawn")
        (action, count, uuid, name, gm, listed,
         eid_a, uuid_a, pos_a, rot_a, md, at, mv) = read_presence(a)

        want_uuid = offline_uuid(FP_NAME)
        check(action == 63,
              what_prefix + "spawn: player_info action is 63 (all fields)",
              action)
        check(count == 1, what_prefix + "spawn: player_info carries one "
              "entry", count)
        check(uuid == want_uuid,
              what_prefix + "spawn: player_info uuid is offline_uuid('Bot')",
              uuid.hex())
        check(name == FP_NAME,
              what_prefix + "spawn: player_info carries the profile name",
              name)
        check(gm == 1, what_prefix + "spawn: gamemode is creative (1)", gm)
        check(listed == 1, what_prefix + "spawn: listed", listed)

        check(eid_a == 2,
              what_prefix + "spawn: AddPlayer entityId is 2 (player took 1)",
              eid_a)
        check(uuid_a == want_uuid,
              what_prefix + "spawn: AddPlayer uuid matches", uuid_a.hex())
        check(pos_a == (FP_X, FP_Y, FP_Z),
              what_prefix + "spawn: AddPlayer position", pos_a)
        check(rot_a == (0, 0),
              what_prefix + "spawn: AddPlayer rotation bytes are zero",
              rot_a)

        eid_md, entry_md, end_md = parse_metadata(md)
        check(eid_md == 2 and entry_md == (9, 3, 20.0) and end_md == 0xFF,
              what_prefix + "spawn: metadata is (index 9, type 3, 20.0, 0xff)",
              (eid_md, entry_md, end_md))

        eid_at, cnt_at, aname, base, mod = parse_attributes(at)
        check(eid_at == 2 and cnt_at == 1 and
              aname == "minecraft:generic.movement_speed" and mod == 0,
              what_prefix + "spawn: attributes = movement_speed x1, no mods",
              (eid_at, cnt_at, aname, mod))
        # (double)(float)0.1 — vanilla's attribute base goes through a
        # float; the wire shows 0x3FB99999A0000000, not the double 0.1.
        want_base = struct.unpack(">f", struct.pack(">f", 0.1))[0]
        check(struct.pack(">d", base) == struct.pack(">d", want_base),
              what_prefix + "spawn: attribute base is (double)(float)0.1",
              base)

        eid_mv, delta_mv, og_mv = m4p.move_pos(mv)
        check(eid_mv == 2 and delta_mv == (0, 0, 0) and og_mv == 1,
              what_prefix + "spawn: initial MoveEntity is zero deltas + "
              "onGround", (eid_mv, delta_mv, og_mv))

        passed(what_prefix + "spawn: presence byte-exact (0x3a uuid/name/gm, "
               "0x03 eid 2 + pos + zero rot, 0x52/0x6a/0x2b companions)")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_move(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_MOVE, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M36Move")
        # the presence rides first (tolerated), then the move relay.
        pid, pr = m4p.read_until(a, lambda pid, b: pid == 0x2c,
                                 what=what_prefix + "MoveEntity PosRot 0x2c")
        eid, delta, rot, og = m4p.move_posrot(pr)
        # spawn (10.5,...) -> (11.5,...): dx = round(11.5*4096)-round(10.5*4096)
        # = 47104 - 43008 = 4096. yaw 90 -> floor(90*256/360) = 64.
        check(eid == 2, what_prefix + "move: eid is 2", eid)
        check(delta == (4096, 0, 0),
              what_prefix + "move: delta is (4096, 0, 0) (x4096 codec)",
              delta)
        check(rot == (64, 0),
              what_prefix + "move: yawQ 64 (floor(90*256/360)), pitchQ 0",
              rot)
        check(og == 1, what_prefix + "move: onGround", og)

        # the yaw change pairs an Entity Head Rotation 0x42.
        pid, hr = m4p.read_until(a, lambda pid, b: pid == 0x42,
                                 what=what_prefix + "head rotation 0x42")
        eid_h, off = m4p.read_varint_at(hr, 0)
        yq = struct.unpack_from(">b", hr, off)[0]
        check(eid_h == 2 and yq == 64,
              what_prefix + "move: head rotation eid 2, yawQ 64",
              (eid_h, yq))

        passed(what_prefix + "move: PosRot (4096,0,0)/(64,0)/og + paired "
               "0x42 yaw 64")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_set_hand(what_prefix=""):
    srv, script = new_server(SCRIPT_SET_HAND)
    try:
        a = t.Conn()
        t.login_to_play(a, "M36Hand")
        # The joiner's OWN equipment sync (eid 1, empty hand) rides first
        # (vanilla syncs equipment on join — captured twice, packets.c
        # sends it once here). Filter by the fake player's eid.
        pid, eq = m4p.read_until(a, lambda pid, b: pid == 0x55 and
                                 m4p.read_varint_at(b, 0)[0] == 2,
                                 what=what_prefix + "SetEquipment 0x55 (Bot)")
        eid, slot, present, item, count, nbt = parse_set_equipment(eq)
        check(eid == 2, what_prefix + "set_hand: eid is 2", eid)
        check(slot == 0, what_prefix + "set_hand: slot is main hand (0)", slot)
        check(present == 1, what_prefix + "set_hand: present", present)
        check(item == 1, what_prefix + "set_hand: itemId is stone (1)", item)
        check(count == 1, what_prefix + "set_hand: count is 1", count)
        check(nbt == 0, what_prefix + "set_hand: nbtLen is 0", nbt)
        passed(what_prefix + "set_hand: 0x55 {eid 2, slot 0, present 1, "
               "stone x1, no NBT}")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_despawn(what_prefix=""):
    srv, script = new_server(SCRIPT_DESPAWN)
    try:
        a = t.Conn()
        t.login_to_play(a, "M36Despawn")
        pid, pi = m4p.read_until(a, lambda pid, b: pid == 0x39,
                                 what=what_prefix + "PlayerInfoRemove 0x39")
        uuids = m4p.info_remove_uuids(pi)
        check(uuids == [offline_uuid(FP_NAME)],
              what_prefix + "despawn: 0x39 carries Bot's uuid",
              [u.hex() for u in uuids])
        pid, re = m4p.read_until(a, lambda pid, b: pid == 0x3e,
                                 what=what_prefix + "RemoveEntities 0x3e")
        ids = m4p.remove_entities_ids(re)
        check(ids == [2], what_prefix + "despawn: 0x3e carries eid 2", ids)
        passed(what_prefix + "despawn: 0x39 uuid + 0x3e eid 2 (the leave pair)")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_late_join(what_prefix=""):
    srv, script = new_server(SCRIPT_LATE_JOIN)
    try:
        want_uuid = offline_uuid(FP_NAME)
        # Alice joins; her handler spawns Bot. Alice first sees her own
        # presence (eid 1), then Bot's (eid 2).
        alice = t.Conn()
        t.login_to_play(alice, "Alice")
        pid, ap = m4p.read_until(alice, lambda pid, b: pid == 0x03 and
                                 m4p.add_player(b)[0] == 2,
                                 what=what_prefix + "Alice's stream: Bot AddPlayer")
        eid_fp, uuid_fp, pos_fp, _ = m4p.add_player(ap)
        check(eid_fp == 2 and uuid_fp == want_uuid,
              what_prefix + "late_join: Alice sees Bot (eid 2, right uuid)",
              (eid_fp, uuid_fp.hex()))
        alice.close()

        # Bob joins AFTER the spawn; his handler spawns nothing (name !=
        # Alice). He must receive Bot's presence re-send. The re-send
        # emits 0x3a BEFORE 0x03 (send_player_present_desc's order) — read
        # 0x3a first, then 0x03; Bob's OWN presence rides ahead of both.
        bob = t.Conn()
        t.login_to_play(bob, "Bob")
        pid, pi = m4p.read_until(bob, lambda pid, b: pid == 0x3a and
                                 m4p.pi_update_uuid(b) == want_uuid,
                                 what=what_prefix + "Bob's stream: Bot player_info")
        action, count, uuid, name, gm, listed = parse_player_info(pi)
        check(name == FP_NAME,
              what_prefix + "late_join: re-send player_info carries Bot's name",
              name)
        pid, ap = m4p.read_until(bob, lambda pid, b: pid == 0x03 and
                                 m4p.add_player(b)[0] == 2,
                                 what=what_prefix + "Bob's stream: Bot AddPlayer")
        eid_fp, uuid_fp, pos_fp, rot_fp = m4p.add_player(ap)
        check(eid_fp == 2, what_prefix + "late_join: re-send eid is 2", eid_fp)
        check(uuid_fp == want_uuid,
              what_prefix + "late_join: re-send uuid is Bot's", uuid_fp.hex())
        check(pos_fp == (FP_X, FP_Y, FP_Z),
              what_prefix + "late_join: re-send carries Bot's position",
              pos_fp)
        passed(what_prefix + "late_join: Bob sees Bot's presence re-send "
               "(0x3a name + 0x03 eid 2/uuid/pos), spawns nothing of his own")
        bob.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_late_join_hand(what_prefix=""):
    srv, script = new_server(SCRIPT_LATE_JOIN_HAND)
    try:
        want_uuid = offline_uuid(FP_NAME)
        # Alice joins; her handler spawns Bot AND fills its hand. Alice
        # sees her own presence (eid 1), Bot's presence (eid 2), and Bot's
        # 0x55 (wander_broadcast reaches every joined conn, her included).
        alice = t.Conn()
        t.login_to_play(alice, "Alice")
        pid, ap = m4p.read_until(alice, lambda pid, b: pid == 0x03 and
                                 m4p.add_player(b)[0] == 2,
                                 what=what_prefix + "Alice's stream: Bot AddPlayer")
        eid_fp, uuid_fp, pos_fp, _ = m4p.add_player(ap)
        check(eid_fp == 2 and uuid_fp == want_uuid,
              what_prefix + "late_join_hand: Alice sees Bot (eid 2, uuid)",
              (eid_fp, uuid_fp.hex()))
        pid, eq = m4p.read_until(alice, lambda pid, b: pid == 0x55 and
                                 m4p.read_varint_at(b, 0)[0] == 2,
                                 what=what_prefix + "Alice's stream: Bot 0x55")
        eid, slot, present, item, count, nbt = parse_set_equipment(eq)
        check(eid == 2 and present == 1 and item == 1 and count == 1,
              what_prefix + "late_join_hand: Alice sees Bot holding stone",
              (eid, item, count))
        alice.close()

        # Bob joins AFTER; his re-send carries presence AND the held item
        # (fake_players_resend_to's 0x55 branch). The re-send emits 0x03
        # before 0x55, so reading 0x03 then 0x55 matches the order; Bob's
        # own sync (eid 3) is filtered out by the eid-2 predicate.
        bob = t.Conn()
        t.login_to_play(bob, "Bob")
        pid, ap = m4p.read_until(bob, lambda pid, b: pid == 0x03 and
                                 m4p.add_player(b)[0] == 2,
                                 what=what_prefix + "Bob's stream: Bot AddPlayer")
        eid_fp, uuid_fp, pos_fp, rot_fp = m4p.add_player(ap)
        check(eid_fp == 2 and uuid_fp == want_uuid,
              what_prefix + "late_join_hand: Bob sees Bot (eid 2, uuid)",
              (eid_fp, uuid_fp.hex()))
        pid, eq = m4p.read_until(bob, lambda pid, b: pid == 0x55 and
                                 m4p.read_varint_at(b, 0)[0] == 2,
                                 what=what_prefix + "Bob's stream: Bot 0x55")
        eid, slot, present, item, count, nbt = parse_set_equipment(eq)
        check(eid == 2 and present == 1 and item == 1 and count == 1 and
              nbt == 0,
              what_prefix + "late_join_hand: Bob's re-send carries Bot's "
              "stone x1", (eid, present, item, count, nbt))
        passed(what_prefix + "late_join_hand: held-item re-send (0x55) rides "
               "after presence on late join")
        bob.close()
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
        ("spawn", sc_spawn),
        ("vm-spawn", lambda: sc_spawn(engine="./libslpvm.so",
                                      what_prefix="vm: ")),
        ("move", sc_move),
        ("vm-move", lambda: sc_move(engine="./libslpvm.so",
                                    what_prefix="vm: ")),
        ("set_hand", sc_set_hand),
        ("despawn", sc_despawn),
        ("late_join", sc_late_join),
        ("late_join_hand", sc_late_join_hand),
    ]
    for name, fn in steps:
        try:
            fn()
        except (Fail, m3.Fail, m4p.Fail) as e:
            FAILURES += 1
            print("[FAIL] (%s) %s" % (name, e))
        except Exception as e:  # noqa: BLE001 — report, don't traceback
            FAILURES += 1
            print("[FAIL] (%s) unexpected %s: %s"
                  % (name, type(e).__name__, e))

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M36 fake-player checks passed")


if __name__ == "__main__":
    main()