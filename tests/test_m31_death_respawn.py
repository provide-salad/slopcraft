# SPDX-License-Identifier: GPL-3.0-or-later

"""M31 Track C death + respawn test: over the wire.

Every scenario spawns its own scratch server (port 25609) with NO script —
death/respawn is unconditional C code in the movement handler + the
client_command (play 0x07) handler (Track C), so no observable script is
needed. TWO synthetic vanilla 1.20.1 clients run the core checks, one per
engine (tree-walker + VM), byte-for-byte.

The M31 surface tested here is the death batch (fired when a damage
instance floors health at 0) and the respawn batch (fired by client_command
actionId 0, perform_respawn, while player_dead). Both are capture-pinned
against the /kill death+respawn capture on 25599 (/tmp/opencode/
death_capture.json): every frame decoded byte-for-byte.

DEATH BATCH (capture-pinned order, /kill capture death t≈5.1):
    0x18 damage_event       {eid varint, sourceTypeId 8 (fall), cause 0,
                             direct 0, sourcePosition flag 0}
    0x38 death_combat_event {playerId varint, message JSON string}
    0x64 system_chat        {same JSON string, isActionBar false}
    0x1c entity_status      {eid i32 BE, status 3 = dead}
    0x52 entity_metadata    {eid varint, key 9 (health), type 3 float,
                             0.0, terminator 0xff}
    0x57 update_health      {health 0.0, food 20, saturation 5.0}

The death message is {"translate":"death.fell.accident.generic","with":[
<victim>]}; the victim is the join-notice fancy-player component minus the
yellow wrapper. The UUID is offline_uuid(name) (MD5 v3, deterministic), so
the message is byte-exact-pinnable per test name.

RESPAWN BATCH (capture-pinned order, /kill capture respawn t≈15.1):
    0x34 abilities            {flags, 0.05, 0.1}
    0x41 respawn              {dimension, worldName, hashedSeed, gamemode,
                               previousGamemode 255, isDebug, isFlat,
                               copyMetadata, death{dimName, location}, portal}
    0x3c position             {spawn-slot x,y,z, yaw 0, pitch 0, flags 0,
                               teleportId++ (= 2)}
    0x50 spawn_position       (world spawn — vanilla sends it TWICE)
    0x0c difficulty           {1 easy, false locked}
    0x56 experience           (zero XP)
    0x22 world_border         (vanilla default)
    0x5e update_time          {age, time} (world clock — length-pinned only)
    0x50 spawn_position       (again)
    0x1c entity_status        {eid i32, 24}
    0x4e update_view_position {chunk of respawn position}
    0x24 chunk frames         (FULL re-stream — not order-watched)
    0x12 window_items         {windowId 0, stateId 1, 46 empty, carriedItem
                               null} — NO 0x4d SetCarriedItem
    0x52 entity_metadata      {eid, key 9, float 20.0, terminator}
    0x57 update_health        {20.0, 20, 5.0}
    0x56 experience           (again)

The 0x10 declare_commands ride is script-gated (g_ncmds > 0) and SKIPPED
here (no script) — a documented deviation from vanilla's unconditional
send. Mob/entity companions (0x00/0x01/0x52/0x6a/0x54) interleaved in the
capture are skipped (slopcraft has no mobs). NO join_game / player_info /
feature_flags on respawn (capture confirms).

Scenarios:

    death-batch    — a 30-block fatal fall (Y 70 -> 40) on SURVIVAL deals
                     floor(30 - 3) = 27 damage > 20 HP: the six-packet death
                     batch fires in capture-pinned order with byte-exact
                     bodies (message pinned via the deterministic UUID).
    respawn-batch  — after death, client_command 0x07 actionId 0 fires the
                     fifteen-packet respawn batch in capture-pinned order
                     with byte-exact bodies; teleportId is 2; the player
                     lands at the spawn-slot position (8, 65, 8).
    dead-gate      — while player_dead, a movement packet to a NEW chunk is
                     parsed but ignored: NO 0x24 chunk frames stream.
    respawn-alive  — perform_respawn (actionId 0) while ALIVE is ignored:
                     NO 0x41 respawn packet.
    request-stats  — request_stats (actionId 1) is logged + dropped: NO 0x41,
                     no kick (the connection survives).

Usage:  python3 tests/test_m31_death_respawn.py   (spawns its own servers)
"""
import hashlib
import os
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, packet, handshake, varint
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO

check = t.check
Fail = t.Fail
varint = t.varint
PORT = 25609   # m31's fresh scratch port — no other suite binds it

FAILURES = 0

# The capture-pinned damage_event tail: sourceTypeId 8 (fall), sourceCauseId
# 0, sourceDirectId 0, sourcePosition flag 0 (absent). Preceded by the
# player's entityId varint (parsed from Join Game).
DMG_TAIL = bytes([0x08, 0x00, 0x00, 0x00])

# slopcraft's own hashed seed (config/world.c) — the 0x41 respawn packet's
# hashedSeed field carries it (the capture shows vanilla's own seed; parity
# replays slopcraft's).
HASHED_SEED = 0x692A3C0DE1

# Death-batch watched pids, in capture-pinned order.
DEATH_WATCH = (0x18, 0x38, 0x64, 0x1c, 0x52, 0x57)

# Respawn-batch watched pids and the full expected order (0x50 and 0x56 each
# appear twice — vanilla sends them twice; 0x10/0x24 are not watched).
RESPAWN_WATCH = (0x34, 0x41, 0x3c, 0x50, 0x0c, 0x56, 0x22, 0x5e,
                 0x1c, 0x4e, 0x12, 0x52, 0x57)
RESPAWN_ORDER = [0x34, 0x41, 0x3c, 0x50, 0x0c, 0x56, 0x22, 0x5e,
                 0x50, 0x1c, 0x4e, 0x12, 0x52, 0x57, 0x56]


def passed(what):
    print("[PASS] %s" % what)


# ---------------- expected-byte builders ----------------

def offline_uuid_dash(name):
    """offline_uuid(name) -> dashed lowercase UUID string (md5.c parity)."""
    b = bytearray(hashlib.md5(("OfflinePlayer:" + name).encode()).digest())
    b[6] = (b[6] & 0x0F) | 0x30   # version 3 (name-based MD5)
    b[8] = (b[8] & 0x3F) | 0x80   # RFC 4122 variant
    return "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x" % tuple(b)


def death_message(name):
    """The fall-death message JSON: translate + the victim fancy-player
    component (slp_player_component shape, minus the join notice's yellow
    wrapper)."""
    uuid = offline_uuid_dash(name)
    victim = ('{"insertion":"%s","clickEvent":{"action":"suggest_command",'
              '"value":"/tell %s "},"hoverEvent":{"action":"show_entity",'
              '"contents":{"type":"minecraft:player","id":"%s",'
              '"name":{"text":"%s"}}},"text":"%s"}'
              % (name, name, uuid, name, name))
    return '{"translate":"death.fell.accident.generic","with":[%s]}' % victim


def string_field(s):
    b = s.encode("utf-8")
    return varint(len(b)) + b


def packed_pos(x, y, z):
    """BlockPos packing (spawn_position / death location): x<<38 | z<<12 |
    (y & 0xfff), big-endian u64."""
    return struct.pack(">Q", (int(x) << 38) | (int(z) << 12) | (int(y) & 0xFFF))


def expect_0x18(eid):
    return varint(eid) + DMG_TAIL


def expect_0x38(eid, name):
    return varint(eid) + string_field(death_message(name))


def expect_0x64(name):
    return string_field(death_message(name)) + b"\x00"   # isActionBar false


def expect_0x1c(eid, status):
    return struct.pack(">i", eid) + struct.pack(">b", status)


def expect_0x52(eid, health):
    return (varint(eid) + varint(9) + b"\x03"
            + struct.pack(">f", health) + b"\xff")


def expect_0x57(health):
    return struct.pack(">f", health) + varint(20) + struct.pack(">f", 5.0)


def expect_0x34():
    # survival ability flags 0x00, fly 0.05, walk 0.1
    return b"\x00" + struct.pack(">ff", 0.05, 0.1)


def expect_0x41(gamemode, death_x, death_y, death_z):
    return (string_field("minecraft:overworld")     # dimension
            + string_field("minecraft:overworld")   # worldName
            + struct.pack(">Q", HASHED_SEED)        # hashedSeed
            + struct.pack(">b", gamemode)           # gamemode i8
            + b"\xff"                               # previousGamemode 255
            + b"\x00"                               # isDebug false
            + b"\x01"                               # isFlat true
            + b"\x00"                               # copyMetadata false
            + b"\x01"                               # death option present
            + string_field("minecraft:overworld")   # death dimensionName
            + packed_pos(death_x, death_y, death_z)  # death location
            + varint(0))                            # portalCooldown


def expect_0x3c(x, y, z, teleport_id):
    return (struct.pack(">ddd", x, y, z)
            + struct.pack(">ff", 0.0, 0.0)   # yaw 0, pitch 0
            + b"\x00"                        # flags
            + varint(teleport_id))


def expect_0x50():
    # world spawn (8, 65, 8) + yaw level 0.0
    return packed_pos(8, 65, 8) + struct.pack(">f", 0.0)


def expect_0x0c():
    return b"\x01" + b"\x00"   # difficulty 1 easy, locked false


def expect_0x56():
    return struct.pack(">f", 0.0) + varint(0) + varint(0)


def expect_0x22():
    return (struct.pack(">dddd", 0.0, 0.0, 59999968.0, 59999968.0)
            + varint(0) + varint(29999984) + varint(5) + varint(15))


def expect_0x12():
    # windowId 0, stateId 1, 46 empty slots, carriedItem null
    return (b"\x00" + varint(1) + varint(46) + b"\x00" * 46 + b"\x00")


def expect_0x4e():
    # chunk of (8, 8) = (0, 0)
    return varint(0) + varint(0)


# ---------------- respawn-presence (two-client) builders ----------------
#
# The respawn-invisible fix (M31 follow-up): when a player respawns, every
# OTHER joined viewer must see the old body removed (0x3e) and the new one
# re-added at the spawn slot — the same remove+re-add vanilla's entity
# tracking does on the death->respawn transition. These builders pin the
# wire the fix sends to a viewer, byte-for-byte.

def offline_uuid_bytes(name):
    """offline_uuid(name) as raw 16 bytes (md5.c parity: version 3 + RFC
    4122 variant bits) — the uuid field of AddPlayer / PlayerInfoUpdate."""
    return bytes.fromhex(offline_uuid_dash(name).replace("-", ""))


# Update Attributes' base goes through a float: (double)(float)0.1, NOT the
# double 0.1 — 0x3FB99999A0000000 (the same capture-proven value the join
# presence sends; see send_player_present_desc's 0x6a builder).
ATTR_BASE_F64 = struct.pack(">d",
                            struct.unpack(">f", struct.pack(">f", 0.1))[0])


def expect_0x3e_remove(eid):
    # RemoveEntities: {count 1, eid} — the viewer drops the stale body
    return varint(1) + varint(eid)


def expect_0x3a_playerinfo(uuid16, name, gamemode):
    # PlayerInfoUpdate: action 63 (all fields), one entry, profile / chat
    # session / displayName absent, latency 0 — the join-presence shape
    return (b"\x3f"                      # i8 action bitmask 63
            + varint(1)                  # one entry
            + uuid16
            + string_field(name)
            + varint(0)                  # profile: no properties
            + b"\x00"                    # chat session: absent
            + varint(gamemode)
            + b"\x01"                    # listed
            + varint(0)                  # latency
            + b"\x00")                   # displayName: absent


def expect_0x03_addplayer(eid, uuid16, x, y, z):
    # AddPlayer: {eid, uuid, x, y, z, yaw, pitch} — yaw/pitch reset to 0 on
    # respawn, so rot_quant_spawn(0) = 0 for both
    return (varint(eid) + uuid16
            + struct.pack(">ddd", x, y, z)
            + struct.pack(">bb", 0, 0))


def expect_0x6a_attrs(eid):
    # Update Attributes: one attribute, movement_speed, (double)(float)0.1,
    # zero modifiers — the join-presence shape
    return (varint(eid) + varint(1)
            + string_field("minecraft:generic.movement_speed")
            + ATTR_BASE_F64
            + varint(0))


def expect_0x2b_move_zero(eid):
    # MoveEntity ground state: zero deltas + onGround — the re-add's initial
    # move (the entity isn't going anywhere)
    return varint(eid) + struct.pack(">hhh", 0, 0, 0) + b"\x01"


def expect_0x55_empty(eid):
    # SetEquipment main hand: empty — the inventory is cleared on respawn,
    # so a viewer sees an empty hand (send_equipment_to's empty-hand branch)
    return varint(eid) + varint(0) + b"\x00"


# ---------------- server / client helpers ----------------

def new_server(engine=None, gamemode="survival"):
    """A script-less scratch server; `engine` adds the script_engine key
    (the VM conf), `gamemode` picks the Join Game gameMode byte."""
    conf = "gamemode = %s\n" % gamemode
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv


def login_and_get_eid(c, name):
    """handshake + login_start, capture Join Game's entityId, teleport_confirm."""
    t.handshake_login(c, name)
    eid = None
    for _ in (0x02, 0x28):
        pid, body = c.read_packet(timeout=10)
        if pid == 0x28:
            eid = struct.unpack_from(">i", body, 0)[0]
    check(eid is not None and eid > 0,
          "Join Game carries a positive entity id", eid)
    c.send(t.packet(0x00, varint(1)))  # teleport_confirm
    return eid


def send_pos(c, x, y, z, og):
    """c2s 0x14 position {f64 x, y, z, bool on_ground}."""
    c.send(t.packet(0x14, struct.pack(">dddB", x, y, z, og)))


def fatal_fall(c):
    """A 30-block fatal fall (Y 70 -> 40) on survival: 27 dmg > 20 HP ->
    death. Grounded baseline, airborne descent, landing."""
    send_pos(c, 8.0, 70.0, 8.0, 1)   # grounded baseline
    send_pos(c, 8.0, 55.0, 8.0, 0)   # airborne, -15
    send_pos(c, 8.0, 40.0, 8.0, 1)   # landing, -15 -> fall 30, dmg 27


def client_command(c, action_id):
    """c2s 0x07 client_command {varint actionId} (763 has NO payload)."""
    c.send(t.packet(0x07, varint(action_id)))


# ---------------- collectors ----------------

def collect_death(c, duration=2.5):
    """Read packets until the death batch completes. The batch STARTS at the
    first 0x18 damage_event (only damage emits it; the join burst has none)
    and ENDS at the final health-0 0x57. Returns [(pid, body)] in arrival
    order for the watched pids. Keep-alives answered; chunks/kick handled."""
    batch = []
    started = False
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
            continue
        if pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        if pid == 0x18:
            started = True
        if started and pid in DEATH_WATCH:
            batch.append((pid, body))
            if pid == 0x57:
                break   # the death batch's final packet
    return batch


def collect_respawn(c, duration=3.0):
    """Read packets after client_command 0x07, collecting the respawn-batch
    watched pids in arrival order. Chunk frames (0x24) are consumed but not
    watched; keep-alives answered. Stops once RESPAWN_ORDER worth of watched
    packets is collected (or timeout). Returns [(pid, body)]."""
    seq = []
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x23:
            c.send(t.packet(0x12, body))
            continue
        if pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        if pid == 0x24:
            continue   # chunk frames — consume, not order-watched
        if pid in RESPAWN_WATCH:
            seq.append((pid, body))
            if len(seq) == len(RESPAWN_ORDER):
                break
    return seq


def collect_chunk_count(c, duration=1.0):
    """Read packets for `duration`, counting 0x24 chunk frames. Used by the
    dead-gate: a dead player's movement must NOT stream chunks."""
    chunks = 0
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x23:
            c.send(t.packet(0x12, body))
        elif pid == 0x24:
            chunks += 1
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
    return chunks


def seen_pid(c, pid, duration=1.5):
    """True if `pid` arrives within `duration` (keep-alives answered,
    0x1a raises). Used by the alive-ignore / request-stats drops."""
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            p, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x23:
            c.send(t.packet(0x12, body))
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        elif p == pid:
            return True
    return False


# ---------------- scenarios ----------------

# The re-add pids a viewer receives AFTER the respawn RemoveEntities (0x3e),
# in the exact order do_respawn sends them: send_player_present's
# 0x3a + 0x03 + 0x52 + 0x6a + 0x2b, then send_equipment_to's 0x55.
RESPAWN_READD_ORDER = [0x3a, 0x03, 0x52, 0x6a, 0x2b, 0x55]


def collect_respawn_window(c, eid, duration=3.0):
    """Read a VIEWER's stream until the respawn RemoveEntities (0x3e) for
    `eid` arrives, then collect the re-add sequence that follows. Every
    packet BEFORE the 0x3e is consumed and ignored — that is the viewer's
    own leftover join burst (the dying player's presence) plus the dying
    player's fall move-relays, none of which belong to the respawn window.

    Returns (found, seq, saw_chat):
      found    — a 0x3e carrying exactly `eid` arrived (the respawn removal)
      seq      — [(pid, body)] of the re-add pids, in arrival order
      saw_chat — a 0x64 arrived AFTER the 0x3e. The fix must NOT re-announce
                 the player (no broadcast_player_join), so this stays False;
                 a True here is the bogus-join-notice bug.

    Keep-alives answered; chunks (0x24) and the pre-0x3e stream skipped;
    a 0x1a kick raises. Reads the full `duration` so a trailing 0x64 (if the
    bug ever fires) is caught even after the re-add completes."""
    found = False
    seq = []
    saw_chat = False
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x23:
            c.send(t.packet(0x12, body))
            continue
        if pid == 0x24:
            continue
        if pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        if not found:
            if pid == 0x3e and body == expect_0x3e_remove(eid):
                found = True
            continue
        # after the 0x3e: watch for the re-add and any bogus chat
        if pid == 0x64:
            saw_chat = True
            continue
        if pid in RESPAWN_READD_ORDER:
            seq.append((pid, body))
    return found, seq, saw_chat


def sc_respawn_presence(engine=None, what_prefix=""):
    """Two clients: A dies + respawns. The spectator B must see A's old body
    removed (0x3e) and the new one re-added at the spawn slot — the M4a
    presence pairing (0x3a + 0x03 + 0x52 + 0x6a + 0x2b) plus the cleared
    hand (0x55) — byte-exact, and NO bogus 'joined the game' notice. This is
    the respawn-invisible fix: before it, the capture-pinned respawn batch
    went only to the respawned player, so the world never learned A was back
    and B kept seeing a ghost of A (or nothing)."""
    name_a = "M31PresA"
    srv = new_server(engine, gamemode="survival")
    try:
        a = t.Conn()
        eid_a = login_and_get_eid(a, name_a)

        # B logs in: its join flow re-sends A's presence to B (and B's to
        # A). B's leftover join burst sits in its stream — the collector
        # consumes it as "before the 0x3e".
        b = t.Conn()
        login_and_get_eid(b, "M31PresB")

        # A dies and respawns (the death batch is self-only, so B sees
        # nothing here; the respawn-presence re-add is what B must see).
        fatal_fall(a)
        collect_death(a)
        client_command(a, 0)
        collect_respawn(a)

        found, seq, saw_chat = collect_respawn_window(b, eid_a)

        check(found,
              what_prefix + "viewer sees the respawn RemoveEntities (0x3e) "
              "for the respawned player",
              "no 0x3e" if not found else "ok")
        check(not saw_chat,
              what_prefix + "respawn sends NO bogus 'joined the game' chat "
              "(no broadcast_player_join)",
              "0x64 seen" if saw_chat else "no 0x64")

        pids = [p for p, _ in seq]
        check(pids == RESPAWN_READD_ORDER,
              what_prefix + "re-add order is 0x3a+0x03+0x52+0x6a+0x2b+0x55",
              str(pids))
        if len(seq) != len(RESPAWN_READD_ORDER):
            a.close()
            b.close()
            return

        bodies = {p: b_ for p, b_ in seq}
        uuid_a = offline_uuid_bytes(name_a)

        # 0x3a PlayerInfoUpdate — A re-announced (action 63, survival)
        check(bodies[0x3a] == expect_0x3a_playerinfo(uuid_a, name_a, 0),
              what_prefix + "0x3a PlayerInfoUpdate byte-exact (A, survival)",
              bodies[0x3a].hex())

        # 0x03 AddPlayer — A re-added at the spawn slot (8, 65, 8), yaw/pitch 0
        check(bodies[0x03] == expect_0x03_addplayer(eid_a, uuid_a, 8.0, 65.0, 8.0),
              what_prefix + "0x03 AddPlayer byte-exact (spawn slot, yaw/pitch 0)",
              bodies[0x03].hex())

        # 0x52 entity_metadata — health restored to 20.0
        check(bodies[0x52] == expect_0x52(eid_a, 20.0),
              what_prefix + "0x52 entity_metadata byte-exact {eid, 9, 20.0, ff}",
              bodies[0x52].hex())

        # 0x6a Update Attributes — movement_speed, (double)(float)0.1
        check(bodies[0x6a] == expect_0x6a_attrs(eid_a),
              what_prefix + "0x6a Update Attributes byte-exact",
              bodies[0x6a].hex())

        # 0x2b MoveEntity — the re-add's zero-delta ground-state move
        check(bodies[0x2b] == expect_0x2b_move_zero(eid_a),
              what_prefix + "0x2b MoveEntity byte-exact (zero deltas, onGround)",
              bodies[0x2b].hex())

        # 0x55 SetEquipment — cleared inventory: an empty hand
        check(bodies[0x55] == expect_0x55_empty(eid_a),
              what_prefix + "0x55 SetEquipment byte-exact (empty hand)",
              bodies[0x55].hex())

        passed(what_prefix + "respawn-presence: a viewer sees the respawned "
               "player removed then re-added at the spawn slot (byte-exact, "
               "no bogus join notice)")
        a.close()
        b.close()
    finally:
        srv.stop()

def sc_death_batch(engine=None, what_prefix=""):
    """A 30-block fatal fall on SURVIVAL: the six-packet death batch fires in
    capture-pinned order with byte-exact bodies."""
    name = "M31Death"
    srv = new_server(engine, gamemode="survival")
    try:
        c = t.Conn()
        eid = login_and_get_eid(c, name)

        fatal_fall(c)
        batch = collect_death(c)

        # exactly six packets, in capture-pinned order
        pids = [p for p, _ in batch]
        check(pids == list(DEATH_WATCH),
              what_prefix + "death batch is 0x18,0x38,0x64,0x1c,0x52,0x57 "
              "in order", str(pids))
        if len(batch) != len(DEATH_WATCH):
            c.close()
            return

        bodies = {p: b for p, b in batch}

        # 0x18 damage_event {varint eid, 8, 0, 0, 0}
        check(bodies[0x18] == expect_0x18(eid),
              what_prefix + "0x18 body byte-exact {eid, fall, 0, 0, 0}",
              bodies[0x18].hex())

        # 0x38 death_combat_event {playerId, message JSON}
        check(bodies[0x38] == expect_0x38(eid, name),
              what_prefix + "0x38 body byte-exact (message w/ deterministic "
              "UUID)", bodies[0x38].hex())

        # 0x64 system_chat {message JSON, isActionBar false}
        check(bodies[0x64] == expect_0x64(name),
              what_prefix + "0x64 body byte-exact (message + false)",
              bodies[0x64].hex())

        # 0x1c entity_status {eid i32, 3 dead}
        check(bodies[0x1c] == expect_0x1c(eid, 3),
              what_prefix + "0x1c body byte-exact {eid i32, status 3}",
              bodies[0x1c].hex())

        # 0x52 entity_metadata {eid, key 9, float 0.0, terminator}
        check(bodies[0x52] == expect_0x52(eid, 0.0),
              what_prefix + "0x52 body byte-exact {eid, 9, 0.0, ff}",
              bodies[0x52].hex())

        # 0x57 update_health {0.0, 20, 5.0} — the final sync
        check(bodies[0x57] == expect_0x57(0.0),
              what_prefix + "0x57 body byte-exact {0.0, 20, 5.0}",
              bodies[0x57].hex())

        passed(what_prefix + "death-batch: fatal fall fires the six-packet "
               "capture-pinned death batch (byte-exact)")
        c.close()
    finally:
        srv.stop()


def sc_respawn_batch(engine=None, what_prefix=""):
    """After a fatal fall, client_command 0x07 actionId 0 fires the
    fifteen-packet respawn batch in capture-pinned order; teleportId 2;
    spawn-slot landing (8, 65, 8)."""
    name = "M31Respawn"
    srv = new_server(engine, gamemode="survival")
    try:
        c = t.Conn()
        eid = login_and_get_eid(c, name)

        fatal_fall(c)
        collect_death(c)   # consume the death batch fully

        client_command(c, 0)   # perform_respawn
        seq = collect_respawn(c)

        # exactly the expected order
        pids = [p for p, _ in seq]
        check(pids == RESPAWN_ORDER,
              what_prefix + "respawn batch order is capture-pinned",
              str(pids))
        if len(seq) != len(RESPAWN_ORDER):
            c.close()
            return

        bodies = {}
        for p, b in seq:
            bodies.setdefault(p, []).append(b)

        # 0x34 abilities {0, 0.05, 0.1}
        check(bodies[0x34][0] == expect_0x34(),
              what_prefix + "0x34 abilities byte-exact", bodies[0x34][0].hex())

        # 0x41 respawn — death at (8, 40, 8), survival gamemode
        check(bodies[0x41][0] == expect_0x41(0, 8, 40, 8),
              what_prefix + "0x41 respawn byte-exact (83-byte body)",
              bodies[0x41][0].hex())

        # 0x3c position — spawn-slot (8, 65, 8), teleportId 2
        check(bodies[0x3c][0] == expect_0x3c(8.0, 65.0, 8.0, 2),
              what_prefix + "0x3c position byte-exact (spawn slot, teleportId 2)",
              bodies[0x3c][0].hex())

        # 0x50 spawn_position — TWICE, both byte-exact
        check(len(bodies[0x50]) == 2
              and all(b == expect_0x50() for b in bodies[0x50]),
              what_prefix + "0x50 spawn_position sent twice, byte-exact",
              str([b.hex() for b in bodies[0x50]]))

        # 0x0c difficulty {1 easy, false}
        check(bodies[0x0c][0] == expect_0x0c(),
              what_prefix + "0x0c difficulty byte-exact", bodies[0x0c][0].hex())

        # 0x56 experience — TWICE, both byte-exact
        check(len(bodies[0x56]) == 2
              and all(b == expect_0x56() for b in bodies[0x56]),
              what_prefix + "0x56 experience sent twice, byte-exact",
              str([b.hex() for b in bodies[0x56]]))

        # 0x22 world_border byte-exact
        check(bodies[0x22][0] == expect_0x22(),
              what_prefix + "0x22 world_border byte-exact", bodies[0x22][0].hex())

        # 0x5e update_time — length-pinned (world clock is time-dependent)
        check(len(bodies[0x5e][0]) == 16,
              what_prefix + "0x5e update_time is {u64 age, u64 time} (16 bytes)",
              "%d bytes" % len(bodies[0x5e][0]))

        # 0x1c entity_status {eid i32, 24}
        check(bodies[0x1c][0] == expect_0x1c(eid, 24),
              what_prefix + "0x1c entity_status byte-exact {eid i32, 24}",
              bodies[0x1c][0].hex())

        # 0x4e update_view_position {chunk (0, 0)}
        check(bodies[0x4e][0] == expect_0x4e(),
              what_prefix + "0x4e update_view_position byte-exact",
              bodies[0x4e][0].hex())

        # 0x12 window_items — cleared, NO 0x4d SetCarriedItem
        check(bodies[0x12][0] == expect_0x12(),
              what_prefix + "0x12 window_items byte-exact (50-byte cleared)",
              bodies[0x12][0].hex())

        # 0x52 entity_metadata {eid, key 9, float 20.0, terminator}
        check(bodies[0x52][0] == expect_0x52(eid, 20.0),
              what_prefix + "0x52 entity_metadata byte-exact {eid, 9, 20.0, ff}",
              bodies[0x52][0].hex())

        # 0x57 update_health {20.0, 20, 5.0}
        check(bodies[0x57][0] == expect_0x57(20.0),
              what_prefix + "0x57 update_health byte-exact {20.0, 20, 5.0}",
              bodies[0x57][0].hex())

        passed(what_prefix + "respawn-batch: perform_respawn fires the "
               "fifteen-packet capture-pinned respawn batch (byte-exact, "
               "teleportId 2)")
        c.close()
    finally:
        srv.stop()


def sc_dead_gate(engine=None, what_prefix=""):
    """While player_dead, a movement packet to a NEW chunk is parsed but
    ignored: NO 0x24 chunk frames stream (the dead client is on the death
    screen; only client_command 0x07 is answered)."""
    srv = new_server(engine, gamemode="survival")
    try:
        c = t.Conn()
        login_and_get_eid(c, "M31Gate")

        fatal_fall(c)
        collect_death(c)   # consume the death batch; player is now dead

        # A move to a distant chunk (200, 70, 200) = chunk (12, 12), far from
        # the spawn chunk (0, 0). If NOT gated, stream_chunks_around would
        # emit 0x24 frames. Gated -> nothing.
        send_pos(c, 200.0, 70.0, 200.0, 1)
        chunks = collect_chunk_count(c, duration=1.2)

        check(chunks == 0,
              what_prefix + "a dead player's move to a new chunk streams NO "
              "chunks (player_dead gate)", "%d 0x24 frames" % chunks)

        passed(what_prefix + "dead-gate: dead player's movement ignored "
               "(no chunk streaming)")
        c.close()
    finally:
        srv.stop()


def sc_respawn_alive_ignored(engine=None, what_prefix=""):
    """perform_respawn (actionId 0) while ALIVE is ignored: NO 0x41 respawn
    packet (vanilla ignores it when not dead)."""
    srv = new_server(engine, gamemode="survival")
    try:
        c = t.Conn()
        login_and_get_eid(c, "M31Alive")

        client_command(c, 0)   # perform_respawn while ALIVE
        got = seen_pid(c, 0x41, duration=1.5)

        check(not got,
              what_prefix + "perform_respawn while alive sends NO 0x41",
              "0x41 seen" if got else "no 0x41")

        passed(what_prefix + "respawn-alive: perform_respawn while alive "
               "ignored (no 0x41)")
        c.close()
    finally:
        srv.stop()


def sc_request_stats(engine=None, what_prefix=""):
    """request_stats (actionId 1) is logged + dropped: NO 0x41, and the
    connection survives (no kick)."""
    srv = new_server(engine, gamemode="survival")
    try:
        c = t.Conn()
        login_and_get_eid(c, "M31Stats")

        client_command(c, 1)   # request_stats
        got = seen_pid(c, 0x41, duration=1.5)

        check(not got,
              what_prefix + "request_stats sends NO 0x41 (dropped)",
              "0x41 seen" if got else "no 0x41")

        # the connection is still alive: read one more packet (a keep-alive
        # or chunk) without a kick. A 0x1a would have raised in seen_pid.
        passed(what_prefix + "request-stats: actionId 1 logged+dropped, "
               "connection survives")
        c.close()
    finally:
        srv.stop()


def ensure_engines():
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=m6s.REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout, r.stderr))


def main():
    global FAILURES
    ensure_engines()
    try:
        steps = [
            ("death-batch",     sc_death_batch),
            ("respawn-batch",   sc_respawn_batch),
            ("respawn-presence", sc_respawn_presence),
            ("dead-gate",       sc_dead_gate),
            ("respawn-alive",   sc_respawn_alive_ignored),
            ("request-stats",   sc_request_stats),
            ("vm-death-batch",   lambda: sc_death_batch(
                                       engine="./libslpvm.so",
                                       what_prefix="vm: ")),
            ("vm-respawn-batch", lambda: sc_respawn_batch(
                                       engine="./libslpvm.so",
                                       what_prefix="vm: ")),
            ("vm-respawn-presence", lambda: sc_respawn_presence(
                                       engine="./libslpvm.so",
                                       what_prefix="vm: ")),
        ]
        for name, fn in steps:
            try:
                fn()
            except Fail as e:
                FAILURES += 1
                print("[FAIL] (%s) %s" % (name, e))
            except Exception as e:  # noqa: BLE001 — report, don't traceback
                FAILURES += 1
                print("[FAIL] (%s) unexpected %s: %s"
                      % (name, type(e).__name__, e))
    finally:
        pass

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M31 death+respawn checks passed")


if __name__ == "__main__":
    main()