# SPDX-License-Identifier: GPL-3.0-or-later

"""M33 loot-table registration + item drops test: over the wire.

Every scenario spawns its own scratch server (port 25619) running a
temp script; the client is a synthetic vanilla 1.20.1 that logs in. A
script's top-level `declare_loot` calls register the server's loot
registry at load; when a SURVIVAL player breaks a registered block, the
server rolls the table's drops and spawns them as item entities.

The wire is the capture-proven 1.20.1 shape from the controlled
vanilla_gm survival drop capture (2026-12-22, decoded byte-exact with
tools/decode_packet.js — 53/53 and 9/9 bytes, both round-trips exact):

    spawn_entity (play 0x01): {entityId varint, objectUUID 16B, type
      varint (54 = item), x/y/z f64 BE, pitch/yaw/headPitch i8,
      objectData varint, velocityX/Y/Z i16}
    entity_metadata (play 0x52): {entityId varint, metadata loop:
      key 8 u8, type 7 varint (item_stack), slot {present 1, itemId
      varint, itemCount i8, nbtData absent}, endVal 255}
    collect (play 0x67): {collectedEntityId varint, collectorEntityId
      varint, pickupItemCount varint}
    RemoveEntities (play 0x3e): {count varint, ids varint...}

The drop lifecycle the test pins: break -> 0x0a air -> 0x01 spawn
(type 54) -> 0x52 item_stack metadata -> walk within pickup range ->
0x67 collect -> 0x3e destroy -> SetSlot (0x14) inventory update.

Entity ids are deterministic: the joining player takes id 1 (assigned
in Join Game), so the first drop gets id 2 — the same convention
test_m17b_spawn pins. The objectUUID is 16 random bytes (clients track
the entity by its id), so it is checked for length/presence, not value.
The spawn's pitch/yaw/headPitch/objectData/velocity are zeroed in v1
(the i16 velocity scale is UNRESOLVED — protocol/1.20.1-entities.md —
so items sit at the drop point), and those bytes are pinned exactly.
Drops land at the broken block's CENTER (vanilla's random offset is a
documented v1 cut).

Scenarios:

  drop       — survival: dig dirt at (12,63,8); 0x0a air, then 0x01
               spawn (eid 2, type 54, pos (12.5,63.5,8.5), zeroed
               rotation/velocity, 52-byte body) + 0x52 metadata
               (byte-exact item_stack dirt x1). Then move within
               pickup range: 0x67 collect (byte-exact) + 0x3e destroy
               (byte-exact) + SetSlot dirt into the inventory.
  vm-drop    — the same against libslpvm.so (the bytecode engine),
               byte-for-byte with the tree-walker.
  no-loot    — a script that declares no loot: a timed break broadcasts
               air but NO 0x01 (the registry gate keeps a lootless
               server's wire exactly as it was before M33).
  creative   — a creative break drops nothing (vanilla parity): air
               broadcast, no 0x01.
  bad-script — declare_loot with an unknown item name: the script load
               is FATAL — the server refuses to start (loud failure),
               so a drop can never carry an item clients can't resolve.

Usage:  python3 tests/test_m33_loot.py   (spawns its own servers)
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
PORT = 25619   # free across the suites (m32 uses 25618)

FAILURES = 0

# The item registry ids the wire carries (SLP_ITEMS, the /give vocabulary).
ITEM = {"stone": 1, "grass_block": 14, "dirt": 15, "cobblestone": 22,
        "oak_planks": 23, "sand": 44, "gravel": 48, "oak_log": 110,
        "glass": 166}

# The dig target: (12, 63, 8) is DIRT one layer under the flat world's
# grass surface (y=64) — the same proven target test_m6_survival digs.
# Hand-break dirt = hardness 0.5 * 1.5 * 20 = 15 ticks = 750 ms.
DIG_X, DIG_Y, DIG_Z = 12, 63, 8
DROP_X, DROP_Y, DROP_Z = DIG_X + 0.5, DIG_Y + 0.5, DIG_Z + 0.5

# The observable script: register the loot of the dug block (+ two
# neighbours so the registry is non-trivial). All names are in the
# vocabulary; drops are capture-consistent (grass_block -> dirt, the
# captured drop was dirt id 15).
SCRIPT_LOOT = """declare_loot("dirt", "minecraft:dirt", "dirt:1:1")
declare_loot("grass_block", "minecraft:grass_block", "dirt:1:1")
declare_loot("stone", "minecraft:stone", "cobblestone:1:1")
"""

# A script that loads but declares no loot: no drop may ride a break.
SCRIPT_NO_LOOT = """on join(p) { say("no loot here") }
"""

# A script whose declare_loot carries an item outside the vocabulary:
# the host refuses it loudly and the load is FATAL.
SCRIPT_BAD = """declare_loot("dirt", "minecraft:dirt", "nonsense:1:1")
"""


def passed(what):
    print("[PASS] %s" % what)


# ---------------- independent wire builders (the oracle) ----------------

def w_varint(buf, v):
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            buf.append(b | 0x80)
        else:
            buf.append(b)
            return


def blockpos(x, y, z):
    """The packed-long BlockPos the 0x1d/0x0a location field carries."""
    v = ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)
    return struct.pack(">Q", v)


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


def parse_spawn(body):
    """Decode a spawn_entity BODY (id stripped) -> fields. The UUID is
    returned as bytes; everything else is asserted by the callers."""
    eid, i = rd_varint(body, 0)
    uuid = body[i:i + 16]
    i += 16
    typ, i = rd_varint(body, i)
    x = struct.unpack_from(">d", body, i)[0]
    i += 8
    y = struct.unpack_from(">d", body, i)[0]
    i += 8
    z = struct.unpack_from(">d", body, i)[0]
    i += 8
    pitch = struct.unpack_from(">b", body, i)[0]
    i += 1
    yaw = struct.unpack_from(">b", body, i)[0]
    i += 1
    head = struct.unpack_from(">b", body, i)[0]
    i += 1
    obj, i = rd_varint(body, i)
    vx = struct.unpack_from(">h", body, i)[0]
    i += 2
    vy = struct.unpack_from(">h", body, i)[0]
    i += 2
    vz = struct.unpack_from(">h", body, i)[0]
    i += 2
    return {"eid": eid, "uuid": uuid, "type": typ, "x": x, "y": y, "z": z,
            "pitch": pitch, "yaw": yaw, "head": head, "objectData": obj,
            "vx": vx, "vy": vy, "vz": vz, "consumed": i}


def parse_metadata(body):
    """Decode an entity_metadata BODY -> (eid, [(key, type, value)]).

    The metadata loop (protocol-763.json entityMetadataLoop, the same
    native loop node-minecraft-protocol uses — tools/datatypes/
    minecraft.js readEntityMetadata): read one byte; if it equals
    endVal (255) the loop STOPS (the terminator, no key/type/value);
    otherwise that byte is the entry KEY, then type varint, then the
    value. So the terminator is a lone 0xff byte consumed before any
    key/type read — never a key byte to be decoded.
    """
    eid, i = rd_varint(body, 0)
    entries = []
    while i < len(body):
        item = body[i]                        # peek the loop byte
        if item == 255:                       # endVal terminator
            i += 1
            break
        key = body[i]
        i += 1
        mtype, i = rd_varint(body, i)
        if mtype == 7:                        # item_stack (slot)
            present = body[i]
            i += 1
            iid, i = rd_varint(body, i)
            count = struct.unpack_from(">b", body, i)[0]
            i += 1
            _nbt, i = rd_varint(body, i)      # optionalNbt (absent = 0)
            entries.append((key, "item_stack",
                            {"present": bool(present), "itemId": iid,
                             "count": count}))
        else:
            raise Fail("unexpected metadata type %d" % mtype)
    return eid, entries, i


# ---------------- scenario plumbing ----------------

def new_server(conf_extra, script_text, engine=None):
    fd, script = tempfile.mkstemp(prefix="slopcraft-m33-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = conf_extra + "script = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def join_world(c, name, expect_gm):
    """Login + Join Game (gamemode asserted) + teleport_confirm, then
    drain the join flow (batch, inventory, welcome, chunks) until quiet
    so the packets we expect later are ours."""
    t.handshake_login(c, name)
    pids = []
    join_game = None
    for _ in range(2):
        pid, body = c.read_packet(timeout=10)
        pids.append(pid)
        if pid == 0x28:
            join_game = body
    check(pids == [0x02, 0x28], "login flow pids (no Set Compression at -1)",
          str(pids))
    gm = join_game[5]   # i32 entityId, bool isHardcore, u8 gameMode
    check(gm == expect_gm, "Join Game gameMode == %d" % expect_gm, gm)
    c.send(t.packet(0x00, t.varint(1)))      # teleport_confirm
    t.read_until(c, lambda p, b: p == 0x4D, what="SetCarriedItem")
    t.read_until(c, lambda p, b: p == 0x12, what="ContainerSetContent")
    # drain chunks / presence / chat until the stream goes quiet
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if t._pump(c, "join drain") is None:
            time.sleep(0.05)


def dig(c, status):
    """c2s 0x1d block_dig {varint status, packed-long pos, i8 face,
    varint sequence} — the same packets test_m6_survival drives."""
    c.send(t.packet(0x1D, t.varint(status)
                    + blockpos(DIG_X, DIG_Y, DIG_Z)
                    + bytes([1])              # face: UP
                    + t.varint(0)))           # sequence


def collect_window(c, seconds):
    """Pump for `seconds`, answering keep-alives; return (pid, body)[]."""
    out = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = t._pump(c, "window")
        if got is None:
            time.sleep(0.05)
            continue
        out.append(got)
    return out


def sc_drop(engine=None, what_prefix=""):
    srv, script = new_server("gamemode = survival\nmotd = M33 loot\n",
                             SCRIPT_LOOT, engine)
    try:
        c = t.Conn()
        try:
            join_world(c, "M33Drop", 0)

            # timed dig: START, wait past 750 ms, STOP -> break accepted
            dig(c, 0)
            time.sleep(1.0)
            dig(c, 2)

            # 1. the air broadcast
            _, ub = t.read_until(c, lambda p, b: p == 0x0A,
                                 what="break broadcast")
            check(ub[:8] == blockpos(DIG_X, DIG_Y, DIG_Z),
                  what_prefix + "0x0a coords", ub[:8].hex())
            check(ub[8] == 0, what_prefix + "0x0a state is air", ub[8])

            # 2. the item spawn (0x01, type 54)
            _, sb = t.read_until(c, lambda p, b: p == 0x01,
                                 what="item spawn")
            sp = parse_spawn(sb)
            check(sp["eid"] == 2,
                  what_prefix + "spawn entityId is 2 (player=1, first "
                  "drop=2)", sp["eid"])
            check(len(sp["uuid"]) == 16,
                  what_prefix + "spawn UUID is 16 bytes", len(sp["uuid"]))
            check(sp["type"] == 54,
                  what_prefix + "spawn type is 54 (item)", sp["type"])
            check((sp["x"], sp["y"], sp["z"]) == (DROP_X, DROP_Y, DROP_Z),
                  what_prefix + "spawn position is the block center",
                  (sp["x"], sp["y"], sp["z"]))
            check(sp["pitch"] == 0 and sp["yaw"] == 0 and sp["head"] == 0,
                  what_prefix + "spawn rotation zeroed",
                  (sp["pitch"], sp["yaw"], sp["head"]))
            check(sp["objectData"] == 0,
                  what_prefix + "spawn objectData zeroed", sp["objectData"])
            check((sp["vx"], sp["vy"], sp["vz"]) == (0, 0, 0),
                  what_prefix + "spawn velocity zeroed (v1 cut)",
                  (sp["vx"], sp["vy"], sp["vz"]))
            check(sp["consumed"] == len(sb) and len(sb) == 52,
                  what_prefix + "spawn body is 52 bytes, fully consumed",
                  "%d of %d" % (sp["consumed"], len(sb)))
            # byte-exact against the schema-built expected body. The UUID
            # (bytes 1..16) is the only non-deterministic field — checked
            # for length above; every other byte is compared exactly.
            exp = bytearray()
            w_varint(exp, 2)
            exp.extend(b"\x00" * 16)          # UUID placeholder
            w_varint(exp, 54)
            exp.extend(struct.pack(">ddd", DROP_X, DROP_Y, DROP_Z))
            exp.extend(b"\x00\x00\x00")       # pitch/yaw/headPitch
            w_varint(exp, 0)                  # objectData
            exp.extend(struct.pack(">hhh", 0, 0, 0))
            exp = bytes(exp)
            check(sb[:1] == exp[:1] and sb[17:] == exp[17:],
                  what_prefix + "spawn body byte-exact (UUID wildcarded)",
                  sb.hex())

            # 3. the item_stack metadata (0x52) — byte-exact
            _, mb = t.read_until(c, lambda p, b: p == 0x52,
                                 what="item metadata")
            exp_meta = bytes([0x02, 0x08, 0x07, 0x01,
                              ITEM["dirt"], 1, 0x00, 0xFF])
            check(mb == exp_meta,
                  what_prefix + "metadata byte-exact (dirt x1, eid 2)",
                  mb.hex())
            eid2, entries, consumed = parse_metadata(mb)
            check(eid2 == 2 and len(entries) == 1 and
                  entries[0] == (8, "item_stack",
                                {"present": True,
                                 "itemId": ITEM["dirt"], "count": 1}),
                  what_prefix + "metadata parses to one item_stack dirt x1",
                  str(entries))
            check(consumed == len(mb),
                  what_prefix + "metadata fully consumed",
                  "%d of %d" % (consumed, len(mb)))

            # 4. pickup: move within 2.0 blocks of the drop
            c.send(t.packet(0x14, struct.pack(">ddd", DROP_X, 64.0, DROP_Z)
                            + bytes([1])))
            _, cb = t.read_until(c, lambda p, b: p == 0x67,
                                 what="collect")
            # body (pid 0x67 stripped by read_packet): collectedEntityId
            # varint (the drop, eid 2), collectorEntityId varint (the
            # player, eid 1), pickupItemCount varint (1) — the capture's
            # shape (eid 460 / collector 457 / count 1) with our ids.
            exp_col = bytes([0x02, 0x01, 0x01])
            check(cb == exp_col,
                  what_prefix + "collect byte-exact (eid 2, collector 1, "
                  "count 1)", cb.hex())
            _, db = t.read_until(c, lambda p, b: p == 0x3E,
                                 what="destroy")
            # RemoveEntities body (pid 0x3e stripped): count varint (1),
            # then one id varint (eid 2).
            check(db == bytes([0x01, 0x02]),
                  what_prefix + "destroy byte-exact (one id, eid 2)",
                  db.hex())
            # the inventory update: SetSlot dirt into the hotbar
            _, ib = t.read_until(c, lambda p, b: p == 0x14,
                                 what="SetSlot")
            # {u8 window, varint stateId, i16 slot, present, itemId,
            #  count, no NBT}
            check(ib[0] == 0, what_prefix + "SetSlot window 0", ib[0])
            i = 1
            _state, i = rd_varint(ib, i)
            slot = struct.unpack_from(">h", ib, i)[0]
            i += 2
            present = ib[i]
            i += 1
            iid, i = rd_varint(ib, i)
            count = ib[i]
            check(present == 1 and iid == ITEM["dirt"] and count == 1,
                  what_prefix + "SetSlot is dirt x1",
                  (slot, iid, count))
        finally:
            c.close()
        passed(what_prefix + "drop: break -> spawn(type 54) + item_stack "
               "metadata -> pickup collect/destroy + inventory")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_no_loot():
    srv, script = new_server("gamemode = survival\nmotd = M33 no-loot\n",
                             SCRIPT_NO_LOOT)
    try:
        c = t.Conn()
        try:
            join_world(c, "M33NoLoot", 0)
            dig(c, 0)
            time.sleep(1.0)
            dig(c, 2)
            _, ub = t.read_until(c, lambda p, b: p == 0x0A,
                                 what="break broadcast")
            check(ub[8] == 0, "no-loot: break still broadcasts air", ub[8])
            # no drop may ride: nothing 0x01 in the following window
            win = collect_window(c, 1.5)
            spawns = [p for p, _ in win if p == 0x01]
            check(not spawns, "no-loot: NO spawn after a lootless break",
                  str(spawns))
        finally:
            c.close()
        passed("no-loot: lootless break broadcasts air, no 0x01")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_creative():
    srv, script = new_server("gamemode = creative\nmotd = M33 creative\n",
                             SCRIPT_LOOT)
    try:
        c = t.Conn()
        try:
            join_world(c, "M33Creative", 1)
            # creative breaks are INSTANT (no timing gate): START alone
            # breaks the block — and vanilla creative drops nothing.
            dig(c, 0)
            _, ub = t.read_until(c, lambda p, b: p == 0x0A,
                                 what="creative break broadcast")
            check(ub[8] == 0, "creative: break broadcasts air", ub[8])
            win = collect_window(c, 1.5)
            spawns = [p for p, _ in win if p == 0x01]
            check(not spawns, "creative: NO drop (vanilla parity)",
                  str(spawns))
        finally:
            c.close()
        passed("creative: instant break broadcasts air, no 0x01 (parity)")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_bad_script():
    """declare_loot with an item outside the vocabulary: the host refuses
    it loudly, the builtin raises, the script load is FATAL and the
    server exits non-zero BEFORE listening (main.c: script load precedes
    the listen log). Driven by hand (not ScratchServer) so the refused
    startup is observable and the temp files are swept."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m33-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(SCRIPT_BAD)
    fd2, conf = tempfile.mkstemp(prefix="slopcraft-m33-", suffix=".conf")
    logpath = conf + ".log"
    with os.fdopen(fd2, "w") as f:
        f.write("gamemode = survival\nmotd = M33 bad\nscript = %s\n"
                % script)
    with open(logpath, "wb") as log:
        proc = subprocess.Popen(
            [os.path.join(m6s.REPO, "slopcraft"), "-c", conf, str(PORT)],
            cwd=m6s.REPO, stdout=log, stderr=subprocess.STDOUT)
        proc.wait(timeout=10)
    check(proc.returncode != 0, "bad-script: server exited non-zero",
          proc.returncode)
    with open(logpath, "r", encoding="utf-8", errors="replace") as f:
        tail = f.read()
    check("declare_loot" in tail,
          "bad-script: the refusal is loud in the startup log", tail[-400:])
    for p in (script, script + ".slpbc", conf, logpath):
        try:
            os.unlink(p)
        except OSError:
            pass
    passed("bad-script: unknown item -> fatal script load, server refused "
           "to start")


def main():
    scenarios = [
        ("drop", lambda: sc_drop(None, "")),
        ("vm-drop", lambda: sc_drop("./libslpvm.so", "vm-")),
        ("no-loot", sc_no_loot),
        ("creative", sc_creative),
        ("bad-script", sc_bad_script),
    ]
    for name, fn in scenarios:
        try:
            fn()
        except Fail as e:
            print("FAIL %s: %s" % (name, e))
            sys.exit(1)
    print("all M33 loot checks passed")


if __name__ == "__main__":
    main()