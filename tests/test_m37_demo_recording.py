# SPDX-License-Identifier: GPL-3.0-or-later

"""M37 demo-recording test: over the wire.

Every scenario spawns its own scratch server running a temp script; the
client is a synthetic vanilla 1.20.1 that logs in. The join-event fires
LAST in the join flow, so a handler's record/play rides in behind the
join batch — clean to observe byte-for-byte.

The M37 surface tested here is demo recording + playback, built directly
on M36's fake players. A demo is a named timeline of fake-player ops:
demo_record(name) captures every fake-player op the script performs
(spawn / move / set_hand / despawn) in order; demo_stop() ends it;
demo_play(name) re-executes the timeline through the SAME M36 host
functions, so the replay rides the capture-proven M36 wire verbatim
(presence 0x3a+0x03+0x52/0x6a/0x2b, move 0x2c+0x42, hand 0x55, leave
pair 0x39+0x3e). Ops carry the fake player's NAME, resolved at play time
against the live registry — sidestepping entity-id churn.

Scenarios:

  record_play     — record spawn+move+hand+despawn, stop, play: the
                    playback presence/move/hand/leave wire is
                    byte-identical to the live ops (same uuid, same
                    position, same move delta, same item), only the
                    entity id differs (playback Bot takes eid 3 — the
                    joiner took 1, the live Bot took 2).
  vm_record_play  — the same against libslpvm.so (the bytecode engine).
  play_missing    — demo_play("nope") on a demo that was never recorded:
                    returns false, the stream carries NO fake-player
                    packets beyond the joiner's own presence.
  play_dirty      — playback aborts when a spawn op's name collides with
                    an already-live fake player (clean-state guard): the
                    live Bot rides, the playback emits nothing.
  delete_then_play — demo_delete removes the timeline; demo_play then
                    returns false (no demo), nothing on the wire.
  vm_play_missing — the VM-engine variant of play_missing.

Usage:  python3 tests/test_m37_demo_recording.py   (spawns its own servers)
"""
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
import test_m36_fake_players as m36t  # noqa: E402  offline_uuid, parse_*

check = t.check
Fail = t.Fail

offline_uuid = m36t.offline_uuid
parse_player_info = m36t.parse_player_info
parse_set_equipment = m36t.parse_set_equipment

PORT = 25625   # fresh: M36 wire uses 25623, M36 e2e uses 25624

FAILURES = 0

# The fake player: name "Bot" at an exactly representable position, yaw /
# pitch 0 (the same fixture M36 pins). The move target is +1.0 on x (a
# clean 4096 delta at the x4096 codec) with yaw 90 (yawQ 64).
FP_NAME = "Bot"
FP_X, FP_Y, FP_Z = 10.5, 70.0, -20.25
MV_X = 11.5
MV_YAW = 90.0

DEMO_NAME = "parade"


# ---------------- observable scripts ----------------

# record_play: record the full choreography, stop, then play it back. The
# live ops despawn Bot, so playback starts from a clean state (the spawn
# op's name is free). Playback re-creates Bot and replays move + hand +
# despawn — the same wire, only eid 3 instead of 2.
SCRIPT_RECORD_PLAY = """on join(p) {
  demo_record("parade")
  eid = spawn_fake_player("Bot", 10.5, 70, -20.25, 0, 0)
  fake_player_move(eid, 11.5, 70, -20.25, 90, 0)
  fake_player_set_hand(eid, "stone", 1)
  fake_player_despawn(eid)
  demo_stop()
  demo_play("parade")
}
"""

# play_missing: a demo that was never recorded. demo_play returns false;
# the stream carries no fake-player packets beyond the joiner's own.
SCRIPT_PLAY_MISSING = """on join(p) {
  demo_play("nope")
}
"""

# play_dirty: record a spawn op, stop, then spawn Bot LIVE (eid 2) — the
# recording's spawn name now collides with a live fake player. demo_play
# aborts on the spawn op (clean-state guard): the live Bot rides, the
# playback emits nothing.
SCRIPT_PLAY_DIRTY = """on join(p) {
  demo_record("parade")
  spawn_fake_player("Bot", 10.5, 70, -20.25, 0, 0)
  demo_stop()
  demo_play("parade")
}
"""

# delete_then_play: record + despawn, stop, DELETE the demo, then play —
# the demo is gone, demo_play returns false, nothing on the wire.
SCRIPT_DELETE_THEN_PLAY = """on join(p) {
  demo_record("parade")
  eid = spawn_fake_player("Bot", 10.5, 70, -20.25, 0, 0)
  fake_player_despawn(eid)
  demo_stop()
  demo_delete("parade")
  demo_play("parade")
}
"""


def passed(what):
    print("[PASS] %s" % what)


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m37-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def expect_absent(c, pred, timeout=1.5, what=""):
    """No packet matching pred may arrive within the window (other
    traffic tolerated, keep-alives answered). Used for the negative
    scenarios: a refused demo_play must emit NO fake-player wire."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = m4p._pump(c, what or "absence")
        if got is None:
            continue
        pid, body = got
        check(not pred(pid, body),
              "%s: unexpected packet 0x%02x arrived" % (what, pid))


# playback markers: eid 3 is the playback Bot (joiner 1, live Bot 2).
def is_playback_spawn(pid, body):
    return pid == 0x03 and m4p.add_player(body)[0] == 3


# ---------------- scenarios ----------------

def sc_record_play(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_RECORD_PLAY, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M37Record")
        want_uuid = offline_uuid(FP_NAME)

        # ---- the LIVE ops (eid 2) ----
        pid, pi = m4p.read_until(a, lambda pid, b: pid == 0x3a and
                                 m4p.pi_update_uuid(b) == want_uuid,
                                 what=what_prefix + "live player_info 0x3a")
        action, count, uuid, name, gm, listed = parse_player_info(pi)
        check(uuid == want_uuid and name == FP_NAME,
              what_prefix + "live: 0x3a carries Bot's uuid + name",
              (uuid.hex(), name))

        pid, ap = m4p.read_until(a, lambda pid, b: pid == 0x03 and
                                 m4p.add_player(b)[0] == 2,
                                 what=what_prefix + "live AddPlayer 0x03")
        eid_a, uuid_a, pos_a, rot_a = m4p.add_player(ap)
        check(eid_a == 2 and uuid_a == want_uuid,
              what_prefix + "live: AddPlayer eid 2, Bot's uuid",
              (eid_a, uuid_a.hex()))
        check(pos_a == (FP_X, FP_Y, FP_Z),
              what_prefix + "live: AddPlayer position", pos_a)

        pid, mv = m4p.read_until(a, lambda pid, b: pid == 0x2c and
                                 m4p.move_posrot(b)[0] == 2,
                                 what=what_prefix + "live MoveEntity PosRot")
        eid_mv, delta_live, rot_live, og_live = m4p.move_posrot(mv)
        check(delta_live == (4096, 0, 0) and rot_live == (64, 0) and
              og_live == 1,
              what_prefix + "live: move delta (4096,0,0), yawQ 64, og 1",
              (delta_live, rot_live, og_live))

        pid, eq = m4p.read_until(a, lambda pid, b: pid == 0x55 and
                                 m4p.read_varint_at(b, 0)[0] == 2,
                                 what=what_prefix + "live SetEquipment")
        eid_eq, slot, present, item, cnt, nbt = parse_set_equipment(eq)
        check(present == 1 and item == 1 and cnt == 1 and nbt == 0,
              what_prefix + "live: stone x1, no NBT",
              (present, item, cnt, nbt))

        # the live leave pair, in wire order (0x39 BEFORE 0x3e).
        pid, pir = m4p.read_until(a, lambda pid, b: pid == 0x39 and
                                  m4p.info_remove_uuids(b) == [want_uuid],
                                  what=what_prefix + "live PlayerInfoRemove")
        check(m4p.info_remove_uuids(pir) == [want_uuid],
              what_prefix + "live: 0x39 carries Bot's uuid",
              [u.hex() for u in m4p.info_remove_uuids(pir)])
        pid, re = m4p.read_until(a, lambda pid, b: pid == 0x3e and
                                 m4p.remove_entities_ids(b) == [2],
                                 what=what_prefix + "live RemoveEntities")
        check(m4p.remove_entities_ids(re) == [2],
              what_prefix + "live: 0x3e carries eid 2",
              m4p.remove_entities_ids(re))

        # ---- the PLAYBACK (eid 3) ----
        pid, pi = m4p.read_until(a, lambda pid, b: pid == 0x3a and
                                 m4p.pi_update_uuid(b) == want_uuid,
                                 what=what_prefix + "playback player_info")
        action2, count2, uuid2, name2, gm2, listed2 = parse_player_info(pi)
        check(uuid2 == want_uuid and name2 == FP_NAME and gm2 == 1,
              what_prefix + "playback: 0x3a carries Bot's uuid + name + gm",
              (uuid2.hex(), name2, gm2))

        pid, ap = m4p.read_until(a, lambda pid, b: pid == 0x03 and
                                 m4p.add_player(b)[0] == 3,
                                 what=what_prefix + "playback AddPlayer")
        eid_pb, uuid_pb, pos_pb, rot_pb = m4p.add_player(ap)
        check(eid_pb == 3 and uuid_pb == want_uuid,
              what_prefix + "playback: AddPlayer eid 3, Bot's uuid",
              (eid_pb, uuid_pb.hex()))
        check(pos_pb == pos_a,
              what_prefix + "playback: position == the live position",
              pos_pb)
        check(rot_pb == (0, 0),
              what_prefix + "playback: AddPlayer rotation bytes are zero",
              rot_pb)

        pid, mv = m4p.read_until(a, lambda pid, b: pid == 0x2c and
                                 m4p.move_posrot(b)[0] == 3,
                                 what=what_prefix + "playback MoveEntity")
        eid_mv2, delta_pb, rot_pb2, og_pb2 = m4p.move_posrot(mv)
        check(delta_pb == delta_live and rot_pb2 == rot_live and
              og_pb2 == og_live,
              what_prefix + "playback: move delta/rot == the live move "
              "(byte-identical replay)", (delta_pb, rot_pb2, og_pb2))

        pid, hr = m4p.read_until(a, lambda pid, b: pid == 0x42 and
                                 m4p.read_varint_at(b, 0)[0] == 3,
                                 what=what_prefix + "playback head rotation")
        eid_h, off = m4p.read_varint_at(hr, 0)
        yq = struct.unpack_from(">b", hr, off)[0]
        check(eid_h == 3 and yq == 64,
              what_prefix + "playback: head rotation eid 3, yawQ 64",
              (eid_h, yq))

        pid, eq = m4p.read_until(a, lambda pid, b: pid == 0x55 and
                                 m4p.read_varint_at(b, 0)[0] == 3,
                                 what=what_prefix + "playback SetEquipment")
        eid_eq2, slot2, present2, item2, cnt2, nbt2 = parse_set_equipment(eq)
        check(present2 == 1 and item2 == item and cnt2 == cnt and nbt2 == 0,
              what_prefix + "playback: stone x1 == the live hand",
              (present2, item2, cnt2, nbt2))

        pid, pir = m4p.read_until(a, lambda pid, b: pid == 0x39 and
                                  m4p.info_remove_uuids(b) == [want_uuid],
                                  what=what_prefix + "playback PlayerInfoRemove")
        pid, re = m4p.read_until(a, lambda pid, b: pid == 0x3e and
                                 m4p.remove_entities_ids(b) == [3],
                                 what=what_prefix + "playback RemoveEntities")
        check(m4p.remove_entities_ids(re) == [3],
              what_prefix + "playback: leave pair (0x39 uuid + 0x3e eid 3)",
              m4p.remove_entities_ids(re))

        passed(what_prefix + "record_play: playback wire byte-identical to "
               "the live ops (same uuid/pos/delta/item), eid 3")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_play_missing(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_PLAY_MISSING, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M37Missing")
        want_uuid = offline_uuid(FP_NAME)
        # demo_play("nope") returns false -> NO fake-player wire. The
        # joiner's own presence (eid 1) rides the join batch; nothing with
        # Bot's uuid or eid >= 2 may arrive.
        expect_absent(a,
                      lambda pid, b: (pid == 0x3a and
                                      m4p.pi_update_uuid(b) == want_uuid)
                      or (pid == 0x03 and m4p.add_player(b)[0] != 1),
                      timeout=1.5,
                      what=what_prefix + "play_missing silence")
        passed(what_prefix + "play_missing: a refused play emits no "
               "fake-player wire")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_play_dirty(what_prefix=""):
    srv, script = new_server(SCRIPT_PLAY_DIRTY)
    try:
        a = t.Conn()
        t.login_to_play(a, "M37Dirty")
        want_uuid = offline_uuid(FP_NAME)
        # The LIVE Bot (eid 2) rides (the recording's spawn op executed
        # live). Playback aborts on the spawn op (name collides with the
        # live fake player), so NO playback wire (eid 3) follows.
        pid, ap = m4p.read_until(a, lambda pid, b: pid == 0x03 and
                                 m4p.add_player(b)[0] == 2,
                                 what=what_prefix + "live Bot AddPlayer")
        eid, uuid, pos, _ = m4p.add_player(ap)
        check(eid == 2 and uuid == want_uuid,
              what_prefix + "play_dirty: the live Bot rides (eid 2)",
              (eid, uuid.hex()))
        # After the live Bot, no playback marker (eid 3) may arrive.
        expect_absent(a, is_playback_spawn, timeout=1.5,
                      what=what_prefix + "play_dirty silence")
        passed(what_prefix + "play_dirty: playback aborts on a name "
               "collision — no second presence")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_delete_then_play(what_prefix=""):
    srv, script = new_server(SCRIPT_DELETE_THEN_PLAY)
    try:
        a = t.Conn()
        t.login_to_play(a, "M37Delete")
        want_uuid = offline_uuid(FP_NAME)
        # The live spawn + despawn ride (eid 2). The demo is deleted, so
        # demo_play returns false — NO playback wire (eid 3) follows.
        pid, ap = m4p.read_until(a, lambda pid, b: pid == 0x03 and
                                 m4p.add_player(b)[0] == 2,
                                 what=what_prefix + "live Bot AddPlayer")
        eid, uuid, pos, _ = m4p.add_player(ap)
        check(eid == 2 and uuid == want_uuid,
              what_prefix + "delete_then_play: the live Bot rides (eid 2)",
              (eid, uuid.hex()))
        expect_absent(a, is_playback_spawn, timeout=1.5,
                      what=what_prefix + "delete_then_play silence")
        passed(what_prefix + "delete_then_play: a deleted demo plays "
               "nothing")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def ensure_engines():
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=m6s.REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout,
                                                    r.stderr))


def main():
    global FAILURES
    ensure_engines()
    steps = [
        ("record_play", sc_record_play),
        ("vm_record_play", lambda: sc_record_play(engine="./libslpvm.so",
                                                  what_prefix="vm: ")),
        ("play_missing", sc_play_missing),
        ("play_dirty", sc_play_dirty),
        ("delete_then_play", sc_delete_then_play),
        ("vm_play_missing", lambda: sc_play_missing(engine="./libslpvm.so",
                                                    what_prefix="vm: ")),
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
    print("\nall M37 demo-recording checks passed")


if __name__ == "__main__":
    main()