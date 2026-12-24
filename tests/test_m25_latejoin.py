# SPDX-License-Identifier: GPL-3.0-or-later

"""M25 Track B late-join re-send test: over the wire.

Every scenario spawns its own scratch server (port 25600) running a temp
script; TWO synthetic vanilla 1.20.1 clients log in in sequence. The
script spawns a mob on EVERY join event, so the flow is:

  client A joins -> A's join event spawns mob eid 2 (A sees its own
                   spawn, broadcast includes the joiner)
  client B joins -> B takes player id 3 (the shared counter), then
                    broadcast_player_join re-sends every existing mob
                    to B (eid 2, at its CURRENT running position), THEN
                    B's join event spawns eid 4 (live to A+B)

The M25 surface tested here is the late-join re-send: vanilla re-sends
existing world entities on join (the 2026-12-21 capture landed 166 of
291 mob spawns in the joiner's first second — protocol/1.20.1-entities.md,
"Join-burst re-send"). Without it a late joiner never sees mobs spawned
before it joined, and the wander relays (0x2b/0x42) would reference
entity ids the client was never told about.

Scenarios:

  latejoin     — B's stream: the FIRST 0x01 is the re-send of eid 2 —
                 byte-pinned body (eid varint 2, type varint 18, 16-byte
                 UUID, 52-byte body, zeroed pitch/yaw/headPitch/
                 objectData/velocity), y exactly the spawn height, x/z
                 inside the wander's bounded square loop (16-step cycle,
                 net displacement 0 — max 1 block from spawn) and
                 0.25-quantized; a LATER 0x01 is the live spawn of eid 4
                 at the EXACT spawn position; 0x2b move relays for BOTH
                 mobs reach B (the re-sent entity is live, not a ghost).
                 A's stream sees the live eid 4 spawn but NO duplicate
                 eid 2 — re-sends go to the joiner only.
  vm-latejoin  — the same against libslpvm.so (the bytecode engine),
                 byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m25_latejoin.py   (spawns its own servers)
"""
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, packet
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO, drop_script
import test_m3_chunks as m3       # noqa: E402  uvarint

check = t.check
Fail = t.Fail
PORT = 25600   # m25's fresh scratch port — no other suite binds it

FAILURES = 0

# The spawn target: type 18 (the capture's mob type), an exactly
# representable position so the drift/quantization pins are unambiguous.
SPAWN_TYPE = 18
SPAWN_X, SPAWN_Y, SPAWN_Z = 10.5, 70.0, -20.25

# Players and mobs draw ids from ONE shared counter (next_entity_id):
# A takes 1 (Join Game), A's join-event mob takes 2, B takes 3 (Join
# Game — the second player consumes an id too), so B's join-event mob
# takes 4. Pinning B's mob at 4 proves the shared-counter behavior
# on the re-send path.
MOB_A_EID = 2
MOB_B_EID = 4

# The observable script: spawn one mob on EVERY join (no branching —
# the two joins give the two mobs the re-send test needs).
SCRIPT_LATEJOIN = """on join(p) {
  id = spawn(18, 10.5, 70, -20.25)
}
"""

# The wander's bounded square loop: 16 steps per cycle (4 per heading),
# net displacement 0, so a mob's position stays within 1.0 block of its
# spawn point forever. The re-send pin allows 1.5 for slack.
WANDER_BOUND = 1.5


def passed(what):
    print("[PASS] %s" % what)


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m25-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def parse_spawn(body):
    """A 0x01 body -> (eid, uuid, type, x, y, z, pitch, yaw, headPitch,
    objectData, vx, vy, vz). The wire layout: {entityId varint,
    objectUUID 16B, type varint, x/y/z f64, pitch/yaw/headPitch i8,
    objectData varint, velocityX/Y/Z i16}."""
    eid, i = m3.uvarint(body, 0)
    uuid = body[i:i + 16]
    i += 16
    typ, i = m3.uvarint(body, i)
    x, y, z = struct.unpack_from(">ddd", body, i)
    i += 24
    pitch = struct.unpack_from(">b", body, i)[0]
    i += 1
    yaw = struct.unpack_from(">b", body, i)[0]
    i += 1
    head = struct.unpack_from(">b", body, i)[0]
    i += 1
    obj, i = m3.uvarint(body, i)
    vx, vy, vz = struct.unpack_from(">hhh", body, i)
    return eid, uuid, typ, x, y, z, pitch, yaw, head, obj, vx, vy, vz


def parse_move(body):
    """A 0x2b body -> (eid, dx, dy, dz, on_ground)."""
    eid, i = m3.uvarint(body, 0)
    dx, dy, dz = struct.unpack_from(">3h", body, i)
    return eid, dx, dy, dz, body[i + 6]


def collect(c, duration):
    """Read packets for `duration` seconds, answering keep-alives. The
    wander stream never goes quiet, so this is a fixed-duration
    collection. Returns (spawns, moves): the 0x01 and 0x2b bodies in
    arrival order."""
    spawns = []
    moves = []
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x01:
            spawns.append(body)
        elif pid == 0x2b:
            moves.append(body)
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, presence, chunks, 0x42 heads):
        # tolerated
    return spawns, moves


def is_quant(d, step=0.25):
    """True when d is a multiple of `step` (the wander's 0.25-block
    grid). Multiples of 0.25 are exact in f64, so d*4 must be an
    integer to within float slack."""
    return abs(d * (1.0 / step) - round(d * (1.0 / step))) < 1e-9


# ---------------- scenarios ----------------

def sc_latejoin(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_LATEJOIN, engine)
    try:
        # --- client A joins: the join event spawns mob eid 2 ---
        t.PORT = srv.port
        a = t.Conn()
        t.login_to_play(a, "M25LateA")
        a_spawns, _ = collect(a, 1.5)
        a_eids = [parse_spawn(b)[0] for b in a_spawns]
        check(a_eids == [MOB_A_EID],
              what_prefix + "A: the join event spawned exactly mob eid 2",
              str(a_eids))

        # let the mob wander a few steps before B joins (the re-send
        # carries the CURRENT position, not the spawn one)
        time.sleep(0.8)

        # --- client B joins: re-send of eid 2, then B's own spawn ---
        b = t.Conn()
        t.login_to_play(b, "M25LateB")
        b_spawns, b_moves = collect(b, 2.5)
        b_eids = [parse_spawn(s)[0] for s in b_spawns]
        check(len(b_spawns) >= 2,
              what_prefix + "B: at least two 0x01 spawns arrived "
              "(re-send + live spawn)", "%d" % len(b_spawns))
        check(MOB_A_EID in b_eids,
              what_prefix + "B: the late-join re-send of eid 2 arrived",
              str(b_eids))
        check(MOB_B_EID in b_eids,
              what_prefix + "B: the live eid 3 spawn arrived", str(b_eids))
        check(b_eids.index(MOB_A_EID) < b_eids.index(MOB_B_EID),
              what_prefix + "B: the re-send rides BEFORE the joiner's "
              "own live spawn", str(b_eids))

        # the re-send body, pinned field by field (searched by eid —
        # positional index would assume no unexpected extra spawns)
        resend = next(s for s in b_spawns
                      if parse_spawn(s)[0] == MOB_A_EID)
        eid, uuid, typ, x, y, z, pitch, yaw, head, obj, vx, vy, vz = \
            parse_spawn(resend)
        check(eid == MOB_A_EID,
              what_prefix + "re-send: eid is 2", str(eid))
        check(typ == SPAWN_TYPE,
              what_prefix + "re-send: type is 18 (the capture's mob)",
              str(typ))
        check(len(resend) == 52,
              what_prefix + "re-send: body is exactly 52 bytes "
              "(eid < 128 -> 1-byte varints)", "%d bytes" % len(resend))
        check(len(uuid) == 16,
              what_prefix + "re-send: objectUUID is 16 bytes",
              "%d bytes" % len(uuid))
        check((pitch, yaw, head, obj, vx, vy, vz) == (0, 0, 0, 0, 0, 0, 0),
              what_prefix + "re-send: rotations/objectData/velocity "
              "zeroed (v1 cut)",
              (pitch, yaw, head, obj, vx, vy, vz))

        # position: y never moves; x/z stay on the wander's bounded
        # square loop (within WANDER_BOUND of spawn) and on its 0.25
        # grid — the timing-robust pin (drift between spawn and join
        # is wall-clock dependent, the loop shape is not)
        check(y == SPAWN_Y,
              what_prefix + "re-send: y is exactly the spawn height",
              str(y))
        check(abs(x - SPAWN_X) <= WANDER_BOUND and is_quant(x - SPAWN_X),
              what_prefix + "re-send: x within the wander loop and "
              "0.25-quantized", "%.4f" % x)
        check(abs(z - SPAWN_Z) <= WANDER_BOUND and is_quant(z - SPAWN_Z),
              what_prefix + "re-send: z within the wander loop and "
              "0.25-quantized", "%.4f" % z)

        # the live spawn of MOB_B_EID (B's own join event): EXACT spawn
        # position — it rides out at spawn time, before any wander step
        live_b = next(s for s in b_spawns
                      if parse_spawn(s)[0] == MOB_B_EID)
        eid_b, _, typ_b, x_b, y_b, z_b, *_ = parse_spawn(live_b)
        check(eid_b == MOB_B_EID and typ_b == SPAWN_TYPE,
              what_prefix + "live spawn: eid %d, type 18" % MOB_B_EID,
              (eid_b, typ_b))
        check((x_b, y_b, z_b) == (SPAWN_X, SPAWN_Y, SPAWN_Z),
              what_prefix + "live spawn: exact spawn position",
              (x_b, y_b, z_b))

        # the re-sent mob is LIVE: move relays for both mobs reach B
        move_eids = {parse_move(m)[0] for m in b_moves}
        check(MOB_A_EID in move_eids,
              what_prefix + "B: wander relays (0x2b) reach the re-sent "
              "eid 2", str(sorted(move_eids)))
        check(MOB_B_EID in move_eids,
              what_prefix + "B: wander relays (0x2b) reach the live "
              "eid %d" % MOB_B_EID, str(sorted(move_eids)))

        # --- A's stream after B joined: the live MOB_B_EID spawn, no
        # duplicate eid 2 — re-sends go to the joiner only ---
        a_spawns2, _ = collect(a, 1.5)
        a_eids2 = [parse_spawn(s)[0] for s in a_spawns2]
        check(a_eids2 == [MOB_B_EID],
              what_prefix + "A: sees the live eid %d spawn and NO "
              "duplicate eid 2 re-send" % MOB_B_EID, str(a_eids2))

        passed(what_prefix + "latejoin: B's first 0x01 is the eid-2 "
               "re-send (52-byte body pinned, loop-bound position), "
               "eid-%d live spawn exact, relays reach both mobs, A gets "
               "no duplicate" % MOB_B_EID)
        a.close()
        b.close()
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
    try:
        steps = [
            ("latejoin", sc_latejoin),
            ("vm-latejoin", lambda: sc_latejoin(engine="./libslpvm.so",
                                                what_prefix="vm: ")),
        ]
        for name, fn in steps:
            try:
                fn()
            except (Fail, m3.Fail) as e:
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
    print("\nall M25 late-join checks passed")


if __name__ == "__main__":
    main()