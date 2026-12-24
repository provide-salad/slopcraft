# SPDX-License-Identifier: GPL-3.0-or-later

"""M24 Track B wander movement test: over the wire.

Every scenario spawns its own scratch server (port 25598) running a temp
script; the client is a synthetic vanilla 1.20.1 that logs in. The
join-event fires LAST in the join flow, so the script's spawn 0x01 rides
in behind the join batch — and the mob's wander relays (0x2b / 0x42)
start ~150 ms later, clean to observe byte-for-byte.

The M24 surface tested here is wander movement: every spawned mob drifts
along an axis-aligned heading at a fixed ~150 ms cadence, relaying
MoveEntity$Pos (play 0x2b: {varint eid, i16 dx, i16 dy, i16 dz, bool
onGround}) — the capture-proven entity-movement wire — and pairs each
90° turn with an Entity Head Rotation (play 0x42: {varint eid, i8
headYaw}). The whole stream is deterministic (heading = entity_id & 3,
fixed 0.25-block speed, fixed turn cadence, no rand()/libm), so the
first relay is byte-exact on both engines.

Scenarios:

  wander     — login: the script spawns a mob on join. The client
               observes (a) the first 0x2b move relay, byte-exact
               {varint 2, i16 -1024, i16 0, i16 0, bool 1} = 8 bytes
               (heading 2 = -X, one 0.25-block step = 1024 quantized),
               (b) a cadence of further 0x2b relays (the tick fired
               repeatedly), and (c) the first 90° turn's 0x42 head
               rotation, byte-exact {varint 2, i8 -64} = 2 bytes
               (heading 3 -> yaw 270 -> byte -64 = 0xC0).
  vm-wander  — the same against libslpvm.so (the bytecode engine),
               byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m24_wander.py   (spawns its own servers)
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
PORT = 25598   # m24's fresh scratch port — no other suite binds it

FAILURES = 0

# The spawn target: type 18 (the capture's mob type), an exactly
# representable position so the byte-exact delta checks are unambiguous.
SPAWN_TYPE = 18
SPAWN_X, SPAWN_Y, SPAWN_Z = 10.5, 70.0, -20.25

# The player takes entity id 1, so the mob spawned on join is id 2.
MOB_EID = 2

# The observable script: spawn one mob on join; it wanders forever.
SCRIPT_WANDER = """on join(p) {
  id = spawn(18, 10.5, 70, -20.25)
}
"""


def passed(what):
    print("[PASS] %s" % what)


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m24-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def parse_move(body):
    """A 0x2b body -> (eid, dx, dy, dz, on_ground). The wire layout:
    {entityId varint, dx i16, dy i16, dz i16, onGround bool}."""
    eid, i = m3.uvarint(body, 0)
    dx, dy, dz = struct.unpack_from(">3h", body, i)
    i += 6
    og = body[i]
    return eid, dx, dy, dz, og


def parse_head(body):
    """A 0x42 body -> (eid, head_yaw). The wire layout:
    {entityId varint, headYaw i8}."""
    eid, i = m3.uvarint(body, 0)
    yaw = struct.unpack_from(">b", body, i)[0]
    return eid, yaw


def collect(c, duration=3.0):
    """Read packets for `duration` seconds, answering keep-alives. The
    wander stream never goes quiet (a 0x2b rides every ~150 ms), so this
    is a fixed-duration collection, not a quiet-detection one. Returns
    (moves, heads): the 0x2b and 0x42 bodies in arrival order."""
    moves = []
    heads = []
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x2b:
            moves.append(body)
        elif pid == 0x42:
            heads.append(body)
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, spawn 0x01, chunks): tolerated
    return moves, heads


# ---------------- scenarios ----------------

def sc_wander(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_WANDER, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M24Wander")
        moves, heads = collect(a)

        # keep only the mob's relays (the player never moves)
        moves = [b for b in moves if parse_move(b)[0] == MOB_EID]
        heads = [b for b in heads if parse_head(b)[0] == MOB_EID]

        # cadence: the wander tick fired repeatedly — several move relays
        # arrived over the window (a single relay would mean a stuck tick)
        check(len(moves) >= 3,
              what_prefix + "wander: at least 3 move relays arrived (cadence)",
              "%d" % len(moves))

        # the first 0x2b is byte-exact: heading 2 = -X, one 0.25-block
        # step = 1024 quantized, so {varint 2, i16 -1024, i16 0, i16 0,
        # bool 1} = {02 FC 00 00 00 00 00 01}, exactly 8 bytes.
        first = moves[0]
        check(len(first) == 8,
              what_prefix + "wander: first 0x2b body is exactly 8 bytes",
              "%d bytes" % len(first))
        check(first == bytes.fromhex("02fc000000000001"),
              what_prefix + "wander: first 0x2b is byte-exact "
              "{eid 2, dx -1024, dy 0, dz 0, onGround 1}",
              first.hex())
        eid, dx, dy, dz, og = parse_move(first)
        check((eid, dx, dy, dz, og) == (2, -1024, 0, 0, 1),
              what_prefix + "wander: first 0x2b fields are "
              "(eid 2, dx -1024, dy 0, dz 0, onGround 1)",
              (eid, dx, dy, dz, og))

        # the first 90° turn (step 4) pairs a 0x42 head rotation with the
        # new heading's quantized yaw: heading 3 -> yaw 270 -> byte -64
        # (0xC0), so {varint 2, i8 -64} = {02 C0}, exactly 2 bytes.
        check(len(heads) >= 1,
              what_prefix + "wander: at least one 0x42 head rotation "
              "arrived (a turn happened)", "%d" % len(heads))
        check(heads[0] == bytes.fromhex("02c0"),
              what_prefix + "wander: first 0x42 is byte-exact "
              "{eid 2, headYaw -64 (heading 3)}",
              heads[0].hex())
        h_eid, h_yaw = parse_head(heads[0])
        check((h_eid, h_yaw) == (2, -64),
              what_prefix + "wander: first 0x42 fields are (eid 2, yaw -64)",
              (h_eid, h_yaw))

        passed(what_prefix + "wander: first 0x2b {02 FC 00 00 00 00 00 01} "
               "byte-exact + cadence + first 0x42 {02 C0} byte-exact")
        a.close()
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
            ("wander", sc_wander),
            ("vm-wander", lambda: sc_wander(engine="./libslpvm.so",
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
    print("\nall M24 wander checks passed")


if __name__ == "__main__":
    main()