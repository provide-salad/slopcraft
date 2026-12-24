# SPDX-License-Identifier: GPL-3.0-or-later

"""M17 entity registry + player control test: over the wire.

Every scenario spawns its own scratch server (port 25589) running a
temp script; the client is a synthetic vanilla 1.20.1 that logs in.
The join-event fires LAST in the join flow (after the chunk burst and
presence), so a handler's teleport_face 0x3c rides in behind the join
batch — clean to observe byte-for-byte.

The two M17 surfaces tested here:

  * teleport_face — the rotation-controllable teleport. The 0x3c Position
    packet carries EXPLICIT yaw/pitch (f32 degrees) instead of the
    player's current facing. Byte-exact against the wire layout
    {f64 x, f64 y, f64 z, f32 yaw, f32 pitch, i8 flags, varint
    teleportId}. The join teleport (yaw=0, pitch=0, id 1) is still
    present unchanged — teleport_face adds a SECOND 0x3c (id 2), it
    does not replace the join one.
  * entity(id) — the registry lookup. entity(p.id) resolves the joined
    player themself (observable: its .name rides a msg); entity of an
    id no live player carries is nil (observable: the nil branch fires).

Scenarios:

  face      — login: exactly two 0x3c teleports; the join one has
              yaw=0/pitch=0/id=1, the teleport_face one is byte-exact
              (x 100.5, y 70, z -200.25, yaw 90, pitch -45, id 2).
  registry  — login: msg "ent:<name>" (entity(p.id).name resolves) and
              msg "missing" (entity(999999) == nil fires).
  vm-*      — face/registry against libslpvm.so (the bytecode engine),
              byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m17_entity.py   (spawns its own servers)
"""
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, 0x64 parsing
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO
import test_m3_chunks as m3       # noqa: E402  uvarint

check = t.check
Fail = t.Fail
PORT = 25589   # free across the suites (m16 uses 25588, m15 25587)

FAILURES = 0

# teleport_face target: explicit coords + facing, all exactly
# representable in f64/f32 so the byte-exact check is unambiguous.
FACE_X, FACE_Y, FACE_Z = 100.5, 70.0, -200.25
FACE_YAW, FACE_PITCH = 90.0, -45.0

# The observable script: teleport with an explicit facing on join.
SCRIPT_FACE = """on join(p) {
  teleport_face(p, 100.5, 70, -200.25, 90, -45)
}
"""

# The registry script: entity(p.id).name resolves the player themself;
# entity of an unused id is nil. Distinctive prefixes — nothing else on
# the wire carries "ent:" or "missing".
SCRIPT_REGISTRY = """on join(p) {
  msg(p, "ent:" + entity(p.id).name)
  if (entity(999999) == nil) { msg(p, "missing") }
}
"""


def passed(what):
    print("[PASS] %s" % what)


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m17-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def parse_position(body):
    """A 0x3c body -> (x, y, z, yaw, pitch, flags, teleportId). The
    wire layout: {f64 x, f64 y, f64 z, f32 yaw, f32 pitch, i8 flags,
    varint teleportId}."""
    check(len(body) >= 34, "0x3c body reaches the teleportId varint",
          "%d bytes" % len(body))
    x, y, z = struct.unpack_from(">ddd", body, 0)
    yaw, pitch = struct.unpack_from(">ff", body, 24)
    flags = body[32]
    tid, _ = m3.uvarint(body, 33)
    return x, y, z, yaw, pitch, flags, tid


def face_body(tid):
    """The exact bytes a teleport_face 0x3c body must carry."""
    return (struct.pack(">ddd", FACE_X, FACE_Y, FACE_Z)
            + struct.pack(">ff", FACE_YAW, FACE_PITCH)
            + b"\x00"                 # flags: nothing to acknowledge
            + t.varint(tid))


def collect(c, quiet=1.5, timeout=20.0):
    """Read packets until the stream goes quiet (no interesting packet
    for `quiet` seconds), answering keep-alives. Returns
    (teles [0x3c bodies], msgs [0x64 texts], n_chunks)."""
    teles = []
    msgs = []
    n_chunks = 0
    deadline = time.monotonic() + timeout
    quiet_until = None
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            if quiet_until is not None and time.monotonic() >= quiet_until:
                break
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x3c:
            teles.append(body)
            quiet_until = time.monotonic() + quiet
        elif pid == 0x64:
            obj, _ = t.parse_system_chat(body)
            txt = obj.get("text")
            if txt is not None and (txt.startswith("ent:")
                                    or txt == "missing"):
                msgs.append(txt)
                quiet_until = time.monotonic() + quiet
        elif pid == 0x24:
            n_chunks += 1
            quiet_until = time.monotonic() + quiet
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, presence): tolerated, ignored
    return teles, msgs, n_chunks


# ---------------- scenarios ----------------

def sc_face(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_FACE, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M17Face")
        teles, _msgs, _chunks = collect(a)

        # exactly two teleports: the join one + the teleport_face one
        check(len(teles) == 2,
              what_prefix + "face: exactly two 0x3c teleports (join + "
              "teleport_face)", "%d" % len(teles))

        # the join teleport is unchanged: yaw=0, pitch=0, id=1
        joins = [b for b in teles if parse_position(b)[3] == 0.0
                 and parse_position(b)[4] == 0.0]
        check(len(joins) == 1,
              what_prefix + "face: the join 0x3c (yaw=0 pitch=0) is "
              "still present", "%d" % len(joins))
        check(parse_position(joins[0])[6] == 1,
              what_prefix + "face: join teleport id is 1",
              parse_position(joins[0])[6])

        # the teleport_face 0x3c is byte-exact (tid 2)
        want = face_body(2)
        check(want in teles,
              what_prefix + "face: teleport_face 0x3c byte-exact "
              "(x 100.5, y 70, z -200.25, yaw 90, pitch -45, tid 2)",
              [b.hex() for b in teles])
        # and its parsed fields agree (belt + braces)
        faces = [b for b in teles if parse_position(b)[3] == FACE_YAW
                 and parse_position(b)[4] == FACE_PITCH]
        check(len(faces) == 1,
              what_prefix + "face: exactly one teleport_face 0x3c with "
              "yaw 90 / pitch -45", "%d" % len(faces))
        x, y, z, yaw, pitch, flags, tid = parse_position(faces[0])
        check((x, y, z, flags, tid) == (FACE_X, FACE_Y, FACE_Z, 0, 2),
              what_prefix + "face: coords/flags/tid parse",
              (x, y, z, flags, tid))
        passed(what_prefix + "face: join 0x3c unchanged + teleport_face "
               "byte-exact")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_registry(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_REGISTRY, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M17Reg")
        _teles, msgs, _chunks = collect(a)

        check("ent:M17Reg" in msgs,
              what_prefix + "registry: entity(p.id).name resolves the "
              "joined player", msgs)
        check("missing" in msgs,
              what_prefix + "registry: entity(999999) == nil fires",
              msgs)
        passed(what_prefix + "registry: entity(p.id) resolves + unknown "
               "id is nil")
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
            ("face", sc_face),
            ("registry", sc_registry),
            ("vm-face", lambda: sc_face(engine="./libslpvm.so",
                                        what_prefix="vm: ")),
            ("vm-registry", lambda: sc_registry(engine="./libslpvm.so",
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
                print("[FAIL] (%s) unexpected %s: %s" % (name, type(e).__name__, e))
    finally:
        pass

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M17 entity checks passed")


if __name__ == "__main__":
    main()