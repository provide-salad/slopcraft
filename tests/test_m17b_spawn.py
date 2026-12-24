# SPDX-License-Identifier: GPL-3.0-or-later

"""M17b non-player entity spawning test: over the wire.

Every scenario spawns its own scratch server (port 25590) running a
temp script; the client is a synthetic vanilla 1.20.1 that logs in. The
join-event fires LAST in the join flow, so a handler's spawn 0x01 rides
in behind the join batch — clean to observe byte-for-byte.

The M17b surface tested here is the spawn primitive: `spawn(type, x, y,
z)` broadcasts a spawn_entity (play 0x01) to every joined player. The
wire is the capture-proven 1.20.1 shape

    {entityId varint, objectUUID, type varint, x/y/z f64,
     pitch/yaw/headPitch i8, objectData varint, velocityX/Y/Z i16}

decoded byte-for-byte from a vanilla 25599 mob spawn. v1 sends
rotation/objectData/velocity zeroed, so those bytes are pinned exactly.
The objectUUID is 16 random bytes (clients track the entity by its id,
the UUID only needs to differ per spawn), so it is checked for length
and presence, not value. The entityId is deterministic: the joining
player takes id 1 (assigned in Join Game, before the join event fires),
so the first spawn gets id 2.

Scenarios:

  spawn     — login: exactly one 0x01 spawn_entity; entityId 2, type 18,
              position (10.5, 70, -20.25), pitch/yaw/headPitch 0,
              objectData 0, velocity 0/0/0, UUID 16 bytes, body 52 bytes.
  vm-spawn  — the same against libslpvm.so (the bytecode engine),
              byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m17b_spawn.py   (spawns its own servers)
"""
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO
import test_m3_chunks as m3       # noqa: E402  uvarint

check = t.check
Fail = t.Fail
PORT = 25590   # m11 also spawns on 25590/25591/25592 — the self-spawning
               # suites run one at a time, so no live collision (m17 uses 25589)

FAILURES = 0

# The spawn target: type 18 (the capture's mob type), an exactly
# representable position so the byte-exact check is unambiguous.
SPAWN_TYPE = 18
SPAWN_X, SPAWN_Y, SPAWN_Z = 10.5, 70.0, -20.25

# The observable script: spawn one mob on join.
SCRIPT_SPAWN = """on join(p) {
  spawn(18, 10.5, 70, -20.25)
}
"""


def passed(what):
    print("[PASS] %s" % what)


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m17b-", suffix=".slp")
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
    check(len(body) >= 52, "0x01 body reaches the velocity fields",
          "%d bytes" % len(body))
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


def collect(c, quiet=1.5, timeout=20.0):
    """Read packets until the stream goes quiet (no interesting packet
    for `quiet` seconds), answering keep-alives. Returns the list of
    0x01 spawn bodies."""
    spawns = []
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
        if pid == 0x01:
            spawns.append(body)
            quiet_until = time.monotonic() + quiet
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, presence, chunks): tolerated
    return spawns


# ---------------- scenarios ----------------

def sc_spawn(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_SPAWN, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M17bSpawn")
        spawns = collect(a)

        # exactly one spawn_entity
        check(len(spawns) == 1,
              what_prefix + "spawn: exactly one 0x01 spawn_entity",
              "%d" % len(spawns))
        body = spawns[0]

        # byte length is deterministic: eid 2 (1B) + uuid 16 + type 18
        # (1B) + xyz 24 + rot 3 + objectData 0 (1B) + vel 6 = 52
        check(len(body) == 52,
              what_prefix + "spawn: body is exactly 52 bytes",
              "%d bytes" % len(body))

        eid, uuid, typ, x, y, z, pitch, yaw, head, obj, vx, vy, vz = \
            parse_spawn(body)

        check(eid == 2,
              what_prefix + "spawn: entityId is 2 (player took 1)", eid)
        check(len(uuid) == 16,
              what_prefix + "spawn: objectUUID is 16 bytes", len(uuid))
        check(typ == SPAWN_TYPE,
              what_prefix + "spawn: type is %d" % SPAWN_TYPE, typ)
        check((x, y, z) == (SPAWN_X, SPAWN_Y, SPAWN_Z),
              what_prefix + "spawn: position is (10.5, 70, -20.25)",
              (x, y, z))
        check((pitch, yaw, head) == (0, 0, 0),
              what_prefix + "spawn: pitch/yaw/headPitch are zeroed",
              (pitch, yaw, head))
        check(obj == 0,
              what_prefix + "spawn: objectData is 0", obj)
        check((vx, vy, vz) == (0, 0, 0),
              what_prefix + "spawn: velocity is zeroed", (vx, vy, vz))

        passed(what_prefix + "spawn: 0x01 byte-exact (eid 2, type 18, "
               "pos 10.5/70/-20.25, rot/obj/vel zeroed, UUID 16B)")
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
            ("spawn", sc_spawn),
            ("vm-spawn", lambda: sc_spawn(engine="./libslpvm.so",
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
    print("\nall M17b spawn checks passed")


if __name__ == "__main__":
    main()