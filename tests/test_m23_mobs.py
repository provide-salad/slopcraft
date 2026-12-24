# SPDX-License-Identifier: GPL-3.0-or-later

"""M23 Track B mob tracking + destroy test: over the wire.

Every scenario spawns its own scratch server (port 25596) running a
temp script; the client is a synthetic vanilla 1.20.1 that logs in. The
join-event fires LAST in the join flow, so a handler's spawn 0x01 and
destroy 0x3e ride in behind the join batch — clean to observe
byte-for-byte.

The M23 surface tested here is the mob-tracking + destroy primitive:
`spawn(type, x, y, z)` records the mob in the server's mob registry, and
`destroy(entity_id)` finds it there and broadcasts RemoveEntities
(play 0x3e: {varint count, varint ids[]}, one id per packet) — the
capture-proven mob-despawn wire (the 2026-12-21 capture showed all 122
vanilla despawns were previously-spawned mob ids, 0 unknown). Without
the registry the destroy could not find the mob; with it, the 0x3e goes
out carrying exactly the id spawn handed back.

Scenarios:

  destroy     — login: the script spawns a mob on join and destroys it.
               The client observes exactly one 0x01 spawn_entity (eid 2,
               type 18, position (10.5, 70, -20.25), rot/obj/vel zeroed,
               52-byte body) followed by exactly one 0x3e
               RemoveEntities whose body is byte-exact {varint 1,
               varint 2} = 2 bytes (count 1, the spawned mob's id 2).
  vm-destroy  — the same against libslpvm.so (the bytecode engine),
               byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m23_mobs.py   (spawns its own servers)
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
PORT = 25596   # m23's fresh scratch port — no other suite binds it

FAILURES = 0

# The spawn target: type 18 (the capture's mob type), an exactly
# representable position so the byte-exact check is unambiguous.
SPAWN_TYPE = 18
SPAWN_X, SPAWN_Y, SPAWN_Z = 10.5, 70.0, -20.25

# The observable script: spawn one mob on join, destroy it immediately.
# The id spawn() returns is the mob's entity id; destroy(id) removes it.
SCRIPT_DESTROY = """on join(p) {
  id = spawn(18, 10.5, 70, -20.25)
  destroy(id)
}
"""


def passed(what):
    print("[PASS] %s" % what)


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m23-", suffix=".slp")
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


def parse_remove(body):
    """A 0x3e body -> (count, ids). {varint count, varint ids[count]}."""
    count, off = m3.uvarint(body, 0)
    ids = []
    for _ in range(count):
        v, off = m3.uvarint(body, off)
        ids.append(v)
    return count, ids


def collect(c, quiet=1.5, timeout=20.0):
    """Read packets until the stream goes quiet (no interesting packet —
    0x01 or 0x3e — for `quiet` seconds), answering keep-alives. Returns
    (spawns, destroys): the 0x01 and 0x3e bodies in arrival order."""
    spawns = []
    destroys = []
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
        elif pid == 0x3e:
            destroys.append(body)
            quiet_until = time.monotonic() + quiet
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, presence, chunks): tolerated
    return spawns, destroys


# ---------------- scenarios ----------------

def sc_destroy(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_DESTROY, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M23Destroy")
        spawns, destroys = collect(a)

        # exactly one spawn_entity and one RemoveEntities
        check(len(spawns) == 1,
              what_prefix + "destroy: exactly one 0x01 spawn_entity",
              "%d" % len(spawns))
        check(len(destroys) == 1,
              what_prefix + "destroy: exactly one 0x3e RemoveEntities",
              "%d" % len(destroys))

        # the spawn is the M17b byte-exact shape: eid 2 (1B) + uuid 16 +
        # type 18 (1B) + xyz 24 + rot 3 + objectData 0 (1B) + vel 6 = 52
        body = spawns[0]
        check(len(body) == 52,
              what_prefix + "destroy: spawn body is exactly 52 bytes",
              "%d bytes" % len(body))
        eid, uuid, typ, x, y, z, pitch, yaw, head, obj, vx, vy, vz = \
            parse_spawn(body)
        check(eid == 2,
              what_prefix + "destroy: spawn entityId is 2 (player took 1)",
              eid)
        check(len(uuid) == 16,
              what_prefix + "destroy: spawn objectUUID is 16 bytes",
              len(uuid))
        check(typ == SPAWN_TYPE,
              what_prefix + "destroy: spawn type is %d" % SPAWN_TYPE, typ)
        check((x, y, z) == (SPAWN_X, SPAWN_Y, SPAWN_Z),
              what_prefix + "destroy: spawn position is (10.5, 70, -20.25)",
              (x, y, z))
        check((pitch, yaw, head) == (0, 0, 0),
              what_prefix + "destroy: spawn pitch/yaw/headPitch are zeroed",
              (pitch, yaw, head))
        check(obj == 0,
              what_prefix + "destroy: spawn objectData is 0", obj)
        check((vx, vy, vz) == (0, 0, 0),
              what_prefix + "destroy: spawn velocity is zeroed", (vx, vy, vz))

        # the destroy is byte-exact: {varint count 1, varint id 2} = 2B
        dbody = destroys[0]
        check(len(dbody) == 2,
              what_prefix + "destroy: 0x3e body is exactly 2 bytes "
              "(count 1 + id 2)", "%d bytes" % len(dbody))
        count, ids = parse_remove(dbody)
        check(count == 1,
              what_prefix + "destroy: 0x3e count is 1", count)
        check(ids == [2],
              what_prefix + "destroy: 0x3e carries the spawned mob's id 2",
              ids)
        check(dbody == bytes([1, 2]),
              what_prefix + "destroy: 0x3e body is byte-exact {01 02}",
              dbody.hex())

        passed(what_prefix + "destroy: spawn 0x01 (eid 2, type 18, "
               "pos 10.5/70/-20.25) + RemoveEntities 0x3e {count 1, id 2} "
               "byte-exact")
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
            ("destroy", sc_destroy),
            ("vm-destroy", lambda: sc_destroy(engine="./libslpvm.so",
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
    print("\nall M23 mob destroy checks passed")


if __name__ == "__main__":
    main()