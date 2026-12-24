# SPDX-License-Identifier: GPL-3.0-or-later

"""M26 Track B spawn companion block test: over the wire.

Every scenario spawns its own scratch server (port 25601) running a
temp script; the client is a synthetic vanilla 1.20.1 that logs in. The
join-event fires LAST in the join flow, so the script's spawns and their
companions ride in behind the join batch — clean to observe byte-for-byte.

The M26 surface tested here is the spawn companion block: `spawn(type,
x, y, z)` for a tabled mob type now follows the 0x01 spawn_entity with
the two companions vanilla bundles with it (protocol/1.20.1-entities.md,
"Spawn companion block"): Entity Metadata 0x52 carrying the spawn-time
full-health float (metadata key 9, value type 3) and Update Attributes
0x6a carrying the single "minecraft:generic.movement_speed" attribute
(f64 base, modCount 0). The table is capture-proven from the 2026-12-21
25599 capture; the cow (type 18) companions pinned here are byte-identical
to the capture's cow bodies modulo the eid varint width.

Types outside the table ride a bare 0x01 (no companions): horse (49) is
excluded because vanilla gives it four variable attributes, so it is not
byte-pinnable deterministically.

Scenarios:

   companions  — login: the script spawns a cow (18) and a horse (49).
                The cow's 0x01 (eid 2) is immediately followed by the
                byte-exact 0x52 {eid 2, key 9, type 3, f32 10.0, 0xff}
                and 0x6a {eid 2, count 1, "minecraft:generic.movement_speed",
                f64 (double)0.2, modCount 0}; the horse's 0x01 (eid 3)
                carries NO companion (no 0x52/0x6a anywhere names eid 3).
   vm-companions — the same against libslpvm.so (the bytecode engine),
                byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m26_companions.py   (spawns its own servers)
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
PORT = 25601   # m26's fresh scratch port — no other suite binds it

FAILURES = 0

# The cow (type 18) is the tabled mob; the horse (type 49) is the
# documented exclusion (variable attributes). Positions are exactly
# representable so the spawn byte-exact check is unambiguous.
COW_TYPE = 18
HORSE_TYPE = 49
COW_X, COW_Y, COW_Z = 10.5, 70.0, -20.25
HORSE_X, HORSE_Y, HORSE_Z = 12.5, 70.0, -20.25

SCRIPT_COMPANIONS = """on join(p) {
  a = spawn(18, 10.5, 70, -20.25)
  b = spawn(49, 12.5, 70, -20.25)
}
"""

# Byte-exact companions for the cow (eid 2), capture-proven:
#   0x52 = {eid varint, key 9 (u8), type 3 (varint), f32 health, 0xff}
#   0x6a = {eid varint, count 1, pstring name, f64 base, modCount 0}
MOV_NAME = b"minecraft:generic.movement_speed"
COW_HEALTH = 10.0                          # f32 0x41200000
COW_SPEED_F32 = 0.2                        # (double)0.2f = 0x3fc99999a0000000
COW_META_BODY = bytes([0x02, 0x09, 0x03]) + struct.pack(">f", COW_HEALTH) \
    + bytes([0xff])                        # 8 bytes
_COW_SPEED_D = struct.unpack(">f", struct.pack(">f", COW_SPEED_F32))[0]
COW_ATTRS_BODY = bytes([0x02, 0x01, 0x20]) + MOV_NAME \
    + struct.pack(">d", _COW_SPEED_D) + bytes([0x00])   # 44 bytes


def passed(what):
    print("[PASS] %s" % what)


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m26-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def spawn_eid_type(body):
    """A 0x01 body -> (eid, type). Layout: {entityId varint,
    objectUUID 16B, type varint, ...}."""
    eid, i = m3.uvarint(body, 0)
    i += 16
    typ, i = m3.uvarint(body, i)
    return eid, typ


def collect(c, quiet=1.5, timeout=20.0):
    """Read packets until the stream goes quiet (no 0x01 spawn for
    `quiet` seconds), answering keep-alives. Returns the list of
    (pid, body) in arrival order."""
    pkts = []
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
        pkts.append((pid, body))
        if pid == 0x01:
            quiet_until = time.monotonic() + quiet
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, presence, chunks, relays): tolerated
    return pkts


# ---------------- scenarios ----------------

def sc_companions(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_COMPANIONS, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M26Companions")
        pkts = collect(a)

        # locate the cow and horse spawns
        cow_idx = horse_idx = None
        cow_eid = horse_eid = None
        for idx, (pid, body) in enumerate(pkts):
            if pid != 0x01:
                continue
            eid, typ = spawn_eid_type(body)
            if typ == COW_TYPE:
                cow_idx, cow_eid = idx, eid
            elif typ == HORSE_TYPE:
                horse_idx, horse_eid = idx, eid

        check(cow_idx is not None,
              what_prefix + "companions: a cow (type 18) spawn 0x01 arrived",
              "none found")
        check(horse_idx is not None,
              what_prefix + "companions: a horse (type 49) spawn 0x01 arrived",
              "none found")
        check(cow_eid == 2,
              what_prefix + "companions: cow entityId is 2 (player took 1)",
              cow_eid)
        check(horse_eid == 3,
              what_prefix + "companions: horse entityId is 3", horse_eid)

        # the cow's companions immediately follow its 0x01, byte-exact
        check(cow_idx + 2 < len(pkts),
              what_prefix + "companions: two packets follow the cow spawn",
              "%d packets after cow" % (len(pkts) - cow_idx - 1))
        pid1, body1 = pkts[cow_idx + 1]
        pid2, body2 = pkts[cow_idx + 2]
        check(pid1 == 0x52,
              what_prefix + "companions: cow companion 1 is 0x52 metadata",
              hex(pid1))
        check(body1 == COW_META_BODY,
              what_prefix + "companions: 0x52 body is byte-exact "
              "{eid 2, key 9, type 3, f32 10.0, 0xff}", body1.hex())
        check(pid2 == 0x6A,
              what_prefix + "companions: cow companion 2 is 0x6a attributes",
              hex(pid2))
        check(body2 == COW_ATTRS_BODY,
              what_prefix + "companions: 0x6a body is byte-exact "
              "{eid 2, count 1, movement_speed, f64 (double)0.2, mod 0}",
              body2.hex())

        # the horse rides bare: NO 0x52/0x6a anywhere names its eid
        for pid, body in pkts:
            if pid in (0x52, 0x6A):
                eid, _ = m3.uvarint(body, 0)
                check(eid != horse_eid,
                      what_prefix + "companions: no %s companion names the "
                      "horse eid %d" % (hex(pid), horse_eid), eid)

        passed(what_prefix + "companions: cow 0x01 + byte-exact 0x52/0x6a "
               "companions; horse 0x01 bare (no companions)")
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
            ("companions", sc_companions),
            ("vm-companions", lambda: sc_companions(engine="./libslpvm.so",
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
    print("\nall M26 spawn companion checks passed")


if __name__ == "__main__":
    main()