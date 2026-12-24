# SPDX-License-Identifier: GPL-3.0-or-later

"""M27 Track B late-join re-send companion test: over the wire.

Every scenario spawns its own scratch server (port 25602) running a temp
script; TWO synthetic vanilla 1.20.1 clients log in in sequence. The
script spawns a cow (18) AND a horse (49) on EVERY join event, so the
flow is:

  client A joins -> A takes player id 1, A's join event spawns the cow
                    (eid 2, with companions) and the horse (eid 3, bare)
  client B joins -> B takes player id 4 (the shared counter), then
                    broadcast_player_join re-sends every existing mob to
                    B (eid 3 horse bare, eid 2 cow WITH its byte-exact
                    0x52/0x6a companions), THEN B's join event spawns the
                    cow (eid 5) and horse (eid 6) live

The M27 surface tested here is the late-join re-send companions: the
2026-12-21 capture proved vanilla's join-burst re-sends are
bundle-bracketed with companions (all 166 re-sends bracketed, 121 ride
the full 0x01 -> 0x52 -> 0x6a pair) and the tabled types' companion
values match the live spawns exactly (protocol/1.20.1-entities.md,
"Join-burst re-send"). M25's re-send was bare 0x01; M27 makes a tabled
mob's re-send carry the same companions a live spawn does.

Scenarios:

   resend-companions — B's stream: the cow re-send (eid 2) is followed
                      by the byte-exact 0x52 {eid 2, key 9, type 3, f32
                      10.0, 0xff} and 0x6a {eid 2, count 1,
                      "minecraft:generic.movement_speed", f64 (double)0.2,
                      modCount 0}; the horse re-send (eid 3) carries NO
                      companion (no 0x52/0x6a anywhere names eid 3); the
                      re-sends ride BEFORE B's own live spawns (eid 5/6);
                      A sees the live eid-5/6 spawns but NO duplicate
                      eid-2/eid-3 re-send.
   vm-resend — the same against libslpvm.so (the bytecode engine),
                      byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m27_resend_companions.py   (spawns its own servers)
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
PORT = 25602   # m27's fresh scratch port — no other suite binds it

FAILURES = 0

# The spawn targets: cow (type 18, the tabled mob) and horse (type 49,
# the documented exclusion — variable attributes). Positions are exactly
# representable so the spawn byte-exact checks are unambiguous.
COW_TYPE = 18
HORSE_TYPE = 49
COW_X, COW_Y, COW_Z = 10.5, 70.0, -20.25
HORSE_X, HORSE_Y, HORSE_Z = 12.5, 70.0, -20.25

# Players and mobs draw ids from ONE shared counter (next_entity_id,
# starting at 1): A takes 1, A's join-event cow takes 2, A's horse takes
# 3, B takes 4 (the second player consumes an id too), B's re-sends ride
# eid 2/3, and B's join-event cow takes 5 / horse takes 6.
COW_A_EID = 2      # A's join-event cow — the mob B re-sends
HORSE_A_EID = 3    # A's join-event horse — the bare mob B re-sends
COW_B_EID = 5      # B's join-event cow (live)
HORSE_B_EID = 6    # B's join-event horse (live)

# The observable script: spawn one cow + one horse on EVERY join (no
# branching — the two joins give the re-send test its mobs).
SCRIPT_RESEND = """on join(p) {
  a = spawn(18, 10.5, 70, -20.25)
  b = spawn(49, 12.5, 70, -20.25)
}
"""

# Byte-exact companions for the cow re-send (eid 2), capture-proven and
# identical to the live-spawn companions (same table, same builders):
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
    fd, script = tempfile.mkstemp(prefix="slopcraft-m27-", suffix=".slp")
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


def collect(c, duration):
    """Read packets for `duration` seconds, answering keep-alives. The
    wander stream never goes quiet, so this is a fixed-duration
    collection. Captures 0x01 spawns, 0x52 metadata and 0x6a attributes
    in arrival order; everything else (join batch, presence, chunks,
    relays) is tolerated."""
    pkts = []
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid in (0x01, 0x52, 0x6A):
            pkts.append((pid, body))
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
    return pkts


def spawn_eids(pkts):
    """The eids of the 0x01 spawns in `pkts`, in arrival order."""
    return [spawn_eid_type(b)[0] for pid, b in pkts if pid == 0x01]


# ---------------- scenarios ----------------

def sc_resend(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_RESEND, engine)
    try:
        # --- client A joins: the join event spawns the cow (eid 2) +
        #     horse (eid 3) ---
        t.PORT = srv.port
        a = t.Conn()
        t.login_to_play(a, "M27ResendA")
        a_pkts = collect(a, 1.5)
        a_eids = spawn_eids(a_pkts)
        check(COW_A_EID in a_eids and HORSE_A_EID in a_eids,
              what_prefix + "A: the join event spawned the cow (eid 2) "
              "and horse (eid 3)", str(a_eids))

        # let the mobs wander a few steps before B joins (the re-send
        # carries the CURRENT position, not the spawn one)
        time.sleep(0.8)

        # --- client B joins: re-sends of eid 3 (horse, bare) + eid 2
        #     (cow, with companions), then B's own live spawns ---
        b = t.Conn()
        t.login_to_play(b, "M27ResendB")
        b_pkts = collect(b, 3.0)
        b_eids = spawn_eids(b_pkts)

        # the re-sends and the live spawns all arrived
        for eid, label in ((COW_A_EID, "cow re-send"),
                           (HORSE_A_EID, "horse re-send"),
                           (COW_B_EID, "live cow"),
                           (HORSE_B_EID, "live horse")):
            check(eid in b_eids,
                  what_prefix + "B: the %s (eid %d) arrived" % (label, eid),
                  str(b_eids))

        # the re-sends ride BEFORE B's own live spawns (the re-send is
        # the last thing in the join flow; the join event fires after)
        check(max(b_eids.index(COW_A_EID), b_eids.index(HORSE_A_EID))
              < min(b_eids.index(COW_B_EID), b_eids.index(HORSE_B_EID)),
              what_prefix + "B: the re-sends ride before the joiner's own "
              "live spawns", str(b_eids))

        # the cow re-send (eid 2) is immediately followed by the
        # byte-exact companions (searched by eid — the live cow eid 5
        # also has companions, but they name eid 5, not eid 2)
        cow_idx = next(i for i, (pid, bdy) in enumerate(b_pkts)
                       if pid == 0x01 and spawn_eid_type(bdy)[0] == COW_A_EID)
        check(cow_idx + 2 < len(b_pkts),
              what_prefix + "B: two packets follow the cow re-send",
              "%d packets after cow re-send" % (len(b_pkts) - cow_idx - 1))
        pid1, body1 = b_pkts[cow_idx + 1]
        pid2, body2 = b_pkts[cow_idx + 2]
        check(pid1 == 0x52,
              what_prefix + "B: cow re-send companion 1 is 0x52 metadata",
              hex(pid1))
        check(body1 == COW_META_BODY,
              what_prefix + "B: 0x52 body is byte-exact "
              "{eid 2, key 9, type 3, f32 10.0, 0xff}", body1.hex())
        check(pid2 == 0x6A,
              what_prefix + "B: cow re-send companion 2 is 0x6a attributes",
              hex(pid2))
        check(body2 == COW_ATTRS_BODY,
              what_prefix + "B: 0x6a body is byte-exact "
              "{eid 2, count 1, movement_speed, f64 (double)0.2, mod 0}",
              body2.hex())

        # the horse re-send rides bare: NO 0x52/0x6a anywhere in B's
        # stream names the horse eid 3
        for pid, bdy in b_pkts:
            if pid in (0x52, 0x6A):
                eid, _ = m3.uvarint(bdy, 0)
                check(eid != HORSE_A_EID,
                      what_prefix + "B: no %s companion names the horse "
                      "re-send eid %d" % (hex(pid), HORSE_A_EID), eid)

        # --- A's stream after B joined: the live eid-5/6 spawns, no
        # duplicate re-send — re-sends go to the joiner only ---
        a_pkts2 = collect(a, 1.5)
        a_eids2 = spawn_eids(a_pkts2)
        check(a_eids2 == [COW_B_EID, HORSE_B_EID],
              what_prefix + "A: sees the live eid-5/6 spawns and NO "
              "duplicate eid-2/eid-3 re-send", str(a_eids2))

        passed(what_prefix + "resend: B's cow re-send (eid 2) carries the "
               "byte-exact 0x52/0x6a companions, the horse re-send (eid 3) "
               "is bare, re-sends ride before the live spawns, A gets no "
               "duplicate")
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
            ("resend-companions", sc_resend),
            ("vm-resend", lambda: sc_resend(engine="./libslpvm.so",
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
    print("\nall M27 late-join re-send companion checks passed")


if __name__ == "__main__":
    main()