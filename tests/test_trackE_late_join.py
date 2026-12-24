#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Track E wire test: late-join parity — recipe unlock (0x3d action 1)
+ experience (0x56), byte-exact on both engines.

Vanilla 1.20.1 rides TWO more small packets in its join flow that
slopcraft's v1 did not send. Both are proven by THREE 25599 captures
(m20-cap 2026-12-20, world 2026-12-21 00:16, recapt 2026-12-21 12:46 —
the last a FRESH player who did nothing):

  0x3d unlock_recipes (action 1)  vanilla unlocks the crafting_table
                                  recipe for EVERY joiner at join:
                                  {action 1, eight bools false,
                                   recipes1 ["minecraft:crafting_table"],
                                   NO recipes2 — the schema's switch
                                   emits recipes2 only for action 0}
  0x56 experience                 the zero-XP sync: {f32 bar 0.0,
                                  varint level 0, varint total 0}

Vanilla's relative capture order is: unlock -> advancements (0x69) ->
health (0x57) -> experience (0x56). The advancements packet rides
between unlock and health, but its progressMapping carries a per-join
timestamp (capturer 1797840901005 vs recapt 1797885936259 — the delta
is exactly the session gap), so no byte-exact parity target exists and
it is DEFERRED (protocol/1.20.1-join-flow.md). Skipping it preserves
the relative order unlock < health < XP, which is what this suite pins:

  * the extras' action-0 unlock (0x3d) rides BEFORE the chunk burst
    (the Track E extras placement contract);
  * the action-1 unlock rides AFTER the chunk burst and BEFORE 0x57;
  * 0x56 rides AFTER 0x57.

Every expected body below is the 25599 capture, decoded with
tools/decode_packet.js (schemas authoritative; ids never guessed).

Usage:  python3 tests/test_trackE_late_join.py   (self-spawning servers)
"""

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

PORT = 25608   # Track E late-join's fresh scratch port — no other suite binds it

FAILURES = 0

# Capture-pinned constants (25599, tools/decode_packet.js):
CRAFTING_TABLE = "minecraft:crafting_table"
# 0x57 body: {f32 health 20.0, varint food 20, f32 saturation 5.0} (M28 pin).
HEALTH_BODY = struct.pack(">f", 20.0) + varint(20) + struct.pack(">f", 5.0)


def passed(what):
    print("[PASS] %s" % what)


def new_server(engine=None, gamemode="creative"):
    """A script-less scratch server; `engine` adds the script_engine key
    (the VM conf). These are engine-independent C packets, so both
    engines must produce identical bytes."""
    conf = "gamemode = %s\n" % gamemode
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv


def login_to_play(c, name):
    """handshake + login_start, read Login Success -> Join Game (no Set
    Compression at threshold -1), then teleport_confirm."""
    t.handshake_login(c, name)
    pids = []
    for _ in (0x02, 0x28):
        pid, _body = c.read_packet(timeout=10)
        pids.append(pid)
    check(pids == [0x02, 0x28],
          "login -> Login Success -> Join Game (no Set Compression at -1)",
          str(pids))
    c.send(t.packet(0x00, varint(1)))  # teleport_confirm


def collect_late_join(c, timeout=8.0):
    """Read the join stream past the batch, answering keep-alives.
    Returns (order, unlocks, health, xp):
      order   — every s2c packet id in arrival order;
      unlocks — the 0x3d bodies in arrival order (expect two);
      health  — the first 0x57 body (or None);
      xp      — the first 0x56 body (or None).
    Stops once the 0x56 experience has been seen AND at least one chunk
    (0x24) has — that is the last new packet before presence. Tolerates
    chunks, presence, mobs and the rest of the flow."""
    order = []
    unlocks = []
    health = None
    xp = None
    saw_chunk = False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if xp is not None and saw_chunk:
            break
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        order.append(pid)
        if pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        elif pid == 0x3D:
            unlocks.append(body)
        elif pid == 0x24:
            saw_chunk = True
        elif pid == 0x57 and health is None:
            health = body
        elif pid == 0x56 and xp is None:
            xp = body
    return order, unlocks, health, xp


def sc_late_join(engine=None, what_prefix=""):
    """Fresh join: the action-1 unlock + zero-XP experience arrive
    byte-exact, in vanilla's relative order (unlock < health < XP),
    around the chunk burst."""
    srv = new_server(engine)
    try:
        c = t.Conn()
        login_to_play(c, "TrackELateJoin")
        order, unlocks, health, xp = collect_late_join(c)

        # --- exactly two unlock_recipes instances -----------------------
        check(len(unlocks) == 2,
              what_prefix + "exactly two 0x3d unlock_recipes per join",
              "%d seen" % len(unlocks))
        if len(unlocks) != 2:
            c.close()
            return

        # instance 1: action 0, the empty "nothing unlocked yet" extras
        # body (eight bools false, both recipe lists empty).
        want0 = (varint(0) + b"".join(varint(0) for _ in range(8))
                 + varint(0) + varint(0))
        check(unlocks[0] == want0,
              what_prefix + "first 0x3d is the action-0 extras body",
              "%s (want %s)" % (unlocks[0].hex(), want0.hex()))

        # instance 2: action 1, the crafting_table unlock — eight bools
        # false, recipes1 count 1 + the id, NO recipes2 (schema switch).
        want1 = (varint(1) + b"".join(varint(0) for _ in range(8))
                 + varint(1) + t.string(CRAFTING_TABLE))
        check(unlocks[1] == want1,
              what_prefix + "second 0x3d is the action-1 unlock body "
              "(recipes1 [crafting_table], no recipes2)",
              "%s (want %s)" % (unlocks[1].hex(), want1.hex()))

        # --- health + experience, byte-exact ----------------------------
        check(health is not None,
              what_prefix + "0x57 update_health present", "missing")
        check(health == HEALTH_BODY,
              what_prefix + "0x57 body byte-exact {f32 20.0, varint 20, "
              "f32 5.0}", health.hex() if health else "?")
        check(order.count(0x57) == 1,
              what_prefix + "0x57 appears exactly once",
              "%d occurrences" % order.count(0x57))

        check(xp is not None,
              what_prefix + "0x56 experience present", "missing")
        want_xp = struct.pack(">f", 0.0) + varint(0) + varint(0)
        check(xp == want_xp,
              what_prefix + "0x56 body byte-exact {f32 0.0, varint 0, "
              "varint 0}", xp.hex() if xp else "?")
        check(order.count(0x56) == 1,
              what_prefix + "0x56 appears exactly once",
              "%d occurrences" % order.count(0x56))

        # --- placement / vanilla relative order -------------------------
        check(0x24 in order,
              what_prefix + "chunk burst (0x24) present", "missing")
        first_chunk = order.index(0x24)
        # the two 0x3d indices in arrival order
        i_unlock0 = order.index(0x3D)
        i_unlock1 = order.index(0x3D, i_unlock0 + 1)
        i_health = order.index(0x57)
        i_xp = order.index(0x56)

        check(i_unlock0 < first_chunk,
              what_prefix + "action-0 unlock rides BEFORE the chunk burst "
              "(extras placement)",
              "0x3d@%d vs first 0x24@%d" % (i_unlock0, first_chunk))
        check(first_chunk < i_unlock1,
              what_prefix + "action-1 unlock rides AFTER the chunk burst",
              "first 0x24@%d vs 0x3d@%d" % (first_chunk, i_unlock1))
        check(i_unlock1 < i_health,
              what_prefix + "action-1 unlock rides BEFORE health (vanilla "
              "unlock < health)",
              "0x3d@%d vs 0x57@%d" % (i_unlock1, i_health))
        check(i_health < i_xp,
              what_prefix + "experience rides AFTER health (vanilla "
              "health < XP)",
              "0x57@%d vs 0x56@%d" % (i_health, i_xp))

        passed(what_prefix +
               "late join: crafting_table unlock (0x3d action 1) + zero-XP "
               "experience (0x56) byte-exact; unlock < health < XP around "
               "the chunk burst")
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
            ("libslp",   lambda: sc_late_join()),
            ("libslpvm", lambda: sc_late_join(engine="./libslpvm.so",
                                              what_prefix="vm: ")),
        ]
        for name, fn in steps:
            try:
                fn()
            except Fail as e:
                FAILURES += 1
                print("[FAIL] %s: %s" % (name, e))
            except Exception as e:  # noqa: BLE001
                FAILURES += 1
                print("[FAIL] %s: unexpected %r" % (name, e))
    finally:
        pass
    if FAILURES:
        print("%d failure(s)" % FAILURES)
        return 1
    print("all late-join scenarios green (both engines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())