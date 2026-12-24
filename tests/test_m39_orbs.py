# SPDX-License-Identifier: GPL-3.0-or-later

"""M39 XP orbs (roadmap #12 entity behavior): over the wire.

Every scenario spawns its own scratch server (port 25630) running a
temp script; the client is a synthetic vanilla 1.20.1 that logs in. A
script's `spawn_orb(x, y, z, amount)` builtin broadcasts the orb to
every joined player and records it in the server's orb registry; a
player who moves within the pickup radius collects it.

The wire is the capture-proven 1.20.1 shape from the controlled 25613
orb capture (2026-12-22, orb_probe4 — cow kill -> two orbs, pickup
pairs at idx 156->157 / 158->159):

    spawn_entity_experience_orb (play 0x02): {entityId varint,
      x f64, y f64, z f64, count i16} — NO UUID, NO type (vanilla
      hard-codes the XP-orb entity type for this packet).
    RemoveEntities (play 0x3e): {varint count, varint[] ids} — the orb
      destroy, broadcast to the whole world.
    experience (play 0x56): {f32 experienceBar, varint level,
      varint totalExperience} — capture-pinned order (protocol-763.json
      has {bar, total, level}, the capture wins). Collection rides
      0x3e FIRST then the collector-only 0x56 — NO separate collect
      packet for orbs (unlike item drops' 0x67).

XP formula (capture-confirmed): total(n) = n*n + 6n for n <= 16
(total(1)=7, total(2)=16 — the level-0 anchors bar=1/7 @ total=1 and
bar=2/7 @ total=2 came off the capture); the bar is the fraction
through the current level. Scenarios:

   spawn-collect  — /orb spawns eid 2 at (8.5, 64.5, 8.5) count 3;
                    byte-exact 0x02. A move 2.5 blocks away collects
                    NOTHING (radius gate, 2.0-block radius); a move
                    onto the orb collects it: 0x3e{1 id} FIRST, then
                    0x56{bar 3/7, level 0, total 3}, in that order.
   vm-spawn-collect — the same scenario on libslpvm.so (the bytecode
                    engine's builtin path, same wire).
   level-boundary — two orbs of 7 XP: the first collect lands exactly
                    on total(1)=7 (level 1, bar 0.0); the second at
                    total 14 (level 1, bar 7/9). Pins the level walk.
   late-join      — player A spawns an orb; player B joins and the
                    join-flow re-send carries the SAME 0x02 bytes to
                    B; A gets no second copy (re-send is joiner-only).
   no-orb         — a script that spawns nothing: the join flow and a
                    following window carry NO 0x02 and NO 0x3e (the
                    registry-empty wire is exactly the pre-M39 wire).

Usage:  python3 tests/test_m39_orbs.py   (spawns its own servers)
"""
import os
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, packet, check
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO

check = t.check
Fail = t.Fail
PORT = 25630   # fresh: above every wire-suite port (m38 uses 25628)

FAILURES = 0

# The orb the scenarios spawn: a clean position on the flat world's
# grass surface (y=64), two chunks in so chunk streaming stays quiet.
ORB_X, ORB_Y, ORB_Z = 8.5, 64.5, 8.5

# /orb -> one orb of 3 XP at the scenario position (eid 2: player=1).
SCRIPT_ORB = """on command(p, cmd) {
  if (cmd == "orb") {
    spawn_orb(%g, %g, %g, 3)
  }
}
""" % (ORB_X, ORB_Y, ORB_Z)

# /orb2 -> two orbs of 7 XP, 5 blocks apart (out of each other's pickup
# radius): eid 2 at the scenario position, eid 3 five blocks south.
SCRIPT_ORB2 = """on command(p, cmd) {
  if (cmd == "orb2") {
    spawn_orb(%g, %g, %g, 7)
    spawn_orb(%g, %g, %g, 7)
  }
}
""" % (ORB_X, ORB_Y, ORB_Z, ORB_X, ORB_Y, ORB_Z + 5.0)

# A script that spawns nothing: the empty-registry regression pin.
SCRIPT_NO_ORB = """on join(p) { say("no orbs here") }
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


def total_for_level(n):
    """The oracle's copy of the vanilla cumulative XP formula."""
    if n <= 16:
        return n * n + 6 * n
    total = 16 * 16 + 6 * 16            # total(16) = 352
    for k in range(17, n + 1):
        total += (5 * (k - 1) - 38) if k <= 31 else (9 * (k - 1) - 158)
    return total


def expected_experience(total):
    """The oracle 0x56 BODY for a given total XP: {f32 bar, varint
    level, varint total} — the capture-pinned order, computed with the
    same formula the server uses (double division -> f32, so the bytes
    match struct.pack('>f', ...) exactly)."""
    level = 0
    while total_for_level(level + 1) <= total:
        level += 1
    lo = total_for_level(level)
    hi = total_for_level(level + 1)
    bar = 0.0 if hi <= lo else (total - lo) / (hi - lo)
    out = bytearray()
    out.extend(struct.pack(">f", bar))
    w_varint(out, level)
    w_varint(out, total)
    return bytes(out)


def expected_orb_spawn(eid, x, y, z, count):
    """The oracle 0x02 BODY: {entityId varint, x f64, y f64, z f64,
    count i16} — fully deterministic (no UUID field)."""
    out = bytearray()
    w_varint(out, eid)
    out.extend(struct.pack(">ddd", x, y, z))
    out.extend(struct.pack(">h", count))
    return bytes(out)


# ---------------- scenario plumbing ----------------

def new_server(conf_extra, script_text, engine=None):
    fd, script = tempfile.mkstemp(prefix="slopcraft-m39-", suffix=".slp")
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
    drain the join flow (batch, inventory, welcome, chunks, the zero-XP
    0x56 sync) until quiet so the packets we expect later are ours."""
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
    # drain chunks / presence / chat / the zero-XP sync until quiet
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if t._pump(c, "join drain") is None:
            time.sleep(0.05)


def send_pos(c, x, y, z):
    """c2s 0x14 position {f64 x, y, z, bool on_ground} — drives the
    pickup check (orb_pickup_check rides the movement handlers)."""
    c.send(t.packet(0x14, struct.pack(">ddd", x, y, z) + bytes([1])))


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


def spawn_orb_and_read(c, cmd, eid, x, y, z, count, what):
    """Issue the script command, read the 0x02, assert it byte-exact."""
    c.chat_command("/" + cmd)
    _, sb = t.read_until(c, lambda p, b: p == 0x02,
                         what="xp orb spawn (%s)" % what)
    exp = expected_orb_spawn(eid, x, y, z, count)
    check(sb == exp, what + ": 0x02 byte-exact",
          "%s != %s" % (sb.hex(), exp.hex()))
    # structural decode: eid / position / count field-by-field
    got_eid, i = rd_varint(sb, 0)
    gx = struct.unpack_from(">d", sb, i)[0]
    gy = struct.unpack_from(">d", sb, i + 8)[0]
    gz = struct.unpack_from(">d", sb, i + 16)[0]
    gc = struct.unpack_from(">h", sb, i + 24)[0]
    check(got_eid == eid and (gx, gy, gz) == (x, y, z) and gc == count and
          i + 26 == len(sb),
          what + ": 0x02 decodes to (eid %d, %g %g %g, count %d), fully "
          "consumed" % (eid, x, y, z, count),
          (got_eid, gx, gy, gz, gc, len(sb)))


def sc_spawn_collect(engine=None, what_prefix=""):
    srv, script = new_server("gamemode = survival\nmotd = M39 orbs\n",
                             SCRIPT_ORB, engine)
    try:
        c = t.Conn()
        try:
            join_world(c, "M39Spawn", 0)

            # 1. the spawn: /orb -> 0x02, byte-exact (eid 2 = player+1)
            spawn_orb_and_read(c, "orb", 2, ORB_X, ORB_Y, ORB_Z, 3,
                               what_prefix)

            # 2. the radius gate: 2.5 blocks away collects NOTHING
            send_pos(c, ORB_X + 2.5, 64.0, ORB_Z)
            win = collect_window(c, 1.5)
            destroys = [p for p, _ in win if p == 0x3E]
            exps = [p for p, _ in win if p == 0x56]
            check(not destroys and not exps,
                  what_prefix + "2.5 blocks away: no 0x3e, no 0x56 "
                  "(2.0-block radius gate)",
                  str([p for p, _ in win]))

            # 3. the pickup: onto the orb -> 0x3e FIRST, then 0x56
            send_pos(c, ORB_X, 64.0, ORB_Z)
            win = collect_window(c, 2.5)
            idx3e = [i for i, (p, _) in enumerate(win) if p == 0x3E]
            idx56 = [i for i, (p, _) in enumerate(win) if p == 0x56]
            check(len(idx3e) == 1 and len(idx56) == 1,
                  what_prefix + "pickup: exactly one 0x3e and one 0x56",
                  str([p for p, _ in win]))
            check(idx3e[0] < idx56[0],
                  what_prefix + "collection order: 0x3e destroy BEFORE the "
                  "0x56 (capture idx 156->157)",
                  "0x3e@%d 0x56@%d" % (idx3e[0], idx56[0]))
            db = win[idx3e[0]][1]
            check(db == bytes([0x01, 0x02]),
                  what_prefix + "0x3e byte-exact (count 1, id eid 2)",
                  db.hex())
            eb = win[idx56[0]][1]
            exp56 = expected_experience(3)
            check(eb == exp56,
                  what_prefix + "0x56 byte-exact (bar 3/7, level 0, "
                  "total 3)",
                  "%s != %s" % (eb.hex(), exp56.hex()))
        finally:
            c.close()
        passed(what_prefix + "spawn-collect: 0x02 byte-exact -> radius "
               "gate -> 0x3e+0x56 collection in capture order")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_level_boundary():
    """Two orbs of 7 XP: the collects pin the level walk — total(1)=7
    lands exactly on level 1 (bar 0.0), total 14 sits mid-level (bar
    7/9). The oracle computes both bodies from the formula."""
    srv, script = new_server("gamemode = survival\nmotd = M39 levels\n",
                             SCRIPT_ORB2)
    try:
        c = t.Conn()
        try:
            join_world(c, "M39Levels", 0)

            # one command spawns BOTH orbs: eid 2 at the scenario
            # position, eid 3 five blocks south (count 7 each)
            c.chat_command("/orb2")
            _, sb1 = t.read_until(c, lambda p, b: p == 0x02,
                                  what="xp orb spawn (eid 2)")
            check(sb1 == expected_orb_spawn(2, ORB_X, ORB_Y, ORB_Z, 7),
                  "level-boundary: first 0x02 byte-exact (eid 2, count 7)",
                  sb1.hex())
            _, sb2 = t.read_until(c, lambda p, b: p == 0x02,
                                  what="xp orb spawn (eid 3)")
            check(sb2 == expected_orb_spawn(3, ORB_X, ORB_Y, ORB_Z + 5.0, 7),
                  "level-boundary: second 0x02 byte-exact (eid 3, count 7)",
                  sb2.hex())

            # first collect: total 7 == total(1) -> level 1, bar 0.0
            send_pos(c, ORB_X, 64.0, ORB_Z)
            win = collect_window(c, 2.5)
            idx3e = [i for i, (p, _) in enumerate(win) if p == 0x3E]
            idx56 = [i for i, (p, _) in enumerate(win) if p == 0x56]
            check(len(idx3e) == 1 and len(idx56) == 1 and
                  idx3e[0] < idx56[0],
                  "level-boundary: first pickup is one 0x3e then one 0x56",
                  str([p for p, _ in win]))
            check(win[idx3e[0]][1] == bytes([0x01, 0x02]),
                  "level-boundary: first destroy is eid 2",
                  win[idx3e[0]][1].hex())
            check(win[idx56[0]][1] == expected_experience(7),
                  "level-boundary: first 0x56 = bar 0.0, level 1, total 7",
                  win[idx56[0]][1].hex())

            # second collect: total 14 -> level 1, bar 7/9
            send_pos(c, ORB_X, 64.0, ORB_Z + 5.0)
            win = collect_window(c, 2.5)
            idx3e = [i for i, (p, _) in enumerate(win) if p == 0x3E]
            idx56 = [i for i, (p, _) in enumerate(win) if p == 0x56]
            check(len(idx3e) == 1 and len(idx56) == 1 and
                  idx3e[0] < idx56[0],
                  "level-boundary: second pickup is one 0x3e then one 0x56",
                  str([p for p, _ in win]))
            check(win[idx3e[0]][1] == bytes([0x01, 0x03]),
                  "level-boundary: second destroy is eid 3",
                  win[idx3e[0]][1].hex())
            check(win[idx56[0]][1] == expected_experience(14),
                  "level-boundary: second 0x56 = bar 7/9, level 1, total 14",
                  win[idx56[0]][1].hex())
        finally:
            c.close()
        passed("level-boundary: total(1)=7 -> level 1 bar 0.0; total 14 "
               "-> bar 7/9 (the level walk)")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_late_join():
    """A spawns an orb; B joins and the join-flow re-send carries the
    SAME 0x02 bytes to B; A gets no second copy (the re-send is
    joiner-only — orbs_resend_to rides broadcast_player_join)."""
    srv, script = new_server("gamemode = survival\nmotd = M39 late-join\n",
                             SCRIPT_ORB)
    try:
        # player A joins + spawns the orb (A stays connected for the
        # no-re-send check below)
        a = t.Conn()
        join_world(a, "M39LateA", 0)
        spawn_orb_and_read(a, "orb", 2, ORB_X, ORB_Y, ORB_Z, 3, "")
        orb_body = expected_orb_spawn(2, ORB_X, ORB_Y, ORB_Z, 3)

        # player B joins: read the login flow, then the join-flow 0x02
        # re-send (the drain would eat it, so read_until straight away)
        b = t.Conn()
        try:
            t.handshake_login(b, "M39LateB")
            pids = []
            for _ in range(2):
                pid, _body = b.read_packet(timeout=10)
                pids.append(pid)
            check(pids == [0x02, 0x28], "B login flow pids", str(pids))
            b.send(t.packet(0x00, t.varint(1)))    # teleport_confirm
            _, bb = t.read_until(b, lambda p, body: p == 0x02,
                                 what="B's orb re-send")
            check(bb == orb_body,
                  "late-join: B's re-send is byte-identical to A's spawn "
                  "(eid 2, same position, count 3)",
                  "%s != %s" % (bb.hex(), orb_body.hex()))
        finally:
            b.close()

        # A gets NO second 0x02 (the re-send went to B only)
        win = collect_window(a, 1.5)
        check(not [p for p, _ in win if p == 0x02],
              "late-join: A receives no second 0x02 (re-send is "
              "joiner-only)",
              str([p for p, _ in win]))
        a.close()
        passed("late-join: B's join flow re-sends the orb byte-exact; A "
               "gets no second copy")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_no_orb():
    """The registry-empty regression pin: a script that spawns nothing
    leaves the join flow and the following window free of 0x02 and
    0x3e — the wire is exactly the pre-M39 wire."""
    srv, script = new_server("gamemode = survival\nmotd = M39 no-orb\n",
                             SCRIPT_NO_ORB)
    try:
        c = t.Conn()
        try:
            join_world(c, "M39NoOrb", 0)
            win = collect_window(c, 1.5)
            orbs = [p for p, _ in win if p == 0x02]
            destroys = [p for p, _ in win if p == 0x3E]
            check(not orbs and not destroys,
                  "no-orb: NO 0x02 and NO 0x3e after join (empty registry)",
                  str([p for p, _ in win]))
        finally:
            c.close()
        passed("no-orb: empty registry -> join flow + window carry no "
               "orb wire")
    finally:
        m6s.drop_script(script)
        srv.stop()


def main():
    scenarios = [
        ("spawn-collect", lambda: sc_spawn_collect(None, "")),
        ("vm-spawn-collect", lambda: sc_spawn_collect("./libslpvm.so",
                                                      "vm-")),
        ("level-boundary", sc_level_boundary),
        ("late-join", sc_late_join),
        ("no-orb", sc_no_orb),
    ]
    for name, fn in scenarios:
        try:
            fn()
        except Fail as e:
            print("FAIL %s: %s" % (name, e))
            sys.exit(1)
    print("all M39 orb checks passed")


if __name__ == "__main__":
    main()