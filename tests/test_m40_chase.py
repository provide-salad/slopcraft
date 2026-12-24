# SPDX-License-Identifier: GPL-3.0-or-later

"""M40 living entity AI (roadmap #13): chase — over the wire.

Every scenario spawns its own scratch server (port 25632) running a
temp script; the client is a synthetic vanilla 1.20.1 that logs in. The
mob is spawned via a /chase (or /cow) COMMAND — not on join — so the
scenario pins the chase phase deterministically: the bot reports its
position first, then the mob spawns, and the FIRST cadence step (≈150 ms
after spawn) is already a chase step from the spawn position (no wander
turn has fired yet), so the first relay is byte-exact.

The chase rides the SAME capture-confirmed wire as M24's wander:
MoveEntity$Pos (play 0x2b: {varint eid, i16 dx, i16 dy, i16 dz, bool
onGround}) + the paired Entity Head Rotation (play 0x42: {varint eid,
i8 headYaw}). The capture's hostile-land class (creeper/skeleton/spider/
enderman/zombie) moves via 0x2b predominantly (1841 Pos vs 285 PosRot —
protocol/1.20.1-entities.md), so the mechanism is capture-proven for the
class that chases. The step is a relative delta, so the chase relay's
bytes are position-independent (one 0.25-block step = 1024 quantized).

Scenarios:

   chase       — /chase spawns a zombie (118, eid 2); the bot reports a
                 position 8 blocks +Z (inside the 16-block chase radius,
                 outside the 1-block stop ball). Pins (a) the first 0x2b
                 byte-exact {varint 2, i16 0, i16 0, i16 1024, bool 1}
                 = 8 bytes (the +Z compass step), (b) the paired 0x42
                 byte-exact {varint 2, i8 64} (yaw 90 -> byte 0x40),
                 (c) a sustained run of identical chase relays (the
                 tick fires repeatedly — wander heading 1 can only hold
                 4), and (d) convergence: after ~28 steps the mob reaches
                 the stop ball and the relay stream goes quiet.
   vm-chase    — the same against libslpvm.so (the bytecode engine),
                 byte-for-byte with the tree-walker.
   radius-gate — the bot reports a position 20 blocks away (squared 400
                 > 256): the zombie keeps the M24 wander — the first 0x2b
                 is the wander step {varint 2, i16 -1024, ...} (heading 2
                 = -X) and NO sustained chase run appears.
   passive-cow — /cow spawns a cow (18, eid 2); the bot reports a
                 position 8 blocks +Z — INSIDE the chase radius — but the
                 cow is passive and never chases: the first 0x2b is the
                 wander step (-X) and no chase run appears.
   stop-ball   — /chase spawns a zombie; the bot reports a position 0.5
                 blocks away (squared 0.25 <= 1, inside the stop ball):
                 the mob is idle — NO eid-2 relay at all (vanilla's mob
                 "reached the player").
   late-join   — player A spawns a zombie and approaches it (the chase
                 moves it +Z); player B joins and the join-flow re-send
                 carries the zombie's 0x01 at its CHASE-MOVED position
                 (x == spawn x, z > spawn z — displaced toward A).

Usage:  python3 tests/test_m40_chase.py   (spawns its own servers)
"""
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, packet, check
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO
import test_m3_chunks as m3       # noqa: E402  uvarint

check = t.check
Fail = t.Fail
PORT = 25632   # fresh: above every wire-suite port (m39 uses 25630)

FAILURES = 0

# The spawn target: type 118 (zombie — the capture's hostile class), an
# exactly representable position so the byte-exact delta checks are
# unambiguous. The player takes entity id 1, so the mob is id 2.
SPAWN_TYPE = 118
SPAWN_X, SPAWN_Y, SPAWN_Z = 10.5, 70.0, -20.25
MOB_EID = 2

# The byte-exact bodies the scenarios pin (eid 2 = the mob).
CHASE_MOVE = bytes.fromhex("0200000000040001")  # {2, dx 0, dy 0, dz 1024, og 1}
CHASE_HEAD = bytes.fromhex("0240")              # {2, headYaw 64 (yaw 90)}
WANDER_MOVE = bytes.fromhex("02fc000000000001")  # {2, dx -1024, dy 0, dz 0, og 1}

# One script: /chase spawns a zombie, /cow spawns a cow (the passive
# control). Both at the same scenario position.
SCRIPT_CHASE = """on command(p, cmd) {
  if (cmd == "chase") {
    spawn(118, 10.5, 70, -20.25)
  }
  if (cmd == "cow") {
    spawn(18, 10.5, 70, -20.25)
  }
}
"""


def passed(what):
    print("[PASS] %s" % what)


# ---------------- independent wire parsers (the oracle) ----------------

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


def parse_move(body):
    """A 0x2b body -> (eid, dx, dy, dz, on_ground)."""
    eid, i = rd_varint(body, 0)
    dx, dy, dz = struct.unpack_from(">3h", body, i)
    i += 6
    return eid, dx, dy, dz, body[i]


def parse_head(body):
    """A 0x42 body -> (eid, head_yaw)."""
    eid, i = rd_varint(body, 0)
    return eid, struct.unpack_from(">b", body, i)[0]


def parse_spawn_pos(body):
    """A 0x01 spawn body -> (eid, type, x, y, z). The layout:
    {entityId varint, objectUUID 16 bytes, type varint, x f64, y f64,
    z f64, ...}."""
    eid, i = rd_varint(body, 0)
    i += 16                       # objectUUID (16 raw bytes)
    typ, i = rd_varint(body, i)
    x, y, z = struct.unpack_from(">3d", body, i)
    return eid, typ, x, y, z


# ---------------- scenario plumbing ----------------

def new_server(script_text, engine=None):
    fd, script = tempfile.mkstemp(prefix="slopcraft-m40-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = survival\nmotd = M40 chase\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def join_world(c, name):
    """Login + Join Game + teleport_confirm, then drain the join flow
    until quiet so the packets we expect later are ours. No mob exists
    yet (it is spawned by a command), so the drain carries no mob wire."""
    t.handshake_login(c, name)
    pids = []
    for _ in range(2):
        pid, _body = c.read_packet(timeout=10)
        pids.append(pid)
    check(pids == [0x02, 0x28], "login flow pids (no Set Compression at -1)",
          str(pids))
    c.send(t.packet(0x00, t.varint(1)))      # teleport_confirm
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if t._pump(c, "join drain") is None:
            time.sleep(0.05)


def send_pos(c, x, y, z):
    """c2s 0x14 position {f64 x, y, z, bool on_ground} — sets the bot's
    reported position (c->px/pz), which the chase reads."""
    c.send(t.packet(0x14, struct.pack(">ddd", x, y, z) + bytes([1])))


def collect_relay(c, seconds):
    """Read packets for `seconds`, answering keep-alives. Returns
    (moves, heads, last_move_ts): the eid-2 0x2b and 0x42 bodies in
    arrival order, plus the monotonic timestamp of the last move relay
    (0.0 if none). last_move_ts lets the convergence check verify the
    stream went quiet after the mob reached the stop ball."""
    moves = []
    heads = []
    last_move_ts = 0.0
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x2b:
            if parse_move(body)[0] == MOB_EID:
                moves.append(body)
                last_move_ts = time.monotonic()
        elif pid == 0x42:
            if parse_head(body)[0] == MOB_EID:
                heads.append(body)
        elif pid == 0x23:
            c.send(t.packet(0x12, body))     # keep-alive: answer it
        elif pid == 0x1a:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, spawn 0x01, chunks): tolerated
    return moves, heads, last_move_ts


def longest_run(chase_body, moves):
    """The length of the longest run of consecutive identical chase_body
    relays in `moves` (a wander heading 1 can only hold 4 steps; a chase
    sustains ~28)."""
    best = run = 0
    for b in moves:
        if b == chase_body:
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


# ---------------- scenarios ----------------

def sc_chase(engine=None, what_prefix=""):
    """The deterministic chase: bot position first, then /chase, so the
    first cadence step is already a chase step from the spawn position."""
    srv, script = new_server(SCRIPT_CHASE, engine)
    try:
        c = t.Conn()
        try:
            join_world(c, "M40Chase")
            # report the position 8 blocks +Z from the spawn (inside the
            # 16-block radius, outside the 1-block stop ball), THEN spawn
            # the zombie: the first step is a chase step from spawn.
            send_pos(c, SPAWN_X, SPAWN_Y, SPAWN_Z + 8.0)
            c.chat_command("/chase")
            # 0x01 (the zombie spawn) rides in; then the chase relays.
            t.read_until(c, lambda p, b: p == 0x01,
                         what="zombie spawn (0x01)")
            moves, heads, last_move_ts = collect_relay(c, 7.0)

            # (a) the first 0x2b is byte-exact chase: {eid 2, dx 0, dy 0,
            #     dz 1024, onGround 1} = 8 bytes (the +Z compass step).
            check(len(moves) >= 1,
                  what_prefix + "chase: at least one move relay arrived",
                  "%d" % len(moves))
            check(moves[0] == CHASE_MOVE,
                  what_prefix + "chase: first 0x2b is byte-exact "
                  "{eid 2, dx 0, dy 0, dz 1024, onGround 1}",
                  moves[0].hex())
            eid, dx, dy, dz, og = parse_move(moves[0])
            check((eid, dx, dy, dz, og) == (2, 0, 0, 1024, 1),
                  what_prefix + "chase: first 0x2b fields are "
                  "(eid 2, dx 0, dy 0, dz 1024, onGround 1)",
                  (eid, dx, dy, dz, og))

            # (b) the paired 0x42 head rotation: yaw 90 -> byte 64 (0x40),
            #     {varint 2, i8 64} = 2 bytes. (The mob's spawn yaw is 0,
            #     so the first +Z compass byte 64 differs and rides.)
            check(len(heads) >= 1,
                  what_prefix + "chase: at least one 0x42 head rotation "
                  "arrived", "%d" % len(heads))
            check(heads[0] == CHASE_HEAD,
                  what_prefix + "chase: first 0x42 is byte-exact "
                  "{eid 2, headYaw 64}",
                  heads[0].hex())

            # (c) a sustained chase run: wander heading 1 (+Z) can only
            #     hold 4 steps before turning; a chase sustains ~28, so a
            #     run of >= 6 identical chase relays proves the chase.
            run = longest_run(CHASE_MOVE, moves)
            check(run >= 6,
                  what_prefix + "chase: a sustained run of >= 6 identical "
                  "chase relays (not a transient wander heading)",
                  "longest run %d" % run)

            # (d) convergence: after ~28 steps the mob reaches the 1-block
            #     stop ball and goes idle — the relay stream goes quiet
            #     well before the 7 s window ends (the last relay arrived
            #     >= 1.5 s before the window closed).
            quiet_gap = time.monotonic() - last_move_ts
            check(len(moves) >= 8,
                  what_prefix + "chase: convergence produced >= 8 relays "
                  "before the stop ball", "%d" % len(moves))
            check(quiet_gap >= 1.5,
                  what_prefix + "chase: the stream went quiet after "
                  "convergence (>= 1.5 s gap — the mob reached the stop "
                  "ball and idled)", "%.2f s" % quiet_gap)
        finally:
            c.close()
        passed(what_prefix + "chase: first 0x2b {02 00 00 00 00 04 00 01} "
               "byte-exact + 0x42 {02 40} + sustained run + convergence")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_radius_gate(what_prefix=""):
    """The bot 20 blocks away (squared 400 > 256): the zombie keeps the
    M24 wander — first relay is the -X wander step, no chase run."""
    srv, script = new_server(SCRIPT_CHASE)
    try:
        c = t.Conn()
        try:
            join_world(c, "M40Radius")
            send_pos(c, SPAWN_X, SPAWN_Y, SPAWN_Z + 20.0)   # 20 blocks, out
            c.chat_command("/chase")
            t.read_until(c, lambda p, b: p == 0x01,
                         what="zombie spawn (0x01)")
            moves, _heads, _ts = collect_relay(c, 3.0)

            # the first relay is the M24 wander step (heading 2 = -X):
            # {eid 2, dx -1024, dy 0, dz 0, onGround 1}, byte-exact.
            check(len(moves) >= 1,
                  what_prefix + "radius-gate: at least one move relay",
                  "%d" % len(moves))
            check(moves[0] == WANDER_MOVE,
                  what_prefix + "radius-gate: first 0x2b is the M24 wander "
                  "step {eid 2, dx -1024} (heading 2 = -X) — out of radius, "
                  "no chase", moves[0].hex())
            # no sustained chase run (the +Z chase signature never holds):
            run = longest_run(CHASE_MOVE, moves)
            check(run < 6,
                  what_prefix + "radius-gate: no sustained chase run "
                  "(out of the 16-block radius)", "longest run %d" % run)
        finally:
            c.close()
        passed(what_prefix + "radius-gate: 20 blocks out -> M24 wander, "
               "no chase")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_passive_cow(what_prefix=""):
    """A cow (passive) 8 blocks away — INSIDE the chase radius — but it
    never chases: first relay is the -X wander step, no chase run."""
    srv, script = new_server(SCRIPT_CHASE)
    try:
        c = t.Conn()
        try:
            join_world(c, "M40Cow")
            send_pos(c, SPAWN_X, SPAWN_Y, SPAWN_Z + 8.0)    # inside radius
            c.chat_command("/cow")
            t.read_until(c, lambda p, b: p == 0x01,
                         what="cow spawn (0x01)")
            moves, _heads, _ts = collect_relay(c, 3.0)

            check(len(moves) >= 1,
                  what_prefix + "passive-cow: at least one move relay",
                  "%d" % len(moves))
            check(moves[0] == WANDER_MOVE,
                  what_prefix + "passive-cow: first 0x2b is the M24 wander "
                  "step {eid 2, dx -1024} — passive, never chases even "
                  "inside the radius", moves[0].hex())
            run = longest_run(CHASE_MOVE, moves)
            check(run < 6,
                  what_prefix + "passive-cow: no chase run (passive mob)",
                  "longest run %d" % run)
        finally:
            c.close()
        passed(what_prefix + "passive-cow: inside the radius but passive -> "
               "M24 wander, no chase")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_stop_ball(what_prefix=""):
    """The bot 0.5 blocks away (inside the 1-block stop ball): the zombie
    is idle — NO eid-2 relay at all."""
    srv, script = new_server(SCRIPT_CHASE)
    try:
        c = t.Conn()
        try:
            join_world(c, "M40Stop")
            send_pos(c, SPAWN_X, SPAWN_Y, SPAWN_Z + 0.5)    # stop ball
            c.chat_command("/chase")
            t.read_until(c, lambda p, b: p == 0x01,
                         what="zombie spawn (0x01)")
            moves, heads, _ts = collect_relay(c, 2.5)

            check(not moves and not heads,
                  what_prefix + "stop-ball: NO eid-2 relay at all (the mob "
                  "reached the player — idle)",
                  "moves %d heads %d" % (len(moves), len(heads)))
        finally:
            c.close()
        passed(what_prefix + "stop-ball: inside the 1-block stop ball -> "
               "idle, no relay")
    finally:
        m6s.drop_script(script)
        srv.stop()


def sc_late_join():
    """A spawns a zombie and approaches it (the chase moves it +Z); B
    joins and the re-send carries the zombie's 0x01 at its chase-moved
    position (x == spawn x, z > spawn z — displaced toward A)."""
    srv, script = new_server(SCRIPT_CHASE)
    try:
        # player A joins, approaches, spawns the zombie, lets the chase
        # run (~1.2 s -> the zombie moves +Z toward A)
        a = t.Conn()
        join_world(a, "M40LateA")
        send_pos(a, SPAWN_X, SPAWN_Y, SPAWN_Z + 8.0)
        a.chat_command("/chase")
        t.read_until(a, lambda p, b: p == 0x01, what="zombie spawn (0x01)")
        time.sleep(1.2)                    # the chase progresses (+Z)

        # player B joins: read the login flow, then the join-flow 0x01
        # re-send (read_until straight away — the drain would eat it)
        b = t.Conn()
        try:
            t.handshake_login(b, "M40LateB")
            pids = []
            for _ in range(2):
                pid, _body = b.read_packet(timeout=10)
                pids.append(pid)
            check(pids == [0x02, 0x28], "B login flow pids", str(pids))
            b.send(t.packet(0x00, t.varint(1)))    # teleport_confirm
            _, bb = t.read_until(b, lambda p, body: p == 0x01,
                                 what="B's zombie re-send")
            eid, typ, x, y, z = parse_spawn_pos(bb)
            check((eid, typ) == (MOB_EID, SPAWN_TYPE),
                  "late-join: B's re-send is the zombie (eid 2, type 118)",
                  (eid, typ))
            check(x == SPAWN_X,
                  "late-join: re-send x == spawn x (the chase only moves z)",
                  x)
            check(SPAWN_Z < z < SPAWN_Z + 8.0,
                  "late-join: re-send z is chase-moved (spawn z < z < A's "
                  "position — displaced toward A)", z)
        finally:
            b.close()
        a.close()
        passed("late-join: B's re-send carries the zombie at its "
               "chase-moved position (x pinned, z displaced toward A)")
    finally:
        m6s.drop_script(script)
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
    scenarios = [
        ("chase", lambda: sc_chase(None, "")),
        ("vm-chase", lambda: sc_chase("./libslpvm.so", "vm-")),
        ("radius-gate", sc_radius_gate),
        ("passive-cow", sc_passive_cow),
        ("stop-ball", sc_stop_ball),
        ("late-join", sc_late_join),
    ]
    for name, fn in scenarios:
        try:
            fn()
        except Fail as e:
            FAILURES += 1
            print("[FAIL] (%s) %s" % (name, e))
        except Exception as e:  # noqa: BLE001 — report, don't traceback
            FAILURES += 1
            print("[FAIL] (%s) unexpected %s: %s"
                  % (name, type(e).__name__, e))

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M40 chase checks passed")


if __name__ == "__main__":
    main()