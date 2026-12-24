# SPDX-License-Identifier: GPL-3.0-or-later

"""M16 chunk_load event test: the event over the wire.

Every scenario spawns its own scratch server (port 25588) running a
temp script that subscribes `on chunk_load(p, x, z)`; the client is a
synthetic vanilla 1.20.1 that logs in and walks. The event's contract:

  * it fires for every chunk column streamed to the conn FOR THE FIRST
    TIME — the initial join burst is the full 5x5 window at the default
    render distance (radius 2), and each later re-center fires only the
    columns the previous window didn't already cover;
  * it fires BEFORE chunk_build, so a handler's setblock rides the
    chunk to the client (the chunk packet on the wire carries the edit);
  * a handler error fails open: the error is logged, the burst still
    goes out, the server lives.

The observable for "it fired" is msg(p, "chunk_load x z") — a direct
0x64 (host_msg does NOT gate on `joined`, so the join-burst firing
reaches the client even mid-login). The observable for "the edit rode
the chunk" is the chunk packet itself: section 8's block at the edited
column is stone.

Scenarios:

  burst      — login: exactly 25 chunk_load messages (the 5x5 window
               around spawn chunk (0,0)) and exactly 25 chunk packets.
  move       — walk out to chunk (3,0): exactly the 15-chunk delta
               strip fires (x 3..5, z -2..2); movement WITHIN the same
               chunk fires nothing; each chunk CROSSING fires the
               entering column (x=6, then x=7..8) — the pre-fix "quiet
               inside window" behavior left those columns unstreamed
               (void ahead).
  setblock   — the handler setblocks stone at each streamed column's
               center; every chunk packet's section 8 carries stone at
               local (8, 0, 8) — the edit rode the chunk.
  failopen   — the handler errors on every column: the errors are
               logged, all 25 chunks still arrive, the server lives.
  vm-*       — burst/move/setblock against libslpvm.so (the bytecode
               engine), byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m16_chunk_load.py   (spawns its own servers)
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
import test_m3_chunks as m3       # noqa: E402  chunk decoder pieces

check = t.check
Fail = t.Fail
PORT = 25588   # free across the suites (m15 uses 25587, m12 25586)

RADIUS = 2                 # slopcraft's default window radius: 5x5
SPAWN_CHUNK = (0, 0)       # spawn 8/65/8 -> chunk (0, 0)
STONE = 1                  # global 1.20.1 state id (test_m3's table)

FAILURES = 0

# The observable script: every fired column announces itself with a
# direct msg. The prefix is distinctive — nothing else on the wire
# carries "chunk_load ".
SCRIPT_MSG = """on chunk_load(p, x, z) {
  msg(p, "chunk_load " + x + " " + z)
}
"""

# The ride script: stone at each streamed column's center block
# (x*16+8, 64, z*16+8) — the grass layer of section 8.
SCRIPT_SETBLOCK = """on chunk_load(p, x, z) {
  setblock(x * 16 + 8, 64, z * 16 + 8, "stone")
}
"""

# The fail-open script: errors on every column (split out of range).
SCRIPT_FAIL = """on chunk_load(p, x, z) {
  log(split("a b")[7][0])
}
"""


def passed(what):
    print("[PASS] %s" % what)


def wait_log(srv, frag, timeout=5.0):
    """Poll the server log for `frag`; None on timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(srv.log.name, "rb") as f:
                out = f.read().decode("utf-8", "replace")
            if frag in out:
                return out
        except OSError:
            pass
        time.sleep(0.1)
    return None


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m16-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def chunk_coords(body):
    """(cx, cz) from a 0x24 body's first two big-endian ints."""
    return struct.unpack_from(">ii", body, 0)


def expected_window(center):
    cx, cz = center
    return {(cx + dx, cz + dz)
            for dx in range(-RADIUS, RADIUS + 1)
            for dz in range(-RADIUS, RADIUS + 1)}


def collect(c, want_chunks, want_msgs, timeout=20.0, quiet=2.0):
    """Read packets until `want_chunks` chunk packets AND `want_msgs`
    chunk_load messages are in hand (or timeout), answering keep-alives;
    then sit `quiet` seconds to confirm nothing else arrives.
    Returns (chunks {(cx,cz): body}, msgs [text])."""
    chunks = {}
    msgs = []
    deadline = time.monotonic() + timeout
    quiet_until = None
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            if len(chunks) >= want_chunks and len(msgs) >= want_msgs \
                    and quiet_until is not None \
                    and time.monotonic() >= quiet_until:
                break
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x24:
            key = chunk_coords(body)
            check(key not in chunks,
                  "chunk (%d, %d) sent twice" % key, sorted(chunks))
            chunks[key] = body
            quiet_until = time.monotonic() + quiet
        elif pid == 0x64:
            obj, _ = t.parse_system_chat(body)
            txt = obj.get("text")
            if txt is not None and txt.startswith("chunk_load "):
                msgs.append(txt)
        elif pid == 0x23:
            c.send(t.packet(0x12, body))
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, welcome): tolerated, ignored
    return chunks, msgs


def section8_state(body, lx, ly, lz):
    """The global block state at section-local (lx, ly, lz) of one
    0x24 chunk body — a generic walk of the blob (heightmaps skipped,
    sections 0..7 skipped, section 8 decoded). Written from the spec
    pieces test_m3_chunks.py already pins; raises Fail on any
    structural violation."""
    pos = 8  # cx, cz
    pos = m3.parse_heightmaps(body, pos)
    blob_len, pos = m3.uvarint(body, pos)
    check(pos + blob_len <= len(body), "blob fits the packet",
          "%d + %d vs %d" % (pos, blob_len, len(body)))
    for _ in range(8):  # sections 0..7: the edit never touches them
        pos += 2                                   # solid count i16
        _, pos = m3.parse_container(body, pos)     # block container
        _, pos = m3.parse_container(body, pos)     # biome container
    solid = struct.unpack_from(">h", body, pos)[0]
    pos += 2
    cont, pos = m3.parse_container(body, pos)
    check(cont[0] == "indirect",
          "section 8 is an indirect container (grass + edit + air)", cont)
    check(solid == 256, "section 8 solid count is still 256", solid)
    bits, pal, data = cont[1], cont[2], cont[3]
    check(4 <= bits <= 8, "section 8 container bits in 4..8", bits)
    i = (ly << 8) | (lz << 4) | lx   # chunk.c's entry index
    per_long = 64 // bits
    li = i // per_long
    off = (i % per_long) * bits
    check(len(data) >= (li + 1) * 8, "section 8 data reaches long %d" % li)
    v = (int.from_bytes(data[li * 8:(li + 1) * 8], "big") >> off) \
        & ((1 << bits) - 1)
    check(v < len(pal), "palette index %d in range %d" % (v, len(pal)))
    return pal[v]


# ---------------- scenarios ----------------

def sc_burst(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_MSG, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M16Burst")
        chunks, msgs = collect(a, 25, 25)

        want = expected_window(SPAWN_CHUNK)
        check(set(chunks) == want,
              what_prefix + "burst: the 25 chunks are exactly the 5x5 "
              "window around spawn (missing %s, extra %s)"
              % (sorted(want - set(chunks)), sorted(set(chunks) - want)))

        want_msgs = {"chunk_load %d %d" % (x, z)
                     for (x, z) in want}
        check(len(msgs) == 25 and set(msgs) == want_msgs,
              what_prefix + "burst: chunk_load fired once per column "
              "(got %d, want the 5x5 set)" % len(msgs), sorted(set(msgs)))
        passed(what_prefix + "burst: 25 chunk_load messages = the 5x5 "
               "join window, 25 chunks")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_move(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_MSG, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M16Move")

        # burn the initial burst (shape verified in sc_burst)
        first_chunks, first_msgs = collect(a, 25, 25)
        check(set(first_chunks) == expected_window(SPAWN_CHUNK),
              what_prefix + "move: initial burst present before moving")

        # 1. walk out to chunk (3, 0): re-center, delta = x 3..5.
        a.send(t.packet(0x14, struct.pack(">dddB", 56.0, 65.0, 8.0, 1)))
        chunks, msgs = collect(a, 15, 15)
        want = {(x, z) for x in (3, 4, 5) for z in range(-RADIUS, RADIUS + 1)}
        check(set(chunks) == want,
              what_prefix + "move: chunk (3,0) streams exactly the "
              "15-chunk delta (missing %s, extra %s)"
              % (sorted(want - set(chunks)), sorted(set(chunks) - want)))
        want_msgs = {"chunk_load %d %d" % (x, z) for (x, z) in want}
        check(set(msgs) == want_msgs and len(msgs) == 15,
              what_prefix + "move: chunk_load fired for exactly the 15 "
              "NEW columns (already-streamed ones never re-fire)",
              sorted(set(msgs)))

        # 2. wiggle WITHIN chunk 3 (x=60 is still chunk 3): ZERO fires —
        #    the window is unchanged, so the fast path streams nothing.
        a.send(t.packet(0x14, struct.pack(">dddB", 60.0, 65.0, 8.0, 1)))
        chunks, msgs = collect(a, 0, 0, timeout=4.0, quiet=1.0)
        check(not chunks and not msgs,
              what_prefix + "move: within the same chunk fires nothing "
              "(got %s chunks, %s msgs)" % (sorted(chunks), msgs))

        # 3. cross to chunk (4, 0): a 1-chunk crossing streams the one
        #    entering column x=6 (5 chunks). The pre-fix "quiet inside
        #    window" behavior left x=6 unstreamed (void ahead) until the
        #    window edge, so chunk_load must fire for it here.
        a.send(t.packet(0x14, struct.pack(">dddB", 72.0, 65.0, 8.0, 1)))
        chunks, msgs = collect(a, 5, 5)
        want2 = {(6, z) for z in range(-RADIUS, RADIUS + 1)}
        check(set(chunks) == want2,
              what_prefix + "move: crossing to chunk (4,0) streams the "
              "5-chunk entering column x=6 (missing %s, extra %s)"
              % (sorted(want2 - set(chunks)), sorted(set(chunks) - want2)))
        want_msgs2 = {"chunk_load %d %d" % (x, z) for (x, z) in want2}
        check(set(msgs) == want_msgs2 and len(msgs) == 5,
              what_prefix + "move: the crossing fires exactly its new "
              "columns", sorted(set(msgs)))

        # 4. cross to chunk (6, 0): a 2-chunk crossing streams the two
        #    entering columns x=7,8 (10 chunks); x=6 was sent in step 3.
        a.send(t.packet(0x14, struct.pack(">dddB", 104.0, 65.0, 8.0, 1)))
        chunks, msgs = collect(a, 10, 10)
        want3 = {(x, z) for x in (7, 8) for z in range(-RADIUS, RADIUS + 1)}
        check(set(chunks) == want3,
              what_prefix + "move: crossing to chunk (6,0) streams the "
              "10-chunk delta x=7..8 (missing %s, extra %s)"
              % (sorted(want3 - set(chunks)), sorted(set(chunks) - want3)))
        want_msgs3 = {"chunk_load %d %d" % (x, z) for (x, z) in want3}
        check(set(msgs) == want_msgs3 and len(msgs) == 10,
              what_prefix + "move: the second crossing fires exactly its "
              "new columns", sorted(set(msgs)))
        passed(what_prefix + "move: crossing deltas fire only new columns, "
               "quiet within the same chunk")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_setblock(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_SETBLOCK, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M16Ride")
        chunks, _ = collect(a, 25, 0)

        check(set(chunks) == expected_window(SPAWN_CHUNK),
              what_prefix + "setblock: the full 5x5 burst arrived",
              sorted(chunks))
        for (cx, cz), body in chunks.items():
            state = section8_state(body, 8, 0, 8)
            check(state == STONE,
                  what_prefix + "setblock: chunk (%d, %d) carries stone "
                  "at its center column — the handler's edit rode the "
                  "chunk (got state %d)" % (cx, cz, state))
        passed(what_prefix + "setblock: every chunk's section 8 carries "
               "the handler's stone at local (8, 0, 8)")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_failopen():
    srv, script = new_server(SCRIPT_FAIL)
    try:
        a = t.Conn()
        t.login_to_play(a, "M16Fail")
        chunks, msgs = collect(a, 25, 0)

        check(set(chunks) == expected_window(SPAWN_CHUNK),
              "failopen: all 25 chunks still streamed despite the "
              "handler erroring on every column", sorted(chunks))
        out = wait_log(srv, "out of range")
        check(out is not None,
              "failopen: the handler error was logged loudly",
              srv._log_tail())
        check(srv.proc.poll() is None,
              "failopen: the server SURVIVED", srv._log_tail())
        passed("failopen: loud error, full burst, server alive")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


# ---------------- runner ----------------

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
            ("burst", sc_burst),
            ("move", sc_move),
            ("setblock", sc_setblock),
            ("failopen", sc_failopen),
            ("vm-burst", lambda: sc_burst(engine="./libslpvm.so",
                                          what_prefix="vm: ")),
            ("vm-move", lambda: sc_move(engine="./libslpvm.so",
                                        what_prefix="vm: ")),
            ("vm-setblock", lambda: sc_setblock(engine="./libslpvm.so",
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
    print("\nall M16 chunk_load checks passed")


if __name__ == "__main__":
    main()