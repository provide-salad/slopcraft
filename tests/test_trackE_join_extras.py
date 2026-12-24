#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Track E wire test: the vanilla join-flow extras, byte-exact on both engines.

Vanilla 1.20.1's join burst carries six small "server state" packets that
slopcraft's v1 recorded as cosmetic gaps (protocol/1.20.1-join-flow.md).
They now ride the join flow for parity, AFTER the join inventory and
BEFORE the welcome/chunks, in vanilla's capture order (2026-12-21 world
capture, tools/capture_world.py on 25599):

  0x17 custom_payload          brand        {"minecraft:brand", "slopcraft"}
                                            (ITEM #5: slopcraft brands
                                             ITSELF — the capture was
                                             "vanilla"; this is the ONE
                                             extra that diverges)
  0x1c entity_status           {entityId i32, entityStatus i8 = 24}
  0x3d unlock_recipes          action 0, eight book/filter bools false,
                               both recipe lists empty
  0x45 server_data             motd + icon-option-absent + enforcesSecureChat
  0x22 initialize_world_border vanilla default border
  0x4e update_view_position    the chunk containing the teleport position

Every expected body below is the 25599 capture, decoded with
tools/decode_packet.js (schemas authoritative; ids never guessed). The 0x6e
tags registry dump is deliberately NOT sent (namespace order is not
deterministic across captures) — see the join-flow doc's scope cut.

Placement contract (the reason these extras were deferred a while):
  * test_m5 pins batch -> 0x6b -> 0x50 -> 0x4d -> 0x12 contiguous and
    breaks AT 0x12, so nothing may interleave there; the extras ride
    AFTER 0x12.
  * the extras ride BEFORE the chunk burst (0x24) and the welcome
    message, so a real client has its server-state before the world
    renders.

Usage:  python3 tests/test_trackE_join_extras.py   (self-spawning servers)
"""

import math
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

PORT = 25607   # Track E extras' fresh scratch port — no other suite binds it

FAILURES = 0

# The six extras, in vanilla's relative capture order.
EXTRAS = (0x17, 0x1C, 0x3D, 0x45, 0x22, 0x4E)
# Packets whose bodies we capture for byte-comparison: the six extras plus
# the 0x3c teleport (its f64 x/z ground the 0x4e chunk).
CAPTURE = set(EXTRAS) | {0x3C}

# Capture-pinned constants (25599 world capture, tools/decode_packet.js):
BRAND_CHANNEL = "minecraft:brand"
# Roadmap item #5: slopcraft brands ITSELF. The capture's brand payload
# was "vanilla"; slopcraft sends "slopcraft" — the one join extra that
# intentionally diverges from the capture (the server is not vanilla, and
# the brand is how the client knows it). Every OTHER extra below stays
# byte-exact capture parity.
BRAND_VALUE   = "slopcraft"
ENTITY_STATUS = 24            # wire-pinned; semantic meaning ungrounded
MOTD          = '{"text":"A Minecraft Server"}'
BORDER_CENTER = 0.0
BORDER_DIAM   = 59999968.0
BORDER_PORTAL = 29999984      # varint f0 86 a7 0e
BORDER_WARN_BLOCKS = 5
BORDER_WARN_TIME   = 15


def passed(what):
    print("[PASS] %s" % what)


def jvarint(n):
    """Java VarInt over the full uint32 range — negatives ride 5 bytes.
    Mirrors src/protocol.c wbuf_varint; t.varint only covers non-negative."""
    n &= 0xFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def chunk_floor(v):
    """Java floor(v/16) — matches src/packets.c chunk_of()."""
    return int(math.floor(v / 16.0))


def new_server(engine=None, gamemode="creative"):
    """A script-less scratch server; `engine` adds the script_engine key
    (the VM conf). The extras are engine-independent C code, so both
    engines must produce identical bytes."""
    conf = "gamemode = %s\n" % gamemode
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv


def login_and_get_eid(c, name):
    """handshake + login_start, capture Join Game's entityId, teleport_confirm.
    Asserts the login stream is Login Success -> Join Game (no Set
    Compression at threshold -1)."""
    t.handshake_login(c, name)
    eid = None
    pids = []
    for _ in (0x02, 0x28):
        pid, body = c.read_packet(timeout=10)
        pids.append(pid)
        if pid == 0x28:
            eid = struct.unpack_from(">i", body, 0)[0]
    check(pids == [0x02, 0x28],
          "login -> Login Success -> Join Game (no Set Compression at -1)",
          str(pids))
    check(eid is not None and eid > 0,
          "Join Game carries a positive entity id", eid)
    c.send(t.packet(0x00, varint(1)))  # teleport_confirm
    return eid


def collect_join(c, timeout=8.0):
    """Read the join stream, answering keep-alives. Returns (order, bodies):
    order is every s2c packet id in arrival order; bodies maps the captured
    pids (the six extras + 0x3c) to their bytes. Stops once all six extras
    AND one chunk (0x24) have been seen — enough to pin order + placement.
    Tolerates chunks (0x24), presence, health and the rest of the flow."""
    order = []
    bodies = {}
    seen_extras = set()
    saw_chunk = False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if len(seen_extras) == 6 and saw_chunk:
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
        elif pid in CAPTURE:
            bodies.setdefault(pid, body)
        elif pid == 0x24:
            saw_chunk = True
        if pid in EXTRAS:
            seen_extras.add(pid)
    return order, bodies


def expected_bodies(eid, cx, cz):
    """The six capture-pinned bodies (post-packet-id), schema-authoritative."""
    return {
        # 0x17 custom_payload: channel string + payload string.
        0x17: t.string(BRAND_CHANNEL) + t.string(BRAND_VALUE),
        # 0x1c entity_status: {entityId i32, entityStatus i8}.
        0x1C: struct.pack(">i", eid) + struct.pack(">b", ENTITY_STATUS),
        # 0x3d unlock_recipes: action 0, eight book/filter bools false,
        # both recipe lists empty (varint 0).
        0x3D: (varint(0)
               + b"".join(varint(0) for _ in range(8))
               + varint(0) + varint(0)),
        # 0x45 server_data: motd string + iconBytes option ABSENT + secure chat.
        0x45: t.string(MOTD) + b"\x00" + b"\x00",
        # 0x22 initialize_world_border: centered, diameter, speed 0,
        # portal boundary, warning blocks/time.
        0x22: (struct.pack(">d", BORDER_CENTER)
               + struct.pack(">d", BORDER_CENTER)
               + struct.pack(">d", BORDER_DIAM)
               + struct.pack(">d", BORDER_DIAM)
               + varint(0)
               + varint(BORDER_PORTAL)
               + varint(BORDER_WARN_BLOCKS)
               + varint(BORDER_WARN_TIME)),
        # 0x4e update_view_position: the chunk of the teleport position.
        0x4E: jvarint(cx) + jvarint(cz),
    }


def sc_extras(engine=None, what_prefix=""):
    """Fresh join: the six extras arrive byte-exact, in vanilla order,
    after the inventory (0x12) and before the chunk burst (0x24)."""
    srv = new_server(engine)
    try:
        c = t.Conn()
        eid = login_and_get_eid(c, "TrackEExtras")
        order, bodies = collect_join(c)

        # --- the teleport (0x3c) grounds the 0x4e chunk -----------------
        check(0x3C in bodies, what_prefix + "0x3c teleport captured",
              "missing")
        tp = bodies.get(0x3C, b"")
        check(len(tp) >= 24, what_prefix + "0x3c carries f64 x,y,z",
              "%d bytes" % len(tp))
        px = struct.unpack_from(">d", tp, 0)[0]
        pz = struct.unpack_from(">d", tp, 16)[0]
        cx, cz = chunk_floor(px), chunk_floor(pz)

        # --- each extra present exactly once, byte-exact ----------------
        want = expected_bodies(eid, cx, cz)
        for pid in EXTRAS:
            got = bodies.get(pid)
            check(got is not None,
                  what_prefix + "extra 0x%02x present" % pid, "missing")
            check(got == want[pid],
                  what_prefix + "0x%02x body byte-exact" % pid,
                  "%s (want %s)" % (got.hex() if got else "?", want[pid].hex()))
            # exactly one occurrence in the stream
            n = order.count(pid)
            check(n == 1,
                  what_prefix + "0x%02x appears exactly once" % pid,
                  "%d occurrences" % n)

        # --- vanilla relative order -------------------------------------
        idx = {pid: order.index(pid) for pid in EXTRAS}
        seq = [idx[p] for p in EXTRAS]
        check(seq == sorted(seq),
              what_prefix + "extras arrive in vanilla order "
              "(0x17,0x1c,0x3d,0x45,0x22,0x4e)",
              ["0x%02x@%d" % (p, idx[p]) for p in EXTRAS])

        # --- placement: after the inventory (0x12), before chunks (0x24) -
        check(0x12 in order, what_prefix + "inventory 0x12 present",
              "missing")
        i12 = order.index(0x12)
        check(0x24 in order, what_prefix + "chunk burst (0x24) present",
              "missing")
        first_chunk = order.index(0x24)
        for pid in EXTRAS:
            check(idx[pid] > i12,
                  what_prefix + "0x%02x rides AFTER the join inventory (0x12)" % pid,
                  "0x%02x@%d vs 0x12@%d" % (pid, idx[pid], i12))
            check(idx[pid] < first_chunk,
                  what_prefix + "0x%02x rides BEFORE the chunk burst (0x24)" % pid,
                  "0x%02x@%d vs first 0x24@%d" % (pid, idx[pid], first_chunk))

        passed(what_prefix +
               "join extras: brand/entity_status/unlock_recipes/server_data/"
               "world_border/update_view_position byte-exact, in order, "
               "after 0x12 and before 0x24 (spawn chunk %d,%d from %s)"
               % (cx, cz, "%.1f/%.1f" % (px, pz)))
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
            ("libslp",       lambda: sc_extras()),
            ("libslpvm",     lambda: sc_extras(engine="./libslpvm.so",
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
    print("all join-extras scenarios green (both engines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())