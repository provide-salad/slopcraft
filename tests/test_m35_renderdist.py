#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M3.5 test: the chunk window follows the client's render distance.

The chunk burst is sized from the Client Information packet (play 0x08)
instead of a fixed 5x5: every connection still gets the default 5x5 at
spawn (before anyone's render distance is known), and the first Client
Information resizes the window to a pure delta — grow streams the new
ring, shrink streams nothing, and the radius clamps to [1, 10].

Scenarios:

  vd_grow   — Client Information with viewDistance 4: after the default
              25-chunk burst, exactly the 56-chunk ring out to the 9x9
              window; movement WITHIN a chunk is quiet; chunk crossings
              stream the exact entering-column deltas of a radius-4
              window (the pre-fix "quiet inside window" behavior left
              void ahead of a walker).
  vd_shrink — viewDistance 8 (264-chunk ring to 17x17), then back to 2:
              the shrink streams NOTHING (the new window is inside the
              old one), and stream-on-move resumes with the exact
              15/35-chunk strips of a radius-2 window.
  vd_clamp  — viewDistance 127 clamps to MAX (10 -> 441 columns total);
              viewDistance -1/0/1 clamp to MIN (1 -> the 3x3 window is
              inside the default 5x5: nothing new to stream).
  vd_repeat — the same Client Information twice is a no-op the second
              time: a resize only happens when the radius changes.
  vd_bad    — truncated Client Information, and one whose language
              string exceeds the readUtf(16) cap, kill the connection
              instead of corrupting window state.

Client Information wire layout (decoded from the 1.20.1 jar's record
constructor, pinned in protocol-763.json):
  string language        VarInt length, max 16 chars
  i8   viewDistance      SIGNED byte
  varint chatVisibility  enum ordinal
  bool  chatColors
  u8   modelCustomisation
  varint mainHand        enum ordinal
  bool  textFiltering
  bool  allowsListing

This decoder is deliberately independent of the C code (same policy as
test_m3_chunks.py). Chunk BODIES are not re-validated here — window
semantics (which columns, when, how many) are the point, and byte-
exactness is already pinned by test_m3_chunks.py.

Usage:  ./slopcraft &   then   python3 tests/test_m35_renderdist.py
"""
import os
import socket
import struct
import sys
import time

HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))

DEFAULT_RADIUS = 2         # the 5x5 island every connection gets at spawn
MAX_RADIUS = 10            # SLOPCRAFT_CHUNK_RADIUS_MAX (Join Game advertises 10)
SPAWN_CHUNK = (0, 0)       # spawn 8/65/8 -> chunk (0, 0)


class Fail(Exception):
    pass


def check(cond, what, detail=""):
    if not cond:
        raise Fail(what + (" — " + str(detail) if detail else ""))


# ---------------- wire basics (self-contained; mirrors test_m3_chunks.py) ----

def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def string(s):
    b = s.encode("utf-8")
    return varint(len(b)) + b


def packet(pid, body=b""):
    payload = varint(pid) + body
    return varint(len(payload)) + payload


class Conn:
    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=5)
        self.buf = b""

    def send(self, data):
        self.s.sendall(data)

    def read_packet(self, timeout=None):
        """One length-delimited packet -> (packet_id, body_after_id)."""
        if timeout is not None:
            self.s.settimeout(timeout)
        length = self._read_varint()
        payload = self._read_exact(length)
        pid = 0
        shift = 0
        i = 0
        while True:
            b = payload[i]
            i += 1
            pid |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
        return pid, payload[i:]

    def _read_varint(self):
        num = 0
        shift = 0
        while True:
            while not self.buf:
                chunk = self.s.recv(65536)
                if not chunk:
                    raise ConnectionError("peer closed mid-varint")
                self.buf += chunk
            b = self.buf[0]
            self.buf = self.buf[1:]
            num |= (b & 0x7F) << shift
            if not b & 0x80:
                return num
            shift += 7
            if shift > 63:
                raise ValueError("varint overflow")

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError("peer closed mid-packet")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def handshake_login(c, name):
    hs = varint(763) + string("m35.test") + struct.pack(">H", PORT) + varint(2)
    c.send(packet(0x00, hs))
    c.send(packet(0x00, string(name) + b"\x00"))  # option<UUID>: absent


def move_packet(c, x, y, z):
    """C->S 0x14 position {f64 x, y, z, bool on_ground} — 25 bytes."""
    c.send(packet(0x14, struct.pack(">dddB", x, y, z, 1)))


def client_information(vd, lang="en_us", chat_vis=0, colors=1, model=0,
                       hand=0, text_filter=1, listing=1):
    """C->S 0x08 Client Information. vd is the SIGNED i8 viewDistance."""
    body = string(lang)
    body += struct.pack(">b", vd)      # i8 viewDistance
    body += varint(chat_vis)           # enum ordinal: FULL
    body += b"\x01" if colors else b"\x00"
    body += bytes([model])             # u8 modelCustomisation
    body += varint(hand)               # enum ordinal: RIGHT
    body += b"\x01" if text_filter else b"\x00"
    body += b"\x01" if listing else b"\x00"
    return packet(0x08, body)


def window(cx, cz, r):
    """The (2r+1)^2 chunk-column set centered on (cx, cz)."""
    return {(cx + dx, cz + dz)
            for dx in range(-r, r + 1)
            for dz in range(-r, r + 1)}


# ---------------- scenarios ----------------

def login_to_play(c):
    """handshake + login_start + teleport_confirm; consume the login
    packets up to Join Game."""
    handshake_login(c, "RenderBot")
    pids = []
    for want in (0x02, 0x28):
        pid, _ = c.read_packet(timeout=10)
        pids.append(pid)
    # Set Compression omitted at threshold -1 — vanilla parity.
    check(pids == [0x02, 0x28],
          "login -> Login Success -> Join Game (no Set Compression at -1)",
          str(pids))
    c.send(packet(0x00, varint(1)))  # teleport_confirm


def collect(c, want, timeout=30.0, quiet=2.0):
    """Read packets until `want` chunk packets are in hand (or timeout),
    answering keep-alives; then sit `quiet` seconds to confirm nothing
    else arrives. Returns the set of (cx, cz) seen."""
    chunks = set()
    deadline = time.monotonic() + timeout
    quiet_until = None
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            if len(chunks) >= want and quiet_until is not None \
                    and time.monotonic() >= quiet_until:
                break
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x24:
            cx, cz = struct.unpack_from(">ii", body, 0)
            check((cx, cz) not in chunks, "chunk (%d, %d) sent twice" % (cx, cz))
            chunks.add((cx, cz))
            quiet_until = time.monotonic() + quiet
        elif pid == 0x23:
            c.send(packet(0x12, body))
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, welcome): tolerated, ignored
    return chunks


def expect_death(c, what):
    """The connection must end (EOF/kill or Disconnect) with no chunk
    packets in between."""
    deadline = time.monotonic() + 6
    died = False
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=1)
        except TimeoutError:
            continue
        except (ConnectionError, OSError):
            died = True
            break
        if pid == 0x24:
            raise Fail("chunk streamed for %s" % what)
        if pid == 0x23:
            c.send(packet(0x12, body))
        elif pid == 0x1A:
            died = True
            break
    check(died, "%s did not end the connection" % what)


def sc_grow():
    """viewDistance 4: delta ring, quiet within a chunk, crossing deltas."""
    c = Conn()
    try:
        login_to_play(c)
        first = collect(c, 25, timeout=20)
        check(first == window(*SPAWN_CHUNK, DEFAULT_RADIUS),
              "default burst is the 5x5 spawn window before Client "
              "Information lands (got %d)" % len(first))

        # Grow to radius 4: the new window minus the default one.
        c.send(client_information(4))
        delta = collect(c, 56, timeout=30)
        want = window(*SPAWN_CHUNK, 4) - window(*SPAWN_CHUNK, DEFAULT_RADIUS)
        check(delta == want,
              "viewDistance 4 streams exactly the 56-chunk ring to the 9x9 "
              "window (missing %s, extra %s)"
              % (sorted(want - delta), sorted(delta - want)))

        # Wiggle WITHIN chunk 0 (same chunk): ZERO new chunks — the window
        # is unchanged (fast path).
        move_packet(c, 8.0, 65.0, 8.0)  # still chunk (0, 0)
        inside = collect(c, 0, timeout=4, quiet=1.0)
        check(not inside,
              "movement within the same chunk sends no chunks (got %s)"
              % sorted(inside))

        # Cross to chunk (1, 0): a 1-chunk crossing streams the one
        # entering column x=5 (9 chunks). This is the case the pre-fix
        # "quiet inside window" behavior skipped (void ahead).
        move_packet(c, 24.0, 65.0, 8.0)  # chunk (1, 0)
        crossed = collect(c, 9, timeout=30)
        want2 = {(5, z) for z in range(-4, 5)}
        check(crossed == want2,
              "crossing to chunk (1,0) at radius 4 streams the 9-chunk "
              "entering column x=5 (missing %s, extra %s)"
              % (sorted(want2 - crossed), sorted(crossed - want2)))

        # Cross to chunk (5, 0): a 4-chunk crossing streams the entering
        # columns x=6..9 (36 chunks); x=5 was sent in the previous step.
        move_packet(c, 88.0, 65.0, 8.0)  # chunk (5, 0)
        strip = collect(c, 36, timeout=30)
        want3 = {(x, z) for x in range(6, 10) for z in range(-4, 5)}
        check(strip == want3,
              "crossing to chunk (5,0) at radius 4 streams the exact "
              "36-chunk delta x=6..9 (missing %s, extra %s)"
              % (sorted(want3 - strip), sorted(strip - want3)))
        print("[PASS] grow: viewDistance 4 -> 56-chunk ring, quiet within "
              "chunk, exact crossing deltas on the move")
    finally:
        c.close()


def sc_shrink():
    """viewDistance 8 then back to 2: shrink streams nothing; stream-on-
    move resumes at the smaller radius."""
    c = Conn()
    try:
        login_to_play(c)
        collect(c, 25, timeout=20)

        # Grow to 8 first: 17x17 minus the 5x5 default = 264.
        c.send(client_information(8))
        big = collect(c, 264, timeout=60)
        want = window(*SPAWN_CHUNK, 8) - window(*SPAWN_CHUNK, DEFAULT_RADIUS)
        check(big == want,
              "viewDistance 8 streams exactly the 264-chunk ring to 17x17 "
              "(missing %d, extra %d)" % (len(want - big), len(big - want)))

        # Shrink back to 2: the 5x5 window is inside the 17x17 one —
        # nothing to stream, and the connection stays alive.
        c.send(client_information(2))
        shrink = collect(c, 0, timeout=5, quiet=2.0)
        check(not shrink,
              "shrinking to the default window streams nothing "
              "(got %d chunks)" % len(shrink))

        # Stream-on-move at radius 2 again: chunk (3, 0) -> x 3..5 strip.
        move_packet(c, 56.0, 65.0, 8.0)
        m1 = collect(c, 15, timeout=30, quiet=1.5)
        want1 = {(x, z) for x in (3, 4, 5) for z in range(-2, 3)}
        check(m1 == want1,
              "after the shrink, move to chunk (3,0) streams the exact "
              "15-chunk strip of a radius-2 window (missing %s, extra %s)"
              % (sorted(want1 - m1), sorted(m1 - want1)))

        # Chunk (10, 0): re-center, new window x 8..12 — it doesn't even
        # touch the x 1..5 skip-set, so the delta is the full 25-chunk
        # window x 8..12, z -2..2.
        move_packet(c, 168.0, 65.0, 8.0)
        m2 = collect(c, 25, timeout=30)
        want2 = {(x, z) for x in range(8, 13) for z in range(-2, 3)}
        check(m2 == want2,
              "move to chunk (10,0) streams the exact 25-chunk window "
              "(missing %s, extra %s)" % (sorted(want2 - m2), sorted(m2 - want2)))
        print("[PASS] shrink: viewDistance 8 -> 2 streams nothing; "
              "stream-on-move resumes at radius 2")
    finally:
        c.close()


def sc_clamp():
    """Out-of-range view distances clamp to [MIN, MAX]."""
    # MAX: 127 -> 10. Total window 21x21 = 441 columns (25 default + 416).
    c = Conn()
    try:
        login_to_play(c)
        first = collect(c, 25, timeout=20)
        c.send(client_information(127))
        delta = collect(c, 416, timeout=90)
        want = window(*SPAWN_CHUNK, MAX_RADIUS) - window(*SPAWN_CHUNK,
                                                         DEFAULT_RADIUS)
        check(delta == want,
              "viewDistance 127 clamps to %d: expected the %d-chunk ring "
              "(missing %d, extra %d)"
              % (MAX_RADIUS, len(want), len(want - delta), len(delta - want)))
        check(first | delta == window(*SPAWN_CHUNK, MAX_RADIUS),
              "clamped window is exactly the %dx%d spawn window"
              % (2 * MAX_RADIUS + 1, 2 * MAX_RADIUS + 1))
    finally:
        c.close()

    # MIN: -1, 0 and 1 all clamp to 1 — the 3x3 window is inside the
    # default 5x5, so nothing new may stream and the conn stays alive.
    for vd in (-1, 0, 1):
        c = Conn()
        try:
            login_to_play(c)
            collect(c, 25, timeout=20)
            c.send(client_information(vd))
            extra = collect(c, 0, timeout=4, quiet=1.5)
            check(not extra,
                  "viewDistance %d clamps to 1: nothing new to stream "
                  "(got %d)" % (vd, len(extra)))
        finally:
            c.close()
    print("[PASS] clamp: 127 -> radius %d (441 columns); -1/0/1 -> radius 1 "
          "(nothing new)" % MAX_RADIUS)


def sc_repeat():
    """The same Client Information twice is a no-op the second time."""
    c = Conn()
    try:
        login_to_play(c)
        collect(c, 25, timeout=20)
        c.send(client_information(4))
        collect(c, 56, timeout=30)
        c.send(client_information(4))  # identical again
        again = collect(c, 0, timeout=4, quiet=1.5)
        check(not again,
              "identical Client Information re-sent must be a no-op "
              "(got %d chunks)" % len(again))
        print("[PASS] repeat: identical Client Information is a no-op")
    finally:
        c.close()


def sc_bad():
    """Malformed Client Information kills the connection, no chunk storm."""
    # Truncated: language + viewDistance + chatVisibility, then EOF.
    c = Conn()
    try:
        login_to_play(c)
        collect(c, 25, timeout=20)
        c.send(packet(0x08, string("en_us") + b"\x08\x00"))
        expect_death(c, "truncated client_information")
    finally:
        c.close()

    # Language string over the readUtf(16) cap (20 chars).
    c = Conn()
    try:
        login_to_play(c)
        collect(c, 25, timeout=20)
        c.send(packet(0x08, string("x" * 20) + b"\x08\x00\x00\x00\x00\x00\x00\x00"))
        expect_death(c, "oversized-language client_information")
    finally:
        c.close()
    print("[PASS] bad: truncated / oversized-language client_information "
          "kill the connection")


def main():
    scenarios = [("grow", sc_grow), ("shrink", sc_shrink),
                 ("clamp", sc_clamp), ("repeat", sc_repeat),
                 ("bad", sc_bad)]
    failures = 0
    t0 = time.monotonic()
    print("--- M3.5 render-distance suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (Fail, ConnectionError, OSError, ValueError, struct.error) as e:
            print("[FAIL] (%s) %s" % (name, e))
            failures += 1
    print("")
    if failures:
        sys.exit("%d scenario(s) failed" % failures)
    print("all M3.5 checks passed (%.0fs)" % (time.monotonic() - t0))


if __name__ == "__main__":
    main()