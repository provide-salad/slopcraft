#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M3 test: chunk streaming on the wire.

Simulates a vanilla 1.20.1 client far enough to exercise M3 end to end:

  sc_burst — login, then validate the INITIAL chunk burst byte-exactly:
      * exactly 25 chunk packets (the 5x5 window around spawn chunk
        (0, 0)), and none of them inside the join-sequence batch
      * every packet re-parsed from scratch by this file's independent
        Python decoder against the spec pinned in
        protocol/1.20.1-chunk-data.md: heightmaps (37-long 9-bit arrays,
        value 129), the 6345-byte chunkData blob (24 section pairs with
        the flat world's exact solid counts, palettes and packed rows,
        single-value plains biomes, no tail), zero block entities, the
        four light masks (bit b = section b-1), and 2 x 2048-byte
        sky-light arrays (sections 8..9)
      * translation invariance: all 25 packets byte-identical except
        their x/z fields (the flat world has no horizontal structure)

  sc_move — stream-on-move:
      * position packet to chunk (3, 0)  -> exactly the 15-chunk delta
        strip (3-chunk crossing: new 5x5 window minus the old one), fully
        validated
      * position packet WITHIN the same chunk -> ZERO chunk packets
      * crossing to chunk (4, 0)  -> the 5-chunk entering column x=6
        (the case the pre-fix "quiet inside window" behavior skipped,
        leaving void ahead of the player)
      * crossing to chunk (6, 0)  -> the 10-chunk delta x=7..8

  sc_negative — the same walks on the negative side of the axis:
      * floor (not truncation) for negative coords: x=-33 is chunk -3,
        and a truncating implementation would stream a different delta
      * quiet within a chunk, per-chunk crossing deltas, and a diagonal
        jump whose new window only overlaps the old one in x

  sc_bounds — hostile positions:
      * NaN and absurdly large x kill the connection instead of
        reaching chunk_of's (int) cast as undefined behavior

This decoder is deliberately written from the spec, not from the C code:
two implementations agreeing is the point.

Usage:  ./slopcraft &   then   python3 tests/test_m3_chunks.py
"""
import os
import socket
import struct
import sys
import time

HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))

RADIUS = 2                 # slopcraft's default window radius: the 5x5
                           # island a connection gets before its Client
                           # Information (play 0x08) resizes it (M3.5)
SPAWN_CHUNK = (0, 0)       # spawn 8/65/8 -> chunk (0, 0)
CHUNK_BLOB_LEN = 6345      # 3 palette sections + 21 single + 24 biomes
HM_VALUE = 129             # (top non-air y + 1) + 64 bias, every column

# Flat-world block-state ids (global 1.20.1 palette ids).
AIR, STONE, GRASS, DIRT, BEDROCK = 0, 1, 9, 10, 79
BIOME_PLAINS = 39

# Per-section expectations: (solid count, expected container).
# Container tuples: ("single", value) or ("indirect", bits, palette).
def expected_section(sec):
    if sec == 0:
        return 4096, ("indirect", 4, [BEDROCK, STONE])
    if sec <= 6:
        return 4096, ("single", STONE)
    if sec == 7:
        return 4096, ("indirect", 4, [STONE, DIRT])
    if sec == 8:
        return 256, ("indirect", 4, [GRASS, AIR])
    return 0, ("single", AIR)

# Packed-row expectations for the palette sections: how many leading
# 64-bit longs (of 256) are zero — everything after is 0x1111...
# (index 0 rows pack to zero, index 1 rows to all-ones-at-4-bits).
PALETTE_ZERO_LONGS = {0: 16, 7: 144, 8: 16}

# Light masks (section bitmasks). Wire bit b refers to chunk section
# b-1: bit 0 is the virtual section below the world (-1), bit 1 is the
# bottom section. Vanilla's light engine lights the surface section
# (8, grass at y=64) plus the one air section above it (9); the rest
# of the column is in NEITHER mask — the exact shape vanilla superflat
# ships (capture-verified: fresh-gen == disk-loaded, byte-identical).
#   sky:        sections 8..9   -> bits 9..10
#   emptySky:   sections -1..7  -> bits 0..8   ([-1, T] minus sky arrays)
#   emptyBlock: sections -1..9  -> bits 0..10  ([-1, T], no block arrays)
MASK_SKY = 0x0000000000000600
MASK_EMPTY_SKY = 0x00000000000001FF
MASK_EMPTY_BLOCK = 0x00000000000007FF


class Fail(Exception):
    pass


def check(cond, what, detail=""):
    if not cond:
        raise Fail(what + (" — " + str(detail) if detail else ""))


# ---------------- wire basics (self-contained; mirrors test_m2_login.py) ----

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
    hs = varint(763) + string("m3.test") + struct.pack(">H", PORT) + varint(2)
    c.send(packet(0x00, hs))
    c.send(packet(0x00, string(name) + b"\x00"))  # option<UUID>: absent


def move_packet(c, x, y, z):
    """C->S 0x14 position {f64 x, y, z, bool on_ground} — 25 bytes."""
    c.send(packet(0x14, struct.pack(">dddB", x, y, z, 1)))


# ---------------- the independent chunk decoder ----------------
# Written from protocol/1.20.1-chunk-data.md, NOT from src/chunk.c.
# Raises Fail on the first spec violation.

def uvarint(d, pos):
    num = 0
    shift = 0
    start = pos
    while True:
        if pos >= len(d):
            raise Fail("truncated varint")
        b = d[pos]
        pos += 1
        num |= (b & 0x7F) << shift
        if not b & 0x80:
            return num, pos
        shift += 7
        if pos - start > 10:
            raise Fail("varint too long")


def parse_heightmaps(d, pos):
    """NBT compound with exactly MOTION_BLOCKING + WORLD_SURFACE, each a
    LongArray[37] packing 256 nine-bit LSB-first values of HM_VALUE."""
    check(d[pos] == 0x0A, "heightmaps root is TAG_Compound")
    pos += 1
    nlen = int.from_bytes(d[pos:pos + 2], "big")
    pos += 2
    check(nlen == 0, "heightmaps root has an empty name")
    members = []
    while True:
        t = d[pos]
        pos += 1
        if t == 0x00:  # TAG_End
            break
        check(t == 0x0C, "heightmap member is TAG_LongArray")
        nlen = int.from_bytes(d[pos:pos + 2], "big")
        pos += 2
        name = d[pos:pos + nlen].decode("utf-8")
        pos += nlen
        cnt = int.from_bytes(d[pos:pos + 4], "big", signed=True)
        pos += 4
        check(cnt == 37, "heightmap LongArray has 37 longs")
        longs = []
        for _ in range(37):
            longs.append(int.from_bytes(d[pos:pos + 8], "big", signed=True))
            pos += 8
        # Decode: 7 values per long, 9 bits each, LSB-first; the 37th
        # long holds 4 values and must have its top 3 slots clear.
        vals = []
        for i, v in enumerate(longs):
            slots = 4 if i == 36 else 7
            for k in range(slots):
                vals.append((v >> (9 * k)) & 0x1FF)
            if i == 36:
                check((v >> 36) == 0, "last heightmap long: padding bits clear")
        check(len(vals) == 256, "heightmap decodes to 256 columns")
        check(all(v == HM_VALUE for v in vals),
              "every heightmap column is %d" % HM_VALUE)
        members.append(name)
    check(members == ["MOTION_BLOCKING", "WORLD_SURFACE"],
          "heightmap members in order (MOTION_BLOCKING, WORLD_SURFACE)")
    return pos


def parse_container(d, pos):
    """One paletted container -> (form, bits, palette, data_bytes)."""
    bits = d[pos]
    pos += 1
    if bits == 0:
        val, pos = uvarint(d, pos)
        size = d[pos]
        pos += 1
        check(size == 0, "single-value container: vestigial size byte is 0")
        return ("single", 0, [val], b""), pos
    check(4 <= bits <= 8, "block container bits in 4..8 (no direct here)")
    plen, pos = uvarint(d, pos)
    pal = []
    for _ in range(plen):
        v, pos = uvarint(d, pos)
        pal.append(v)
    dlen, pos = uvarint(d, pos)
    check(dlen == 256, "4-bit section data is 256 longs")
    data = d[pos:pos + dlen * 8]
    check(len(data) == dlen * 8, "section data longs present")
    pos += len(data)
    return ("indirect", bits, pal, data), pos


def parse_chunk(body):
    """Full independent parse of one 0x24 packet body (after the pid).
    Validates against the flat-world spec; returns (cx, cz)."""
    pos = 0
    cx, cz = struct.unpack_from(">ii", body, pos)
    pos += 8

    pos = parse_heightmaps(body, pos)

    blob_len, pos = uvarint(body, pos)
    check(blob_len == CHUNK_BLOB_LEN,
          "chunkData blob is %d bytes (got %d)" % (CHUNK_BLOB_LEN, blob_len))
    blob_end = pos + blob_len
    for sec in range(24):
        solid = struct.unpack_from(">h", body, pos)[0]
        pos += 2
        want_solid, want_cont = expected_section(sec)
        check(solid == want_solid,
              "section %d solid count %d (want %d)" % (sec, solid, want_solid))
        cont, pos = parse_container(body, pos)
        check(cont[0] == want_cont[0],
              "section %d block container form %s (want %s)"
              % (sec, cont[0], want_cont[0]))
        check(cont[2] == want_cont[2] if want_cont[0] == "indirect"
              else cont[2] == [want_cont[1]],
              "section %d palette %s (want %s)" % (sec, cont[2], want_cont))
        if sec in PALETTE_ZERO_LONGS:
            z = PALETTE_ZERO_LONGS[sec]
            for i in range(256):
                v = int.from_bytes(cont[3][i * 8:(i + 1) * 8], "big")
                want = 0 if i < z else 0x1111111111111111
                check(v == want,
                      "section %d packed long %d = %016x (want %016x)"
                      % (sec, i, v, want))
        bio, pos = parse_container(body, pos)
        check(bio == ("single", 0, [BIOME_PLAINS], b""),
              "section %d biome is single-value plains (got %s)" % (sec, bio))
    check(pos == blob_end, "chunkData blob fully consumed — no tail")

    be_count, pos = uvarint(body, pos)
    check(be_count == 0, "zero block entities")

    def mask(want):
        nonlocal pos
        n, pos = uvarint(body, pos)
        check(n == (1 if want else 0), "mask long count for %#x" % want)
        if n:
            m = int.from_bytes(body[pos:pos + 8], "big")
            pos += 8
            check(m == want, "mask value %#x (want %#x)" % (m, want))
            return m
        return 0

    sky_m = mask(MASK_SKY)
    blk_m = mask(0)                    # block light: none
    esky_m = mask(MASK_EMPTY_SKY)
    eblk_m = mask(MASK_EMPTY_BLOCK)

    n, pos = uvarint(body, pos)
    n_sky = n
    check(n == 2, "2 sky-light arrays, sections 8..9 (got %d)" % n)
    for i in range(n):
        alen, pos = uvarint(body, pos)
        check(alen == 2048, "sky array %d is 2048 bytes" % i)
        arr = body[pos:pos + alen]
        pos += alen
        if i == 0:
            # Section 8: grass layer (y 64) dark, open sky above full.
            check(arr[:128] == b"\x00" * 128, "section 8 grass layer: light 0")
            check(arr[128:] == b"\xFF" * 1920, "section 8 air: full sky light")
        else:
            check(arr == b"\xFF" * 2048, "sky array %d all full" % i)

    n, pos = uvarint(body, pos)
    n_blk = n
    check(n == 0, "no block-light arrays")

    # Structural invariants from protocol/1.20.1-chunk-data.md ("Light"):
    # wire bit b = slot b, slot 0 = the virtual section below the world;
    # exactly one array per set mask bit (ascending sections); and for
    # each light type the full + empty masks partition a CONTIGUOUS
    # range starting at bit 0 ([-1, T], T = topmost slot with any light
    # data). These hold the resolved semantics as executable checks so
    # a future world-model change can't silently drift.
    def popcount(x):
        return bin(x).count('1')

    check(popcount(sky_m) == n_sky,
          "one sky array per sky-mask bit (%d vs %d)" % (popcount(sky_m), n_sky))
    check(popcount(blk_m) == n_blk,
          "one block array per block-mask bit (%d vs %d)" % (popcount(blk_m), n_blk))
    for full, empty, what in ((sky_m, esky_m, "sky"),
                              (blk_m, eblk_m, "block")):
        check(not (full & empty), "%s: full and empty masks disjoint" % what)
        union = full | empty
        check(union & 1 and not (union & (union + 1)),
              "%s: full+empty masks form a contiguous range from bit 0 "
              "(got %#x)" % (what, union))

    check(pos == len(body), "packet consumed exactly (%d/%d bytes)"
          % (pos, len(body)))
    return cx, cz


# ---------------- scenarios ----------------

def login_to_play(c):
    """handshake + login_start; consume Login Success / Join Game.
    Returns nothing."""
    handshake_login(c, "ChunkBot")
    pids = []
    for want in (0x02, 0x28):
        pid, _ = c.read_packet(timeout=10)
        pids.append(pid)
    # Set Compression omitted at threshold -1 — vanilla parity.
    check(pids == [0x02, 0x28],
          "login -> Login Success -> Join Game (no Set Compression at -1)",
          str(pids))


def collect_chunks(c, want, timeout=20.0, quiet=2.0):
    """Read packets until `want` chunk packets are in hand (or timeout),
    answering keep-alives; then sit `quiet` seconds to confirm nothing
    else arrives. Returns {(cx, cz): body}."""
    chunks = {}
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
            cx, cz = parse_chunk(body)
            check((cx, cz) not in chunks, "chunk (%d, %d) sent twice" % (cx, cz))
            chunks[(cx, cz)] = body
            quiet_until = time.monotonic() + quiet
        elif pid == 0x23:
            c.send(packet(0x12, body))
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, welcome): tolerated, ignored
    return chunks


def expected_window(center):
    cx, cz = center
    return {(cx + dx, cz + dz)
            for dx in range(-RADIUS, RADIUS + 1)
            for dz in range(-RADIUS, RADIUS + 1)}


def sc_burst():
    """The initial 5x5 burst, byte-exact."""
    c = Conn()
    try:
        login_to_play(c)
        c.send(packet(0x00, varint(1)))  # teleport_confirm

        # The join batch must be COMPLETE before any chunk arrives —
        # chunks live outside the batch (test_m2 pins the batch shape).
        batch_pids = set()
        chunks = {}
        deadline = time.monotonic() + 20
        while len(chunks) < 25 and time.monotonic() < deadline:
            pid, body = c.read_packet(timeout=5)
            if pid == 0x24:
                # TCP ordering on one socket: the server writes the batch
                # before the burst, so the FULL batch must precede the
                # first chunk (chunks live outside the batch).
                check(batch_pids >= {0x0C, 0x3A, 0x3C, 0x5E, 0x34},
                      "every join-batch packet precedes the first chunk")
                cx, cz = parse_chunk(body)
                chunks[(cx, cz)] = body
            elif pid in (0x0C, 0x3A, 0x3C, 0x5E, 0x34, 0x64):
                batch_pids.add(pid)
            elif pid == 0x23:
                c.send(packet(0x12, body))
            elif pid == 0x1A:
                raise Fail("kicked during initial burst")
        check(batch_pids >= {0x0C, 0x3A, 0x3C, 0x5E, 0x34},
              "full join batch seen before stream ended")

        want = expected_window(SPAWN_CHUNK)
        check(set(chunks) == want,
              "initial burst is exactly the 5x5 window around spawn "
              "(missing %s, extra %s)"
              % (sorted(want - set(chunks)), sorted(set(chunks) - want)))

        # Translation invariance: every packet identical except x/z.
        base_cx, base_cz = SPAWN_CHUNK
        base = chunks.get((base_cx, base_cz))
        if base is None:
            base_cx, base_cz = sorted(chunks)[0]
            base = chunks[(base_cx, base_cz)]
        for (cx, cz), body in chunks.items():
            check(body[:8] == struct.pack(">ii", cx, cz),
                  "chunk (%d, %d) carries its own coords" % (cx, cz))
            check(body[8:] == base[8:],
                  "chunk (%d, %d) byte-identical to (%d, %d) past coords"
                  % (cx, cz, base_cx, base_cz))
        print("[PASS] initial burst: 25 byte-exact chunks, 5x5 around spawn, "
              "translation-invariant")
    finally:
        c.close()


def sc_move():
    """Stream-on-move: delta strips on CHUNK CROSSINGS, quiet within a chunk.

    The re-center trigger is a chunk crossing, not "the player left the
    window": every crossing streams the columns that newly entered the
    player's current window, so coverage tracks the player (no void ahead
    — the pre-fix "quiet inside window" behavior left up to RADIUS chunks
    of void ahead of a walker). Wiggling inside one chunk is the only
    quiet case (the window is unchanged)."""
    c = Conn()
    try:
        login_to_play(c)
        c.send(packet(0x00, varint(1)))  # teleport_confirm

        # Burn the initial burst (format validated in sc_burst).
        first = collect_chunks(c, 25)
        check(set(first) == expected_window(SPAWN_CHUNK),
              "initial burst present before moving")

        # 1. Walk out to chunk (3, 0): a 3-chunk crossing streams the
        #    3 entering columns x 3..5 (new 5x5 window minus the old).
        move_packet(c, 56.0, 65.0, 8.0)
        moved = collect_chunks(c, 15, quiet=1.5)
        want = {(x, z) for x in (3, 4, 5) for z in range(-RADIUS, RADIUS + 1)}
        check(set(moved) == want,
              "move to chunk (3,0) streams exactly the 15-chunk delta "
              "(missing %s, extra %s)"
              % (sorted(want - set(moved)), sorted(set(moved) - want)))
        # The delta chunks are byte-exact too (spot: first and last).
        for key in (sorted(moved)[0], sorted(moved)[-1]):
            cx, cz = parse_chunk(moved[key])
            check((cx, cz) == key, "delta chunk (%d, %d) reparses clean" % key)

        # 2. Wiggle WITHIN chunk 3 (same chunk): ZERO new chunks. The
        #    window is unchanged, so the fast path streams nothing.
        move_packet(c, 60.0, 65.0, 8.0)
        inside = collect_chunks(c, 0, timeout=4, quiet=1.0)
        check(not inside,
              "movement within the same chunk sends no chunks "
              "(got %s)" % sorted(inside))

        # 3. Cross to chunk (4, 0): a 1-chunk crossing streams the one
        #    entering column x=6 (5 chunks). This is the case the old
        #    "quiet inside window" pin got wrong — it left x=6 unstreamed
        #    (void ahead) until the window edge.
        move_packet(c, 72.0, 65.0, 8.0)
        crossed = collect_chunks(c, 5, quiet=1.5)
        want2 = {(6, z) for z in range(-RADIUS, RADIUS + 1)}
        check(set(crossed) == want2,
              "crossing to chunk (4,0) streams the 5-chunk entering column "
              "x=6 (missing %s, extra %s)"
              % (sorted(want2 - set(crossed)), sorted(set(crossed) - want2)))
        cx, cz = parse_chunk(crossed[(6, 0)])
        check((cx, cz) == (6, 0), "crossing chunk (6, 0) reparses clean")

        # 4. Cross to chunk (6, 0): a 2-chunk crossing streams the two
        #    entering columns x=7,8 (10 chunks); x=6 was sent in step 3.
        move_packet(c, 104.0, 65.0, 8.0)
        again = collect_chunks(c, 10, quiet=1.5)
        want3 = {(x, z) for x in (7, 8) for z in range(-RADIUS, RADIUS + 1)}
        check(set(again) == want3,
              "crossing to chunk (6,0) streams the 10-chunk delta x=7..8 "
              "(missing %s, extra %s)"
              % (sorted(want3 - set(again)), sorted(set(again) - want3)))
        print("[PASS] stream-on-move: crossing deltas exact, quiet within chunk")
    finally:
        c.close()


def sc_negative():
    """Floor semantics on the negative side + crossing deltas there."""
    c = Conn()
    try:
        login_to_play(c)
        c.send(packet(0x00, varint(1)))  # teleport_confirm
        first = collect_chunks(c, 25)
        check(set(first) == expected_window(SPAWN_CHUNK),
              "initial burst present before moving")

        # 1. x = -33 -> chunk -3.  floor(-33/16) = -3; a truncating
        #    implementation would compute -2 and stream a DIFFERENT
        #    delta (10 chunks instead of these 15), so this pins the
        #    floor behavior.  A 3-chunk crossing: new window x -5..-1,
        #    old x -2..2 -> delta = x -5..-3.
        move_packet(c, -33.0, 65.0, 8.0)
        moved = collect_chunks(c, 15, quiet=1.5)
        want = {(x, z) for x in (-5, -4, -3)
                for z in range(-RADIUS, RADIUS + 1)}
        check(set(moved) == want,
              "move to chunk (-3,0) streams exactly the 15-chunk delta "
              "(missing %s, extra %s)"
              % (sorted(want - set(moved)), sorted(set(moved) - want)))

        # 2. Wiggle WITHIN chunk -3 (x=-40 is still floor(-40/16) = -3):
        #    ZERO new chunks — the window is unchanged.
        move_packet(c, -40.0, 65.0, 8.0)
        inside = collect_chunks(c, 0, timeout=4, quiet=1.0)
        check(not inside,
              "movement within the same chunk sends no chunks "
              "(got %s)" % sorted(inside))

        # 3. Cross to chunk -4 (x=-57): a 1-chunk crossing streams the
        #    one entering column x=-6 (5 chunks).
        move_packet(c, -57.0, 65.0, 8.0)
        crossed = collect_chunks(c, 5, quiet=1.5)
        want2 = {(-6, z) for z in range(-RADIUS, RADIUS + 1)}
        check(set(crossed) == want2,
              "crossing to chunk (-4,0) streams the 5-chunk entering column "
              "x=-6 (missing %s, extra %s)"
              % (sorted(want2 - set(crossed)), sorted(set(crossed) - want2)))

        # 4. Cross to chunk -6 (x=-90): a 2-chunk crossing streams the
        #    two entering columns x=-8,-7 (10 chunks); x=-6 was sent in
        #    step 3.
        move_packet(c, -90.0, 65.0, 8.0)
        again = collect_chunks(c, 10, quiet=1.5)
        want3 = {(x, z) for x in (-8, -7)
                 for z in range(-RADIUS, RADIUS + 1)}
        check(set(again) == want3,
              "crossing to chunk (-6,0) streams the 10-chunk delta x=-8..-7 "
              "(missing %s, extra %s)"
              % (sorted(want3 - set(again)), sorted(set(again) - want3)))

        # 5. Diagonal-ish jump: (-96, -40) -> chunk (-6, -3).  The new
        #    window overlaps the old one only in x, so the delta is the
        #    full z strip x -8..-4, z -5..-3 (15 chunks).
        move_packet(c, -96.0, 65.0, -40.0)
        zleg = collect_chunks(c, 15, quiet=1.5)
        want4 = {(x, z) for x in range(-8, -3) for z in (-5, -4, -3)}
        check(set(zleg) == want4,
              "move to chunk (-6,-3) streams the z-strip delta "
              "(missing %s, extra %s)"
              % (sorted(want4 - set(zleg)), sorted(set(zleg) - want4)))
        # every delta chunk reparses clean and carries its own coords
        for key in sorted(zleg):
            cx, cz = parse_chunk(zleg[key])
            check((cx, cz) == key,
                  "delta chunk (%d, %d) reparses clean" % key)
        print("[PASS] negative coords: floor deltas exact, quiet within "
              "chunk, z-strip delta exact")
    finally:
        c.close()


def sc_bounds():
    """Hostile positions must kill the connection, not corrupt state."""
    for bad in (float("nan"), 1e30, -1e30):
        c = Conn()
        try:
            login_to_play(c)
            c.send(packet(0x00, varint(1)))
            collect_chunks(c, 25, timeout=10)  # burn the initial burst

            move_packet(c, bad, 65.0, 8.0)
            # The server should drop the connection: expect EOF (kill
            # drops queued data) or a Disconnect packet — and above all
            # NO chunk packets for the garbage position.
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
                    raise Fail("chunk streamed for out-of-bounds "
                               "position (x=%g)" % bad)
                if pid == 0x23:
                    c.send(packet(0x12, body))
                elif pid == 0x1A:
                    died = True
                    break
            check(died, "out-of-bounds position (x=%g) did not end the "
                        "connection" % bad)
        finally:
            c.close()
    print("[PASS] bounds: NaN/huge positions kill the connection")


def main():
    scenarios = [("burst", sc_burst), ("move", sc_move),
                 ("negative", sc_negative), ("bounds", sc_bounds)]
    failures = 0
    t0 = time.monotonic()
    print("--- M3 chunk suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (Fail, ConnectionError, OSError, ValueError, struct.error) as e:
            print("[FAIL] (%s) %s" % (name, e))
            failures += 1
    print("")
    if failures:
        sys.exit("%d scenario(s) failed" % failures)
    print("all M3 checks passed (%.0fs)" % (time.monotonic() - t0))


if __name__ == "__main__":
    main()