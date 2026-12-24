# SPDX-License-Identifier: GPL-3.0-or-later

"""M4b test: block place/break on the wire.

Two+ synthetic clients; the server must turn digging and use-on into
world edits (the overlay) and broadcast ClientboundBlockUpdate (0x0a:
{packed-long BlockPos, VarInt globalStateId}) to EVERY joined conn —
the actor included (client prediction makes the echo idempotent).

Wire forms (decoded from the 1.20.1 jar, see PLAN.md gotchas and
/tmp layouts notes):
  PlayerAction  c2s 0x1d {varint status, packed-long pos, u8 face,
                          varint seq}; status 0 START / 2 STOP = break
                          (creative: instant); 1/3/4/5/6 = noise.
  UseItemOn     c2s 0x31 {varint hand, packed-long pos, varint face
                          (Direction ORDINAL), f32 click x,y,z, bool
                          inside, varint seq}; new block = clicked pos
                          + face offset; reach <= 6 blocks from the
                          player to the hit location (else ignored).
  SetCarriedItem c2s 0x28 {i16 slot} — the wire carries the slot NUMBER
                          only; the server maps slot -> block via its
                          hardcoded table (unknown slot -> stone).
  BlockPos      ONE packed big-endian int64:
                  ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) |
                  (y & 0xFFF)   — 26/12/26 bits, NOT three varints.

Scenarios (shared server process — coordinates are per-scenario
unique; edits persist across scenarios, which later scenarios verify):

  break    — A breaks the grass under spawn: A AND B receive 0x0a
             {(8,64,8), air}. The client's STOP (status 2) for the same
             block dedupes (already air -> silence), and breaking thin
             air dedupes too.
  place    — A holds slot 4 (glass) and clicks the top face of the
             grass at (10,64,8): both receive 0x0a {(10,65,8), 519}.
             Slot 0 (stone) places at (11,65,8). M6: empty hotbar
             slots (7) and out-of-range slots (99) place NOTHING.
             A click 92 blocks away is out of reach: silence.
  persist  — A breaks (30,64,30) then disconnects; a fresh client's
             initial burst shows the air (edits are global, not
             per-connection), its neighbours are pristine, and the
             earlier scenarios' edits ride along in chunk (0,0). A
             re-login sees them again.
  shapes   — the serializer generalization, pinned byte-exactly through
             an independent structural decoder: an edit inside a
             single-value section switches it to indirect (stone
             section loses a block -> [stone, air]; all-air section
             gains glass -> [air, glass]), the grass layer is edited
             BOTH ways (break (20,64,20) + place (21,65,21) ->
             [grass, air, glass]), and untouched sections keep their
             pristine container forms. Heightmaps and light masks are
             asserted UNCHANGED — the documented M4b v1 limitation.

Usage:  ./slopcraft &   then   python3 tests/test_m4_blocks.py
"""
import os
import socket
import struct
import sys
import time

HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))

# Flat-world block-state ids (global 1.20.1 palette ids) + the held-table
# states (minecraft-data 1.20.1 defaultState).
AIR, STONE, GRASS, DIRT, BEDROCK = 0, 1, 9, 10, 79
GLASS = 519


class Fail(Exception):
    pass


def check(cond, what, detail=""):
    if not cond:
        raise Fail(what + (" — " + str(detail) if detail else ""))


# ---------------- wire basics ----------------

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


def read_varint_at(buf, off=0):
    """(value, new_offset) for the VarInt at buf[off:]."""
    num = 0
    shift = 0
    while True:
        b = buf[off]
        off += 1
        num |= (b & 0x7F) << shift
        if not b & 0x80:
            return num, off
        shift += 7


def sext(v, bits):
    """Sign-extend the low `bits` bits of v (two's complement)."""
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


def blockpos(x, y, z):
    """The packed-big-endian-int64 BlockPos wire form."""
    p = ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)
    return struct.pack(">Q", p)


def parse_blockpos(body, off=0):
    p = struct.unpack_from(">Q", body, off)[0]
    return (sext(p >> 38, 26), sext(p, 12), sext((p >> 12) & 0x3FFFFFF, 26))


def block_update(body):
    """0x0a body -> ((x, y, z), state)."""
    pos = parse_blockpos(body, 0)
    state, _ = read_varint_at(body, 8)
    return pos, state


class Conn:
    """Synthetic client with a resumable packet reader (test_m4 shape)."""

    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=5)
        self.buf = b""
        self.pend_len = None
        self.uuid = None
        self.entity_id = None
        self.seq = 0

    def send(self, data):
        self.s.sendall(data)

    def _fill(self, timeout):
        self.s.settimeout(timeout)
        chunk = self.s.recv(65536)
        if not chunk:
            raise ConnectionError("peer closed")
        self.buf += chunk

    def read_packet(self, timeout=None):
        if self.pend_len is None:
            num = 0
            shift = 0
            k = 0
            done = False
            while not done:
                while k >= len(self.buf):
                    self._fill(timeout)
                while k < len(self.buf):
                    b = self.buf[k]
                    k += 1
                    num |= (b & 0x7F) << shift
                    if not b & 0x80:
                        done = True
                        break
                    shift += 7
                    if shift > 63:
                        raise ValueError("varint overflow")
            self.pend_len = num
            self.buf = self.buf[k:]
        while len(self.buf) < self.pend_len:
            self._fill(timeout)
        payload = self.buf[:self.pend_len]
        self.buf = self.buf[self.pend_len:]
        self.pend_len = None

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

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    # --- M4b senders ---

    def next_seq(self):
        self.seq += 1
        return self.seq

    def player_action(self, status, x, y, z, face=1):
        """c2s 0x1d {varint status, pos, u8 face, varint seq}."""
        body = (varint(status) + blockpos(x, y, z) + bytes([face])
                + varint(self.next_seq()))
        self.send(packet(0x1d, body))

    def use_item_on(self, x, y, z, face=1, click=(0.5, 1.0, 0.5),
                    inside=0, hand=0):
        """c2s 0x31 {varint hand, pos, varint face, f32 click, bool, seq}."""
        body = (varint(hand) + blockpos(x, y, z) + varint(face)
                + struct.pack(">fffB", click[0], click[1], click[2], inside)
                + varint(self.next_seq()))
        self.send(packet(0x31, body))

    def set_carried(self, slot):
        """c2s 0x28 {i16 slot}."""
        self.send(packet(0x28, struct.pack(">h", slot)))

    def move(self, x, y, z):
        """c2s 0x14 position (teleport for our purposes)."""
        self.send(packet(0x14, struct.pack(">dddB", x, y, z, 1)))


def handshake_login(c, name):
    hs = varint(763) + string("m4b.test") + struct.pack(">H", PORT) + varint(2)
    c.send(packet(0x00, hs))
    c.send(packet(0x00, string(name) + b"\x00"))


def login_to_play(c, name):
    """handshake + login_start + teleport_confirm through Join Game."""
    handshake_login(c, name)
    pids = []
    for _ in (0x02, 0x28):
        pid, body = c.read_packet(timeout=10)
        pids.append(pid)
        if pid == 0x02:
            c.uuid = body[:16]
        if pid == 0x28:
            c.entity_id = struct.unpack_from(">i", body, 0)[0]
    # Set Compression is OMITTED at threshold -1 — vanilla parity (vanilla
    # sends the packet only when threshold >= 0; aligned 2026-12-19).
    check(pids == [0x02, 0x28],
          "login -> Login Success -> Join Game (no Set Compression at -1)",
          str(pids))
    c.send(packet(0x00, varint(1)))  # teleport_confirm


# ---------------- readers ----------------

def _pump(c, what):
    try:
        pid, body = c.read_packet(timeout=0.5)
    except TimeoutError:
        return None
    except ConnectionError:
        raise Fail("server closed mid-stream (%s)" % what)
    if pid == 0x23:
        c.send(packet(0x12, body))
        return None
    if pid == 0x1A:
        raise Fail("kicked mid-stream (%s)" % what)
    return pid, body


def read_until(c, pred, timeout=20.0, what="packet"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = _pump(c, what)
        if got is None:
            continue
        pid, body = got
        if pred(pid, body):
            return pid, body
    raise Fail("timeout waiting for %s" % what)


def wait_bu(c, pos, state, timeout=10.0, what=""):
    """The next 0x0a carrying exactly (pos, state)."""
    read_until(c, lambda pid, body: pid == 0x0a and block_update(body) == (pos, state),
               timeout=timeout,
               what=what or "block update %s state %d" % (pos, state))


def expect_no_bu(c, timeout=2.0, what=""):
    """No 0x0a may arrive in the window (other traffic tolerated)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = _pump(c, what or "block-update silence")
        if got is None:
            continue
        if got[0] == 0x0a:
            # (parse the body only when it IS a 0x0a — eager detail
            # formatting here would call block_update on chunks)
            check(False, "%s: unexpected block update %s"
                  % (what or "", block_update(got[1])))


def collect_burst(c, want=25, timeout=30.0, quiet=1.5):
    """Read until `want` chunk packets are in hand, then sit `quiet`
    seconds. Returns {(cx, cz): body}."""
    chunks = {}
    deadline = time.monotonic() + timeout
    quiet_until = None
    while time.monotonic() < deadline:
        got = _pump(c, "chunk burst")
        if got is None:
            if len(chunks) >= want and quiet_until is not None \
                    and time.monotonic() >= quiet_until:
                break
            continue
        pid, body = got
        if pid == 0x24:
            cx, cz = struct.unpack_from(">ii", body, 0)
            check((cx, cz) not in chunks, "chunk (%d, %d) sent twice" % (cx, cz))
            chunks[(cx, cz)] = body
            quiet_until = time.monotonic() + quiet
    check(len(chunks) >= want,
          "burst delivered %d chunk(s), want %d" % (len(chunks), want))
    return chunks


# ---------------- the independent structural chunk decoder ----------------
# Written from protocol/1.20.1-chunk-data.md, deliberately permissive
# about WHAT the sections contain (edits change them) but strict about
# the FORMAT: every byte must parse, the packet must be consumed exactly.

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


def parse_heightmaps_flat(d, pos):
    """The heightmaps compound, validated: MOTION_BLOCKING +
    WORLD_SURFACE, each a 37-long 9-bit array of 129 — STILL 129 after
    edits, because M4b v1 does not move heightmaps (documented
    limitation; this check pins that)."""
    check(d[pos] == 0x0A, "heightmaps root is TAG_Compound")
    pos += 1
    nlen = int.from_bytes(d[pos:pos + 2], "big")
    pos += 2
    check(nlen == 0, "heightmaps root has an empty name")
    members = []
    while True:
        t = d[pos]
        pos += 1
        if t == 0x00:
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
        vals = []
        for i, v in enumerate(longs):
            slots = 4 if i == 36 else 7
            for k in range(slots):
                vals.append((v >> (9 * k)) & 0x1FF)
            if i == 36:
                check((v >> 36) == 0, "last heightmap long: padding clear")
        check(all(v == 129 for v in vals),
              "heightmap %s still all 129 (v1: edits don't move it)" % name)
        members.append(name)
    check(members == ["MOTION_BLOCKING", "WORLD_SURFACE"],
          "heightmap members in order")
    return pos


def parse_container(d, pos):
    """One paletted container -> (form, bits, palette, data, pos)."""
    bits = d[pos]
    pos += 1
    if bits == 0:
        val, pos = uvarint(d, pos)
        check(d[pos] == 0, "single-value container: vestigial size byte 0")
        return ("single", 0, [val], b"", pos + 1)
    check(4 <= bits <= 8, "block container bits in 4..8")
    plen, pos = uvarint(d, pos)
    pal = []
    for _ in range(plen):
        v, pos = uvarint(d, pos)
        pal.append(v)
    dlen, pos = uvarint(d, pos)
    per_long = 64 // bits
    check(dlen * per_long >= 4096, "section data covers 4096 values")
    check((dlen - 1) * per_long < 4096, "section data has no spare long")
    data = d[pos:pos + dlen * 8]
    check(len(data) == dlen * 8, "section data longs present")
    return ("indirect", bits, pal, data, pos + dlen * 8)


def unpack_section(bits, pal, data):
    """4096 palette indices, LSB-first within longs, no straddling."""
    per_long = 64 // bits
    mask = (1 << bits) - 1
    vals = []
    for i in range(len(data) // 8):
        v = int.from_bytes(data[i * 8:(i + 1) * 8], "big")
        for k in range(per_long):
            idx = i * per_long + k
            if idx < 4096:
                vals.append(pal[(v >> (k * bits)) & mask])
    check(len(vals) >= 4096, "unpacked section has 4096 values")
    return vals[:4096]


def decode_chunk(body):
    """Structural parse of a 0x24 body -> (cx, cz, get, secs).

    get(x, y, z) -> global block-state id; secs[sec] = (solid, form,
    bits, palette, values|None). Every byte must parse and the packet
    must be consumed exactly — a format drift raises Fail. Heightmaps
    and light masks are asserted UNCHANGED (M4b v1 limitation)."""
    cx, cz = struct.unpack_from(">ii", body, 0)
    pos = 8
    pos = parse_heightmaps_flat(body, pos)

    blob_len, pos = uvarint(body, pos)
    blob_end = pos + blob_len
    secs = {}
    for sec in range(24):
        solid = struct.unpack_from(">h", body, pos)[0]
        pos += 2
        form, bits, pal, data, pos = parse_container(body, pos)
        vals = unpack_section(bits, pal, data) if form == "indirect" else None
        secs[sec] = (solid, form, bits, pal, vals)
        bio = parse_container(body, pos)
        check(bio[0] == "single" and bio[2] == [39],
              "section %d biome is single-value plains (got %s)" % (sec, bio[:3]))
        pos = bio[4]
    check(pos == blob_end, "chunkData blob consumed exactly (%d/%d)"
          % (pos, blob_end))

    be, pos = uvarint(body, pos)
    check(be == 0, "zero block entities")

    def mask():
        nonlocal pos
        n, pos = uvarint(body, pos)
        if not n:
            return 0
        m = int.from_bytes(body[pos:pos + 8], "big")
        pos += 8
        return m

    sky_m = mask()
    blk_m = mask()
    esky_m = mask()
    eblk_m = mask()
    check(sky_m == 0x600 and blk_m == 0 and esky_m == 0x1FF
          and eblk_m == 0x7FF,
          "light masks unchanged (v1: edits don't touch light)")
    n, pos = uvarint(body, pos)
    check(n == 2, "2 sky arrays")
    for i in range(n):
        alen, pos = uvarint(body, pos)
        check(alen == 2048, "sky array %d is 2048 bytes" % i)
        pos += alen
    n, pos = uvarint(body, pos)
    check(n == 0, "no block-light arrays")
    check(pos == len(body), "packet consumed exactly (%d/%d)"
          % (pos, len(body)))

    def get(x, y, z):
        sec = (y + 64) // 16
        check(0 <= sec < 24, "y %d outside the world" % y)
        floor_cx = x // 16 if x >= 0 else -((-x - 1) // 16) - 1
        floor_cz = z // 16 if z >= 0 else -((-z - 1) // 16) - 1
        check((floor_cx, floor_cz) == (cx, cz),
              "block (%d, %d, %d) not in chunk (%d, %d)" % (x, y, z, cx, cz))
        solid, form, bits, pal, vals = secs[sec]
        idx = ((y & 15) << 8) | ((z & 15) << 4) | (x & 15)
        return pal[0] if form == "single" else vals[idx]

    return cx, cz, get, secs


def find_chunk(chunks, cx, cz, what=""):
    check((cx, cz) in chunks, "%s: chunk (%d, %d) not in burst (have %s)"
          % (what, cx, cz, sorted(chunks)[:8]))
    return chunks[(cx, cz)]


# ---------------- scenarios ----------------

def sc_break():
    """A breaks the grass under spawn: everyone hears 0x0a; STOP and
    air-breaks dedupe."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "Digger")
        login_to_play(b, "Watcher")

        a.player_action(0, 8, 64, 8, face=1)  # START on the grass
        wait_bu(a, (8, 64, 8), AIR, what="actor's own 0x0a")
        wait_bu(b, (8, 64, 8), AIR, what="peer's 0x0a")

        # The client follows a break with STOP (status 2) for the same
        # block: already air -> dedupe, no second broadcast.
        a.player_action(2, 8, 64, 8, face=1)
        # And breaking thin air dedupes too.
        a.player_action(0, 8, 65, 8, face=1)
        for c in (a, b):
            expect_no_bu(c, 2.0, "dedupe after STOP + air break")
        print("[PASS] break: 0x0a {(8,64,8), air} to actor AND peer; "
              "STOP/air-break dedupe silent")
    finally:
        a.close()
        b.close()


def sc_place():
    """Held-item placement (M6: item-driven): kit-slot hits broadcast,
    empty/out-of-range slots place NOTHING, out-of-reach silence."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "Placer")
        login_to_play(b, "Observer")

        # Slot 4 = glass (519) in the kit. Click the top face of the
        # grass at (10, 64, 8) -> place at (10, 65, 8).
        a.set_carried(4)
        a.use_item_on(10, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        wait_bu(a, (10, 65, 8), GLASS, what="actor's place 0x0a")
        wait_bu(b, (10, 65, 8), GLASS, what="peer's place 0x0a")

        # Slot 0 = stone: a second kit item, same broadcast path.
        a.set_carried(0)
        a.use_item_on(11, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        wait_bu(a, (11, 65, 8), STONE, what="stone place 0x0a")
        wait_bu(b, (11, 65, 8), STONE, what="peer's stone 0x0a")

        # M6: an empty hotbar slot (the kit fills 0..4 only) places
        # NOTHING — no broadcast to anyone (the old "unknown slot ->
        # stone" fallback is gone with the per-conn inventory).
        a.set_carried(7)
        a.use_item_on(12, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        for c in (a, b):
            expect_no_bu(c, 2.0, "empty-slot placement")

        # Out of hotbar range (99) likewise places nothing.
        a.set_carried(99)
        a.use_item_on(13, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        for c in (a, b):
            expect_no_bu(c, 2.0, "out-of-range slot placement")

        # 92 blocks away: out of reach -> ignored, nobody hears anything.
        a.set_carried(0)
        a.use_item_on(100, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        for c in (a, b):
            expect_no_bu(c, 2.0, "out-of-reach placement")
        print("[PASS] place: kit items broadcast to actor AND peer; "
              "empty/out-of-range slots and out-of-reach clicks silent")
    finally:
        a.close()
        b.close()


def sc_persist():
    """An edit survives the breaker's disconnect and a re-login: the
    overlay is global, and fresh joins stream it."""
    a = Conn()
    c1, c2 = Conn(), Conn()
    try:
        login_to_play(a, "Breaker")
        a.player_action(0, 30, 64, 30, face=1)  # grass in chunk (1, 1)
        wait_bu(a, (30, 64, 30), AIR)
        a.close()  # the breaker leaves; the edit stays

        login_to_play(c1, "Fresh1")
        burst = collect_burst(c1, 25)
        cx, cz, get, _ = decode_chunk(find_chunk(burst, 1, 1, "fresh1"))
        check(get(30, 64, 30) == AIR, "fresh joiner sees the break",
              get(30, 64, 30))
        check(get(31, 64, 30) == GRASS and get(30, 64, 31) == GRASS,
              "neighbouring grass is pristine")
        # The earlier scenarios' edits ride along in chunk (0, 0):
        cx, cz, get0, _ = decode_chunk(find_chunk(burst, 0, 0, "fresh1"))
        check(get0(8, 64, 8) == AIR, "sc_break's edit visible to fresh joins")
        check(get0(10, 65, 8) == GLASS and get0(11, 65, 8) == STONE,
              "sc_place's edits visible to fresh joins")
        c1.close()

        # Re-login: a brand-new connection sees the same world.
        login_to_play(c2, "Fresh2")
        burst2 = collect_burst(c2, 25)
        _, _, get2, _ = decode_chunk(find_chunk(burst2, 1, 1, "fresh2"))
        check(get2(30, 64, 30) == AIR, "re-login still sees the break")
        print("[PASS] persist: edit survives disconnect + re-login; "
              "fresh joins stream it; cross-scenario edits visible")
    finally:
        a.close()
        c1.close()
        c2.close()


def sc_shapes():
    """The serializer generalization, pinned byte-exactly on the wire:
    single-value sections gain a second state; the grass layer is
    edited both ways; untouched sections stay pristine."""
    d = Conn()
    e = Conn()
    try:
        login_to_play(d, "Shaper")

        # 1. Break stone deep down: chunk (2, -2), section 1 was
        #    single-value stone; it must become [stone, air].
        d.player_action(0, 40, -40, -20, face=1)
        wait_bu(d, (40, -40, -20), AIR)

        # 2. Place glass high in the sky: fly there first (a position
        #    packet is a teleport for our purposes), hold slot 4, click
        #    the top of thin air at (41, 99, 41) -> place (41, 100, 41).
        #    Chunk (2, 2), section 10 was single-value air.
        d.move(41.5, 100.0, 41.5)
        d.set_carried(4)
        d.use_item_on(41, 99, 41, face=1, click=(0.5, 1.0, 0.5))
        wait_bu(d, (41, 100, 41), GLASS)

        # 3. The grass layer, BOTH ways (chunk (1, 1), section 8):
        #    fly next to it, place glass on top of the grass at
        #    (21, 64, 21) -> (21, 65, 21); then break the grass at
        #    (20, 64, 20).
        d.move(19.5, 65.0, 20.5)
        d.use_item_on(21, 64, 21, face=1, click=(0.5, 1.0, 0.5))
        wait_bu(d, (21, 65, 21), GLASS)
        d.player_action(0, 20, 64, 20, face=1)
        wait_bu(d, (20, 64, 20), AIR)

        # 4. A fresh client streams the edited world; the independent
        #    decoder re-parses every chunk byte-exact.
        login_to_play(e, "Verifier")
        burst = collect_burst(e, 25)

        _, _, get, secs = decode_chunk(find_chunk(burst, 2, -2, "shapes"))
        solid, form, bits, pal, vals = secs[1]
        check(form == "indirect" and pal == [STONE, AIR] and solid == 4095,
              "sec 1 of (2,-2): single stone -> [stone, air], 4095 solid",
              (form, pal, solid))
        check(get(40, -40, -20) == AIR, "the broken stone cell is air")
        check(all(get(x, -40, z) == (AIR if (x, z) == (40, -20) else STONE)
                  for x in range(32, 48) for z in range(-32, -16)),
              "sec 1 of (2,-2): every other cell still stone")

        _, _, get, secs = decode_chunk(find_chunk(burst, 2, 2, "shapes"))
        solid, form, bits, pal, vals = secs[10]
        check(form == "indirect" and pal == [AIR, GLASS] and solid == 1,
              "sec 10 of (2,2): single air -> [air, glass], 1 solid",
              (form, pal, solid))
        check(get(41, 100, 41) == GLASS, "the placed glass cell")

        _, _, get, secs = decode_chunk(find_chunk(burst, 1, 1, "shapes"))
        solid, form, bits, pal, vals = secs[8]
        # 255 solid, not 256: TWO grass blocks are gone from this
        # section — (20,64,20) broken here, and (30,64,30) broken by
        # the persist scenario (same chunk column, same section).
        check(form == "indirect" and pal == [GRASS, AIR, GLASS]
              and solid == 255,
              "sec 8 of (1,1): grass edited both ways -> "
              "[grass, air, glass], 255 solid (254 grass + 1 glass)",
              (form, pal, solid))
        check(get(20, 64, 20) == AIR and get(21, 65, 21) == GLASS
              and get(22, 64, 22) == GRASS,
              "sec 8 of (1,1): both edits + a pristine neighbour")
        print("[PASS] shapes: single<->indirect container switches, "
              "grass layer both ways, byte-exact re-parse, heightmaps "
              "and light untouched")
    finally:
        d.close()
        e.close()


def main():
    scenarios = [("break", sc_break), ("place", sc_place),
                 ("persist", sc_persist), ("shapes", sc_shapes)]
    failures = 0
    t0 = time.monotonic()
    print("--- M4b block place/break suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (Fail, ConnectionError, OSError, ValueError, struct.error) as e:
            print("[FAIL] (%s) %s" % (name, e))
            failures += 1
    print("")
    if failures:
        sys.exit("%d scenario(s) failed" % failures)
    print("all M4b checks passed (%.0fs)" % (time.monotonic() - t0))


if __name__ == "__main__":
    main()
