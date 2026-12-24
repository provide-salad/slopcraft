#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M4a test: presence + movement sync between clients.

Two synthetic clients join the same server; the server must announce
each to the others (PlayerInfoUpdate 0x3a + AddPlayer 0x03, the
capture-proven join-batch player_info shape — plus the three
companion packets vanilla sends with every AddPlayer: Entity Metadata
0x52, Update Attributes 0x6a, initial zero-delta MoveEntity 0x2b;
the 2026-12-17 capture diff showed the real client needs those to
render the other players at all) and relay movement as
Clientbound MoveEntity packets (Pos 0x2b, PosRot 0x2c, Rot 0x2d) with
the jar's exact quantization:

  position delta:  i16 = clamp(round(cur * 4096) - round(lastSent * 4096),
                               -32768, 32767)     (VecDeltaCodec/aaz +
                                                   ServerEntity/aie; the
                                                   coordinates are quantized
                                                   INDEPENDENTLY, then
                                                   subtracted, then clamped)
  rotation bytes:  i8  = (byte) floor(deg * 256.0f / 360.0f)   (float math;
                                                   AddPlayer instead TRUNCATES)
  onGround:        rides along with every relay; a pure onGround change
                   re-relays with zero deltas (vanilla's ServerEntity
                   does the same on its next send)

Leaves broadcast PlayerInfoRemove (0x39: {varint count, UUID[count]}) +
RemoveEntities (0x3e: {varint count, varint ids[count]}) from the single
teardown point (net_conn_free).

Scenarios:

  presence          — A and B join: each receives the other's
                      player_info (action 63, one entry, right uuid/name),
                      AddPlayer (right entity id, uuid, spawn position —
                      ring slot, never stacked: A slot 0 = 8/65/8, B
                      slot 1 — zero rotation bytes), and the sync trio
                      (metadata/attributes/initial-move, byte-exact).
                      Entity ids are unique.
  move              — A walks: B receives Pos relays with the exact x4096
                      deltas (including accumulate-from-last-sent and the
                      +/- i16 clamp); A turns: Rot relay with floor-quantized
                      bytes (yaw 180 -> 0x80, the vanilla byte-wrap quirk);
                      A does a PosRot move+look; StatusOnly relays nothing
                      on its own but the next position packet carries the
                      new onGround with zero deltas.
  late_join         — C joins after A and B: C receives both (AddPlayer
                      carries A's CURRENT position, not spawn), and A and B
                      each receive C's.
  leave             — A closes the socket: B and C each receive
                      PlayerInfoRemove(A's uuid) + RemoveEntities(A's id),
                      and neither is kicked.
  stream_regression — chunk streaming is untouched: the initial 5x5 burst,
                      an exact 25-chunk strip when A walks out of the
                      window, and the mover never receives its own relay.

Wire notes (decoded from the 1.20.1 jar, see PLAN.md gotchas):
  Join Game entityId is a FIXED i32 (ClientboundLoginPacket.write calls
  writeInt, not writeVarInt) — test_m2 reads it the same way.
  AddPlayer / MoveEntity / RemoveEntities ids are VarInts.
  The reader here is fully resumable: a timeout mid-packet preserves
  every byte received so far (m35's reader would desync on a timeout
  landing mid-burst; these tests read around ~275 KB bursts on purpose).

Usage:  ./slopcraft &   then   python3 tests/test_m4_presence.py
"""
import os
import socket
import struct
import sys
import time

HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))

SPAWN = (8.0, 65.0, 8.0)   # packets.c: SPAWN_X/Y/Z

# Spawn slots (packets.c: SPAWN_SLOT_DX/DZ): concurrent players never
# stack — vanilla gives every player a different spawn (2026-12-17
# spawnpair capture: two synthetic clients against 25599 always landed
# ~10 blocks apart, stable per name). On a server with no other players
# online the join order maps to ring slots 0, 1, 2, ... — which is what
# these scenarios assume (fresh server per suite, as the M3 chunk suite
# already requires).
SPAWN_SLOTS = [(0, 0), (6, 0), (-6, 0), (0, 6), (0, -6), (6, 6), (-6, 6),
               (6, -6), (-6, 6), (12, 0), (-12, 0), (0, 12), (0, -12),
               (12, 6), (-12, 6), (12, -6), (-12, -6)]


def slot_pos(i):
    """Spawn position of ring slot i (join order on a pristine server)."""
    dx, dz = SPAWN_SLOTS[i]
    return (SPAWN[0] + dx, SPAWN[1], SPAWN[2] + dz)

# The three companion packets vanilla sends with EVERY AddPlayer —
# found by the 2026-12-17 capture diff (two synthetic clients against
# 25599 vs. slopcraft): without them two real clients could join and
# see nothing of each other (the wire was "complete" by synthetic
# standards; the real client just didn't render). Bodies after the
# leading entity-id varint:
#   0x52 Entity Metadata: one entry {index 9, type 3 (4-byte float),
#     float 20.0} + the 0xff end marker — vanilla's bytes for a fresh
#     player, constant across every capture.
#   0x6a Update Attributes: {count 1, "minecraft:generic.movement_speed",
#     base, modifierCount 0}. The base is (double)(float)0.1 =
#     3fb99999a0000000 — NOT the double 0.1 (3fb999999999999a): the
#     attribute base goes through a float in vanilla; the capture shows it.
#   0x2b MoveEntity Pos: zero deltas + onGround — the initial position
#     sync (vanilla sends it a moment after the join; we send it with
#     the presence).
META_FRESH = b"\x09\x03" + struct.pack(">f", 20.0) + b"\xff"
_ATTR_NAME = b"minecraft:generic.movement_speed"
ATTRS_BODY = (b"\x01" + bytes([len(_ATTR_NAME)]) + _ATTR_NAME  # count 1, name
              + bytes.fromhex("3fb99999a0000000") + b"\x00")   # base, 0 mods
DEFAULT_RADIUS = 2         # the 5x5 island every connection gets at spawn


class Fail(Exception):
    pass


def check(cond, what, detail=""):
    if not cond:
        raise Fail(what + (" — " + str(detail) if detail else ""))


# ---------------- wire basics (self-contained; mirrors test_m35) ----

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


class Conn:
    """Synthetic client with a resumable packet reader."""

    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=5)
        self.buf = b""          # received bytes, not yet parsed
        self.pend_len = None    # payload length of a half-read packet
        self.uuid = None        # from Login Success
        self.entity_id = None   # from Join Game (fixed i32, per the jar)

    def send(self, data):
        self.s.sendall(data)

    def _fill(self, timeout):
        self.s.settimeout(timeout)
        chunk = self.s.recv(65536)
        if not chunk:
            raise ConnectionError("peer closed")
        self.buf += chunk

    def read_packet(self, timeout=None):
        """One length-delimited packet -> (pid, body after the id).

        Fully resumable: the length VarInt is consumed atomically (it
        either completes or nothing is touched), and a timeout during
        the payload leaves pend_len set so the next call finishes the
        packet without desyncing the stream.
        """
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


def handshake_login(c, name):
    hs = varint(763) + string("m4.test") + struct.pack(">H", PORT) + varint(2)
    c.send(packet(0x00, hs))
    c.send(packet(0x00, string(name) + b"\x00"))  # option<UUID>: absent


def login_to_play(c, name):
    """handshake + login_start + teleport_confirm. Consumes the login
    packets up to Join Game, remembering the UUID (Login Success) and
    the entity id (Join Game — a FIXED i32, writeInt in the jar) the
    server handed out."""
    handshake_login(c, name)
    pids = []
    for _ in (0x02, 0x28):
        pid, body = c.read_packet(timeout=10)
        pids.append(pid)
        if pid == 0x02:  # Login Success {uuid[16], username, properties}
            check(len(body) >= 16, "Login Success carries a uuid")
            c.uuid = body[:16]
        if pid == 0x28:  # Join Game: first field is the entity id (i32)
            check(len(body) >= 4, "Join Game carries an entity id")
            c.entity_id = struct.unpack_from(">i", body, 0)[0]
    # Set Compression omitted at threshold -1 — vanilla parity.
    check(pids == [0x02, 0x28],
          "login -> Login Success -> Join Game (no Set Compression at -1)",
          str(pids))
    check(c.uuid is not None and c.entity_id is not None,
          "uuid/entity id parsed from the login packets")
    c.send(packet(0x00, varint(1)))  # teleport_confirm


# ---------------- body parsers ----------------

def pi_update_uuid(body):
    """PlayerInfoUpdate body: {i8 action, varint count, uuid[16], ...}."""
    _, off = read_varint_at(body, 1)
    return body[off:off + 16]


def add_player(body):
    """{varint entityId, UUID[16], f64 x, y, z, i8 yawQ, i8 pitchQ}."""
    eid, off = read_varint_at(body, 0)
    uuid = body[off:off + 16]
    off += 16
    x, y, z = struct.unpack_from(">ddd", body, off)
    off += 24
    yq, pq = struct.unpack_from(">bb", body, off)
    return eid, uuid, (x, y, z), (yq, pq)


def move_pos(body):
    """{varint id, i16 dx, i16 dy, i16 dz, bool onGround}."""
    eid, off = read_varint_at(body, 0)
    dx, dy, dz = struct.unpack_from(">hhh", body, off)
    return eid, (dx, dy, dz), body[off + 6]


def move_posrot(body):
    """{varint id, i16 dx, dy, dz, i8 yawQ, i8 pitchQ, bool onGround}."""
    eid, off = read_varint_at(body, 0)
    dx, dy, dz = struct.unpack_from(">hhh", body, off)
    off += 6
    yq, pq = struct.unpack_from(">bb", body, off)
    off += 2
    return eid, (dx, dy, dz), (yq, pq), body[off]


def move_rot(body):
    """{varint id, i8 yawQ, i8 pitchQ, bool onGround}."""
    eid, off = read_varint_at(body, 0)
    yq, pq = struct.unpack_from(">bb", body, off)
    off += 2
    return eid, (yq, pq), body[off]


def info_remove_uuids(body):
    """{varint count, UUID[16] x count}."""
    count, off = read_varint_at(body, 0)
    return [body[off + 16 * i: off + 16 * (i + 1)] for i in range(count)]


def remove_entities_ids(body):
    """{varint count, varint ids x count}."""
    count, off = read_varint_at(body, 0)
    ids = []
    for _ in range(count):
        v, off = read_varint_at(body, off)
        ids.append(v)
    return ids


def read_player_sync(c, eid, what):
    """The three companion packets that follow an AddPlayer: Entity
    Metadata (0x52), Update Attributes (0x6a), initial MoveEntity
    (0x2b) — pinned byte-exact against the 25599 capture (see the
    META_FRESH / ATTRS_BODY constants)."""
    pid, body = read_until(
        c, lambda p, b: p == 0x52 and read_varint_at(b, 0)[0] == eid,
        what=what + " metadata")
    _, off = read_varint_at(body, 0)
    check(body[off:] == META_FRESH,
          what + ": metadata is index 9 / type 3 / float 20.0 / end",
          body[off:].hex())
    pid, body = read_until(
        c, lambda p, b: p == 0x6a and read_varint_at(b, 0)[0] == eid,
        what=what + " attributes")
    _, off = read_varint_at(body, 0)
    check(body[off:] == ATTRS_BODY,
          what + ": attributes are movement_speed 0.1, no modifiers",
          body[off:].hex())
    pid, body = read_until(
        c, lambda p, b: p == 0x2b and read_varint_at(b, 0)[0] == eid,
        what=what + " initial move")
    e2, d, og = move_pos(body)
    check((e2, d, og) == (eid, (0, 0, 0), 1),
          what + ": initial MoveEntity is zero deltas + onGround",
          (e2, d, og))


# ---------------- movement senders (c2s) ----------------

def move_pos_pkt(c, x, y, z, og=1):
    """C->S 0x14 position {f64 x, y, z, bool on_ground}."""
    c.send(packet(0x14, struct.pack(">dddB", x, y, z, og)))


def move_posrot_pkt(c, x, y, z, yaw, pitch, og=1):
    """C->S 0x15 position_look {f64 x, y, z, f32 yaw, f32 pitch, bool}."""
    c.send(packet(0x15, struct.pack(">dddffB", x, y, z, yaw, pitch, og)))


def move_rot_pkt(c, yaw, pitch, og=1):
    """C->S 0x16 rotation {f32 yaw, f32 pitch, bool on_ground}."""
    c.send(packet(0x16, struct.pack(">ffB", yaw, pitch, og)))


def status_only(c, og):
    """C->S 0x17 status_only {bool on_ground}."""
    c.send(packet(0x17, bytes([og])))


# ---------------- readers ----------------

def _pump(c, what):
    """One read_packet, answering keep-alives; Fail on kick/EOF."""
    try:
        pid, body = c.read_packet(timeout=0.5)
    except TimeoutError:
        return None
    except ConnectionError:
        raise Fail("server closed mid-stream (%s)" % what)
    if pid == 0x23:  # keep-alive challenge: echo it back
        c.send(packet(0x12, body))
        return None
    if pid == 0x1A:  # Disconnect
        raise Fail("kicked mid-stream (%s)" % what)
    return pid, body


def read_until(c, pred, timeout=20.0, what="packet"):
    """Read packets until pred(pid, body); answer keep-alives, tolerate
    everything else (chunks, join batch, welcome, other players'
    traffic). Returns (pid, body)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = _pump(c, what)
        if got is None:
            continue
        pid, body = got
        if pred(pid, body):
            return pid, body
    raise Fail("timeout waiting for %s" % what)


def expect_silence(c, forbidden, timeout=2.0, what=""):
    """No packet in `forbidden` may arrive within the window (other
    traffic is tolerated, keep-alives answered)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = _pump(c, what or "silence")
        if got is None:
            continue
        pid, _ = got
        check(pid not in forbidden,
              "%s: unexpected packet 0x%02x" % (what, pid))


def read_real(c, what):
    """The NEXT non-keep-alive packet — for strict ordering checks
    (vanilla pairs 0x42 immediately after the move relay)."""
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        got = _pump(c, what)
        if got is not None:
            return got
    raise Fail("timeout waiting for %s" % what)


def collect_chunks(c, want, timeout=30.0, quiet=2.0):
    """Read until `want` chunk packets are in hand (or timeout), then
    sit `quiet` seconds to confirm nothing else arrives. Returns the
    set of (cx, cz) seen."""
    chunks = set()
    deadline = time.monotonic() + timeout
    quiet_until = None
    while time.monotonic() < deadline:
        got = _pump(c, "chunk stream")
        if got is None:
            if len(chunks) >= want and quiet_until is not None \
                    and time.monotonic() >= quiet_until:
                break
            continue
        pid, body = got
        if pid == 0x24:
            cx, cz = struct.unpack_from(">ii", body, 0)
            check((cx, cz) not in chunks, "chunk (%d, %d) sent twice" % (cx, cz))
            chunks.add((cx, cz))
            quiet_until = time.monotonic() + quiet
    return chunks


def window(cx, cz, r):
    return {(cx + dx, cz + dz)
            for dx in range(-r, r + 1)
            for dz in range(-r, r + 1)}


# ---------------- scenarios ----------------

def sc_presence():
    """A and B join: each receives the other's player_info + AddPlayer."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "Alice")
        login_to_play(b, "Bob")
        check(a.entity_id != b.entity_id,
              "entity ids must be unique", (a.entity_id, b.entity_id))

        # A hears about B: PlayerInfoUpdate first, then AddPlayer.
        pid, body = read_until(
            a, lambda pid, body: pid == 0x3a and pi_update_uuid(body) == b.uuid,
            what="B's player_info at A")
        check(struct.unpack_from(">b", body, 0)[0] == 63,
              "player_info action bitmask is 63 (all fields)", body[0])
        count, off = read_varint_at(body, 1)
        check(count == 1, "player_info carries one entry", count)
        nlen, noff = read_varint_at(body, off + 16)
        name = body[noff:noff + nlen].decode()
        check(name == "Bob", "player_info carries B's profile name", name)

        pid, body = read_until(a, lambda pid, body: pid == 0x03,
                               what="B's AddPlayer at A")
        eid, uuid, pos, rot = add_player(body)
        check(eid == b.entity_id, "AddPlayer carries B's entity id",
              (eid, b.entity_id))
        check(uuid == b.uuid, "AddPlayer carries B's uuid", uuid.hex())
        # B is the second joiner: ring slot 1, NOT stacked on A.
        check(pos == slot_pos(1),
              "AddPlayer carries B's spawn position (ring slot 1)", pos)
        check(rot == (0, 0), "AddPlayer rotation bytes are zero at spawn", rot)
        read_player_sync(a, b.entity_id, "A<-B")

        # B hears about A (symmetric). A is the first joiner: ring slot
        # 0 — the classic spawn.
        pid, body = read_until(
            b, lambda pid, body: pid == 0x3a and pi_update_uuid(body) == a.uuid,
            what="A's player_info at B")
        pid, body = read_until(b, lambda pid, body: pid == 0x03,
                               what="A's AddPlayer at B")
        eid, uuid, pos, rot = add_player(body)
        check(eid == a.entity_id and uuid == a.uuid and pos == SPAWN,
              "B received A's AddPlayer correctly (ring slot 0)",
              (eid, uuid.hex(), pos))
        read_player_sync(b, a.entity_id, "B<-A")
        print("[PASS] presence: both players announced (player_info + "
              "AddPlayer + metadata/attributes/initial-move, unique "
              "entity ids, unstacked spawn slots)")
    finally:
        a.close()
        b.close()


def sc_move():
    """A walks/turns: B receives exactly-quantized MoveEntity relays."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "Walker")
        login_to_play(b, "Watcher")

        # B's buffer already holds A's join-time presence — including
        # the initial zero-delta MoveEntity. Consume and pin the trio
        # first, so every 0x2b below is a walk relay.
        read_player_sync(b, a.entity_id, "join")

        # 8.0 -> 8.5: dx = round(8.5*4096) - round(8.0*4096) = 2048.
        move_pos_pkt(a, 8.5, 65.0, 8.0)
        eid, d, og = move_pos(read_until(
            b, lambda pid, body: pid == 0x2b, what="first Pos relay")[1])
        check(eid == a.entity_id, "Pos relay carries A's entity id",
              (eid, a.entity_id))
        check(d == (2048, 0, 0), "8.0 -> 8.5 relays as dx=2048 (x4096)", d)
        check(og == 1, "onGround rides along", og)

        # 8.5 -> 8.25: deltas accumulate from the LAST SENT position:
        # round(8.25*4096) - round(8.5*4096) = -1024.
        move_pos_pkt(a, 8.25, 65.0, 8.0)
        _, d, _ = move_pos(read_until(
            b, lambda pid, body: pid == 0x2b, what="second Pos relay")[1])
        check(d == (-1024, 0, 0), "8.5 -> 8.25 relays as dx=-1024 "
              "(accumulate from last sent)", d)

        # Turn only: 0x16 -> Rot. floor(90*256/360) = 64, floor(45*256/360) = 32.
        move_rot_pkt(a, 90.0, 45.0, 0)
        eid, r, og = move_rot(read_until(
            b, lambda pid, body: pid == 0x2d, what="Rot relay")[1])
        check(eid == a.entity_id, "Rot relay carries A's entity id", eid)
        check(r == (64, 32), "yaw 90 / pitch 45 quantize to (64, 32)", r)
        check(og == 0, "Rot relay carries the new onGround", og)

        # Move + look: PosRot. dx = 40960-33792 = 7168, dz = 49152-32768 =
        # 16384; yaw 180 -> byte 128 == 0x80 (the vanilla byte-wrap
        # quirk), pitch -90 -> -64.
        move_posrot_pkt(a, 10.0, 65.0, 12.0, 180.0, -90.0, 1)
        eid, d, r, og = move_posrot(read_until(
            b, lambda pid, body: pid == 0x2c, what="PosRot relay")[1])
        check(eid == a.entity_id, "PosRot relay carries A's entity id", eid)
        check(d == (7168, 0, 16384), "PosRot deltas are exact", d)
        check(r == (-128, -64), "yaw 180 wraps to byte -128, pitch -90 -> -64", r)
        check(og == 1, "PosRot carries onGround", og)

        # StatusOnly relays NOTHING on its own...
        status_only(a, 0)
        expect_silence(b, (0x2b, 0x2c, 0x2d), 2.0,
                       "status_only must not relay by itself")

        # ...but the next position packet carries the new onGround with
        # zero deltas (the flag change is what got relayed).
        move_pos_pkt(a, 10.0, 65.0, 12.0, 0)
        _, d, og = move_pos(read_until(
            b, lambda pid, body: pid == 0x2b, what="onGround relay")[1])
        check(d == (0, 0, 0), "onGround-only change relays zero deltas", d)
        check(og == 0, "onGround-only change relays the new flag", og)

        # Clamp both ends: -1000 from x=10 -> delta -4136960 -> -32768.
        move_pos_pkt(a, -1000.0, 65.0, 12.0, 0)
        _, d, _ = move_pos(read_until(
            b, lambda pid, body: pid == 0x2b, what="negative clamp")[1])
        check(d == (-32768, 0, 0), "huge negative delta clamps to -32768", d)

        # +1000 from x=-1000 -> delta 8192000 -> 32767.
        move_pos_pkt(a, 1000.0, 65.0, 12.0, 0)
        _, d, _ = move_pos(read_until(
            b, lambda pid, body: pid == 0x2b, what="positive clamp")[1])
        check(d == (32767, 0, 0), "huge positive delta clamps to 32767", d)
        print("[PASS] move: x4096 deltas (accumulate + clamp), floor-quantized "
              "rotation bytes, PosRot, onGround-only relay, StatusOnly silent")
    finally:
        a.close()
        b.close()


def sc_head():
    """Vanilla-faithful head-rotation relay: every player yaw change is
    accompanied by an Entity Head Rotation (0x42: {varint eid, i8 headYaw})
    IMMEDIATELY after the move relay. Capture-proven against 25599: the
    real client turns a player's HEAD only from 0x42 — the MoveEntity
    relays (0x2b/0x2c/0x2d) turn the BODY. Omitting 0x42 pins the head
    at spawn yaw forever (the 2026-12 real-client report). The headYaw
    byte is the SAME rot_quant_move byte the move relay carries."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "Turner")
        login_to_play(b, "Watcher")

        # B's buffer already holds A's join-time presence; consume it
        # first so every packet below is a relay.
        read_player_sync(b, a.entity_id, "join")

        # --- rotation-only yaw change: 0x2d Rot, then 0x42 immediately ---
        move_rot_pkt(a, 90.0, 0.0, 1)
        eid, r, og = move_rot(read_until(
            b, lambda pid, body: pid == 0x2d, what="Rot relay")[1])
        check(eid == a.entity_id, "Rot relay carries A's entity id", eid)
        check(r == (64, 0), "yaw 90 quantizes to byte 64", r)
        check(og == 1, "Rot relay carries onGround", og)
        hpid, hbody = read_real(b, "packet after Rot relay")
        check(hpid == 0x42,
              "packet immediately after the Rot relay is EntityHeadRotation "
              "0x42 (vanilla order)", (hpid,))
        eid2, off = read_varint_at(hbody, 0)
        head = struct.unpack_from(">b", hbody, off)[0]
        check(eid2 == a.entity_id, "0x42 carries A's entity id",
              (eid2, a.entity_id))
        check(head == 64, "0x42 headYaw equals the relay's quantized yaw", head)
        # The sender never receives its own relays.
        expect_silence(a, (0x2d, 0x42), 0.5, "no self-relay to the sender")

        # --- pitch-only change: 0x2d, but NO 0x42 (0x42 carries yaw only) ---
        move_rot_pkt(a, 90.0, 45.0, 1)
        _, r, _ = move_rot(read_until(
            b, lambda pid, body: pid == 0x2d, what="pitch-only Rot relay")[1])
        check(r == (64, 32), "pitch 45 quantizes to byte 32", r)
        expect_silence(b, (0x42,), 1.0, "pitch-only turn must not draw 0x42")

        # --- pure move, yaw unchanged: 0x2b only, no 0x42 ---
        move_pos_pkt(a, 9.0, 65.0, 8.0, 1)
        _, d, _ = move_pos(read_until(
            b, lambda pid, body: pid == 0x2b, what="Pos relay")[1])
        check(d == (4096, 0, 0), "8.0 -> 9.0 relays as dx=4096 (x4096)", d)
        expect_silence(b, (0x42,), 1.0,
                       "move without yaw change must not draw 0x42")

        # --- PosRot with yaw change: 0x2c, then 0x42 immediately ---
        move_posrot_pkt(a, 9.5, 65.0, 8.0, 180.0, 0.0, 1)
        _, d, r, og = move_posrot(read_until(
            b, lambda pid, body: pid == 0x2c, what="PosRot relay")[1])
        check(d == (2048, 0, 0), "9.0 -> 9.5 relays as dx=2048", d)
        check(r == (-128, 0), "yaw 180 wraps to byte -128", r)
        hpid, hbody = read_real(b, "packet after PosRot relay")
        check(hpid == 0x42,
              "packet immediately after the PosRot relay is 0x42", (hpid,))
        eid2, off = read_varint_at(hbody, 0)
        head = struct.unpack_from(">b", hbody, off)[0]
        check(eid2 == a.entity_id and head == -128,
              "0x42 carries A's eid and the wrapped yaw byte -128",
              (eid2, head))

        # --- identical rotation resent: NOTHING at all (no 0x2d, no 0x42) ---
        move_rot_pkt(a, 180.0, 0.0, 1)
        expect_silence(b, (0x2b, 0x2c, 0x2d, 0x42), 1.5,
                       "identical rotation must not relay")

        # --- negative yaw: -90 quantizes to byte -64, 0x42 follows ---
        move_rot_pkt(a, -90.0, 0.0, 1)
        _, r, _ = move_rot(read_until(
            b, lambda pid, body: pid == 0x2d,
            what="negative-yaw Rot relay")[1])
        check(r == (-64, 0), "yaw -90 quantizes to byte -64", r)
        hpid, hbody = read_real(b, "packet after negative-yaw Rot relay")
        check(hpid == 0x42, "negative yaw draws 0x42 too", (hpid,))
        eid2, off = read_varint_at(hbody, 0)
        head = struct.unpack_from(">b", hbody, off)[0]
        check(eid2 == a.entity_id and head == -64,
              "0x42 headYaw matches the relay byte -64", (eid2, head))

        print("[PASS] head: every yaw change draws an adjacent 0x42 with the "
              "same quantized byte; pitch-only, move-only and unchanged "
              "rotation draw nothing")
    finally:
        a.close()
        b.close()


def sc_late_join():
    """C joins after A and B: C receives both (with A's CURRENT
    position), A and B each receive C's."""
    a, b, c = Conn(), Conn(), Conn()
    try:
        login_to_play(a, "Early")
        login_to_play(b, "AlsoEarly")
        move_pos_pkt(a, 20.0, 65.0, 8.0)  # A moves before C arrives
        time.sleep(0.2)                   # let the relay land at B
        login_to_play(c, "Late")

        # C receives BOTH peers' presence. One pass, because the packets
        # interleave per player (B's pair arrives before A's: the conn
        # list is newest-first) and a read_until for the second peer
        # would otherwise have consumed the first peer's packet. Note
        # infos may also hold C's OWN player_info — that one rides in
        # C's join batch, like every client's.
        infos, adds = {}, {}
        deadline = time.monotonic() + 20
        while (a.uuid not in infos or b.uuid not in infos
               or a.uuid not in adds or b.uuid not in adds) \
                and time.monotonic() < deadline:
            got = _pump(c, "late_join presence")
            if got is None:
                continue
            pid, body = got
            if pid == 0x3a:
                infos[pi_update_uuid(body)] = body
            elif pid == 0x03:
                eid, uuid, pos, rot = add_player(body)
                adds[uuid] = (eid, pos)
        check(a.uuid in infos and b.uuid in infos
              and a.uuid in adds and b.uuid in adds,
              "C received both peers' player_info + AddPlayer",
              (sorted(map(str, infos.keys())), sorted(map(str, adds.keys()))))

        # A's AddPlayer carries A's CURRENT position, not spawn; B's
        # carries B's spawn position (B never moved): B joined second
        # -> ring slot 1.
        check(adds[a.uuid][0] == a.entity_id, "C received A's entity id",
              adds.get(a.uuid))
        check(adds[a.uuid][1] == (20.0, 65.0, 8.0),
              "AddPlayer carries A's CURRENT position, not spawn",
              adds.get(a.uuid))
        check(adds[b.uuid][0] == b.entity_id and adds[b.uuid][1] == slot_pos(1),
              "C received B's AddPlayer with B's spawn position (slot 1)",
              adds.get(b.uuid))

        # A and B each receive C's AddPlayer. C joined third -> ring
        # slot 2, unstacked from both.
        for peer in (a, b):
            pid, body = read_until(
                peer, lambda pid, body: pid == 0x03 and add_player(body)[1] == c.uuid,
                what="C's AddPlayer at peer")
            eid, uuid, pos, rot = add_player(body)
            check(eid == c.entity_id and pos == slot_pos(2),
                  "peer received C's AddPlayer correctly (slot 2)", (eid, pos))

        check(len({a.entity_id, b.entity_id, c.entity_id}) == 3,
              "three distinct entity ids",
              (a.entity_id, b.entity_id, c.entity_id))
        print("[PASS] late_join: late joiner receives everyone (current "
              "positions); everyone receives the late joiner")
    finally:
        a.close()
        b.close()
        c.close()


def sc_leave():
    """A closes the socket: B and C receive the removals; nobody is kicked."""
    a, b, c = Conn(), Conn(), Conn()
    try:
        login_to_play(a, "Leaver")
        login_to_play(b, "Stay1")
        login_to_play(c, "Stay2")

        a.close()  # abrupt socket close — the teardown point must broadcast

        for peer in (b, c):
            pids = read_until(
                peer, lambda pid, body: pid == 0x39, what="PlayerInfoRemove")
            uuids = info_remove_uuids(pids[1])
            check(uuids == [a.uuid], "PlayerInfoRemove carries A's uuid",
                  uuids)
            pid, body = read_until(peer, lambda pid, body: pid == 0x3e,
                                   what="RemoveEntities")
            ids = remove_entities_ids(body)
            check(ids == [a.entity_id], "RemoveEntities carries A's entity id",
                  (ids, a.entity_id))
            # ...and the peers are NOT kicked by any of this.
            expect_silence(peer, (0x1A,), 2.0, "peer after A's leave")
        print("[PASS] leave: PlayerInfoRemove + RemoveEntities to every "
              "remaining player; nobody kicked")
    finally:
        b.close()
        c.close()


def sc_stream_regression():
    """M4a must not disturb chunk streaming: initial 5x5, exact strip on
    the walk out, and the mover never receives its own relay."""
    a = Conn()
    try:
        login_to_play(a, "Solo")
        first = collect_chunks(a, 25, timeout=20)
        check(first == window(0, 0, DEFAULT_RADIUS),
              "initial burst is the 5x5 spawn window",
              sorted(first))

        # x=104 -> chunk 6: new window x 4..8 doesn't touch the skip-set
        # x -2..2, so the delta is the full 25-chunk window.
        move_pos_pkt(a, 104.0, 65.0, 8.0)
        strip = collect_chunks(a, 25, timeout=30)
        want = {(x, z) for x in range(4, 9) for z in range(-2, 3)}
        check(strip == want,
              "walk to chunk (6,0) streams the exact 25-chunk window "
              "(missing %s, extra %s)" % (sorted(want - strip),
                                          sorted(strip - want)))

        # Solo server: there is nobody to relay TO — and nobody to relay
        # FROM: A must never see its own MoveEntity back.
        expect_silence(a, (0x2b, 0x2c, 0x2d), 2.0, "mover's own relay")
        print("[PASS] stream_regression: 5x5 burst, exact 25-chunk strip, "
              "no self-relay")
    finally:
        a.close()


def main():
    scenarios = [("presence", sc_presence), ("move", sc_move),
                 ("head", sc_head),
                 ("late_join", sc_late_join), ("leave", sc_leave),
                 ("stream_regression", sc_stream_regression)]
    failures = 0
    t0 = time.monotonic()
    print("--- M4a presence + movement suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (Fail, ConnectionError, OSError, ValueError, struct.error) as e:
            print("[FAIL] (%s) %s" % (name, e))
            failures += 1
    print("")
    if failures:
        sys.exit("%d scenario(s) failed" % failures)
    print("all M4a checks passed (%.0fs)" % (time.monotonic() - t0))


if __name__ == "__main__":
    main()