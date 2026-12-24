#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""Reference conformance suite: the wire behaviors BOTH servers must do.

The point of this file is cross-validation. Pointed at the reference vanilla
1.20.1 server (testserver/, port 25599) it proves the test harness itself —
packet framing, varints, the NBT walker, the login dance, keep-alive handling
— is correct against a known-good implementation. Pointed at slopcraft
(port 25565) the same checks prove we conform.

Only protocol-universal behavior is asserted here. Slopcraft's own choices
(MOTD text, favicon, creative mode, spawn 8/65/8) are pinned by
test_m1.py / test_m2_login.py instead. Set Compression is no longer a
slopcraft-only choice: at threshold -1 BOTH servers omit it (vanilla
parity, aligned 2026-12-19), so the login phase here tolerates its
absence and fails if a threshold other than -1 ever rides it.

Legal differences between the two servers, observed in the vanilla capture
(sequence.json) and tolerated here:
  - join-sequence ordering differs; this suite scans play packets by id.
  - vanilla streams chunks/positions after join; we don't (yet — M3).
  (Set Compression used to be a third — vanilla omits it at threshold -1,
  slopcraft always sent it — but slopcraft now omits it too.)

usage:
  tools/run_testserver.sh start                        # vanilla on :25599
  TARGET_PORT=25599 python3 tests/test_reference.py    # reference run
  python3 tests/test_reference.py                      # slopcraft (:25565)
"""
import json
import os
import socket
import struct
import sys
import time
from collections import Counter

HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))
FAILURES = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        FAILURES.append(name)


# ---------------- wire writers ----------------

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


# ---------------- wire reader ----------------

class Cursor:
    """Sequential field reader over a packet body."""

    def __init__(self, data, pos=0):
        self.d = data
        self.pos = pos

    @property
    def left(self):
        return len(self.d) - self.pos

    def take(self, n):
        if self.left < n:
            raise ValueError(f"body truncated: want {n}, have {self.left}")
        b = self.d[self.pos:self.pos + n]
        self.pos += n
        return b

    def varint(self):
        num = 0
        shift = 0
        while True:
            b = self.take(1)[0]
            num |= (b & 0x7F) << shift
            if not b & 0x80:
                return num
            shift += 7
            if shift > 35:
                raise ValueError("varint overflow")

    def u8(self):
        return self.take(1)[0]

    def i8(self):
        v = self.take(1)[0]
        return v - 256 if v > 127 else v

    def i32(self):
        v = int.from_bytes(self.take(4), "big")
        return v - (1 << 32) if v >= (1 << 31) else v

    def u64(self):
        return int.from_bytes(self.take(8), "big")

    def f32(self):
        return struct.unpack(">f", self.take(4))[0]

    def f64(self):
        return struct.unpack(">d", self.take(8))[0]

    def boolean(self):
        return self.take(1)[0] != 0

    def uuid16(self):
        return self.take(16)

    def string(self):
        return self.take(self.varint()).decode("utf-8")


class Conn:
    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=10)
        self.buf = b""

    def send(self, data):
        self.s.sendall(data)

    def read_packet(self):
        """One length-delimited packet -> (packet_id, body_after_id)."""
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
                chunk = self.s.recv(4096)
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


# ---------------- NBT skipping (the capture tool's fixed walker) ----------------

def nbt_skip_payload(buf, pos, t):
    """Skip an NBT payload of type t. List elements are bare payloads;
    compound members are full tags — the distinction that broke the first
    capture tool. Don't 'simplify' it."""
    if t == 0x01:
        return pos + 1                                   # Byte
    if t == 0x02:
        return pos + 2                                   # Short
    if t == 0x03:
        return pos + 4                                   # Int
    if t == 0x04:
        return pos + 8                                   # Long
    if t == 0x05:
        return pos + 4                                   # Float
    if t == 0x06:
        return pos + 8                                   # Double
    if t == 0x07:                                        # ByteArray
        n = int.from_bytes(buf[pos:pos + 4], "big")
        return pos + 4 + n
    if t == 0x08:                                        # String
        n = int.from_bytes(buf[pos:pos + 2], "big")
        return pos + 2 + n
    if t == 0x09:                                        # List
        et = buf[pos]
        n = int.from_bytes(buf[pos + 1:pos + 5], "big")
        pos += 5
        for _ in range(n):
            pos = nbt_skip_payload(buf, pos, et)
        return pos
    if t == 0x0a:                                        # Compound
        while True:
            ft = buf[pos]
            pos = nbt_skip_tag(buf, pos)
            if ft == 0x00:
                break
        return pos
    if t == 0x0b:                                        # IntArray
        n = int.from_bytes(buf[pos:pos + 4], "big")
        return pos + 4 + 4 * n
    if t == 0x0c:                                        # LongArray
        n = int.from_bytes(buf[pos:pos + 4], "big")
        return pos + 4 + 8 * n
    raise ValueError(f"unknown NBT tag type 0x{t:02x} at offset {pos}")


def nbt_skip_tag(buf, pos):
    """Skip one full NBT tag: type byte + UTF name + payload."""
    t = buf[pos]
    if t == 0x00:
        return pos + 1
    n = int.from_bytes(buf[pos + 1:pos + 3], "big")
    return nbt_skip_payload(buf, pos + 3 + n, t)


# ---------------- phases ----------------

def phase_status_ping():
    print(f"--- phase 1: server-list status + ping ({HOST}:{PORT}) ---")
    c = Conn()
    hs = varint(763) + string(HOST) + struct.pack(">H", PORT) + varint(1)
    c.send(packet(0x00, hs))
    c.send(packet(0x00))  # status request
    pid, body = c.read_packet()
    check("status response id 0x00", pid == 0x00, f"got 0x{pid:02x}")
    js = json.loads(Cursor(body).string())
    check("version.name == 1.20.1", js["version"]["name"] == "1.20.1",
          js["version"]["name"])
    check("version.protocol == 763", js["version"]["protocol"] == 763)
    check("players.max >= 1",
          isinstance(js["players"]["max"], int) and js["players"]["max"] >= 1,
          str(js["players"]))
    desc = js.get("description")
    check("description present",
          isinstance(desc, str) or (isinstance(desc, dict) and desc.get("text")),
          str(desc)[:60])

    # ping/pong — the nonce is a FIXED 8-byte BE Long, never a VarLong
    # (the M1 gotcha: a real client's epoch-millis nonce starts with 0x00).
    nonce = int(time.time() * 1000)
    c.send(packet(0x01, struct.pack(">q", nonce)))
    pid, body = c.read_packet()
    check("pong id 0x01", pid == 0x01, f"got 0x{pid:02x}")
    check("pong echoes the 8-byte Long nonce",
          len(body) == 8 and struct.unpack(">q", body)[0] == nonce, body.hex())
    c.close()


def parse_joingame():
    """Join Game (play S->C 0x28) — generic checks only. The field walk is
    the one pinned byte-for-byte against the vanilla capture in
    test_m2_login.py, so it is valid for both servers."""
    def run(body):
        cur = Cursor(body)
        entity_id = cur.i32()
        cur.boolean()                    # isHardcore
        gamemode = cur.u8()
        prev = cur.i8()
        wn_count = cur.varint()
        worlds = [cur.string() for _ in range(wn_count)]
        codec_start = cur.pos
        codec_end = nbt_skip_tag(body, cur.pos)   # raises if the NBT is broken
        codec = body[codec_start:codec_end]
        cur.pos = codec_end
        world_type = cur.string()
        world_name = cur.string()
        seed = cur.u64()
        max_players = cur.varint()
        view = cur.varint()
        sim = cur.varint()
        cur.boolean()                    # reducedDebugInfo
        cur.boolean()                    # enableRespawnScreen
        cur.boolean()                    # isDebug
        cur.boolean()                    # isFlat
        cur.boolean()                    # (death-info option, 763 layout)
        cooldown = cur.varint()

        # vanilla allocates from a per-level counter (observed: 181); we
        # allocate from a process counter. The invariant both share: a
        # real id, never the null 0.
        check("Join Game: entityId is a real (non-null) id",
              entity_id >= 1, str(entity_id))
        check("Join Game: gameMode is a real mode (0-3)",
              gamemode in (0, 1, 2, 3), str(gamemode))
        check("Join Game: previousGameMode plausible",
              prev in (-1, 0, 1, 2, 3), str(prev))
        check("Join Game: worldNames are registry keys",
              wn_count >= 1 and all(w.startswith("minecraft:") for w in worlds),
              str(worlds))
        check("Join Game: dimensionCodec is an NBT compound",
              len(codec) > 0 and codec[0] == 0x0A,
              f"0x{codec[0]:02x}" if codec else "empty")
        check("Join Game: dimensionCodec non-trivial",
              len(codec) > 100, f"{len(codec)} bytes")
        check("Join Game: worldType/worldName non-empty",
              bool(world_type) and bool(world_name),
              f"{world_type!r}/{world_name!r}")
        check("Join Game: maxPlayers >= 1", max_players >= 1, str(max_players))
        check("Join Game: view/sim distance >= 1",
              view >= 1 and sim >= 1, f"{view}/{sim}")
        check("Join Game: portalCooldown >= 0", cooldown >= 0, str(cooldown))
        check("Join Game: nothing trailing", cur.left == 0, f"{cur.left} bytes")
        print(f"    (mode {gamemode}, worlds {worlds}, seed {seed}, "
              f"codec {len(codec)}B)")

    return run


def phase_login_join_keepalive():
    name = "RefTest"
    print(f"--- phase 2: login -> Join Game -> keep-alive ({HOST}:{PORT}) ---")
    c = Conn()
    hs = varint(763) + string(HOST) + struct.pack(">H", PORT) + varint(2)
    c.send(packet(0x00, hs))
    c.send(packet(0x00, string(name) + b"\x00"))  # login_start, option<UUID> absent

    # LOGIN state: at threshold -1 BOTH servers omit Set Compression
    # (vanilla parity, aligned 2026-12-19) — Login Success is the first
    # packet. The 0x03 branch is a safety net: if a server ever sends it,
    # the threshold must still be -1.
    saw_compress = False
    while True:
        try:
            pid, body = c.read_packet()
        except (ConnectionError, TimeoutError) as e:
            check("login completes", False, f"{type(e).__name__}: {e}")
            return
        if pid == 0x03:
            t = Cursor(body).varint()
            threshold = t - (1 << 32) if t >= (1 << 31) else t
            check("Set Compression threshold -1", threshold == -1, str(threshold))
            saw_compress = True
        elif pid == 0x02:
            break
        elif pid == 0x00:
            check("login accepted", False, f"login Disconnect: {body[:60]!r}")
            return
        else:
            check("unexpected login-state packet", False, f"0x{pid:02x}")
            return
    print(f"    (Set Compression {'UNEXPECTED at -1' if saw_compress else 'omitted, vanilla parity'}"
          ")")

    cur = Cursor(body)
    uuid = cur.uuid16()
    uname = cur.string()
    props = cur.varint()
    check("Login Success: offline UUID (version nibble 3)",
          (uuid[6] >> 4) & 0xF == 3, uuid.hex())
    check("Login Success: username echoed", uname == name, uname)
    check("Login Success: zero properties", props == 0, str(props))
    check("Login Success: nothing trailing", cur.left == 0, f"{cur.left} bytes")

    # PLAY state: scan by id — the join-sequence ordering differs between
    # the two servers, so nothing here assumes an order.
    joingame = parse_joingame()
    ids = Counter()
    saw_joingame = confirmed = False
    first_ka = None
    answered = 0
    kicked = None
    t0 = time.monotonic()
    while True:
        elapsed = time.monotonic() - t0
        if first_ka is not None and elapsed - first_ka > 20:
            break                        # soaked long enough; healthy session
        if first_ka is None and elapsed > 90:
            check("keep-alive challenge within 90 s", False, "none arrived")
            break
        c.s.settimeout(1.0)
        try:
            pid, body = c.read_packet()
        except TimeoutError:
            continue
        except ConnectionError:
            check("connection alive through the soak", kicked is None,
                  "peer closed")
            break
        ids[pid] += 1
        if pid == 0x28:                  # Join Game
            saw_joingame = True
            joingame(body)
            # The brand announcement a vanilla client fires on spawn —
            # both servers must tolerate it (0x0d was once an unknown
            # packet that got the real client disconnected).
            c.send(packet(0x0d, string("minecraft:brand") + b"minecraft:1.20.1"))
        elif pid == 0x3c:                # position (teleport)
            cur = Cursor(body)
            x, y, z = cur.f64(), cur.f64(), cur.f64()
            cur.f32()                    # yaw
            cur.f32()                    # pitch
            cur.i8()                     # flags
            tid = cur.varint()
            print(f"    teleport ({x:.1f}, {y:.1f}, {z:.1f}) id {tid}"
                  " — confirming")
            c.send(packet(0x00, varint(tid)))
            confirmed = True
        elif pid == 0x23:                # keep-alive
            check("keep-alive challenge is a fixed 8-byte Long",
                  len(body) == 8, f"{len(body)} bytes")
            c.send(packet(0x12, body))
            answered += 1
            if first_ka is None:
                first_ka = elapsed
                print(f"    first keep-alive at +{elapsed:.1f}s — echoed")
        elif pid == 0x1a:                # Disconnect
            try:
                kicked = json.loads(Cursor(body).string()).get("text", "?")
            except (ValueError, KeyError):
                kicked = body[:60].decode("utf-8", "replace")
            check("no Disconnect during a healthy session", False, str(kicked))
            break
        # everything else (chunks, recipes, tags, view position, ...):
        # counted and ignored.

    check("Join Game received", saw_joingame)
    check("teleport confirmed", confirmed)
    check("answered >= 1 keep-alive", answered >= 1, str(answered))
    seen = ", ".join(f"0x{k:02x}x{v}" for k, v in sorted(ids.items()))
    print(f"    play packets seen: {seen or 'none'}")
    c.close()


def main():
    print(f"reference conformance suite -> {HOST}:{PORT}")
    t0 = time.monotonic()
    for fn in (phase_status_ping, phase_login_join_keepalive):
        try:
            fn()
        except Exception as e:  # noqa: BLE001 — a crashed phase is a failed phase
            FAILURES.append(f"{fn.__name__} crashed: {e!r}")
            print(f"[FAIL] {fn.__name__} crashed: {e!r}")
    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        sys.exit(1)
    print(f"all reference checks passed ({time.monotonic() - t0:.0f}s)")


if __name__ == "__main__":
    main()