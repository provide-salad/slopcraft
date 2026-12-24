#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M2 test: log in like a vanilla 1.20.1 client and STAY logged in.

Simulates the real client's wire behavior end to end:

  handshake(next=2) -> login_start -> Login Success (Set Compression is
  OMITTED at threshold -1 — vanilla parity)
  -> Join Game (parsed field by field; the dimensionCodec NBT blob is
     checked against the golden fingerprint of the vanilla capture —
     length + sha256; the blob itself is no longer in the tree)
  -> join-sequence batch -> teleport_confirm -> idle traffic tolerated
  -> >= 2 keep-alive challenges answered over ~34 s, no kicks

...plus the rude paths: bad usernames get a login Disconnect, a wrong
keep-alive id gets kicked, an unanswered challenge gets "Timed out".

Keep-alives run on a 15 s cadence — that's the protocol, not us. The
happy-join scenario runs first and ALONE (spawn slots are assigned in
join order, so it must be the sole occupant of PLAY when it joins to
deterministically get spawn slot 0 — 8/65/8); its ~34 s keep-alive loop
then overlaps the two keep-alive scenarios, and the whole suite still
takes ~40 s wall clock.

Usage:  ./slopcraft &   then   python3 tests/test_m2_login.py
"""
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time

# TARGET_HOST/TARGET_PORT retarget the suite (defaults: slopcraft). These
# assertions pin SLOPCRAFT's own values (creative, spawn 8/65/8, the codec
# fingerprint, always-Send-Set-Compression) — for cross-server conformance
# against the reference vanilla server see tests/test_reference.py.
HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))

# Golden fingerprint of the vanilla 1.20.1 dimensionCodec capture
# (39164 bytes). The blob was deleted from the tree in c975d7f; the
# sha256 is the one recorded in the banner of src/dimension_codec_gen.c
# (c975d7f is a documented ghost — PLAN.md: the pre-squash objects are
# unrecoverable — so the blob cannot be restored from git; re-capture
# it with tools/capture_joingame.py if you ever need it). Keep in sync with tests/test_nbt.c (CODEC_GOLDEN_LEN /
# CODEC_GOLDEN_FNV — same capture, digest on the C side).
CODEC_GOLDEN_LEN = 39164
CODEC_GOLDEN_SHA256 = ("962917ce614ecc4cd32bb477e2ce48c2766ba1f"
                       "30c34f922073a102ff201ac98")

PRINT_LOCK = threading.Lock()


def say(msg):
    with PRINT_LOCK:
        print(msg, flush=True)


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


def offline_uuid(name):
    """Java's nameUUIDFromBytes: md5("OfflinePlayer:"+name), version/variant
    bits patched. Must match what a vanilla offline server sends."""
    d = bytearray(hashlib.md5(("OfflinePlayer:" + name).encode()).digest())
    d[6] = (d[6] & 0x0F) | 0x30
    d[8] = (d[8] & 0x3F) | 0x80
    return bytes(d)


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
        self.s = socket.create_connection((HOST, PORT), timeout=5)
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
            chunk = self.s.recv(4096)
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


# ---------------- scenario plumbing ----------------

class Scenario:
    def __init__(self, name):
        self.name = name
        self.failures = []
        self.nchecks = 0

    def check(self, cond, what, detail=""):
        self.nchecks += 1
        if cond:
            say(f"[PASS] ({self.name}) {what}")
        else:
            say(f"[FAIL] ({self.name}) {what}" + (f" — {detail}" if detail else ""))
            self.failures.append(f"{self.name}: {what}")


def handshake_login(c, name):
    """handshake(next=2) + login_start. Returns nothing; asserts happen
    in the caller's scenario. Raises on wire trouble."""
    hs = varint(763) + string("m2.test") + struct.pack(">H", PORT) + varint(2)
    c.send(packet(0x00, hs))
    c.send(packet(0x00, string(name) + b"\x00"))  # option<UUID>: absent


def wait_for_keepalive(c, sc, timeout):
    """Read until the first 0x23 challenge arrives; None on timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        c.s.settimeout(max(0.1, deadline - time.monotonic()))
        try:
            pid, body = c.read_packet()
        except TimeoutError:
            continue
        except ConnectionError:
            sc.check(False, "connection alive while waiting for keep-alive", "server closed")
            return None
        if pid == 0x23:
            return body
        # join-sequence packets and friends: skip
    return None


def read_until_play_disconnect(c, sc, what, timeout=25):
    """Read until the first interesting play packet — the 0x1a kick the
    kick scenarios wait for. Tolerates everything a busy server adds:
    other players' presence traffic (PlayerInfoUpdate 0x3a / AddPlayer
    0x03 / Entity Metadata 0x52 / Update Attributes 0x6a / the initial
    MoveEntity 0x2b — the parallel slow scenarios' clients joining),
    their leave broadcasts (PlayerInfoRemove 0x39 / RemoveEntities
    0x3e), system chat (0x64 — join/leave notices, and any script-
    broadcast message the config's `script` key may add), M6 equipment
    syncs (0x55), M6 world-clock updates (0x5e), and keep-alive
    challenges (answered). Returns (pid, body); None if the connection
    died or the window ran out (the check is recorded)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        c.s.settimeout(max(0.1, deadline - time.monotonic()))
        try:
            pid, body = c.read_packet()
        except TimeoutError:
            continue
        except (ConnectionError, OSError):
            sc.check(False, what, "server closed the connection")
            return None
        if pid == 0x23:
            c.send(packet(0x12, body))  # answered; keep waiting
        elif pid in (0x39, 0x3e, 0x55):
            pass  # another player's leave / equipment — not our business
        elif pid in (0x3a, 0x03, 0x52, 0x6a, 0x2b):
            pass  # another player's presence / join companions — not ours
        elif pid == 0x5e:
            pass  # M6 world clock (UpdateTime ~1/s) — not our business
        elif pid == 0x64:
            pass  # system chat (notice, or the script's own message)
        else:
            return pid, body
    sc.check(False, what, "no kick within %ds" % timeout)
    return None


# ---------------- scenarios ----------------

def parse_joingame(sc, body):
    cur = Cursor(body)
    entity_id = cur.i32()
    hardcore = cur.boolean()
    gamemode = cur.u8()
    prev = cur.i8()
    wn_count = cur.varint()
    world_names = [cur.string() for _ in range(wn_count)]

    codec_start = cur.pos
    codec_end = nbt_skip_tag(body, cur.pos)
    codec = body[codec_start:codec_end]
    cur.pos = codec_end

    world_type = cur.string()
    world_name = cur.string()
    seed = cur.u64()
    max_players = cur.varint()
    view = cur.varint()
    sim = cur.varint()
    rdi = cur.boolean()
    respawn_screen = cur.boolean()
    debug = cur.boolean()
    flat = cur.boolean()
    death = cur.boolean()
    cooldown = cur.varint()

    # We allocate from a process-wide counter (first join gets 1); vanilla
    # allocates from a per-level counter (observed: 181). The invariant
    # both servers share: a real id, never the null 0.
    sc.check(entity_id >= 1, "Join Game entityId is a real (non-null) id", str(entity_id))
    sc.check(hardcore is False, "not hardcore")
    sc.check(gamemode == 1, "gameMode creative", str(gamemode))
    sc.check(prev == -1, "previousGameMode -1 (first join)", str(prev))
    sc.check(world_names == ["minecraft:overworld", "minecraft:the_nether", "minecraft:the_end"],
             "worldNames = all three dimensions (registry keys)", str(world_names))
    sc.check(body[codec_start] == 0x0A, "codec blob starts with TAG_Compound",
             f"0x{body[codec_start]:02x}")
    digest = hashlib.sha256(codec).hexdigest()
    sc.check(len(codec) == CODEC_GOLDEN_LEN,
             "codec blob length matches the capture fingerprint",
             f"{len(codec)} vs {CODEC_GOLDEN_LEN}")
    sc.check(digest == CODEC_GOLDEN_SHA256,
             "codec blob is the capture, byte for byte (sha256 fingerprint)",
             digest)
    sc.check(world_type == "minecraft:overworld", "worldType", world_type)
    sc.check(world_name == "minecraft:overworld", "worldName", world_name)
    sc.check(max_players == 20, "maxPlayers 20", str(max_players))
    sc.check(view == 10 and sim == 10, "view/simulation distance 10", f"{view}/{sim}")
    sc.check(rdi is False and respawn_screen is True and debug is False and flat is False,
             "debug/flat off, respawn screen on")
    sc.check(death is False, "death option absent")
    sc.check(cooldown == 0, "portalCooldown 0", str(cooldown))
    sc.check(cur.left == 0, "nothing trailing in Join Game", f"{cur.left} bytes")
    say(f"       (seed {seed}, codec {len(codec)} bytes)")


def sc_happy(sc, spawn_done=None):
    """The whole M2 definition of done: in, alive, keep-alived, un-kicked.

    `spawn_done` (an optional threading.Event) is set once the spawn
    position check passes — main() waits on it before starting the
    keep-alive scenarios, so happy-join is the SOLE occupant of PLAY at
    its join and deterministically gets spawn slot 0 (8/65/8). Spawn
    slots are assigned in join order, so without this the byte-exact
    spawn pin races against the KA scenarios' joins (the known flake).
    """
    c = Conn()
    handshake_login(c, "TestPlayer")

    # 1. Login Success — and with it the vanilla-parity pin: Set
    # Compression is OMITTED at threshold -1 (vanilla emits it only when
    # threshold >= 0), so Login Success is the FIRST packet after
    # login_start. Offline UUID, name, zero properties, no trailing.
    pid, body = c.read_packet()
    sc.check(pid == 0x02, "Login Success packet id 0x02 (first packet — no Set Compression at -1)",
             f"got 0x{pid:02x}")
    cur = Cursor(body)
    uuid = cur.uuid16()
    name = cur.string()
    props = cur.varint()
    sc.check(uuid == offline_uuid("TestPlayer"), "uuid == offline-mode UUID", uuid.hex())
    sc.check(name == "TestPlayer", "username echoed", name)
    sc.check(props == 0, "zero properties", str(props))
    sc.check(cur.left == 0, "nothing trailing in Login Success", f"{cur.left} bytes")

    # 2. Join Game.
    pid, body = c.read_packet()
    sc.check(pid == 0x28, "Join Game packet id 0x28", f"got 0x{pid:02x}")
    parse_joingame(sc, body)

    # 3. The join-sequence batch: each packet individually framed.
    pid, body = c.read_packet()
    sc.check(pid == 0x0C, "difficulty packet 0x0c", f"got 0x{pid:02x}")
    cur = Cursor(body)
    sc.check(cur.u8() == 1 and cur.boolean() is False and cur.left == 0,
             "difficulty easy + unlocked")

    pid, body = c.read_packet()
    sc.check(pid == 0x3A, "player_info packet 0x3a", f"got 0x{pid:02x}")
    cur = Cursor(body)
    sc.check(cur.i8() == 63, "player_info action bitmask 0x3f", "")
    sc.check(cur.varint() == 1, "one entry")
    sc.check(cur.uuid16() == offline_uuid("TestPlayer"), "entry uuid")
    sc.check(cur.string() == "TestPlayer", "entry profile name")
    sc.check(cur.varint() == 0, "entry zero properties")
    sc.check(cur.boolean() is False, "chat session absent")
    sc.check(cur.varint() == 1, "gamemode creative (matches Join Game)")
    sc.check(cur.boolean() is True, "listed")
    sc.check(cur.varint() == 0, "latency 0")
    sc.check(cur.boolean() is False, "displayName absent")
    sc.check(cur.left == 0, "nothing trailing in player_info", f"{cur.left} bytes")

    pid, body = c.read_packet()
    sc.check(pid == 0x3C, "position packet 0x3c", f"got 0x{pid:02x}")
    cur = Cursor(body)
    x, y, z = cur.f64(), cur.f64(), cur.f64()
    yaw, pitch = cur.f32(), cur.f32()
    flags, tid = cur.i8(), cur.varint()
    sc.check((x, y, z) == (8.0, 65.0, 8.0), "spawn 8/65/8", f"{x},{y},{z}")
    # Spawn slot is now locked: happy-join was the sole occupant of PLAY
    # at join time. Release main() so the keep-alive scenarios may join.
    if spawn_done is not None:
        spawn_done.set()
    sc.check(yaw == 0.0 and pitch == 0.0, "yaw/pitch 0")
    sc.check(flags == 0, "position flags 0", str(flags))
    sc.check(tid == 1, "teleportId 1", str(tid))

    pid, body = c.read_packet()
    sc.check(pid == 0x5E, "update_time packet 0x5e", f"got 0x{pid:02x}")
    cur = Cursor(body)
    sc.check(cur.u64() == 0 and cur.u64() == 0 and cur.left == 0, "age/time 0/0")

    pid, body = c.read_packet()
    sc.check(pid == 0x34, "abilities packet 0x34", f"got 0x{pid:02x}")
    cur = Cursor(body)
    # M6: vanilla's captured creative abilities (25599, 2026-12-16):
    # flags 0x0d (invulnerable, allow-fly, instabuild), fly 0.05,
    # walk 0.1. The pre-M6 pin was all zeros — which blocked creative
    # flight and starved movement prediction. (A survival-configured
    # server sends flags 0 with the same speeds; test_m6_survival's
    # scratch server doesn't assert the bytes.)
    sc.check(cur.i8() == 0x0d and abs(cur.f32() - 0.05) < 1e-6
             and abs(cur.f32() - 0.1) < 1e-6 and cur.left == 0,
             "abilities = vanilla creative (0d, 0.05, 0.1)")

    # 4. Confirm the teleport, like a real client's first play packet.
    c.send(packet(0x00, varint(1)))

    # 5. The brand announcement a vanilla client fires on spawn:
    #    custom_payload {channel: "minecraft:brand", data: restBuffer}.
    #    The server must tolerate it, not kick us (it did once — 0x0d was
    #    missing from the idle set and the real client got disconnected).
    c.send(packet(0x0d, string("minecraft:brand") + b"minecraft:1.20.1"))

    # 6. Idle-client traffic the server must tolerate (movement, onGround).
    #    0x14 position is {f64 x, y, z, bool on_ground} — 25 bytes.
    c.send(packet(0x14, struct.pack(">dddB", 8.0, 65.0, 8.0, 1)))

    # 7. The keep-alive pump: ~34 s, answer every challenge, expect >= 2,
    #    and above all: no kick.
    c.s.settimeout(1.0)
    deadline = time.monotonic() + 34
    answered = 0
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet()
        except TimeoutError:
            continue
        except ConnectionError:
            sc.check(False, "connection alive through 34 s of keep-alives",
                     "server closed the connection")
            break
        if pid == 0x23:
            sc.check(len(body) == 8, "keep-alive challenge is a fixed 8-byte Long",
                     f"{len(body)} bytes")
            c.send(packet(0x12, body))  # echo the exact bytes back
            answered += 1
        elif pid == 0x1A:
            sc.check(False, "no kick during a healthy session",
                     "got Disconnect 0x1a")
            break
    sc.check(answered >= 2, "answered >= 2 keep-alive challenges in 34 s", str(answered))
    c.close()


def sc_bad_usernames(sc):
    for bad, why in [("ThisNameIsWayTooLong", "too long"),
                     ("bad name!", "illegal chars"),
                     ("", "empty")]:
        c = Conn()
        handshake_login(c, bad)
        try:
            pid, body = c.read_packet()
        except (ConnectionError, OSError) as e:
            sc.check(False, f"bad username ({why}) gets a login Disconnect", str(e))
            c.close()
            continue
        sc.check(pid == 0x00, f"bad username ({why}) -> login Disconnect 0x00",
                 f"got 0x{pid:02x}")
        try:
            reason = json.loads(Cursor(body).string())
            sc.check(isinstance(reason.get("text"), str) and reason["text"],
                     f"...with a chat-component reason ({why})", reason.get("text", ""))
        except (ValueError, KeyError) as e:
            sc.check(False, f"...reason is a JSON chat component ({why})", str(e))
        c.close()


def sc_wrong_keepalive(sc):
    c = Conn()
    handshake_login(c, "WrongKa")
    chal = wait_for_keepalive(c, sc, timeout=25)
    if chal is None:
        return
    sc.check(len(chal) == 8, "challenge is 8 bytes", str(len(chal)))
    wrong = int.from_bytes(chal, "big") ^ 0xDEADBEEFCAFEF00D
    c.send(packet(0x12, struct.pack(">Q", wrong)))
    got = read_until_play_disconnect(
        c, sc, "wrong keep-alive id -> kick Disconnect", timeout=15)
    if got is None:
        c.close()
        return
    pid, body = got
    sc.check(pid == 0x1A, "wrong keep-alive id -> play Disconnect 0x1a", f"got 0x{pid:02x}")
    try:
        reason = json.loads(Cursor(body).string())
        sc.check("keep-alive" in reason.get("text", "").lower(),
                 "kick reason mentions keep-alive", reason.get("text", ""))
    except (ValueError, KeyError):
        pass
    c.close()


def sc_keepalive_timeout(sc):
    c = Conn()
    handshake_login(c, "TimeoutKa")
    chal = wait_for_keepalive(c, sc, timeout=25)
    if chal is None:
        return
    # Answer nothing. The deadline is challenge+15 s; wait it out.
    got = read_until_play_disconnect(
        c, sc, "unanswered challenge -> kick within 25 s", timeout=25)
    if got is None:
        c.close()
        return
    pid, body = got
    sc.check(pid == 0x1A, "unanswered challenge -> play Disconnect 0x1a", f"got 0x{pid:02x}")
    try:
        reason = json.loads(Cursor(body).string())
        sc.check("timed out" in reason.get("text", "").lower(),
                 "kick says Timed out (vanilla text)", reason.get("text", ""))
    except (ValueError, KeyError):
        pass
    c.close()


def run_safe(sc, fn):
    try:
        fn(sc)
    except Exception as e:  # noqa: BLE001 — a crashed scenario is a failed scenario
        sc.failures.append(f"{sc.name}: crashed: {e!r}")
        say(f"[FAIL] ({sc.name}) crashed: {e!r}")


def main():
    # Fast checks first (they need the server up, nothing else).
    sc_user = Scenario("usernames")
    run_safe(sc_user, sc_bad_usernames)

    # happy-join must be the SOLE occupant of PLAY when it joins: spawn
    # slots are assigned in join order, so a client joining first steals
    # slot 0 and breaks the byte-exact 8/65/8 pin (the known flake).
    # Start it alone, wait for its spawn check to land, THEN start the
    # two keep-alive scenarios. happy-join's remaining ~34 s keep-alive
    # loop overlaps them, so the suite still takes ~40 s wall clock.
    spawn_done = threading.Event()
    sc_happy_sc = Scenario("happy-join")

    def run_happy():
        try:
            sc_happy(sc_happy_sc, spawn_done)
        except Exception as e:  # noqa: BLE001 — a crashed scenario is a failed scenario
            sc_happy_sc.failures.append(f"happy-join: crashed: {e!r}")
            say(f"[FAIL] (happy-join) crashed: {e!r}")
        finally:
            # Release main() even if the join died early — the KA
            # scenarios must not stall behind a dead happy-join.
            spawn_done.set()

    slow = [("wrong-ka", sc_wrong_keepalive),
            ("ka-timeout", sc_keepalive_timeout)]
    scenarios = [sc_user, sc_happy_sc]
    threads = []
    for name, fn in slow:
        sc = Scenario(name)
        scenarios.append(sc)
        threads.append(threading.Thread(target=run_safe, args=(sc, fn), name=name))

    say(f"--- M2 login suite: {len(scenarios)} scenarios, "
        f"happy-join serial + keep-alive pair in parallel (~40 s) ---")
    t0 = time.monotonic()
    t_happy = threading.Thread(target=run_happy, name="happy-join")
    t_happy.start()
    spawn_done.wait(timeout=60)  # generous; the join sequence takes ~1 s
    for t in threads:
        t.start()
    for t in [t_happy] + threads:
        t.join(timeout=240)
        if t.is_alive():
            say(f"[FAIL] ({t.name}) thread hung")

    all_failures = [f for sc in scenarios for f in sc.failures]
    total = sum(sc.nchecks for sc in scenarios)
    say("")
    if all_failures:
        say(f"{len(all_failures)} FAILURE(S) out of {total} checks "
            f"({time.monotonic() - t0:.0f}s):")
        for f in all_failures:
            say(f"  - {f}")
        sys.exit(1)
    say(f"all M2 checks passed ({total} checks, {time.monotonic() - t0:.0f}s)")


if __name__ == "__main__":
    main()