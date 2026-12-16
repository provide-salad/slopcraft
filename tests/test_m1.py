#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M1 smoke test: pretend to be a Minecraft 1.20.1 server-list client."""
import json
import os
import socket
import struct
import sys
import time

# TARGET_HOST/TARGET_PORT retarget the suite at any server (defaults:
# slopcraft). Note: test 4 pins SLOPCRAFT's "always send Set Compression"
# behavior — the reference vanilla server omits that packet at threshold
# -1, so for cross-server conformance run tests/test_reference.py.
HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))
FAILURES = []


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

    def read_varint(self):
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

    def read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(4096)
            if not chunk:
                raise ConnectionError("peer closed mid-packet")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_packet(self):
        length = self.read_varint()
        payload = self.read_exact(length)
        # payload starts with the packet-ID varint
        r = payload
        pid = 0
        shift = 0
        i = 0
        while True:
            b = r[i]
            i += 1
            pid |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
        return pid, r[i:]

    def close(self):
        self.s.close()


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        FAILURES.append(name)


def test_status_ping():
    print("--- test 1: handshake -> status request -> status response ---")
    c = Conn()
    hs = varint(763) + string("example.com") + struct.pack(">H", PORT) + varint(1)
    c.send(packet(0x00, hs))
    c.send(packet(0x00))  # status request
    pid, body = c.read_packet()
    check("status response packet id == 0x00", pid == 0x00, f"got 0x{pid:02x}")
    slen = 0
    shift = 0
    i = 0
    while True:
        b = body[i]
        i += 1
        slen |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    js = json.loads(body[i : i + slen].decode("utf-8"))
    check("version.name == 1.20.1", js["version"]["name"] == "1.20.1", js["version"]["name"])
    check("version.protocol == 763", js["version"]["protocol"] == 763)
    check("players.max is int", isinstance(js["players"]["max"], int))
    check("players.online is int", isinstance(js["players"]["online"], int))
    check("description.text present", "text" in js["description"], js["description"].get("text", ""))
    check(
        "favicon is png data uri",
        js.get("favicon", "").startswith("data:image/png;base64,iVBOR"),
    )

    print("--- test 2: ping -> pong echo ---")
    # The ping payload is a FIXED 8-byte big-endian Long, NOT a VarLong —
    # and a real client's epoch-millis nonce starts with 0x00 bytes, which
    # a VarLong reader misparses as nonce=0 (that was the "no connection"
    # bug: 1-byte pong, client chokes, server list shows no latency).
    # Send the wire shape the vanilla client actually sends. Regression pin.
    nonce = int(time.time() * 1000)
    wire = struct.pack(">q", nonce)
    check("ping wire is 8 fixed bytes with leading 0x00 (real-client shape)",
          len(wire) == 8 and wire[0] == 0x00, wire.hex())
    c.send(packet(0x01, wire))
    pid, body = c.read_packet()
    check("pong packet id == 0x01", pid == 0x01, f"got 0x{pid:02x}")
    check("pong body is a fixed 8-byte Long", len(body) == 8, f"got {len(body)} bytes")
    val = struct.unpack(">q", body)[0] if len(body) == 8 else None
    check("pong echoes nonce", val == nonce, f"got {val}, want {nonce}")
    # server should close after ping
    tail = c.s.recv(4096)
    check("server closes after ping", tail == b"")
    c.close()


def test_split_packet():
    print("--- test 3: handshake split across two TCP segments ---")
    c = Conn()
    hs = packet(0x00, varint(763) + string("split.test") + struct.pack(">H", PORT) + varint(1))
    c.send(hs[:3])          # drip-feed the first bytes
    time.sleep(0.05)
    c.send(hs[3:])
    c.send(packet(0x00))
    pid, body = c.read_packet()
    check("split handshake still framed correctly", pid == 0x00)
    c.close()


def test_login_accepted():
    print("--- test 4: login is accepted (M2: no more 'M1 scope' bounce) ---")
    c = Conn()
    hs = varint(763) + string("login.test") + struct.pack(">H", PORT) + varint(2)
    c.send(packet(0x00, hs))
    # M1 used to disconnect here with an "M1 scope" message. Now the
    # server flips to LOGIN state and waits quietly for login_start.
    c.s.settimeout(0.5)
    try:
        tail = c.s.recv(4096)
        check("no immediate login disconnect", False, f"got {tail[:40]!r}")
    except TimeoutError:
        check("no immediate login disconnect", True)
    except (ConnectionError, OSError) as e:
        check("no immediate login disconnect", False, str(e))
    c.s.settimeout(5)
    # ...and login_start {username, option<UUID>=absent} is now answered
    # with Set Compression: threshold -1, fixed bytes ff ff ff ff 0f.
    c.send(packet(0x00, string("TestPlayer") + b"\x00"))
    pid, body = c.read_packet()
    check("login_start answered with Set Compression (0x03)", pid == 0x03, f"got 0x{pid:02x}")
    check("compression threshold is -1 (ff ff ff ff 0f)",
          body == b"\xff\xff\xff\xff\x0f", body.hex())
    c.close()


def test_garbage():
    print("--- test 5: unsyncable garbage kills that conn; server survives ---")
    c = Conn()
    c.send(b"\xff\xff\xff\xff\xfe")  # 5 continuation bytes: framing is toast
    c.s.settimeout(2)
    try:
        tail = c.s.recv(4096)
        check("garbage conn gets dropped", tail == b"")
    except (ConnectionError, OSError):
        check("garbage conn gets dropped", True)
    c.close()

    # a fresh connection must still work — the server itself is fine
    c2 = Conn()
    c2.send(packet(0x00, varint(763) + string("still.alive") + struct.pack(">H", PORT) + varint(1)))
    c2.send(packet(0x00))
    try:
        pid, _ = c2.read_packet()
        check("server survives garbage and serves a fresh client", pid == 0x00)
    except (ConnectionError, OSError) as e:
        check("server survives garbage and serves a fresh client", False, str(e))
    c2.close()


if __name__ == "__main__":
    test_status_ping()
    test_split_packet()
    test_login_accepted()
    test_garbage()
    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        sys.exit(1)
    print("all M1 checks passed")