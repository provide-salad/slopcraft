#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""
Faithful simulation of the vanilla 1.20.1 server-list ping.

Mimics what the real client does differently from the crude smoke test:
  - separate sendall() per packet (like the client's DataOutputStream flush)
  - TCP_NODELAY on the client socket
  - reads the FULL status response before sending the ping
  - realistic delay between status response and ping (UI thinks)
  - nonce = current epoch millis, sent as a FIXED 8-byte big-endian Long
  - reads the pong the way the client does, computes "latency"
  - closes the socket client-style afterwards
"""
import json
import os
import socket
import struct
import sys
import time

# TARGET_HOST/TARGET_PORT retarget the suite (defaults: slopcraft). This
# one is pure protocol — it passes against the reference vanilla server
# too (see tests/test_reference.py for the full cross-server suite).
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


def packet(pid, body=b""):
    payload = varint(pid) + body
    return varint(len(payload)) + payload


class Client:
    def __init__(self, nodelay=True):
        self.s = socket.create_connection((HOST, PORT), timeout=10)
        if nodelay:
            self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b""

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

    def read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError("peer closed mid-packet")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_packet(self):
        length = self.read_varint()
        payload = self.read_exact(length)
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


def full_vanilla_ping(name, nodelay=True, ui_delay=0.15):
    """One complete vanilla-style server-list ping."""
    print(f"--- {name} ---")
    c = Client(nodelay=nodelay)
    t_connect = time.time()

    # 1. handshake (own flush, like the client)
    addr = HOST.encode()
    hs = (varint(763) + varint(len(addr)) + addr
          + struct.pack(">H", PORT) + varint(1))
    c.s.sendall(packet(0x00, hs))

    # 2. status request (own flush)
    c.s.sendall(packet(0x00))

    # 3. read the status response fully, like ClientHandle does
    pid, body = c.read_packet()
    check(f"{name}: status response id", pid == 0x00, f"got 0x{pid:02x}")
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
    js = json.loads(body[i:i + slen].decode("utf-8"))
    check(f"{name}: MOTD present", "description" in js)

    # 4. the client "thinks" (renders the entry) before pinging
    time.sleep(ui_delay)

    # 5. ping with a REAL nonce: epoch millis as a FIXED 8-byte big-endian
    # Long. The leading 0x00 bytes are exactly what a VarLong reader
    # misparses (nonce=0, 1-byte pong) — that was the real-client bug.
    nonce = int(time.time() * 1000)
    wire = struct.pack(">q", nonce)
    check(f"{name}: ping wire is 8 fixed bytes, leading 0x00",
          len(wire) == 8 and wire[0] == 0, f"nonce={nonce}, wire={wire.hex()}")
    c.s.sendall(packet(0x01, wire))

    # 6. read the pong and compute latency exactly like the client
    try:
        pid, body = c.read_packet()
    except (ConnectionError, OSError) as e:
        check(f"{name}: pong received", False, str(e))
        c.close()
        return
    check(f"{name}: pong id == 0x01", pid == 0x01, f"got 0x{pid:02x}")

    # decode the echoed fixed 8-byte Long (the client reads 8 bytes, period)
    check(f"{name}: pong body is exactly 8 bytes", len(body) == 8, f"got {len(body)}")
    val = struct.unpack(">q", body)[0] if len(body) == 8 else None
    check(f"{name}: pong echoes nonce", val == nonce, f"got {val}, want {nonce}")

    latency_ms = time.time() * 1000 - nonce
    check(f"{name}: latency plausible", 0 <= latency_ms < 5000, f"{latency_ms:.1f}ms")

    # 7. client hangs up
    c.close()
    tail = None
    try:
        c2 = socket.create_connection((HOST, PORT), timeout=2)
        c2.close()
        check(f"{name}: server still alive after ping", True)
    except OSError as e:
        check(f"{name}: server still alive after ping", False, str(e))


if __name__ == "__main__":
    full_vanilla_ping("vanilla-style ping (nodelay, 150ms ui delay)")
    full_vanilla_ping("vanilla-style ping (no nodelay, 500ms delay)",
                      nodelay=False, ui_delay=0.5)
    full_vanilla_ping("vanilla-style ping (immediate ping, 0ms delay)",
                      ui_delay=0.0)
    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        sys.exit(1)
    print("all faithful-ping checks passed")
