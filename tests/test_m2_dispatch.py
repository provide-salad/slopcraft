# SPDX-License-Identifier: GPL-3.0-or-later

"""M2 dispatch-boundary test: PLAY c2s idle-set tolerance + graceful
disconnect on unknown ids.

Pins the policy documented in protocol/1.20.1-join-flow.md ("PLAY c2s
dispatch boundary") and protocol/1.20.1-handshake-status.md:

  - The 21-packet idle set is logged and dropped, never kicked. The
    server does not PARSE idle bodies (src/packets.c's shared idle case
    only logs), so empty bodies are the minimal faithful test of the
    drop policy — the shapes themselves are not capture-pinned here.
    Idle set (c2s): chat_ack 0x03, chat_session_update 0x06,
    client_command 0x07, command_suggestion 0x09, container_button_click
    0x0a, container_click 0x0b, close_window 0x0c, edit_book 0x0e,
    use_entity 0x10, pick_item 0x1a, place_recipe 0x1b, player_abilities
    0x1c, entity_action 0x1e, player_input 0x1f, pong 0x20,
    recipe_book_change_settings 0x21, recipe_book_seen_recipe 0x22,
    seen_advancements 0x25, set_creative_slot 0x2b, teleport_to_entity
    0x30, use_item 0x32.
  - Truly unknown PLAY ids get a graceful Disconnect (0x1a + a JSON
    chat-component reason), not an abrupt kill — "better to explain
    than to hang" (the M2 plan's default-case contract).
  - Keep-alive: any 0x23 challenge that arrives is answered with the
    0x12 echo, so neither scenario is killed by KA timing.

Note 0x1a appears in BOTH directions: c2s pick_item is idle-set, while
s2c 0x1a is the Disconnect this suite watches for.

Scenarios (each its own connection, run serially):
  idle_sweep  — join, send all 21 idle packets (empty bodies), read for
               a few seconds answering KA, assert no 0x1a and the
               connection stays alive.
  unknown_id  — join, send unknown PLAY id 0x99 (empty body), assert a
               0x1a Disconnect with the exact JSON reason arrives and
               the server closes the connection.

Usage:  ./slopcraft &   then   python3 tests/test_m2_dispatch.py
"""
import json
import os
import socket
import struct
import sys
import time

HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))

# The 21-packet idle set (c2s), verbatim from src/packets.c's shared
# idle case. Empty bodies: the server never parses them.
IDLE_SET = [0x03, 0x06, 0x07, 0x09, 0x0a, 0x0b, 0x0c, 0x0e, 0x10,
            0x1a, 0x1b, 0x1c, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x25,
            0x2b, 0x30, 0x32]

# The exact unknown-id Disconnect reason (src/packets.c default case).
UNKNOWN_REASON = '{"text":"Slopcraft doesn\'t understand that packet yet (M2)."}'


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


def read_string(body):
    """Parse the leading VarInt-length UTF-8 string of a body."""
    num = 0
    shift = 0
    i = 0
    while True:
        b = body[i]
        i += 1
        num |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    return body[i:i + num].decode("utf-8")


class Conn:
    """Synthetic client with a resumable packet reader."""

    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=5)
        self.buf = b""
        self.pend_len = None
        self.entity_id = None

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


def handshake_login(c, name):
    hs = varint(763) + string("m2disp") + struct.pack(">H", PORT) + varint(2)
    c.send(packet(0x00, hs))
    c.send(packet(0x00, string(name) + b"\x00"))


def login_to_play(c, name):
    """handshake + login_start + teleport_confirm through Join Game."""
    handshake_login(c, name)
    pids = []
    for _ in (0x02, 0x28):
        pid, body = c.read_packet(timeout=10)
        pids.append(pid)
        if pid == 0x28:
            c.entity_id = struct.unpack_from(">i", body, 0)[0]
            check(c.entity_id > 0, "Join Game carries a positive entity id",
                  c.entity_id)
            c.send(packet(0x00, varint(1)))  # teleport_confirm
    # Set Compression omitted at threshold -1 — vanilla parity.
    check(pids == [0x02, 0x28],
          "login -> Login Success -> Join Game (no Set Compression at -1)",
          str(pids))


def pump(c, dur, kicks):
    """Read for `dur` seconds: note Disconnects, answer keep-alives,
    ignore everything else (chunks, welcome, etc.). Returns True if the
    peer closed."""
    end = time.monotonic() + dur
    while time.monotonic() < end:
        try:
            pid, body = c.read_packet(timeout=0.1)
        except TimeoutError:
            continue
        except (ConnectionError, OSError):
            return True
        if pid == 0x23:
            c.send(packet(0x12, body))  # echo the challenge
            continue
        if pid == 0x1A:
            kicks.append(body)
            return True
    return False


# ---------------- scenarios ----------------

def sc_idle_sweep():
    """All 21 idle packets dropped, connection alive, no kick."""
    c = Conn()
    try:
        login_to_play(c, "IdleSweep")
        for pid in IDLE_SET:
            c.send(packet(pid))  # empty body — the server never parses idle
        kicks = []
        closed = pump(c, 4.0, kicks)
        check(not closed, "connection alive through the idle sweep")
        check(not kicks, "no Disconnect during the idle sweep", kicks)
        print("[PASS] idle_sweep: all %d idle packets dropped, no kick"
              % len(IDLE_SET))
    finally:
        c.close()


def sc_unknown_id():
    """Unknown PLAY id 0x99 -> graceful 0x1a Disconnect, then close."""
    c = Conn()
    try:
        login_to_play(c, "UnknownId")
        c.send(packet(0x99))  # unknown PLAY id, empty body
        kicks = []
        closed = pump(c, 3.0, kicks)
        check(closed, "server closed the connection after the unknown id")
        check(len(kicks) == 1, "exactly one Disconnect", len(kicks))
        reason = read_string(kicks[0])
        check(reason == UNKNOWN_REASON, "unknown-id Disconnect reason",
              reason)
        comp = json.loads(reason)
        check(isinstance(comp.get("text"), str) and comp["text"],
              "reason is a JSON chat component with text", reason)
        print("[PASS] unknown_id: 0x99 -> graceful 0x1a Disconnect + close")
    finally:
        c.close()


def main():
    scenarios = [("idle_sweep", sc_idle_sweep),
                 ("unknown_id", sc_unknown_id)]
    failures = 0
    t0 = time.monotonic()
    print("--- M2 dispatch-boundary suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (Fail, ConnectionError, OSError, ValueError, struct.error) as e:
            print("[FAIL] (%s) %s" % (name, e))
            failures += 1
    print("")
    if failures:
        sys.exit("%d scenario(s) failed" % failures)
    print("all M2 dispatch checks passed (%.0fs)" % (time.monotonic() - t0))


if __name__ == "__main__":
    main()