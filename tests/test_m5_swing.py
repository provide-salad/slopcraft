# SPDX-License-Identifier: GPL-3.0-or-later

"""M5 test: arm-swing relay (c2s 0x2f Swing -> s2c 0x04 Animate).

Vanilla's chain, decoded from the jar (aiy handleSwing -> the aig/byo/
bfz swing methods) AND pinned empirically against the reference 1.20.1
server (2026-12-16):

  c2s 0x2f Swing      {varint hand}          hand: 0 main, 1 off
  s2c 0x04 Animate    {VarInt entityId, u8 animation}
                        animation: main hand -> 0, off hand -> 3

  - The actor NEVER receives their own Animate (their client animates
    locally); everyone else in the world does.
  - The arm-swing state machine DROPS a swing while the previous swing
    animation is still playing: measured two swings 150 ms apart -> one
    Animate relayed, 250 ms apart -> two. slopcraft uses a 250 ms
    per-connection window.
  - hand is an enum ordinal; out-of-range (>= 2) makes vanilla's
    decoder throw and the actor is kicked. slopcraft mirrors that as a
    graceful 0x1a {"text":"Invalid swing hand"}.

Scenarios:

  relay     — hand 0: peer gets 0x04 {varint actor eid, 0x00}, actor
              gets nothing of their own.
  offhand   — hand 1: peer gets animation byte 0x03.
  window    — swings 100 ms apart relay ONE Animate; a swing after the
              250 ms window relays a second.
  bad_hand  — hand 5: actor is kicked with the exact JSON, peer lives.

Usage:  ./slopcraft &   then   python3 tests/test_m5_swing.py
"""
import os
import socket
import struct
import sys
import time

HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))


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

    # --- senders ---

    def swing(self, hand):
        """c2s 0x2f {varint hand}."""
        self.send(packet(0x2f, varint(hand)))


def handshake_login(c, name):
    hs = varint(763) + string("m5sw") + struct.pack(">H", PORT) + varint(2)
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


# ---------------- readers ----------------

def pump(c, dur, anims, kicks):
    """Read for `dur` seconds: collect Animate bodies, note kicks,
    answer keep-alives. Returns True if the peer closed."""
    end = time.monotonic() + dur
    while time.monotonic() < end:
        try:
            pid, body = c.read_packet(timeout=0.1)
        except TimeoutError:
            continue
        except (ConnectionError, OSError):
            return True
        if pid == 0x23:
            c.send(packet(0x12, body))
            continue
        if pid == 0x04:
            anims.append(body)
        elif pid == 0x1A:
            kicks.append(body)
            return True
    return False


def wait_anims(c, n, timeout=6.0):
    """Pump until n Animate packets arrived (or timeout); return them."""
    anims = []
    deadline = time.monotonic() + timeout
    while len(anims) < n and time.monotonic() < deadline:
        pump(c, 0.2, anims, [])
    return anims


# ---------------- scenarios ----------------

def sc_relay():
    """hand 0 -> peer gets 0x04 {varint eid, 0x00}; actor gets nothing."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "SwRelA")
        login_to_play(b, "SwRelB")
        time.sleep(0.5)  # let both settle into the world
        a.swing(0)
        anims_b = wait_anims(b, 1)
        check(len(anims_b) == 1, "peer got exactly one Animate",
              len(anims_b))
        want = varint(a.entity_id) + b"\x00"
        check(anims_b[0] == want, "Animate = {varint actor eid, 0x00}",
              "%s want %s" % (anims_b[0].hex(), want.hex()))
        # drain the actor's socket: their own swing must NOT come back
        anims_a = []
        pump(a, 1.0, anims_a, [])
        check(not anims_a, "actor does not receive their own Animate",
              anims_a)
        print("[PASS] relay: hand 0 -> peer 0x04 {varint %d, 00}; "
              "actor hears nothing" % a.entity_id)
    finally:
        a.close()
        b.close()


def sc_offhand():
    """hand 1 -> animation byte 0x03."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "SwOffA")
        login_to_play(b, "SwOffB")
        time.sleep(0.5)
        a.swing(1)
        anims_b = wait_anims(b, 1)
        check(len(anims_b) == 1, "peer got exactly one Animate",
              len(anims_b))
        want = varint(a.entity_id) + b"\x03"
        check(anims_b[0] == want, "off-hand Animate = {varint eid, 0x03}",
              "%s want %s" % (anims_b[0].hex(), want.hex()))
        print("[PASS] offhand: hand 1 -> animation byte 03")
    finally:
        a.close()
        b.close()


def sc_window():
    """Swings 100 ms apart relay ONE Animate; after the 250 ms window
    the next swing relays again."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "SwWinA")
        login_to_play(b, "SwWinB")
        time.sleep(0.5)
        a.swing(0)
        time.sleep(0.1)          # inside the 250 ms window: dropped
        a.swing(0)
        anims = wait_anims(b, 1, timeout=1.5)
        time.sleep(0.5)          # let the pump finish; window is open
        check(len(anims) == 1,
              "second swing inside the window was dropped", len(anims))
        a.swing(0)               # window open now: relayed
        anims2 = wait_anims(b, 1, timeout=1.5)
        check(len(anims2) == 1, "swing after the window relays again",
              len(anims2))
        want = varint(a.entity_id) + b"\x00"
        check(anims[0] == want and anims2[0] == want,
              "both Animates well-formed", (anims[0].hex(), anims2[0].hex()))
        print("[PASS] window: 100 ms apart -> one Animate; after 250 ms "
              "-> another")
    finally:
        a.close()
        b.close()


def sc_bad_hand():
    """hand 5: the actor is kicked with the exact JSON; the peer lives."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "SwBadA")
        login_to_play(b, "SwBadB")
        time.sleep(0.5)
        a.swing(5)
        kicks = []
        anims = []
        closed = pump(a, 3.0, anims, kicks)
        check(closed, "actor's connection closed after the kick")
        check(len(kicks) == 1, "actor got exactly one Disconnect", kicks)
        body = kicks[0]
        # 0x1a body: {string reason}
        slen = 0
        shift = 0
        i = 0
        while True:
            bb = body[i]
            i += 1
            slen |= (bb & 0x7F) << shift
            if not bb & 0x80:
                break
            shift += 7
        reason = body[i:i + slen].decode("utf-8")
        check(reason == '{"text":"Invalid swing hand"}',
              "kick reason JSON", reason)
        # peer is untouched and still in the world
        kicks_b = []
        pump(b, 1.0, [], kicks_b)
        check(not kicks_b, "peer was not kicked", kicks_b)
        print("[PASS] bad_hand: hand 5 -> actor kicked with "
              '{"text":"Invalid swing hand"}, peer lives')
    finally:
        a.close()
        b.close()


def main():
    scenarios = [("relay", sc_relay), ("offhand", sc_offhand),
                 ("window", sc_window), ("bad_hand", sc_bad_hand)]
    failures = 0
    t0 = time.monotonic()
    print("--- M5 swing suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (Fail, ConnectionError, OSError, ValueError, struct.error) as e:
            print("[FAIL] (%s) %s" % (name, e))
            failures += 1
    print("")
    if failures:
        sys.exit("%d scenario(s) failed" % failures)
    print("all M5 swing checks passed (%.0fs)" % (time.monotonic() - t0))


if __name__ == "__main__":
    main()
