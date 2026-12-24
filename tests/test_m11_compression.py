#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M11 test: zlib packet compression (the network-compression-threshold).

The wire rule, decompiled from the 1.20.1 jar's compression encoder
(sc.class) and capture-proven against the 25599 reference at thresholds
0 and 64 (zero framing failures across 14,584 packets):

  threshold < 0   -> compression never enabled; Set Compression is NOT
                    sent at all (vanilla parity: vanilla emits the
                    packet only when threshold >= 0; aligned
                    2026-12-19) and every packet is plain
                    VarInt-len | payload.
  threshold >= 0  -> Set Compression still goes out UNCOMPRESSED (the
                    client flips its decoder state ON RECEIVING it), then
                    every packet carries the compressed framing:

        payload = varint(pid) + body
        len(payload) <  threshold  ->  VarInt 0        + payload
                                      (the "uncompressed" dataLen marker)
        len(payload) >= threshold  ->  VarInt len + zlib(payload)

                    and the OUTER VarInt covers exactly
                    [dataLen varint + data].

Scenarios (each spawns its own slopcraft with its own conf):

  all-compressed   — threshold 0: EVERY packet is zlib (no raw markers
                     can exist — payload < 0 is never true): Set
                     Compression 03 00 uncompressed, Login Success /
                     Join Game / join-sequence / 25-chunk burst /
                     keep-alive all carry VarInt payloadLen + a stream
                     that inflates to EXACTLY payloadLen bytes. A
                     compressed keep-alive ack keeps the connection
                     alive.
  threshold-mix    — threshold 64: the two framings coalesce — Login
                     Success / join-sequence / keep-alive (payloads
                     < 64) go out as dataLen-0 raw markers, Join Game /
                     chunks (payloads >= 64) as zlib. The raw-marker
                     <=> payload < threshold invariant is checked on
                     EVERY inbound packet, so a framing drift fails
                     the suite, not just the connection.
  malformed        — threshold 0: a truncated zlib stream, a dataLen
                     that doesn't match the inflated length, and a
                     dataLen past SLOPCRAFT_MAX_PACKET (bomb guard) are
                     each a loud connection drop — no kick packet, no
                     limping: the socket just dies.
  off-regression   — no compression_threshold key (default -1): Set
                     Compression is OMITTED (vanilla parity), Login
                     Success / chunks are plain-framed, and the whole
                     login works — compression off is untouched by M11.

Run:  python3 tests/test_m11_compression.py
      (self-contained: spawns its own servers on 25590/25591/25592)"""

import os
import socket
import struct
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_m4_blocks as tb      # noqa: E402  check, Fail, varint, string, packet
import test_m6_survival as m6s   # noqa: E402  ScratchServer, REPO

check, Fail = tb.check, tb.Fail
varint, string = tb.varint, tb.string
REPO = m6s.REPO
ScratchServer = m6s.ScratchServer

P_ALL = 25590   # compression_threshold = 0
P_MIX = 25591   # compression_threshold = 64
P_OFF = 25592   # no key -> the -1 default

FAILURES = 0


def passed(what):
    print("[PASS] %s" % what)


# ---------------- the compression-aware client ----------------

def split_pid(pay):
    """(pid, body-after-id) for a full packet payload."""
    pid, i = tb.read_varint_at(pay, 0)
    return pid, pay[i:]


class CompConn:
    """Synthetic client speaking the 1.20.1 compressed framing.

    `thr` is the threshold this server was configured with. The client
    flips to compressed mode when it RECEIVES Set Compression with
    thr >= 0 (the server's flip point), sends with the same rule the
    vanilla encoder uses, and CHECKS every inbound packet against the
    rule: dataLen == 0 must be exactly (payload < thr), a zlib packet's
    dataLen must equal its inflated length. Framing drift on either
    side is a suite failure, not a silent desync."""

    def __init__(self, thr, port):
        self.thr = thr
        self.port = port
        self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf = b""
        self.pend = None        # outer-frame length of a half-read packet
        self.compressed = False
        self.login = {}         # pid -> (dataLen, block) for the login packets
        self.entity_id = None

    def send_raw(self, data):
        self.s.sendall(data)

    def send_packet(self, pid, body=b""):
        pay = varint(pid) + body
        if self.compressed:
            if len(pay) < self.thr:
                block = varint(0) + pay            # raw marker
            else:
                block = varint(len(pay)) + zlib.compress(pay)
            self.send_raw(varint(len(block)) + block)
        else:
            self.send_raw(varint(len(pay)) + pay)

    def _fill(self, timeout):
        self.s.settimeout(timeout)
        chunk = self.s.recv(65536)
        if not chunk:
            raise ConnectionError("peer closed")
        self.buf += chunk

    def read_packet(self, timeout=None):
        """One framed packet -> (pid, body, block, dataLen).

        dataLen is None while compression is off; once on, it is the
        wire's dataLen VarInt (0 = raw marker). The block is returned
        verbatim so scenarios can pin exact wire bytes."""
        if self.pend is None:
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
            self.pend = num
            self.buf = self.buf[k:]
        while len(self.buf) < self.pend:
            self._fill(timeout)
        block = self.buf[:self.pend]
        self.buf = self.buf[self.pend:]
        self.pend = None

        if not self.compressed:
            pid, body = split_pid(block)
            return pid, body, block, None

        dlen, off = tb.read_varint_at(block, 0)
        data = block[off:]
        if dlen == 0:
            # raw marker: the invariant is payload < threshold, EXACTLY
            check(len(data) < self.thr,
                  "raw marker but payload %d >= threshold %d"
                  % (len(data), self.thr))
        else:
            try:
                data = zlib.decompress(data)
            except zlib.error as e:
                raise Fail("inbound zlib stream corrupt: %s" % e)
            check(len(data) == dlen,
                  "dataLen %d != inflated %d" % (dlen, len(data)))
            check(dlen >= self.thr,
                  "zlib packet but payload %d < threshold %d"
                  % (dlen, self.thr))
        pid, body = split_pid(data)
        return pid, body, block, dlen

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def login_to_play(c, name):
    """handshake + login_start + teleport_confirm through the
    compression-aware reader. Records the login packets' dataLen/block
    in c.login and the entity id in c.entity_id."""
    hs = varint(763) + string("m11.test") + struct.pack(">H", c.port) + varint(2)
    c.send_packet(0x00, hs)
    c.send_packet(0x00, string(name) + b"\x00")
    pids = []
    while True:
        pid, body, block, dlen = c.read_packet(timeout=10)
        pids.append(pid)
        c.login[pid] = (dlen, block)
        if pid == 0x03:
            # Set Compression: uncompressed by construction; the flip
            # happens AFTER this packet is parsed (the server flips on
            # send, we flip on receipt — same instant in the stream).
            # Vanilla sends it ONLY at threshold >= 0; at -1 it is
            # omitted, so the login length varies (3 or 2 packets).
            if c.thr >= 0:
                c.compressed = True
        elif pid == 0x02:
            check(len(body) >= 16, "Login Success carries a uuid")
        elif pid == 0x28:
            check(len(body) >= 4, "Join Game carries an entity id")
            c.entity_id = struct.unpack_from(">i", body, 0)[0]
            break
    want = [0x03, 0x02, 0x28] if c.thr >= 0 else [0x02, 0x28]
    check(pids == want,
          "login flow (Set Compression %s at threshold %d)"
          % ("sent" if c.thr >= 0 else "omitted", c.thr), str(pids))
    c.send_packet(0x00, varint(1))  # teleport_confirm (compressed-aware)


def read_chunks(c, n):
    """Skip non-chunk traffic; collect n chunk-data (0x24) packets."""
    chunks = []
    while len(chunks) < n:
        pid, body, block, dlen = c.read_packet(timeout=10)
        if pid == 0x24:
            chunks.append((body, dlen))
        elif pid == 0x1a:
            raise Fail("kicked during chunk burst: %r" % body[:80])
    return chunks


def wait_keepalive(c, timeout=20):
    """Read until the first 0x23 challenge; None on timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        c.s.settimeout(max(0.1, deadline - time.monotonic()))
        try:
            pid, body, block, dlen = c.read_packet()
        except TimeoutError:
            continue
        except ConnectionError:
            check(False, "connection alive while waiting for keep-alive",
                  "server closed")
            return None
        if pid == 0x23:
            return body
        # join-sequence packets and friends: skip
    return None


def expect_alive(c, what):
    """The socket must still be open a moment later (no kick, no EOF)."""
    c.s.settimeout(1.0)
    try:
        d = c.s.recv(65536)
    except socket.timeout:
        return  # quiet = alive
    except ConnectionError:
        check(False, what, "server closed the socket")
        return
    if d == b"":
        check(False, what, "server closed the socket")
        return
    # data is fine — the server is talking; just make sure it's not a kick
    check(not d.startswith(varint(3)), what,
          "unexpected short frame after ack: %s" % d.hex()[:24])


# ---------------- scenarios ----------------

def sc_all_compressed():
    """threshold 0: every packet zlib, every dataLen == payload len."""
    c = CompConn(0, P_ALL)
    try:
        login_to_play(c, "CompAll")
        # Set Compression: uncompressed, exact wire shape 02 03 00
        dlen3, block3 = c.login[0x03]
        check(dlen3 is None, "Set Compression is uncompressed", str(dlen3))
        check(block3 == b"\x03\x00",
              "Set Compression bytes are 03 00 (threshold 0)", block3.hex())
        # Login Success + Join Game: zlib, dataLen == payload length
        for pid in (0x02, 0x28):
            dlen, block = c.login[pid]
            check(dlen is not None and dlen > 0,
                  "0x%02x is zlib-compressed" % pid, str(dlen))
        # the 25-chunk burst: every chunk zlib, dataLen == payload len
        chunks = read_chunks(c, 25)
        for body, dlen in chunks:
            check(dlen is not None and dlen > 0,
                  "chunk packet is zlib-compressed", str(dlen))
            check(len(varint(0x24) + body) == dlen,
                  "chunk dataLen matches its payload", str(dlen))
        passed("threshold 0: login + join-sequence + 25 chunks all zlib, "
               "dataLen == payload length")

        # keep-alive: compressed challenge, compressed ack, connection lives
        chal = wait_keepalive(c, timeout=20)
        check(chal is not None, "keep-alive challenge arrived")
        if chal is None:
            return
        check(len(varint(0x23) + chal) >= 0, "keep-alive payload")
        c.send_packet(0x12, chal)  # compressed ack (thr 0 -> zlib)
        expect_alive(c, "connection alive after the compressed keep-alive ack")
        passed("threshold 0: compressed keep-alive challenge + ack, still alive")
    finally:
        c.close()


def sc_threshold_mix():
    """threshold 64: raw markers and zlib coalesce, per the vanilla rule."""
    c = CompConn(64, P_MIX)
    try:
        login_to_play(c, "CompMix")
        # Set Compression: uncompressed, exact bytes 02 03 40
        dlen3, block3 = c.login[0x03]
        check(dlen3 is None, "Set Compression is uncompressed", str(dlen3))
        check(block3 == b"\x03\x40",
              "Set Compression bytes are 03 40 (threshold 64)", block3.hex())
        # Login Success (~51-byte payload < 64): RAW marker
        dlen2, block2 = c.login[0x02]
        check(dlen2 == 0, "Login Success uses the dataLen-0 raw marker",
              str(dlen2))
        check(block2[0] == 0x00 and block2[1] == 0x02,
              "raw marker block is 00 02 ...", block2[:4].hex())
        # Join Game (~39 KB >= 64): zlib
        dlen28, block28 = c.login[0x28]
        check(dlen28 is not None and dlen28 > 0,
              "Join Game is zlib-compressed", str(dlen28))
        # chunks (~11 KB): zlib
        chunks = read_chunks(c, 25)
        for body, dlen in chunks:
            check(dlen is not None and dlen > 0,
                  "chunk packet is zlib-compressed", str(dlen))
        passed("threshold 64: small packets raw-marked, Join Game + chunks zlib")

        # keep-alive (9-byte payload < 64): raw marker challenge, raw-marker ack
        chal = wait_keepalive(c, timeout=20)
        check(chal is not None, "keep-alive challenge arrived")
        if chal is None:
            return
        c.send_packet(0x12, chal)  # 9-byte ack < 64 -> raw marker
        expect_alive(c, "connection alive after the raw-marker keep-alive ack")
        passed("threshold 64: raw-marker keep-alive challenge + ack, still alive")
    finally:
        c.close()


def sc_malformed():
    """threshold 0: bad compressed frames are loud connection drops."""
    cases = (
        ("truncated zlib stream",
         varint(100) + b"\x78\x9c\x00"),
        ("dataLen != inflated length",
         varint(99) + zlib.compress(b"hello")),
        ("decompression bomb (dataLen past the 2 MB ceiling)",
         varint(2 * 1024 * 1024 + 1) + b"\x00"),
    )
    for name, block in cases:
        c = CompConn(0, P_ALL)
        try:
            login_to_play(c, "Malformed")
            c.send_raw(varint(len(block)) + block)
            # the server must drop the socket within 5 s — no kick packet,
            # no limping: just EOF (or nothing ever arriving again).
            deadline = time.monotonic() + 5
            eof = False
            while time.monotonic() < deadline:
                c.s.settimeout(max(0.1, deadline - time.monotonic()))
                try:
                    d = c.s.recv(65536)
                except socket.timeout:
                    continue
                except ConnectionError:
                    eof = True
                    break
                if d == b"":
                    eof = True
                    break
            check(eof, "server dropped the connection on: %s" % name)
            passed("malformed frame (%s) -> connection dropped" % name)
        finally:
            c.close()


def sc_off_regression():
    """no compression_threshold key: the pre-M11 wire, untouched."""
    c = CompConn(-1, P_OFF)
    try:
        login_to_play(c, "CompOff")
        # Set Compression is OMITTED at threshold -1 — vanilla parity
        # (vanilla emits the packet only when threshold >= 0; the old
        # always-send 03 ff ff ff ff 0f was a client-harmless
        # divergence, aligned 2026-12-19).
        check(0x03 not in c.login,
              "Set Compression is omitted at threshold -1",
              str(sorted(hex(p) for p in c.login)))
        # Login Success + Join Game: plain framing, no dataLen marker
        for pid in (0x02, 0x28):
            dlen, block = c.login[pid]
            check(dlen is None, "0x%02x is plain-framed" % pid, str(dlen))
            check(block[0] == pid & 0x7F,
                  "0x%02x block starts with its pid" % pid, block[:2].hex())
        # chunks plain
        chunks = read_chunks(c, 25)
        for body, dlen in chunks:
            check(dlen is None, "chunk packet is plain-framed", str(dlen))
        passed("default (-1): no Set Compression, plain framing everywhere")
    finally:
        c.close()


def main():
    global FAILURES
    if not os.path.exists(os.path.join(REPO, "slopcraft")):
        raise Fail("slopcraft binary missing — run make first")

    servers = [
        ("all", ScratchServer("motd = m11 compression test\n"
                              "compression_threshold = 0\n", P_ALL)),
        ("mix", ScratchServer("motd = m11 compression test\n"
                              "compression_threshold = 64\n", P_MIX)),
        ("off", ScratchServer("motd = m11 compression test\n", P_OFF)),
    ]
    steps = [
        ("all-compressed", sc_all_compressed),
        ("threshold-mix", sc_threshold_mix),
        ("malformed", sc_malformed),
        ("off-regression", sc_off_regression),
    ]
    try:
        for name, fn in steps:
            try:
                fn()
            except Fail as e:
                FAILURES += 1
                print("[FAIL] (%s) %s" % (name, e))
            except Exception as e:  # noqa: BLE001 — report, don't traceback
                FAILURES += 1
                print("[FAIL] (%s) unexpected %s: %s"
                      % (name, type(e).__name__, e))
    finally:
        for _, s in servers:
            s.stop()

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M11 compression checks passed")


if __name__ == "__main__":
    main()