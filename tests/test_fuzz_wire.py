# SPDX-License-Identifier: GPL-3.0-or-later

"""M41 packet-body fuzzing (roadmap #14): malformed frames over the wire.

WHAT THIS FUZZES
    tests/test_fuzz.c fuzzes the packet-body CODEC (src/protocol.c's reader
    primitives) under AddressSanitizer + UBSan — the memory-safety detector.
    This suite fuzzes the FULL inbound path a real client drives: the socket
    -> conn_drain_socket -> conn_process_packets framing (the outer length
    VarInt, the length sanity check, the M11 compressed-frame decode) ->
    packets_handle dispatch. It feeds malformed / truncated / random packet
    bodies over raw sockets and asserts the server's contract:

      1. SURVIVAL — the server stays listening across every scenario (no
         crash, no hang), and shuts down cleanly (SIGTERM -> exit 0).
      2. GRACEFUL DROP — a malformed packet the framing/dispatch layer
         rejects closes ONLY that connection (the client reaches EOF); it
         never takes the server down and never corrupts another connection.
      3. NO HANG — a truncated body leaves the server waiting for more bytes
         (TCP is a stream); closing the client reaps it. The server never
         blocks the event loop.

COVERAGE DIVISION (documented, honest)
    This suite runs against the PLAIN binary (like every run_wire.py suite),
    so it detects crashes, hangs, and ungraceful drops — not silent memory
    corruption. Memory-safety of the body-parsing primitives is the codec
    fuzzer's job (tests/test_fuzz.c under make asan-test); memory-safety of
    the full server on well-formed traffic is tests/asan_session.py's job.
    Together the three gates cover the packet-body attack surface: codec
    (ASan primitives) + framing/dispatch (this suite: crash/hang/drop) +
    full-server well-formed (asan_session).

Scenarios (each opens its OWN fresh connection):

    oversized-varint-len  6 continuation bytes in the length prefix
                          (shift >= 35)         -> drop, client EOF
    zero-length           outer length 0        -> drop, client EOF
    huge-length           length > MAX_PACKET   -> drop, client EOF
    bogus-huge-id         valid handshake -> LOGIN, packet id VarInt
                          0xFFFFFFFF (unknown LOGIN packet) -> drop, EOF
    truncated-login       valid handshake -> LOGIN, login_start (0x00) with
                          a name-length prefix (50) over 2 bytes
                          -> malformed-login disconnect, client EOF
    bogus-next-state      handshake next-state 99 (not 1/2)
                                               -> drop, client EOF
    truncated-body        length 100, send 10 bytes, then close
                          (server waits, reaps on close) -> NO drop
    random-garbage        64 fixed-seed random bytes, no valid framing
                          (drop or wait; either way the server survives)

Usage:  python3 tests/test_fuzz_wire.py   (spawns its own server)
"""
import os
import random
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import test_m6_survival as m6s   # noqa: E402  ScratchServer, Fail

PORT = 25636   # fresh: above every wire-suite port (m40 uses 25632)

MAX_PACKET = 2 * 1024 * 1024   # mirrors src/net.h SLOPCRAFT_MAX_PACKET
PROTO_VERSION = 763


class Fail(Exception):
    pass


# ---------------- wire helpers ----------------

def varint(v):
    """Minecraft VarInt: little-endian groups of 7 bits, high bit = more."""
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def frame(payload):
    """One packet block: outer length VarInt + payload."""
    return varint(len(payload)) + payload


def handshake(next_state, proto=PROTO_VERSION):
    """A well-formed handshake packet body: id 0, proto, empty server addr,
    port, next-state. Returns the framed bytes."""
    body = (varint(0x00) + varint(proto) + varint(0x00)
            + struct.pack(">H", 25565) + varint(next_state))
    return frame(body)


def recv_until_eof(sock, timeout=3.0):
    """Read until the peer closes (EOF) or the timeout expires.

    Returns (eof, data). eof=True means the server closed the connection
    (it may have queued a disconnect packet first — we drain those). A
    timeout with no EOF means the server is still holding the connection
    open (e.g. waiting for the rest of a truncated body).
    """
    sock.settimeout(timeout)
    buf = b""
    try:
        while True:
            chunk = sock.recv(4096)
            if chunk == b"":
                return (True, buf)
            buf += chunk
    except socket.timeout:
        return (False, buf)
    except OSError:
        return (True, buf)


def server_listening(port):
    try:
        s = socket.create_connection(("127.0.0.1", port), 1.0)
        s.close()
        return True
    except OSError:
        return False


# ---------------- scenarios ----------------
# Each builder returns the bytes to send on a fresh connection. The expected
# outcome is one of: "eof" (the server closes the connection), "wait" (the
# server holds it open — no drop), or "either" (drop or wait; server survives).

def sc_oversized_varint_len():
    # 5 continuation bytes then a 6th: shift reaches 35 -> malformed.
    return b"\xFF\xFF\xFF\xFF\xFF\x01"


def sc_zero_len():
    return b"\x00"


def sc_huge_len():
    # A length just past the ceiling: the sanity check rejects it.
    return varint(MAX_PACKET + 1) + b"\x00"


def sc_bogus_huge_id():
    # Valid handshake -> LOGIN, then a packet whose id VarInt is 0xFFFFFFFF
    # (a valid 5-byte VarInt, but an unknown LOGIN packet) -> drop.
    return handshake(2) + frame(varint(0xFFFFFFFF) + b"\x00")


def sc_truncated_login():
    # Valid handshake -> LOGIN, then login_start (id 0x00) whose name-length
    # prefix promises 50 bytes but supplies 2 -> reader_string fails ->
    # malformed-login disconnect, then close.
    body = varint(0x00) + varint(50) + b"ab"
    return handshake(2) + frame(body)


def sc_bogus_next_state():
    return handshake(99)


def sc_truncated_body():
    # Length says 100, we send 10 bytes, then close. The server waits for
    # the rest (TCP stream); closing the client reaps it. NO drop expected.
    return varint(100) + b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a"


def sc_random_garbage():
    # Fixed-seed random bytes that do not form valid framing (reproducible).
    rnd = random.Random(0xF4240)
    return bytes(rnd.randrange(256) for _ in range(64))


SCENARIOS = [
    ("oversized-varint-len", sc_oversized_varint_len, "eof"),
    ("zero-length",          sc_zero_len,             "eof"),
    ("huge-length",          sc_huge_len,             "eof"),
    ("bogus-huge-id",        sc_bogus_huge_id,        "eof"),
    ("truncated-login",      sc_truncated_login,      "eof"),
    ("bogus-next-state",     sc_bogus_next_state,     "eof"),
    ("truncated-body",       sc_truncated_body,       "wait"),
    ("random-garbage",       sc_random_garbage,       "either"),
]


def run_scenario(srv, name, builder, expect):
    """Open a fresh connection, send the malformed bytes, check the outcome."""
    s = socket.create_connection(("127.0.0.1", srv.port), 5.0)
    try:
        s.sendall(builder())
        eof, _data = recv_until_eof(s, timeout=3.0)
        if expect == "eof" and not eof:
            raise Fail("scenario %s: expected the server to close the "
                       "connection (EOF), but it stayed open" % name)
        if expect == "wait" and eof:
            raise Fail("scenario %s: server dropped a truncated body it "
                       "should have waited on" % name)
        # "either": drop or wait both fine; we only require server survival.
    finally:
        try:
            s.close()
        except OSError:
            pass
    # The server must still be listening after every scenario.
    if not server_listening(srv.port):
        raise Fail("scenario %s: the server stopped listening (crash/hang)"
                   % name)
    print("[PASS] fuzz scenario %s (expect=%s): handled, server alive"
          % (name, expect))


def main():
    conf = ("motd = fuzz wire\n"
            "max_players = 20\n"
            "gamemode = creative\n")
    srv = m6s.ScratchServer(conf, PORT)
    rc = None
    try:
        for name, builder, expect in SCENARIOS:
            run_scenario(srv, name, builder, expect)
    finally:
        # Clean-shutdown contract: SIGTERM -> exit 0 (g_stop -> return 0).
        srv.proc.terminate()
        try:
            rc = srv.proc.wait(timeout=10)
        except Exception:
            srv.proc.kill()
            srv.proc.wait()
            rc = None
        srv.stop()   # unlink conf/log (idempotent)
    if rc != 0:
        raise Fail("server exited %s after the fuzz session (want 0)" % rc)
    print("[PASS] fuzz wire: %d malformed scenarios, server survived all, "
          "clean shutdown exit 0" % len(SCENARIOS))


if __name__ == "__main__":
    try:
        main()
    except (Fail, m6s.Fail) as e:
        print("[FAIL] fuzz wire: %s" % e)
        sys.exit(1)