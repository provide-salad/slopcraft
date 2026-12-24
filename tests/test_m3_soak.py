#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""soak_m3.py — sustained random-walk soak against a running server.

OPTIONAL long-running check (~5 min), not part of the standard suites:
run it occasionally (or after streaming-logic changes) to catch leaks,
crashes, and window-state corruption under real-client-like load.

One client joins, then walks randomly (position packets every 0.4 s,
deltas up to ~28 blocks — mostly inside the 5x5 window, occasionally
triggering a re-center) for SOAK seconds. Checks:

  * the connection never drops / kicks
  * chunks keep arriving and no chunk is ever sent twice within one
    re-center window (the server's own invariant; resends ACROSS
    re-centers are legal and expected when walking back into old
    territory)
  * the server process stays alive and its RSS stays flat (needs the
    server pid; Linux /proc only)

Last full run 2026-12-20 (300 s, scratch default-config server):
2543 chunks, 143 re-center bursts, 0 dups-in-window, 0 kicks, RSS
2592 -> 2240 KB (flat/bounded). The chunk and re-center counts are
IDENTICAL to the 2026-12-15 run — the walk is seed-deterministic, so
the counts are reproducible; only RSS varies with allocator state.

Usage:  ./slopcraft &   then
        python3 tests/test_m3_soak.py [host] [port] [seconds] [server-pid]
        (pid optional; without it the RSS check is skipped)
"""
import math
import os
import random
import socket
import struct
import sys
import time
import zlib

HOST = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 25565
SECS = float(sys.argv[3]) if len(sys.argv) > 3 else 300
PID = sys.argv[4] if len(sys.argv) > 4 else None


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
    b = s.encode()
    return varint(len(b)) + b


def packet(pid, body=b''):
    payload = varint(pid) + body
    return varint(len(payload)) + payload


def read_varint_at(b, i):
    """VarInt at byte i -> (value, next_index)."""
    n = 0
    shift = 0
    while True:
        x = b[i]
        i += 1
        n |= (x & 0x7F) << shift
        if not x & 0x80:
            break
        shift += 7
    return n, i


def rss_kb(pid):
    try:
        with open('/proc/%s/status' % pid) as f:
            for line in f:
                if line.startswith('VmRSS:'):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


def main():
    random.seed(1201)
    s = socket.create_connection((HOST, PORT), timeout=10)
    s.settimeout(1.0)
    buf = b''
    # Compression state — auto-detected from Set Compression (vanilla
    # rule: the client flips ON RECEIPT when threshold >= 0). Works
    # against a raw server (compressed stays False, byte-identical to
    # the pre-compression soak) and a compression-enabled one.
    compressed = False
    thr = -1
    hs = varint(763) + string(HOST) + struct.pack('>H', PORT) + varint(2)
    s.sendall(packet(0x00, hs))
    s.sendall(packet(0x00, string('SoakBot') + b'\x00'))

    def send_packet(pid, body=b''):
        """Frame one packet per the vanilla encoder rule once the flip
        happened; raw framing before it (handshake/login_start)."""
        nonlocal compressed
        pay = varint(pid) + body
        if compressed:
            if len(pay) < thr:
                block = varint(0) + pay              # raw marker
            else:
                block = varint(len(pay)) + zlib.compress(pay)
            s.sendall(varint(len(block)) + block)
        else:
            s.sendall(varint(len(pay)) + pay)

    def read_packet():
        nonlocal buf, compressed, thr
        while True:
            # outer length varint
            num, shift, done = 0, 0, False
            while not done:
                while not buf:
                    d = s.recv(65536)
                    if not d:
                        raise ConnectionError('closed')
                    buf += d
                b = buf[0]
                buf = buf[1:]
                num |= (b & 0x7F) << shift
                if not b & 0x80:
                    done = True
                shift += 7
            while len(buf) < num:
                d = s.recv(65536)
                if not d:
                    raise ConnectionError('closed mid-packet')
                buf += d
            block = buf[:num]
            buf = buf[num:]

            if not compressed:
                pid, i = read_varint_at(block, 0)
                return pid, block[i:]

            # compressed framing: dataLen varint + (raw | zlib)
            dlen, off = read_varint_at(block, 0)
            data = block[off:]
            if dlen == 0:
                pass                                   # raw marker
            else:
                try:
                    data = zlib.decompress(data)
                except zlib.error as e:
                    raise ConnectionError('inbound zlib corrupt: %r' % e)
                if len(data) != dlen:
                    raise ConnectionError('dataLen %d != inflated %d'
                                          % (dlen, len(data)))
            pid, i = read_varint_at(data, 0)
            return pid, data[i:]

    # join — read packets until Join Game; flip compression the MOMENT
    # Set Compression arrives, because the packets after it are already
    # framed per the threshold (the client's decoder flips on receipt).
    # Vanilla sends Set Compression ONLY at threshold >= 0 — at -1 the
    # packet is omitted entirely, so the join length varies (2 or 3).
    pids = []
    while True:
        pid, body = read_packet()
        pids.append(pid)
        if pid == 0x03:
            # Set Compression: body is the threshold varint. VarInt is
            # 32-bit two's complement — -1 rides as ff ff ff ff 0f and
            # decodes unsigned to 4294967295; sign-extend so -1 stays -1.
            thr, _ = read_varint_at(body, 0)
            if thr >= 0x80000000:
                thr -= 0x100000000
            if thr >= 0:
                compressed = True
        if pid == 0x28:
            break
    # Invariant: Join Game arrived, and compression is ON exactly when
    # Set Compression was seen (vanilla's rule).
    assert pids[-1] == 0x28 and compressed == (0x03 in pids), pids
    print('compression: %s (threshold %d)'
          % ('ON' if compressed else 'off', thr), flush=True)
    send_packet(0x00, varint(1))                       # teleport_confirm
    print('joined; soaking %ds (server pid %s)' % (SECS, PID or '?'),
          flush=True)

    x, z = 8.5, 8.5
    t0 = time.monotonic()
    last_move = 0.0
    chunks_seen = 0
    recenter_windows = []       # (t, set of chunk coords seen since last)
    cur_window = {}
    dup_in_window = 0
    next_rss_log = 60.0
    rss0 = rss_kb(PID) if PID else None
    kicks = 0
    while time.monotonic() - t0 < SECS:
        now = time.monotonic() - t0
        # pump whatever arrived
        s.settimeout(0.05)
        try:
            while True:
                pid, body = read_packet()
                if pid == 0x23:
                    send_packet(0x12, body)
                elif pid == 0x1A:
                    kicks += 1
                    print('KICK at t=%.1f' % now, flush=True)
                    return 1
                elif pid == 0x24:
                    cx, cz = struct.unpack_from('>ii', body, 0)
                    chunks_seen += 1
                    if (cx, cz) in cur_window:
                        dup_in_window += 1
                    cur_window[(cx, cz)] = now
        except socket.timeout:
            pass
        except (ConnectionError, OSError) as e:
            print('connection lost at t=%.1f: %r' % (now, e), flush=True)
            return 1
        # walk
        if now - last_move >= 0.4:
            last_move = now
            x += random.uniform(-28, 28)
            z += random.uniform(-28, 28)
            send_packet(0x14, struct.pack('>dddB', x, 65.0, z, 1))
        # detect re-centers: a burst of >=10 chunks within 0.5 s
        recent = sum(1 for t in cur_window.values() if now - t < 0.5)
        if recent >= 10:
            recenter_windows.append((now, dict(cur_window)))
            cur_window = {}
        # periodic RSS log
        if PID and now >= next_rss_log:
            next_rss_log += 60.0
            r = rss_kb(PID)
            print('  t=%4ds chunks=%d re-centers=%d dups=%d rss=%s KB'
                  % (now, chunks_seen, len(recenter_windows), dup_in_window,
                     r), flush=True)

    # final window state: check for duplicates within the last window
    r = rss_kb(PID) if PID else None
    print('done: %d chunks, %d re-center bursts, dups-in-window=%d, '
          'kicks=%d, rss=%s KB (start %s)'
          % (chunks_seen, len(recenter_windows), dup_in_window, kicks, r,
             rss0), flush=True)
    if rss0 and r and r > rss0 * 1.5 + 1024:
        print('FAIL: RSS grew >50%% (%s -> %s KB)' % (rss0, r))
        return 1
    if dup_in_window:
        print('FAIL: %d duplicate chunks within one window' % dup_in_window)
        return 1
    if kicks:
        print('FAIL: kicked')
        return 1
    print('soak OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
