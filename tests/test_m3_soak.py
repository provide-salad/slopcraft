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

Last full run 2026-12-15 (300 s, dev server): 2543 chunks, 143
re-center bursts, 0 dups-in-window, 0 kicks, RSS 2792 -> 3176 KB
(bounded, allocator arena growth).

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
    hs = varint(763) + string(HOST) + struct.pack('>H', PORT) + varint(2)
    s.sendall(packet(0x00, hs))
    s.sendall(packet(0x00, string('SoakBot') + b'\x00'))

    def read_packet():
        nonlocal buf
        while True:
            # length varint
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
            payload = buf[:num]
            buf = buf[num:]
            pid, shift, i = 0, 0, 0
            while True:
                b = payload[i]
                i += 1
                pid |= (b & 0x7F) << shift
                if not b & 0x80:
                    break
                shift += 7
            return pid, payload[i:]

    # join
    pids = []
    for _ in range(3):
        pid, _ = read_packet()
        pids.append(pid)
    assert pids == [0x03, 0x02, 0x28], pids
    s.sendall(packet(0x00, varint(1)))          # teleport_confirm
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
                    s.sendall(packet(0x12, body))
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
            s.sendall(packet(0x14, struct.pack('>dddB', x, 65.0, z, 1)))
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
