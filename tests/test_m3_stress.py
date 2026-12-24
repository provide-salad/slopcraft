#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""stress_m3.py — robustness scenarios a real client could hit, beyond
what tests/test_m3_chunks.py pins:

1. Two clients join concurrently; both must get their own 5x5 burst,
   byte-identical (deterministic world, per-conn state).
2. Teleport-style jumps (>100 blocks, no intermediate steps): each jump
   re-centers the window; jumping back to spawn re-sends the spawn 5x5
   (the skip-set is only the previous window — resends are legal and
   must be byte-identical).
3. Drift WITHIN a chunk is quiet; a drift CROSSING a chunk boundary
   streams the entering column (the pre-fix "quiet inside window"
   behavior left void ahead); a single big jump streams exactly the
   new-window-minus-skip-set columns.

Wire conventions mirror tests/test_m3_chunks.py (0x14 position,
teleport_confirm varint(1), keep-alive acks). Chunk coords = the first
8 body bytes (big-endian int32 pair) — full format validation lives in
the M3 suite; here we only check WHICH columns arrive WHEN.

Usage:  ./slopcraft &   then   python3 tests/test_m3_stress.py [host] [port]
        (defaults 127.0.0.1 / 25565; the port comes from argv[2] — this
        suite does NOT read TARGET_PORT, unlike most of the wire suites,
        so `TARGET_PORT=N python3 tests/test_m3_stress.py` still hits
        25565. Pass the port as argv[2] to retarget it.)
"""
import socket
import struct
import sys
import threading
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 25565
RADIUS = 2

failures = []


def check(cond, msg):
    print(('[PASS] ' if cond else '[FAIL] ') + msg, flush=True)
    if not cond:
        failures.append(msg)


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


class Conn:
    def __init__(self, name):
        self.name = name
        self.s = socket.create_connection((HOST, PORT), timeout=10)
        self.buf = b''

    def send(self, data):
        self.s.sendall(data)

    def read_packet(self, timeout=None):
        if timeout is not None:
            self.s.settimeout(timeout)
        length = self._read_varint()
        payload = self._read_exact(length)
        pid, shift, i = 0, 0, 0
        while True:
            b = payload[i]
            i += 1
            pid |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
        return pid, payload[i:]

    def _read_varint(self):
        num, shift = 0, 0
        while True:
            while not self.buf:
                chunk = self.s.recv(65536)
                if not chunk:
                    raise ConnectionError('peer closed mid-varint')
                self.buf += chunk
            b = self.buf[0]
            self.buf = self.buf[1:]
            num |= (b & 0x7F) << shift
            if not b & 0x80:
                return num
            shift += 7
            if shift > 63:
                raise ValueError('varint overflow')

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError('peer closed mid-packet')
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    # ---- client-side flow (mirrors test_m3_chunks.py) ----

    def join(self):
        hs = varint(763) + string(HOST) + struct.pack('>H', PORT) + varint(2)
        self.send(packet(0x00, hs))
        self.send(packet(0x00, string(self.name) + b'\x00'))
        pids = []
        for _ in range(2):
            pid, _body = self.read_packet(timeout=10)
            pids.append(pid)
        # Set Compression omitted at threshold -1 — vanilla parity.
        if pids != [0x02, 0x28]:
            raise RuntimeError('login sequence wrong: %s' % pids)
        self.send(packet(0x00, varint(1)))          # teleport_confirm

    def move(self, x, y, z):
        self.send(packet(0x14, struct.pack('>dddB', x, y, z, 1)))

    def collect_chunks(self, want, timeout=15.0, quiet=1.5):
        """Collect up to `want` chunk packets, then sit `quiet` seconds.
        Returns {(cx, cz): body}. Raises on kick/close."""
        chunks = {}
        deadline = time.monotonic() + timeout
        quiet_until = None
        while time.monotonic() < deadline:
            try:
                pid, body = self.read_packet(timeout=0.5)
            except TimeoutError:
                if len(chunks) >= want and quiet_until is not None \
                        and time.monotonic() >= quiet_until:
                    break
                continue
            except ConnectionError:
                raise RuntimeError('server closed mid-stream')
            if pid == 0x24:
                cx, cz = struct.unpack_from('>ii', body, 0)
                if (cx, cz) in chunks:
                    raise RuntimeError('chunk (%d, %d) sent twice' % (cx, cz))
                chunks[(cx, cz)] = body
                quiet_until = time.monotonic() + quiet
            elif pid == 0x23:
                self.send(packet(0x12, body))
            elif pid == 0x1A:
                raise RuntimeError('kicked mid-stream')
        return chunks


def window(center):
    cx, cz = center
    return {(cx + dx, cz + dz)
            for dx in range(-RADIUS, RADIUS + 1)
            for dz in range(-RADIUS, RADIUS + 1)}


def scenario_concurrent():
    print('--- scenario 1: two concurrent clients ---', flush=True)
    results = {}

    def worker(name):
        try:
            c = Conn(name)
            c.join()
            results[name] = c.collect_chunks(25, timeout=15)
            c.close()
        except Exception as e:                      # noqa: BLE001
            results[name] = e

    t1 = threading.Thread(target=worker, args=('StressA',))
    t2 = threading.Thread(target=worker, args=('StressB',))
    t1.start()
    t2.start()
    t1.join(30)
    t2.join(30)
    ok = all(isinstance(results.get(n), dict) for n in ('StressA', 'StressB'))
    check(ok, 'both clients completed login + burst (%s)'
          % {n: type(r).__name__ for n, r in results.items()})
    if ok:
        a, b = results['StressA'], results['StressB']
        check(len(a) == 25 and len(b) == 25,
              'both got 25 chunks (%d / %d)' % (len(a), len(b)))
        check(set(a) == set(b) and all(a[k] == b[k] for k in a),
              'bursts byte-identical across connections')


def scenario_teleports():
    print('--- scenario 2: teleport-style jumps ---', flush=True)
    c = Conn('StressJump')
    try:
        c.join()
        first = c.collect_chunks(25)
        check(set(first) == window((0, 0)), 'initial burst = 5x5 around spawn')

        # Jump 1: x=800.5 -> chunk (50, 0). Old window x -2..2 has no
        # overlap with new x 48..52 -> 25 fresh chunks.
        c.move(800.5, 65.0, 8.0)
        j1 = c.collect_chunks(25)
        check(set(j1) == window((50, 0)),
              'jump to chunk (50,0): full 5x5 re-center (%d chunks, '
              '%d missing)' % (len(j1), len(window((50, 0)) - set(j1))))

        # Jump 2: z=-700.5 -> chunk (50, -44). New z -46..-42 does not
        # overlap old z -2..2 -> 25 fresh chunks.
        c.move(800.5, 65.0, -700.5)
        j2 = c.collect_chunks(25)
        check(set(j2) == window((50, -44)),
              'jump to chunk (50,-44): full 5x5 re-center (%d chunks)'
              % len(j2))

        # Jump 3: back to spawn chunk (0, 0). The skip-set is the OLD
        # window ((50,-44)±2), which does not overlap the spawn window,
        # so the full 5x5 is RE-SENT. Resending is legal (the client
        # overwrites with identical bytes) — this pins that behavior
        # and the byte-identity of the resend.
        c.move(2.5, 65.0, 2.5)
        j3 = c.collect_chunks(25)
        check(set(j3) == window((0, 0)),
              'jump back to spawn: spawn 5x5 re-sent (%d chunks)'
              % len(j3))
        check(all(j3[k] == first[k] for k in j3),
              're-sent spawn chunks byte-identical to the first burst')

        # Sanity: still alive and responsive — drift CROSSING to chunk
        # (1, 0) streams the entering column x=3 (5 chunks). (Within the
        # same chunk it would be quiet; crossing always streams the delta.)
        c.move(24.5, 65.0, 8.5)
        j4 = c.collect_chunks(25, quiet=1.5)
        check(set(j4) == {(3, z) for z in range(-2, 3)},
              'post-jump drift crossing to chunk (1,0): entering column '
              'x=3 (%d chunks)' % len(j4))
    except Exception as e:                          # noqa: BLE001
        check(False, 'teleport scenario: %r' % e)
    finally:
        c.close()


def scenario_drift():
    print('--- scenario 3: drift + single out-of-window jump ---',
          flush=True)
    c = Conn('StressDrift')
    try:
        c.join()
        first = c.collect_chunks(25)
        check(set(first) == window((0, 0)), 'initial burst = 5x5 around spawn')

        # Wiggle WITHIN chunk 0 (same chunk): quiet — window unchanged.
        c.move(12.5, 65.0, 8.5)
        d0 = c.collect_chunks(25, quiet=1.5)
        check(len(d0) == 0, 'drift within the same chunk: no new chunks')

        # Drift CROSSING to chunk (1, 0): a 1-chunk crossing streams the
        # one entering column x=3 (5 chunks).
        c.move(24.5, 65.0, 8.5)
        d1 = c.collect_chunks(25, quiet=1.5)
        check(set(d1) == {(3, z) for z in range(-2, 3)},
              'drift crossing to chunk (1,0): entering column x=3 '
              '(%d chunks)' % len(d1))

        # One big jump to chunk (6, 0): new window x 4..8 has zero
        # overlap with the skip-set (x -1..3 after the crossing) ->
        # exactly 25 chunks, cx 4..8.
        c.move(96.5, 65.0, 8.5)
        d2 = c.collect_chunks(25)
        check(set(d2) == window((6, 0)),
              'jump to chunk (6,0): exactly the new 5x5 (%d chunks, '
              'extra: %s)' % (len(d2), sorted(set(d2) - window((6, 0)))[:5]))
    except Exception as e:                          # noqa: BLE001
        check(False, 'drift scenario: %r' % e)
    finally:
        c.close()


def main():
    scenario_concurrent()
    scenario_teleports()
    scenario_drift()
    print()
    if failures:
        print('FAILURES: %d' % len(failures))
        for f in failures:
            print(' -', f)
        sys.exit(1)
    print('all stress checks passed')


if __name__ == '__main__':
    main()
