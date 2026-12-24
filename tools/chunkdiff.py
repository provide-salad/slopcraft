#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""chunkdiff.py — differential chunk-streaming probe: vanilla vs slopcraft.

Ground-truth investigation for "chunk streaming outside of render distance
appears to be incorrect". One identical session runs against BOTH servers:

  1. login dance (handshake -> login_start -> Login Success -> Join Game)
  2. confirm the server teleport (0x3c -> 0x00 + teleportId), record spawn
  3. slopcraft only: Client Information (0x08) with viewDistance 10, so its
     window radius matches vanilla's server view-distance (vanilla parses
     viewDistance but NEVER uses it — it streams at server.properties
     view-distance, which is 10 on the reference server)
  4. settle: collect every chunk column (0x24 x/z) the server streams
  5. walk +x one chunk (16 blocks) per position packet, 20 steps, recording
     per-step arrivals and the cumulative coverage
  6. walk back, recording whether the server RE-SENDS columns already held

Per step it computes the window the client NEEDS (all columns within
Chebyshev R=10 of the player's chunk) and the set the client is MISSING.
Vanilla keeps coverage tracking the player (a new column enters each step);
slopcraft's window+skip-set design stays silent inside the last window and
only streams a strip when the player's chunk leaves it — so chunks ahead of
the player are missing until re-center. The tables below make that exact.

usage:
  make                     # build the current binary first
  python3 tools/chunkdiff.py            # vanilla :25599 + scratch slopcraft
  VANILLA_PORT=... SLOP_PORT=... python3 tools/chunkdiff.py
"""
import os
import socket
import struct
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VANILLA_PORT = int(os.environ.get("VANILLA_PORT", "25599"))
SLOP_PORT = int(os.environ.get("SLOP_PORT", "25577"))
R = 10                      # both servers stream at radius 10 in this probe
WALK_STEPS = 20             # chunks walked in +x, then back
INIT_QUIET = 5.0            # seconds with no chunks => initial burst done
INIT_CAP = 60.0
STEP_QUIET = 1.5
STEP_CAP = 4.0


class Fail(Exception):
    pass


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
    def __init__(self, host, port):
        self.s = socket.create_connection((host, port), timeout=10)
        self.port = port
        self.buf = b""
        self.spawn = None          # (x, y, z) from the server teleport
        self.chunks = {}           # (cx, cz) -> first-seen step label
        self.resends = []          # (cx, cz) sent again after already held
        self.disconnect = None

    def send(self, data):
        self.s.sendall(data)

    def _read_varint(self):
        num = 0
        shift = 0
        while True:
            while not self.buf:
                chunk = self.s.recv(65536)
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
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError("peer closed mid-packet")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_packet(self, timeout=None):
        if timeout is not None:
            self.s.settimeout(timeout)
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

    def handle(self, pid, body, label):
        """One packet: route keep-alives/teleports, record chunk coords."""
        if pid == 0x24:
            cx, cz = struct.unpack_from(">ii", body, 0)
            if (cx, cz) in self.chunks:
                self.resends.append(((cx, cz), label))
            else:
                self.chunks[(cx, cz)] = label
            return True                       # a chunk arrived (resets quiet)
        if pid == 0x23:                       # keep-alive: echo
            self.send(packet(0x12, body))
        elif pid == 0x3c:                     # teleport: confirm + record
            x = struct.unpack_from(">d", body, 0)[0]
            y = struct.unpack_from(">d", body, 8)[0]
            z = struct.unpack_from(">d", body, 16)[0]
            tid_off = 24 + 4 + 4 + 1          # x,y,z + yaw,pitch + flags
            tid = 0
            shift = 0
            p = tid_off
            while True:
                b = body[p]
                p += 1
                tid |= (b & 0x7F) << shift
                if not b & 0x80:
                    break
                shift += 7
            self.spawn = (x, y, z)
            self.send(packet(0x00, varint(tid)))
        elif pid == 0x1a:                     # play Disconnect
            self.disconnect = body[:80].decode("utf-8", "replace")
        # play-state 0x00 (a genuine 1-byte vanilla packet observed in the
        # reference capture) is neither a chunk nor a disconnect — ignore it.
        return False

    def settle(self, quiet, cap, label):
        """Collect packets until `quiet` seconds pass with no chunk, or cap."""
        arrived = []
        t0 = time.monotonic()
        last_chunk = t0
        while time.monotonic() - t0 < cap:
            try:
                pid, body = self.read_packet(timeout=0.5)
            except TimeoutError:
                if time.monotonic() - last_chunk >= quiet:
                    break
                continue
            except ConnectionError:
                break
            if self.disconnect:
                raise Fail("server disconnected: %s" % self.disconnect)
            if self.handle(pid, body, label):
                arrived.append(struct.unpack_from(">ii", body, 0))
                last_chunk = time.monotonic()
        return arrived

    def login(self, name):
        hs = varint(763) + string("chunkdiff") + struct.pack(">H", self.port) + varint(2)
        self.send(packet(0x00, hs))
        self.send(packet(0x00, string(name) + b"\x00"))
        saw_join = False
        t0 = time.monotonic()
        while time.monotonic() - t0 < 15:
            try:
                pid, body = self.read_packet(timeout=5)
            except (TimeoutError, ConnectionError):
                raise Fail("login dance stalled")
            if self.disconnect:
                raise Fail("disconnect during login: %s" % self.disconnect)
            if pid == 0x02:
                continue                      # Login Success
            if pid == 0x28:
                saw_join = True
                break                         # Join Game — play state begins;
                                              # everything after is handled by
                                              # settle(), NOT here (a play-state
                                              # packet must not be read as a
                                              # login rejection)
            if pid == 0x23:
                self.send(packet(0x12, body))
                continue
            if pid == 0x00:
                raise Fail("login rejected: %s" % body[:60])
            # anything else in login state: tolerate
        if not saw_join:
            raise Fail("no Join Game")

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def client_information(vd):
    """C->S 0x08 Client Information — same bytes tests/test_m35 pins."""
    body = string("en_us")
    body += struct.pack(">b", vd)
    body += varint(0)          # chatVisibility FULL
    body += b"\x01"            # chat colors
    body += b"\x00"            # model customisation
    body += varint(0)          # main hand RIGHT
    body += b"\x01"            # text filtering
    body += b"\x01"            # allow listing
    return packet(0x08, body)


def window(cx, cz, r):
    return {(cx + dx, cz + dz)
            for dx in range(-r, r + 1)
            for dz in range(-r, r + 1)}


def run_session(host, port, name, send_client_info):
    c = Conn(host, port)
    try:
        c.login(name)
        if send_client_info:
            c.send(client_information(10))
        # initial settle: everything streamed at join
        c.settle(INIT_QUIET, INIT_CAP, "join")
        if c.spawn is None:
            raise Fail("no teleport (0x3c) from server")
        sx, sy, sz = c.spawn
        import math
        scx = math.floor(sx / 16.0)
        scz = math.floor(sz / 16.0)
        initial = dict(c.chunks)

        steps = []
        # walk +x
        for k in range(1, WALK_STEPS + 1):
            c.send(packet(0x14, struct.pack(">dddB", sx + 16.0 * k, sy, sz, 1)))
            arrived = c.settle(STEP_QUIET, STEP_CAP, "walk+%d" % k)
            steps.append((k, arrived))
        # walk back
        back = []
        for k in range(WALK_STEPS - 1, -1, -1):
            c.send(packet(0x14, struct.pack(">dddB", sx + 16.0 * k, sy, sz, 1)))
            arrived = c.settle(STEP_QUIET, STEP_CAP, "walk-%d" % k)
            back.append((k, arrived))
        return {
            "spawn": (sx, sy, sz),
            "spawn_chunk": (scx, scz),
            "initial": initial,
            "steps": steps,
            "back": back,
            "resends": c.resends,
            "disconnect": c.disconnect,
        }
    finally:
        c.close()


def bbox(cols):
    if not cols:
        return "empty"
    xs = [c[0] for c in cols]
    zs = [c[1] for c in cols]
    return "x[%d..%d] z[%d..%d] n=%d" % (min(xs), max(xs), min(zs), max(zs), len(cols))


def report(tag, sess):
    print("=" * 72)
    print("%s  spawn=(%.1f, %.1f, %.1f) spawn_chunk=%s"
          % (tag, sess["spawn"][0], sess["spawn"][1], sess["spawn"][2],
             sess["spawn_chunk"]))
    scx, scz = sess["spawn_chunk"]
    need = window(scx, scz, R)
    print("initial burst: %s" % bbox(sess["initial"]))
    print("  == full %dx%d window around spawn chunk? %s (missing %d)"
          % (2 * R + 1, 2 * R + 1, set(sess["initial"]) == need,
             len(need - set(sess["initial"]))))
    print("  -- per-step walk (+x) --")
    cum = set(sess["initial"])
    for k, arrived in sess["steps"]:
        cum |= set(arrived)
        pcx, pcz = scx + k, scz
        missing = window(pcx, pcz, R) - cum
        print("  step %+2d chunk(%3d,%d): +%3d arrivals, cumulative %3d, "
              "MISSING %3d %s"
              % (k, pcx, pcz, len(arrived), len(cum), len(missing),
                 ("e.g. " + str(sorted(missing)[:4])) if missing else ""))
    print("  -- walk back --")
    cum2 = set(sess["initial"])
    resend_seen = 0
    for k, arrived in sess["back"]:
        cum2 |= set(arrived)
        resend_seen += len([a for a in arrived if a in cum2])
        pcx, pcz = scx + k, scz
        missing = window(pcx, pcz, R) - cum2
        print("  step %+2d chunk(%3d,%d): +%3d arrivals, MISSING %3d"
              % (k, pcx, pcz, len(arrived), len(missing)))
    print("  resends (chunk sent again after already held): %d"
          % len(sess["resends"]))
    if sess["disconnect"]:
        print("  DISCONNECTED: %s" % sess["disconnect"])


def spawn_slopcraft(port):
    conf = "welcome_message = chunkdiff\n"
    fd, conf_path = __import__("tempfile").mkstemp(prefix="chunkdiff-", suffix=".conf")
    with os.fdopen(fd, "w") as f:
        f.write(conf)
    log = open(conf_path + ".log", "wb")
    proc = subprocess.Popen(
        [os.path.join(REPO, "slopcraft"), "-c", conf_path, str(port)],
        cwd=REPO, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise Fail("scratch slopcraft exited early (code %s)" % proc.returncode)
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.5)
            s.close()
            return proc, conf_path, log
        except OSError:
            time.sleep(0.1)
    raise Fail("scratch slopcraft never came up on %d" % port)


def main():
    r = subprocess.run(["make", "-s"], cwd=REPO, capture_output=True, text=True)
    if r.returncode != 0:
        print("make failed:\n%s\n%s" % (r.stdout, r.stderr))
        sys.exit(1)
    print("build ok")

    proc, conf_path, log = spawn_slopcraft(SLOP_PORT)
    try:
        van = run_session("127.0.0.1", VANILLA_PORT, "VanillaDiff", False)
        report("VANILLA REFERENCE (:%d)" % VANILLA_PORT, van)
        slop = run_session("127.0.0.1", SLOP_PORT, "SlopcraftDiff", True)
        report("SLOPCRAFT scratch (:%d, vd=10)" % SLOP_PORT, slop)
        print("=" * 72)
        print("DIFF SUMMARY (per +x walk step: arrivals / missing)")
        cumv, cums = set(van["initial"]), set(slop["initial"])
        print("  step | vanilla: arr / miss | slopcraft: arr / miss")
        for k, av in van["steps"]:
            cumv |= set(av)
            mv = len(window(van["spawn_chunk"][0] + k, van["spawn_chunk"][1], R) - cumv)
            as_ = dict(slop["steps"]).get(k, [])
            cums |= set(as_)
            ms = len(window(slop["spawn_chunk"][0] + k, slop["spawn_chunk"][1], R) - cums)
            print("  %+4d | %7d / %5d | %9d / %5d" % (k, len(av), mv, len(as_), ms))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        for p in (conf_path, log.name):
            try:
                os.unlink(p)
            except OSError:
                pass


if __name__ == "__main__":
    main()