#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M32 status suite: the server-list ping, script-owned — over the wire.

Every scenario spawns its own scratch server (port 25618) and runs a
vanilla-shaped server-list ping against it: handshake (next=1) ->
status request (STATUS 0x00) -> response -> ping (STATUS 0x01) -> pong
nonce echo. The M32 surface tested here:

    default     NO script: the response is the built-in JSON, pinned
                BYTE-EXACT (version / players / description / favicon +
                the exact wire framing) — M1..M31's bytes, unmoved by
                M32. The MOTD comes from the conf; "online" is the live
                connection count (the status connection counts itself);
                the favicon is parsed from src/favicon.h (the ground
                truth for the constant, so the pin never silently
                drifts from the build).
    claim       a script whose on-status handler returns a STRING: the
                claimed JSON goes out VERBATIM (tests/fixtures/
                script_status.slp's string, byte-exact), on BOTH
                engines (tree-walker + VM). The ping echo after it is
                still the mechanical C nonce echo.
    invalid     a script claiming INVALID JSON: the bridge refuses it,
                logs "invalid status JSON", and serves the default
                (fail-open — a script string bug never reaches a
                client; the chat_raw precedent).
    nonstring   a script whose handler returns a non-string (true): no
                claim — only a STRING return claims — the default
                serves.

The ping nonce echo (STATUS 0x01) stays mechanical C on every scenario:
a fixed 8-byte big-endian Long echoed verbatim (the real-client wire —
tests/test_faithful_ping.py carries the full client-shaped flow with
UI delays; this suite pins the response CONTENT).

Usage:  python3 tests/test_m32_status.py   (spawns its own servers)
"""
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_m4_chat as t          # noqa: E402  Fail, check, varint
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO, drop_script

check, Fail = t.check, t.Fail
REPO = m6s.REPO
FIXTURE = os.path.join(REPO, "tests", "fixtures", "script_status.slp")
FIXTURE_BAD = os.path.join(REPO, "tests", "fixtures", "script_status_bad.slp")
FIXTURE_NONSTRING = os.path.join(
    REPO, "tests", "fixtures", "script_status_nonstring.slp")
PORT = 25618   # free: above every wire-suite + mf-tool port (25610 is
               # mf_join_extras_slopcraft.js's; 25611 mf_late_join's)

# The JSON tests/fixtures/script_status.slp's handler returns, with the
# slp string escapes resolved — the exact bytes on the wire.
CLAIMED = ('{"version":{"name":"1.20.1","protocol":763},'
           '"players":{"max":7,"online":3},'
           '"description":{"text":"scripted MOTD"},'
           '"favicon":""}')

# The conf every scenario shares: a known MOTD + cap, so the default
# fallback pins are identical across scenarios.
BASE_CONF = "motd = M32 probe\nmax_players = 20\n"
MOTD = "M32 probe"
MAXP = 20

FAILURES = 0


# ---------------- raw-socket status-ping client ----------------

def read_vi(body, i):
    num = shift = 0
    while True:
        b = body[i]
        i += 1
        num |= (b & 0x7F) << shift
        if not b & 0x80:
            return num, i
        shift += 7


class StatusClient:
    """A raw-socket vanilla-shaped server-list ping client: handshake
    (next=1), status request, response read, ping, pong echo. One flush
    per packet, like the client's DataOutputStream (the faithful-ping
    discipline)."""

    def __init__(self, port):
        self.port = port
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b""

    def _read_varint(self):
        num = shift = 0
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

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError("peer closed mid-packet")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _send_packet(self, pid, body=b""):
        payload = t.varint(pid) + body
        self.s.sendall(t.varint(len(payload)) + payload)

    def read_packet(self):
        length = self._read_varint()
        payload = self._read_exact(length)
        pid, i = read_vi(payload, 0)
        return pid, payload[i:]

    def status_request(self):
        """handshake (next=1) + status request; returns the response's
        JSON bytes (the payload string, verbatim)."""
        addr = b"127.0.0.1"
        hs = (t.varint(763) + t.varint(len(addr)) + addr
              + struct.pack(">H", self.port) + t.varint(1))
        self._send_packet(0x00, hs)
        self._send_packet(0x00)  # status request: empty body
        pid, body = self.read_packet()
        check(pid == 0x00, "status response id", "got 0x%02x" % pid)
        slen, i = read_vi(body, 0)
        return body[i:i + slen]

    def ping(self):
        """STATUS 0x01 ping: epoch-millis nonce as a FIXED 8-byte
        big-endian Long (never a varlong — the shipped real-client bug);
        verifies the verbatim echo."""
        nonce = int(time.time() * 1000)
        self._send_packet(0x01, struct.pack(">q", nonce))
        pid, body = self.read_packet()
        check(pid == 0x01, "pong id", "got 0x%02x" % pid)
        check(len(body) == 8, "pong body is exactly 8 bytes", len(body))
        echo = struct.unpack(">q", body)[0]
        check(echo == nonce, "pong echoes nonce",
              "got %d, want %d" % (echo, nonce))

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


# ---------------- expected-default ground truth ----------------

def favicon_b64():
    """FAVICON_B64 parsed from src/favicon.h — the ground truth for the
    default status JSON (its quoted string literals, joined)."""
    with open(os.path.join(REPO, "src", "favicon.h")) as f:
        txt = f.read()
    m = re.search(r"FAVICON_B64\[\]\s*=(.*?);", txt, re.S)
    check(m is not None, "favicon.h exposes FAVICON_B64")
    return "".join(re.findall(r'"([^"]*)"', m.group(1)))


def default_json(online):
    """The built-in default response's JSON — the M1..M31 shape, with
    this suite's conf values. "online" is the live-connection count:
    the status connection counts itself, so a lone ping sees 1."""
    return ('{"version":{"name":"1.20.1","protocol":763},'
            '"players":{"max":%d,"online":%d},'
            '"description":{"text":"%s"},'
            '"favicon":"data:image/png;base64,%s"}'
            % (MAXP, online, MOTD, favicon_b64()))


# ---------------- scenarios ----------------

def scripted_server(fixture, engine=None):
    """A scratch server running `fixture` (copied into a temp dir — the
    VM engine writes its .slpbc cache beside the script, and the copy +
    cache are swept by drop_script)."""
    tmp = tempfile.mkdtemp(prefix="slopcraft-m32-")
    script = os.path.join(tmp, os.path.basename(fixture))
    shutil.copy(fixture, script)
    conf = BASE_CONF + "script = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    return srv, script


def sc_default():
    """No script: the built-in default JSON, byte-exact + ping echo."""
    srv = m6s.ScratchServer(BASE_CONF, PORT)
    try:
        c = StatusClient(PORT)
        js = c.status_request()
        want = default_json(1)
        check(js.decode("utf-8", "replace") == want,
              "default status JSON is byte-exact", js[:300])
        c.ping()
        c.close()
    finally:
        srv.stop()


def sc_claim(engine=None, what_prefix=""):
    """A script claiming the status JSON: verbatim on the wire (both
    engines) + the mechanical ping echo after it."""
    srv, script = scripted_server(FIXTURE, engine)
    try:
        c = StatusClient(PORT)
        js = c.status_request()
        check(js.decode("utf-8", "replace") == CLAIMED,
              what_prefix + "script-claimed status JSON is verbatim",
              js[:300])
        c.ping()
        c.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_invalid():
    """A script claiming INVALID JSON: refused + logged, default
    serves (fail-open)."""
    srv, script = scripted_server(FIXTURE_BAD)
    try:
        c = StatusClient(PORT)
        js = c.status_request()
        want = default_json(1)
        check(js.decode("utf-8", "replace") == want,
              "invalid claim falls open to the default", js[:300])
        c.ping()
        c.close()
        with open(srv.log.name, "rb") as f:
            logtxt = f.read().decode("utf-8", "replace")
        check("invalid status JSON" in logtxt,
              "the refusal is logged", logtxt[-400:])
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_nonstring():
    """A script whose status handler returns a non-string (true): no
    claim — the default serves."""
    srv, script = scripted_server(FIXTURE_NONSTRING)
    try:
        c = StatusClient(PORT)
        js = c.status_request()
        want = default_json(1)
        check(js.decode("utf-8", "replace") == want,
              "non-string claim does not claim — default serves",
              js[:300])
        c.ping()
        c.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


# ---------------- runner ----------------

def ensure_engines():
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout, r.stderr))


def main():
    global FAILURES
    ensure_engines()
    steps = [
        ("default",   sc_default),
        ("claim",     sc_claim),
        ("claim-vm",  lambda: sc_claim(engine="./libslpvm.so",
                                       what_prefix="vm: ")),
        ("invalid",   sc_invalid),
        ("nonstring", sc_nonstring),
    ]
    for name, fn in steps:
        try:
            fn()
            print("[PASS] %s" % name)
        except Fail as e:
            FAILURES += 1
            print("[FAIL] (%s) %s" % (name, e))
        except Exception as e:  # noqa: BLE001 — report, don't traceback
            FAILURES += 1
            print("[FAIL] (%s) unexpected %s: %s"
                  % (name, type(e).__name__, e))

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M32 status checks passed")


if __name__ == "__main__":
    main()