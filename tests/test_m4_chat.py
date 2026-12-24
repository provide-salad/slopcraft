# SPDX-License-Identifier: GPL-3.0-or-later

"""M4c test: chat on the wire.

Two+ synthetic clients; the server must rebroadcast chat as
ClientboundSystemChat (0x64: {string content (JSON component),
bool isActionBar}) to EVERY joined conn — the actor included.

Wire forms (decoded from the 1.20.1 jar + verified empirically
against the reference vanilla 1.20.1 server on :25599):

  Chat          c2s 0x05 {string message (readUtf(256)), then
                 signed-chat/session metadata: timestamp (8-byte
                 millis long), salt (long), signature (varint-length
                 bytes), acknowledged bitset}. The packet is
                 length-framed: the server reads the message and
                 drops the rest. This suite sends the empirically
                 derived tail (empty signature) for realism.
  ChatCommand   c2s 0x04 {string message (readUtf(256)), ...} —
                 same shape, the message is the "/command" text.
                 M6 gave commands semantics (list/say/help/unknown —
                 owned by test_m6_commands.py); this suite keeps the
                 parse-path checks: unknown -> red pair, cap kicks.
  SystemChat    s2c 0x64 {string content (JSON), bool isActionBar} —
                 the welcome-message path's own packet.

  readUtf(256) semantics (measured on the reference server):
    - wire byte count > 768 (256 chars * 3 UTF-8 bytes/char) ->
      DecoderException -> disconnect
    - decoded UTF-16 units > 256 -> "The received string length is
      longer than maximum allowed (300 > 256)" -> disconnect
    - 256 ASCII chars broadcast; 300 chars kicked.
  slopcraft mirrors both caps as graceful disconnects (0x1a + close).

Scenarios:

  echo    — A chats "hello world": A AND B receive 0x64 with
            {"text":"<Digger> hello world"}, isActionBar false.
  trim    — surrounding whitespace (<= 0x20) is trimmed; empty and
            whitespace-only messages are dropped (silence).
  escape  — quotes, backslash, newline, tab and a control byte all
            come out as valid JSON with no raw control bytes on the
            wire; json.loads round-trips exactly.
  cap     — the 256-char cap matrix: 256 ASCII accepted, 257 kicked;
            128 emoji (256 UTF-16 units) accepted, 129 kicked; 200
            CJK (600 bytes, 200 units) accepted; 300 CJK (900 bytes
            > 768) kicked by the byte precheck. Plus the worst-case
            ASSEMBLY: a 16-char name + 256 CJK (exactly 768 wire
            bytes, 256 units) accepted with every byte intact — the
            "<name> message" component's true worst case. Kicked
            conns get 0x1a (reason mentions "too long") then EOF.
  command — 0x04 "/spawn" is parsed + logged: no broadcast, no kick,
            the connection survives and can still chat; a 300-char
            command is kicked like an over-long chat.

Usage:  ./slopcraft &   then   python3 tests/test_m4_chat.py
"""
import json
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

    # --- M4c senders ---

    def chat(self, msg, tail=True):
        """c2s 0x05 {string message, ...signed-chat tail}."""
        m = msg.encode("utf-8")
        body = varint(len(m)) + m
        if tail:
            body += struct.pack(">q", 0)   # timestamp: millis long
            body += struct.pack(">q", 0)   # salt
            body += varint(0)              # signature: empty (unsigned)
            body += b"\x00" * 4            # acknowledged bitset
        self.send(packet(0x05, body))

    def chat_command(self, cmd, tail=True):
        """c2s 0x04 {string message, ...same tail}."""
        m = cmd.encode("utf-8")
        body = varint(len(m)) + m
        if tail:
            body += struct.pack(">q", 0)
            body += struct.pack(">q", 0)
            body += varint(0)
            body += b"\x00" * 4
        self.send(packet(0x04, body))


def handshake_login(c, name):
    hs = varint(763) + string("m4c.test") + struct.pack(">H", PORT) + varint(2)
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
            check(struct.unpack_from(">i", body, 0)[0] > 0,
                  "Join Game carries a positive entity id")
    # Set Compression is OMITTED at threshold -1 — vanilla parity (vanilla
    # sends the packet only when threshold >= 0; aligned 2026-12-19).
    check(pids == [0x02, 0x28],
          "login -> Login Success -> Join Game (no Set Compression at -1)",
          str(pids))
    c.send(packet(0x00, varint(1)))  # teleport_confirm


# ---------------- readers ----------------

def _pump(c, what):
    """One packet; keep-alives answered, 0x1a RETURNED (not raised) so
    the cap scenarios can assert on it."""
    try:
        pid, body = c.read_packet(timeout=0.5)
    except TimeoutError:
        return None
    except ConnectionError:
        raise Fail("server closed mid-stream (%s)" % what)
    if pid == 0x23:
        c.send(packet(0x12, body))
        return None
    return pid, body


def read_until(c, pred, timeout=20.0, what="packet"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = _pump(c, what)
        if got is None:
            continue
        pid, body = got
        if pred(pid, body):
            return pid, body
    raise Fail("timeout waiting for %s" % what)


def drain_welcome(c, what):
    """Consume the join-time 0x64 burst so later 0x64s can only be chat
    broadcasts. The burst is everything the server sends around join:
    the config welcome_message, M6 join notices, and any script
    greetings (example.slp's on-join say/msg) — all sent synchronously
    inside the join flow, so they land in one cluster. Drain until the
    cluster goes quiet (no 0x64 for DRAIN_QUIET_S), capped on the wait
    for the first one. (A single 0x64 drain — the pre-script behavior —
    misreads a script greeting as the first chat broadcast.)"""
    DRAIN_QUIET_S = 0.4
    first_deadline = time.monotonic() + 10.0
    quiet_until = None
    while True:
        now = time.monotonic()
        if quiet_until is not None and now >= quiet_until:
            return
        if quiet_until is None and now >= first_deadline:
            return
        got = _pump(c, what + " (join 0x64 drain)")
        if got is None:
            continue
        if got[0] == 0x64:
            quiet_until = time.monotonic() + DRAIN_QUIET_S


def parse_system_chat(body):
    """0x64 body -> (component object, is_action_bar). The component is
    a JSON chat object: player chat is {"text": ...}; M6 join/leave
    notices are vanilla's translate form ({"color","translate","with"}).
    """
    # {string content, bool isActionBar}
    n = 0
    shift = 0
    i = 0
    while True:
        b = body[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    check(i + n + 1 <= len(body), "0x64 body long enough for its fields",
          "%d vs %d" % (len(body), i + n + 1))
    comp = body[i:i + n]
    bar = body[i + n]
    obj = json.loads(comp.decode("utf-8"))
    check(isinstance(obj, dict) and ("text" in obj or "translate" in obj),
          "0x64 component is a chat object", obj)
    return obj, bar


def is_system_notice(obj):
    """M6 join/leave announcements ride the same 0x64 wire as player
    chat, in vanilla's translate-component form (captured 2026-12-16).
    System traffic: the chat suite skips them instead of failing."""
    return obj.get("translate") in ("multiplayer.player.joined",
                                    "multiplayer.player.left")


def expect_chat(c, expected_text, what, timeout=10.0):
    """The next PLAYER-chat 0x64 carries exactly expected_text (action
    bar false); join/leave notices are skipped (M6)."""
    deadline = time.monotonic() + timeout
    while True:
        pid, body = read_until(c, lambda pid, b: pid == 0x64,
                               timeout=max(0.1, deadline - time.monotonic()),
                               what=what)
        obj, bar = parse_system_chat(body)
        if is_system_notice(obj):
            continue
        text = obj.get("text", "")
        check(text == expected_text, "%s: chat text" % what,
              "got %r want %r" % (text, expected_text))
        check(bar == 0, "%s: not an action bar" % what, bar)
        return


def expect_silence_64(c, timeout=2.0, what=""):
    """No PLAYER-chat 0x64 may arrive in the window (other traffic,
    including M6 join/leave notices, tolerated)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = _pump(c, what or "chat silence")
        if got is None:
            continue
        if got[0] == 0x64:
            # (parse the body only when it IS a 0x64 — eager detail
            # formatting here would call parse_system_chat on chunks)
            obj = parse_system_chat(got[1])[0]
            if is_system_notice(obj):
                continue
            check(False, "%s: unexpected system chat %r"
                  % (what or "", obj))


def expect_kick(c, what, timeout=10.0):
    """0x1a whose reason mentions 'too long', then EOF."""
    pid, body = read_until(c, lambda pid, b: pid == 0x1A,
                           timeout=timeout, what=what + " (disconnect)")
    n = 0
    shift = 0
    i = 0
    while True:
        b = body[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    reason = json.loads(body[i:i + n].decode("utf-8"))
    check("too long" in reason.get("text", "").lower(),
          "%s: disconnect reason mentions the cap" % what, reason)
    # ...and the connection is then closed.
    deadline = time.monotonic() + 3.0
    closed = False
    while time.monotonic() < deadline and not closed:
        try:
            c.read_packet(timeout=1.0)
        except (ConnectionError, TimeoutError):
            closed = True
    check(closed, "%s: server closed after the disconnect" % what)


# ---------------- scenarios ----------------

def sc_echo():
    """A chats: A AND B receive the 0x64 broadcast."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "Digger")
        login_to_play(b, "Watcher")
        drain_welcome(a, "echo/A")
        drain_welcome(b, "echo/B")

        a.chat("hello world")
        expect_chat(a, "<Digger> hello world", "echo/actor")
        expect_chat(b, "<Digger> hello world", "echo/peer")
        print("[PASS] echo: 0x64 {\"text\":\"<Digger> hello world\"} to "
              "actor AND peer, action bar false")
    finally:
        a.close()
        b.close()


def sc_trim():
    """Whitespace is trimmed; empty/whitespace-only messages dropped."""
    a = Conn()
    try:
        login_to_play(a, "Trim")
        drain_welcome(a, "trim")

        a.chat("  spaced  ")
        expect_chat(a, "<Trim> spaced", "trim/leading+trailing")

        a.chat("   ")
        expect_silence_64(a, 2.0, "trim/whitespace-only")
        a.chat("")
        expect_silence_64(a, 2.0, "trim/empty")
        a.chat("\t\n\r ")
        expect_silence_64(a, 2.0, "trim/control-whitespace")
        print("[PASS] trim: whitespace trimmed both ends; empty, "
              "whitespace-only and control-whitespace messages silent")
    finally:
        a.close()


def sc_escape():
    """JSON escaping holds for quotes/backslash/newline/tab/control."""
    a = Conn()
    try:
        login_to_play(a, "Esc")
        drain_welcome(a, "escape")

        msg = 'a"b\\c\nd\tf\x01g'
        a.chat(msg)
        # The raw component must be valid JSON with NO raw control
        # bytes, and every dangerous character escaped.
        pid, body = read_until(a, lambda pid, b: pid == 0x64,
                               timeout=10.0, what="escape")
        n = 0
        shift = 0
        i = 0
        while True:
            bb = body[i]
            i += 1
            n |= (bb & 0x7F) << shift
            if not bb & 0x80:
                break
            shift += 7
        comp = body[i:i + n]
        check(all(x >= 0x20 for x in comp),
              "escape: no raw control bytes in the JSON", comp)
        for esc in (b'\\"', b"\\\\", b"\\n", b"\\t", b"\\u0001"):
            check(esc in comp, "escape: %s present on the wire"
                  % esc.decode(), comp)
        obj, _ = parse_system_chat(body)
        text = obj["text"]
        check(text == "<Esc> " + msg, "escape: json round-trip",
              repr(text))
        print('[PASS] escape: quotes, backslash, \\n, \\t, \\u0001 all '
              'escaped, no raw control bytes, json.loads round-trips')
    finally:
        a.close()


EMOJI = "\U0001F600"   # 4-byte UTF-8, 2 UTF-16 units each
CJK = "你"             # 3-byte UTF-8, 1 unit each


def _cap_case(name, msg, expect):
    """Fresh conn, login, drain, send msg, assert broadcast or kick."""
    c = Conn()
    try:
        login_to_play(c, name)
        drain_welcome(c, name)
        c.chat(msg)
        if expect == "accepted":
            expect_chat(c, "<%s> %s" % (name, msg), "cap/%s" % name)
        else:
            expect_kick(c, "cap/%s" % name)
    finally:
        c.close()


def sc_cap():
    """The 256-char cap matrix, in UTF-16 units and wire bytes."""
    # 256 ASCII chars = 256 bytes, 256 units -> accepted (boundary).
    _cap_case("Cap256", "A" * 256, "accepted")
    # 257 ASCII -> over the char cap -> kicked.
    _cap_case("Cap257", "A" * 257, "kicked")
    # 128 emoji = 512 bytes but 256 units (surrogate pairs) -> accepted:
    # the cap counts CHARACTERS, not bytes.
    _cap_case("CapE128", EMOJI * 128, "accepted")
    # 129 emoji = 516 bytes, 258 units -> kicked.
    _cap_case("CapE129", EMOJI * 129, "kicked")
    # 200 CJK = 600 bytes, 200 units -> accepted.
    _cap_case("CapC200", CJK * 200, "accepted")
    # 300 CJK = 900 bytes > the 768-byte precheck -> kicked.
    _cap_case("CapC300", CJK * 300, "kicked")
    # Worst-case ASSEMBLY: 16-char name + 256 CJK = exactly 768 wire
    # bytes and 256 UTF-16 units -> accepted, and the broadcast keeps
    # EVERY byte. "<" + 16 + "> " + 768 + NUL = 788 is the assembled
    # component's true worst case; the scratch buffer was once one
    # byte short and truncated the last message byte (invalid UTF-8
    # on the wire). Both inputs are legal vanilla-wise, so this is a
    # real-client-reachable path, not a synthetic one.
    _cap_case("SixteenCharNames", CJK * 256, "accepted")
    print("[PASS] cap: 256 ASCII / 128 emoji / 200 CJK / 16-char-name+"
          "256-CJK (768-byte worst case) accepted; 257 ASCII / 129 "
          "emoji / 300 CJK (byte precheck) kicked with 0x1a + EOF")


def sc_command():
    """0x04 is parsed; M6 gave commands their semantics (the shapes are
    owned by test_m6_commands.py). Here: an unknown command gets
    vanilla's red pair and the connection survives; the cap still
    kicks."""
    a = Conn()
    try:
        login_to_play(a, "Cmd")
        drain_welcome(a, "command")

        a.chat_command("/spawn")
        # "/spawn" is stripped to "spawn" — unknown to slopcraft, so
        # vanilla's two-message red pair (private to the sender).
        deadline = time.monotonic() + 2.0
        pair = []
        while time.monotonic() < deadline:
            got = _pump(a, "command/red-pair")
            if got and got[0] == 0x64:
                pair.append(parse_system_chat(got[1])[0])
        check(len(pair) == 2, "command: unknown -> the red pair",
              len(pair))
        # ...and the connection is still healthy:
        a.chat("still here")
        expect_chat(a, "<Cmd> still here", "command/conn survives")

        # An over-long command hits the same cap as chat.
        a.chat_command("/x" + "y" * 300)
        expect_kick(a, "command/over-long")
        print("[PASS] command: unknown -> red pair, conn survives; "
              "300-char command kicked")
    finally:
        a.close()


def main():
    scenarios = [("echo", sc_echo), ("trim", sc_trim),
                 ("escape", sc_escape), ("cap", sc_cap),
                 ("command", sc_command)]
    failures = 0
    t0 = time.monotonic()
    print("--- M4c chat suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (Fail, ConnectionError, OSError, ValueError, struct.error) as e:
            print("[FAIL] (%s) %s" % (name, e))
            failures += 1
    print("")
    if failures:
        sys.exit("%d scenario(s) failed" % failures)
    print("all M4c checks passed (%.0fs)" % (time.monotonic() - t0))


if __name__ == "__main__":
    main()