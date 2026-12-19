#!/usr/bin/env python3
"""M7 script suite: the slp scripting layer on the wire.

Spawns its OWN slopcraft instance (port 25571) with
tests/fixtures/script_test.slp loaded via the config's `script` key —
the dev server on 25565 runs without a script, so the integration
needs a dedicated one. Every handler in the fixture has an observable
wire effect, pinned here:

  join    — say() to the joiner, and the `joins` global PERSISTS:
            the second client's welcome says "join #2"
  tick    — the once-per-second clock msg's players[0]
  chat    — "!ping" gets a private pong; a plain message gets none
  command — /build setblocks stone (0x0a) + msgs, /tp teleports
            (0x3c with the exact coords), /boom is a DELIBERATE
            runtime error: it must log "unknown variable" and the
            server must keep serving
  leave   — the room hears "<name> has left the server"
  kick    — /suicide -> 0x1a with the script's reason, then close

Plus the startup contract: a script that fails to parse, or a missing
script file, is a FATAL startup error (exit != 0, reason in the log) —
a silently disabled script is worse than a loud failure.

Run:  python3 tests/test_script.py     (no server needed; it spawns
      its own)
"""

import json
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_m4_blocks as tb      # noqa: E402  Conn, login, readers
import test_m6_survival as m6s   # noqa: E402  ScratchServer, REPO

check, Fail = tb.check, tb.Fail
REPO = m6s.REPO
FIXTURE = os.path.join(REPO, "tests", "fixtures", "script_test.slp")
SCRIPT_PORT = 25571
BAD_PORT = 25572

SRV = None   # the scratch server
A = B = None  # the two synthetic clients
FAILURES = 0


def passed(what):
    print("[PASS] %s" % what)


# ---------------- wire helpers ----------------

def read_vi(body, i):
    num = shift = 0
    while True:
        b = body[i]
        i += 1
        num |= (b & 0x7F) << shift
        if not b & 0x80:
            return num, i
        shift += 7


def str_field(s):
    m = s.encode("utf-8")
    return tb.varint(len(m)) + m


TAIL = (struct.pack(">q", 0) + struct.pack(">q", 0) +
        tb.varint(0) + b"\x00" * 4)  # signed-chat tail: all zeros


def chat_msg(c, s):
    """c2s 0x05 chat_message."""
    c.send(tb.packet(0x05, str_field(s) + TAIL))


def cmd(c, s):
    """c2s 0x04 chat_command."""
    c.send(tb.packet(0x04, str_field(s) + TAIL))


def chat_text(body):
    """s2c 0x64: the component JSON's "text" ("" when absent —
    translate-style components like join notices have none)."""
    n, i = read_vi(body, 0)
    try:
        return json.loads(body[i:i + n].decode("utf-8", "replace")).get(
            "text", "")
    except (ValueError, UnicodeDecodeError):
        return ""


def reason_text(body):
    """s2c 0x1a: the disconnect reason's "text"."""
    n, i = read_vi(body, 0)
    return json.loads(body[i:i + n].decode("utf-8", "replace")).get(
        "text", "")


def is_64_with(text):
    def pred(pid, body):
        return pid == 0x64 and chat_text(body) == text
    return pred


def collect_64(c, seconds):
    """Pump for `seconds`, return every 0x64's text seen (keep-alives
    answered on the fly)."""
    out = []
    deadline = time.monotonic() + seconds
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        try:
            pid, body = c.read_packet(timeout=left)
        except TimeoutError:
            break
        except ConnectionError:
            break
        if pid == 0x23:
            c.send(tb.packet(0x12, body))
            continue
        if pid == 0x64:
            out.append(chat_text(body))
    return out


# ---------------- scenarios ----------------

def sc_join_and_tick():
    """Join -> welcome (join #1); the tick clock fires within about a
    second and msg's the only player."""
    global A
    A = tb.Conn()
    tb.login_to_play(A, "ScriptA")
    tb.read_until(A, is_64_with("welcome ScriptA (join #1)"),
                  timeout=10, what="join welcome")
    passed("join: say() greeted the joiner")
    tb.read_until(A, is_64_with("tick"), timeout=3.5, what="tick msg")
    passed("tick: fires within ~1s and msg's players[0]")


def sc_second_client():
    """A second join proves globals persist across dispatches: the
    fixture's `joins` counter must now say #2 — and say() reaches the
    first client too."""
    global B
    B = tb.Conn()
    tb.login_to_play(B, "ScriptB")
    tb.read_until(B, is_64_with("welcome ScriptB (join #2)"),
                  timeout=10, what="second join welcome")
    passed("globals persist: second join says #2")
    tb.read_until(A, is_64_with("welcome ScriptB (join #2)"),
                  timeout=5, what="first client hears the welcome")
    passed("say() broadcasts to the room")


def sc_chat():
    chat_msg(A, "!ping hello")
    tb.read_until(A, is_64_with("pong ScriptA"), timeout=5, what="pong")
    passed("chat: '!ping ...' gets a private pong")
    chat_msg(A, "just talking")
    texts = collect_64(A, 1.5)
    check("pong ScriptA" not in texts,
          "chat: a plain message gets no pong", texts)
    passed("chat: a plain message gets no pong")


def sc_commands():
    cmd(A, "/build")
    tb.read_until(A,
                  lambda p, b: (p == 0x0a and
                                tb.block_update(b) == ((0, 64, 0), 1)),
                  timeout=5, what="stone 0x0a")
    passed("command: /build setblock stone -> 0x0a (0,64,0) state 1")
    tb.read_until(A, is_64_with("built"), timeout=5, what="built msg")
    passed("command: /build msg's 'built'")

    cmd(A, "/tp")
    pid, body = tb.read_until(A, lambda p, b: p == 0x3c, timeout=5,
                              what="teleport")
    x, y, z = struct.unpack_from(">ddd", body, 0)
    check((x, y, z) == (100.5, 70.0, 200.5),
          "command: /tp teleport -> 0x3c with the script's coords",
          (x, y, z))
    passed("command: /tp teleport -> 0x3c with the script's coords")


def sc_boom():
    """A handler that errors at runtime must log and NOT take the
    server (or the connection) down."""
    cmd(A, "/boom")
    time.sleep(0.6)
    cmd(A, "/build")
    tb.read_until(A,
                  lambda p, b: (p == 0x0a and
                                tb.block_update(b) == ((0, 64, 0), 1)),
                  timeout=5, what="build after boom")
    passed("runtime error: server still serves after a bad handler")
    with open(SRV.log.name, "rb") as f:
        logtxt = f.read().decode("utf-8", "replace")
    check("unknown variable 'zz'" in logtxt,
          "runtime error: logged through the host", logtxt[-400:])
    check("[script]" in logtxt, "runtime error: log line is script-prefixed",
          logtxt[-400:])
    passed("runtime error: logged through the host (with file:line)")


def sc_leave():
    A.close()
    tb.read_until(B, is_64_with("ScriptA has left the server"),
                  timeout=8, what="leave notice")
    passed("leave: the room hears the goodbye")


def sc_suicide():
    cmd(B, "/suicide")
    deadline = time.monotonic() + 5
    got = None
    while time.monotonic() < deadline:
        try:
            pid, body = B.read_packet(timeout=5)
        except ConnectionError:
            break
        if pid == 0x23:
            B.send(tb.packet(0x12, body))
            continue
        if pid == 0x1a:
            got = reason_text(body)
            break
    check(got == "script says bye",
          "kick: 0x1a carries the script's reason", got)
    passed("kick: 0x1a carries the script's reason")
    try:
        B.read_packet(timeout=5)
        raise Fail("connection still open after the disconnect")
    except (ConnectionError, TimeoutError):
        pass
    passed("kick: connection closed after the disconnect")


# ---------------- startup-contract scenarios ----------------

def run_bad_server(script_conf, frag, what):
    """Start a server that must REFUSE to boot; assert exit code and
    the logged reason."""
    fd, cpath = tempfile.mkstemp(prefix="slopcraft-bad-", suffix=".conf")
    with os.fdopen(fd, "w") as f:
        f.write(script_conf)
    logf = open(cpath + ".log", "wb")
    proc = None
    try:
        proc = subprocess.Popen(
            [os.path.join(REPO, "slopcraft"), "-c", cpath, str(BAD_PORT)],
            cwd=REPO, stdout=logf, stderr=subprocess.STDOUT)
        rc = proc.wait(timeout=10)
        logf.flush()
        with open(logf.name, "rb") as f:
            out = f.read().decode("utf-8", "replace")
        check(rc != 0, "%s: server exits non-zero" % what, "rc=%s" % rc)
        check(frag in out, "%s: failure reason in the log" % what,
              out[-400:])
        passed("%s: fatal startup, reason logged (%r)" % (what, frag))
    finally:
        if proc is not None:
            proc.kill()
        for p in (cpath, logf.name):
            try:
                os.unlink(p)
            except OSError:
                pass


def sc_fatal_parse():
    fd, spath = tempfile.mkstemp(prefix="slopcraft-bad-", suffix=".slp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("on join(p) { say(\"unterminated }\n")
        run_bad_server("script = %s\n" % spath, "unterminated string",
                       "parse error")
    finally:
        os.unlink(spath)


def sc_fatal_missing():
    run_bad_server("script = /nonexistent/nope.slp\n",
                   "cannot open script file", "missing script file")


# ---------------- runner ----------------

def main():
    global SRV, A, B, FAILURES
    if not os.path.exists(FIXTURE):
        raise Fail("fixture missing: %s" % FIXTURE)

    conf = "gamemode = creative\nscript = tests/fixtures/script_test.slp\n"
    SRV = m6s.ScratchServer(conf, SCRIPT_PORT)
    tb.PORT = SRV.port

    steps = [
        ("join+tick", sc_join_and_tick),
        ("second-client", sc_second_client),
        ("chat", sc_chat),
        ("commands", sc_commands),
        ("boom", sc_boom),
        ("leave", sc_leave),
        ("suicide", sc_suicide),
        ("fatal-parse", sc_fatal_parse),
        ("fatal-missing", sc_fatal_missing),
    ]
    for name, fn in steps:
        try:
            fn()
        except (Fail, ConnectionError, OSError, ValueError, struct.error,
                subprocess.TimeoutExpired) as e:
            print("[FAIL] (%s) %s" % (name, e))
            FAILURES += 1

    for c in (A, B):
        if c is not None:
            c.close()
    SRV.stop()
    tb.PORT = int(os.environ.get("TARGET_PORT", "25565"))

    if FAILURES:
        sys.exit("%d scenario(s) failed" % FAILURES)
    print("\nall M7 script checks passed")


if __name__ == "__main__":
    main()