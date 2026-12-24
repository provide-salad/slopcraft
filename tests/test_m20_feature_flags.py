# SPDX-License-Identifier: GPL-3.0-or-later

"""M20 feature_flags test: over the wire.

Every scenario spawns its own scratch server (port 25594); the client
is a synthetic vanilla 1.20.1 that logs in. Vanilla 1.20.1 sends the
feature_flags advertisement (play 0x6b) exactly once at join — right
after Join Game, before the join-burst traffic (capture-proven against
vanilla 25599, /tmp/opencode/m20-cap/sequence.json idx 2:
`6b 01 11 "minecraft:vanilla"`, 20 bytes incl. the id).

The wire is the capture-proven shape (protocol-763.json
packet_feature_flags):

    {features: [count varint, feature string...]}

slopcraft's flag set IS the vanilla registry (vanilla parity): exactly
one flag, "minecraft:vanilla". Like declare_commands/declare_recipes
it rides OUTSIDE the strict join batch (test_m2/m5/m6 read that batch
byte-identical) and goes out right behind it — so the pinned batch
stays exactly as it was before M20, and 0x6b is the first packet after
the batch. UNCONDITIONAL: a vanilla server always announces its
feature flags, script or not (unlike the gated 0x10/0x6d).

Byte-exactness is proven TWO ways: an independent Python builder
(assembled from the protocol schema, NOT from the C code) reconstructs
the exact expected body and the actual body is compared byte-for-byte,
AND the actual body is parsed back and its structure asserted.

Scenarios:

  flags       — tree-walker engine: the five-packet join batch is
                followed IMMEDIATELY by one byte-exact 0x6b; the rest
                of the join stream carries no second 0x6b.
  vm-flags    — the same against libslpvm.so (the bytecode engine),
                byte-for-byte with the tree-walker.
  scriptless  — a server with NO script at all still sends the
                byte-exact 0x6b (the advertisement is unconditional —
                vanilla parity).

Usage:  python3 tests/test_m20_feature_flags.py   (spawns its own servers)
"""
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, packet, check
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO

check = t.check
Fail = t.Fail
PORT = 25594   # free across the suites (m19 uses 25593, m18 25591, m11 <= 25592)

FAILURES = 0

# The capture-proven flag set: vanilla 1.20.1 sends exactly one flag.
FEATURES = ["minecraft:vanilla"]

# The expected BODY (packet id stripped — read_packet removes it),
# built independently from the schema and cross-checked against the
# capture hex 6b 01 11 "minecraft:vanilla":
#   count varint 0x01 | string len 0x11 (17) | "minecraft:vanilla"
EXPECTED_BODY = bytes.fromhex("01116d696e6563726166743a76616e696c6c61")

# A script that loads but declares nothing (0x6b is script-independent;
# this scenario only proves the engine path).
SCRIPT_HELLO = """on join(p) { say("hello from m20") }
"""


def passed(what):
    print("[PASS] %s" % what)


# ---------------- independent wire builder ----------------

def w_varint(buf, v):
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            buf.append(b | 0x80)
        else:
            buf.append(b)
            return


def w_string(buf, s):
    sb = s.encode("utf-8")
    w_varint(buf, len(sb))
    buf.extend(sb)


def build_expected(features):
    """Reconstruct the feature_flags BODY from the protocol schema.
    Written from protocol-763.json, not from the C encoder — the oracle."""
    buf = bytearray()
    w_varint(buf, len(features))
    for f in features:
        w_string(buf, f)
    return bytes(buf)


# ---------------- independent wire parser ----------------

def rd_varint(body, i):
    r = 0
    s = 0
    while True:
        x = body[i]
        r |= (x & 0x7F) << s
        i += 1
        s += 7
        if not (x & 0x80):
            return r, i


def rd_string(body, i):
    n, i = rd_varint(body, i)
    s = body[i:i + n].decode("utf-8")
    return s, i + n


def parse_feature_flags(body):
    """A 0x6b body -> (list of flag strings, consumed offset)."""
    i = 0
    n, i = rd_varint(body, i)
    flags = []
    for _ in range(n):
        s, i = rd_string(body, i)
        flags.append(s)
    return flags, i


def collect_rest(c, quiet=1.5, timeout=20.0):
    """Read packets until the stream goes quiet, answering keep-alives.
    Returns the list of pids seen after the first 0x6b (chunks, chat,
    presence, keep-alives answered and not counted)."""
    pids = []
    deadline = time.monotonic() + timeout
    quiet_until = None
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            if quiet_until is not None and time.monotonic() >= quiet_until:
                break
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        quiet_until = time.monotonic() + quiet
        if pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
            continue
        if pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        pids.append(pid)                   # everything else: tolerated
    return pids


# ---------------- scenarios ----------------

def new_server(script_text=None, engine=None):
    conf = "gamemode = creative\n"
    script = None
    if script_text is not None:
        fd, script = tempfile.mkstemp(prefix="slopcraft-m20-", suffix=".slp")
        with os.fdopen(fd, "w") as f:
            f.write(script_text)
        conf += "script = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def sc_flags(engine=None, script_text=SCRIPT_HELLO, what_prefix=""):
    srv, script = new_server(script_text, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M20Flags")

        # The strict join batch first — unchanged by M20 (test_m2/m5/m6
        # pin it byte-identical; feature_flags rides OUTSIDE it).
        batch = m6s.read_batch(a, 5)
        check([p for p, _ in batch] == [0x0C, 0x3A, 0x3C, 0x5E, 0x34],
              what_prefix + "join batch shape unchanged "
              "(0x0c 0x3a 0x3c 0x5e 0x34)", str([p for p, _ in batch]))

        # ...and 0x6b is the VERY NEXT packet — right behind the batch.
        pid, body = a.read_packet(timeout=10)
        check(pid == 0x6B,
              what_prefix + "flags: feature_flags 0x6b immediately after "
              "the join batch", "got 0x%02x" % pid)

        # byte-exact against the independently-built expected body
        expected = build_expected(FEATURES)
        check(expected == EXPECTED_BODY,
              what_prefix + "flags: builder matches the capture hex",
              "builder %s vs capture %s" % (expected.hex(), EXPECTED_BODY.hex()))
        check(body == expected,
              what_prefix + "flags: body is byte-exact vs the schema-built "
              "expected (%d bytes)" % len(expected),
              "got %d bytes: %s" % (len(body), body.hex()))

        # parse back and assert the structure
        flags, consumed = parse_feature_flags(body)
        check(flags == FEATURES,
              what_prefix + "flags: one flag, 'minecraft:vanilla'",
              str(flags))
        check(consumed == len(body),
              what_prefix + "flags: body fully consumed",
              "%d of %d" % (consumed, len(body)))

        # exactly one 0x6b per join: the rest of the stream carries none
        rest = collect_rest(a)
        check(rest.count(0x6B) == 0,
              what_prefix + "flags: no second 0x6b in the rest of the join "
              "stream", "got %d more" % rest.count(0x6B))

        passed(what_prefix + "flags: 0x6b byte-exact (1 flag, "
               "'minecraft:vanilla', right behind the batch, exactly once)")
        a.close()
    finally:
        srv.stop()
        if script:
            m6s.drop_script(script)


def main():
    global FAILURES
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=m6s.REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout, r.stderr))
    steps = [
        ("flags", sc_flags),
        ("vm-flags", lambda: sc_flags(engine="./libslpvm.so",
                                      what_prefix="vm: ")),
        ("scriptless", lambda: sc_flags(script_text=None)),
    ]
    for name, fn in steps:
        try:
            fn()
        except Fail as e:
            FAILURES += 1
            print("[FAIL] %s: %s" % (name, e))
        except Exception as e:
            FAILURES += 1
            print("[FAIL] %s: unexpected %s: %s" % (name, type(e).__name__, e))
    if FAILURES:
        print("\n%d failure(s)" % FAILURES)
        return 1
    print("\nall M20 wire scenarios passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())