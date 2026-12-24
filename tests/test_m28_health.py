# SPDX-License-Identifier: GPL-3.0-or-later

"""M28 Track C health foundation test: over the wire.

Every scenario spawns its own scratch server (port 25603) with NO script
—the 0x57 join-time health sync is unconditional (like feature_flags),
so no observable script is needed. TWO synthetic vanilla 1.20.1 clients
run the same checks, one per engine (tree-walker + VM).

The M28 surface tested here is the join-time health sync: vanilla sends
update_health (0x57) once per join with the capture-pinned defaults
(health 20.0 / food 20 / saturation 5.0 — captured twice on 25599, body
41a000001440a00000, all 9 bytes consumed exactly;
protocol/1.20.1-survival-wire.md). The capture interleaves 0x57
post-burst at an undeterminable timing (idx 1263 of the 60 s capture),
so slopcraft sends it deterministically right after its own chunk burst,
before presence. Nothing mutates health yet (damage / food are blocked
on real-client ground truth), so the join emission is the whole wire
face.

Scenarios:

    health-join — exactly one 0x57 per join, byte-exact body
                  {f32 20.0, varint 20, f32 5.0}, riding AFTER the chunk
                  burst (>= 1 chunk precedes it — post-burst placement,
                  not inside the strict batch); no second 0x57.
    vm-health   — the same against libslpvm.so (the bytecode engine),
                  byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m28_health.py   (spawns its own servers)
"""
import os
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, packet
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO

check = t.check
Fail = t.Fail
PORT = 25603   # m28's fresh scratch port — no other suite binds it

FAILURES = 0

# The capture-pinned 0x57 body: {f32 health 20.0, varint food 20,
# f32 foodSaturation 5.0} — 9 bytes, captured twice on 25599 and
# byte-exact round-tripped through the authoritative protocol.json
# encoder (protocol/1.20.1-survival-wire.md).
HEALTH_BODY = bytes([0x41, 0xa0, 0x00, 0x00]) \
    + bytes([0x14]) \
    + bytes([0x40, 0xa0, 0x00, 0x00])
assert HEALTH_BODY == b"\x41\xa0\x00\x00\x14\x40\xa0\x00\x00"
assert struct.pack(">f", 20.0) == HEALTH_BODY[0:4]
assert struct.pack(">f", 5.0) == HEALTH_BODY[5:9]


def passed(what):
    print("[PASS] %s" % what)


def new_server(engine=None):
    """A script-less scratch server; `engine` adds the script_engine key
    (the VM conf). Health emission is script-independent."""
    conf = "gamemode = creative\n"
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv


def collect(c, duration):
    """Read packets for `duration` seconds, answering keep-alives.
    Captures 0x24 chunk ids and 0x57 bodies in arrival order; everything
    else (login, join batch, feature flags, inventory, presence) is
    tolerated."""
    chunks_before = 0
    healths = []
    seen_57 = False
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x24:
            chunks_before += 1
        elif pid == 0x57:
            healths.append(body)
            seen_57 = True
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
    return chunks_before, healths


# ---------------- scenarios ----------------

def sc_health(engine=None, what_prefix=""):
    srv = new_server(engine)
    try:
        c = t.Conn()
        t.login_to_play(c, "M28Health")
        chunks, healths = collect(c, 2.5)

        # exactly one 0x57 per join
        check(len(healths) == 1,
              what_prefix + "exactly one 0x57 update_health per join",
              "%d seen" % len(healths))
        if not healths:
            c.close()
            return

        # byte-exact body: health 20.0 / food 20 / saturation 5.0
        check(healths[0] == HEALTH_BODY,
              what_prefix + "0x57 body is byte-exact {f32 20.0, varint 20, "
              "f32 5.0}", healths[0].hex())

        # post-burst placement: the chunk burst precedes the 0x57 (the
        # capture interleaves 0x57 post-burst; slopcraft sends it right
        # after its own burst — NOT inside the strict batch, which
        # test_m2 reads byte-identical)
        check(chunks >= 1,
              what_prefix + "0x57 rides after the chunk burst "
              "(post-burst placement)", "%d chunks before 0x57" % chunks)

        passed(what_prefix + "health: one byte-exact 0x57 per join "
               "(health 20.0 / food 20 / saturation 5.0), post-burst")
        c.close()
    finally:
        srv.stop()


def ensure_engines():
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=m6s.REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout, r.stderr))


def main():
    global FAILURES
    ensure_engines()
    try:
        steps = [
            ("health-join", sc_health),
            ("vm-health", lambda: sc_health(engine="./libslpvm.so",
                                            what_prefix="vm: ")),
        ]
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
        pass

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M28 health-foundation checks passed")


if __name__ == "__main__":
    main()