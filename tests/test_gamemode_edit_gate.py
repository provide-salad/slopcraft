# SPDX-License-Identifier: GPL-3.0-or-later

"""Gamemode edit-gate test: adventure/spectator cannot place or break.

Vanilla's world-edit rules are gamemode-gated (minecraft.wiki "Adventure"
+ "Spectator"):

  * ADVENTURE — players "cannot directly destroy any blocks with any tools
    or place any blocks" (they interact, but not edit). Fall damage and
    hunger still apply (adventure is survival-like), but block edits are
    refused.
  * SPECTATOR — the player observes the world "without interacting with it
    in any way": no place, no break, no interaction.
  * SURVIVAL / CREATIVE — may edit (survival: timed break + consumption;
    creative: instant, no consumption).

This suite pins the SERVER-SIDE gate over the wire: on adventure/spectator
scratch servers, a placement (block_place 0x31) and a dig (block_dig 0x1d)
must produce NO block_change (0x0a) — no edit, no broadcast, no resync —
while survival/creative positive controls prove the gate is not
over-broad. Each scenario spawns its own scratch server (port 25606); the
gate scenarios run on BOTH script engines (tree-walker + VM) so the C
handler gate is proven engine-independent.

The block_change shape (0x0a: packed-long BlockPos + varint block-state id)
is the capture-pinned one the existing edit suites (test_m5_inventory,
test_m6_survival) already pin; this suite only pins WHO may trigger it.

Usage:  python3 tests/test_gamemode_edit_gate.py   (spawns its own servers)
"""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m5_inventory as t          # noqa: E402  Conn, helpers, STONE/DIRT
import test_m6_survival as m6s         # noqa: E402  ScratchServer, join_and_check

check = t.check
Fail = t.Fail
PORT = 25606   # this suite's fresh scratch port — no other suite binds it

FAILURES = 0


def passed(what):
    print("[PASS] %s" % what)


def drain_join(c, seconds=3.0):
    """Read the join-flow chunk burst so the edit we send is the only
    thing that can produce a block_change."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        t._pump(c, "join drain")


def expect_no_block_change(c, duration, what):
    """Assert NO block_change (0x0a) arrives within `duration` seconds.
    Answers keep-alives; fails on any block change or a disconnect."""
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        got = t._pump(c, what)
        if got is None:
            continue
        pid, body = got
        if pid == 0x0a:
            pos, state = t.block_update(body)
            raise Fail("unexpected block_change %s state %d (%s)"
                       % (pos, state, what))


# ---------------- gate scenarios (adventure / spectator: edits refused) ----

def sc_adv_place(srv):
    """Adventure: a placement is ignored — no block_change broadcast."""
    t.PORT = srv.port
    c = t.Conn()
    try:
        m6s.join_and_check(c, "AdvPlace", 2)   # Join Game gameMode == 2
        drain_join(c)
        c.set_carried(2)                        # dirt
        c.use_item_on(13, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        expect_no_block_change(c, 3.0, "adventure placement")
        passed("adventure: placement ignored (no block_change)")
    finally:
        c.close()


def sc_adv_break(srv):
    """Adventure: a dig is ignored — no block_change, no resync."""
    t.PORT = srv.port
    c = t.Conn()
    try:
        m6s.join_and_check(c, "AdvBreak", 2)
        drain_join(c)
        c.player_action(0, 12, 63, 8)           # START_DESTROY_BLOCK
        c.player_action(2, 12, 63, 8)           # STOP_DESTROY_BLOCK
        expect_no_block_change(c, 3.0, "adventure break")
        passed("adventure: break ignored (no block_change, no resync)")
    finally:
        c.close()


def sc_spec_place(srv):
    """Spectator: a placement is ignored — no block_change broadcast."""
    t.PORT = srv.port
    c = t.Conn()
    try:
        m6s.join_and_check(c, "SpecPlace", 3)   # Join Game gameMode == 3
        drain_join(c)
        c.set_carried(2)
        c.use_item_on(13, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        expect_no_block_change(c, 3.0, "spectator placement")
        passed("spectator: placement ignored (no block_change)")
    finally:
        c.close()


def sc_spec_break(srv):
    """Spectator: a dig is ignored — no block_change, no resync."""
    t.PORT = srv.port
    c = t.Conn()
    try:
        m6s.join_and_check(c, "SpecBreak", 3)
        drain_join(c)
        c.player_action(0, 12, 63, 8)
        c.player_action(2, 12, 63, 8)
        expect_no_block_change(c, 3.0, "spectator break")
        passed("spectator: break ignored (no block_change, no resync)")
    finally:
        c.close()


# ---------------- positive controls (survival / creative: edits allowed) ---

def sc_surv_place(srv):
    """Survival control: a placement DOES broadcast block_change — proves
    the gate is not over-broad (consumption is silent, the broadcast is
    the capture-pinned 0x0a)."""
    t.PORT = srv.port
    c = t.Conn()
    try:
        m6s.join_and_check(c, "SurvPlace", 0)   # Join Game gameMode == 0
        drain_join(c)
        c.set_carried(2)                        # dirt
        c.use_item_on(13, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        t.wait_bu(c, (13, 65, 8), t.DIRT,
                  what="survival placement control")
        passed("survival: placement broadcasts block_change (gate open)")
    finally:
        c.close()


def sc_crea_break(srv):
    """Creative control: a dig breaks instantly — proves the break gate is
    not over-broad (creative broadcasts air 0x0a on START)."""
    t.PORT = srv.port
    c = t.Conn()
    try:
        m6s.join_and_check(c, "CreaBreak", 1)   # Join Game gameMode == 1
        drain_join(c)
        c.player_action(0, 12, 63, 8)           # START -> instant break
        t.wait_bu(c, (12, 63, 8), 0,
                  what="creative break control")
        passed("creative: instant break broadcasts air (gate open)")
    finally:
        c.close()


# ---------------- runner ----------------

def run_scenario(srv, fn):
    """Run one scenario against `srv`, counting failures without aborting
    the rest of the suite (a wedged scenario is reported, not fatal)."""
    global FAILURES
    try:
        fn(srv)
    except Fail as e:
        FAILURES += 1
        print("[FAIL] %s" % e)
        print("--- scratch server log tail ---")
        print(srv._log_tail())
    except Exception as e:  # noqa: BLE001 — report, don't traceback
        FAILURES += 1
        print("[FAIL] unexpected %s: %s" % (type(e).__name__, e))
        print("--- scratch server log tail ---")
        print(srv._log_tail())


def run_gate(gamemode, engine, scenarios):
    """Spawn one scratch server in `gamemode` (+ optional VM engine) and
    run the listed scenarios against it."""
    conf = "gamemode = %s\n" % gamemode
    if engine:
        conf += "script_engine = %s\n" % engine
    # join_and_check waits for the welcome chat (0x64), so the scratch
    # server needs a welcome message (same shape as the m6 suite conf).
    conf += "welcome_message = Welcome to the edit-gate test\n"
    srv = m6s.ScratchServer(conf, PORT)
    try:
        for fn in scenarios:
            run_scenario(srv, fn)
    finally:
        srv.stop()


def ensure_engines():
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=m6s.REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout, r.stderr))


def main():
    ensure_engines()
    # Gate scenarios on the default (tree-walker) engine.
    run_gate("adventure", None, [sc_adv_place, sc_adv_break])
    run_gate("spectator", None, [sc_spec_place, sc_spec_break])
    # Positive controls: survival + creative may edit.
    run_gate("survival", None, [sc_surv_place])
    run_gate("creative", None, [sc_crea_break])
    # VM-engine variants: the gate is C-handler code, engine-independent.
    run_gate("adventure", "./libslpvm.so", [sc_adv_place])
    run_gate("spectator", "./libslpvm.so", [sc_spec_break])

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall gamemode edit-gate checks passed")


if __name__ == "__main__":
    main()