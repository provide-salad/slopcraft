# SPDX-License-Identifier: GPL-3.0-or-later

"""M6 test: survival mode on the wire.

The "gamemode" config key (M6) picks the Join Game gameMode byte —
0 survival, 1 creative (the pre-M6 hardcoded value). Survival is the
client's own logic hanging off that byte: health/hunger HUD, no
creative flight. Since the break-time gate landed, survival digs are
server-validated too: 0x1d START records the target, the matching
STOP only destroys after the block's hand-break time (vanilla's
hardness formula, 200 ms latency slack) has elapsed; creative stays
instant. (Still no tools, drops, damage, or hunger — v1 cuts,
documented in packets.c.)

The gamemode byte appears in TWO packets that must agree:
  Join Game        s2c 0x28 {i32 entityId, bool isHardcore, u8 gameMode, ...}
  PlayerInfoUpdate s2c 0x3a {i8 action=63, varint 1, uuid, profile,
                             props, chatSession, varint GAMEMODE, ...}
(others see it too via the join-broadcast PlayerInfoUpdate).

Scenarios:

  survival_join  — a second server instance started with
                   "gamemode = survival" on a scratch port: Join Game
                   carries gameMode 0, the join batch's 0x3a carries
                   gameMode 0, and the rest of the join flow (batch
                   shape, inventory, welcome) is unchanged.
  survival_play  — on that instance: a too-fast dig (START + STOP
                   100 ms later) is rejected with a 0x0a resync of
                   the current state, a timed dig (STOP past the
                   750 ms dirt time) broadcasts 0x0a air, and the
                   carry-slot switch (0x28) + place (0x31) still
                   broadcast the held block.
  default_creative — the main dev server (TARGET_HOST/TARGET_PORT,
                   default config) still joins with gameMode 1: the
                   key's default must not change existing behavior.

Usage:  ./slopcraft &   then   python3 tests/test_m6_survival.py
        (the survival instance is started/stopped by this script;
         TARGET_PORT must be free of the scratch port 25597)
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m5_inventory as t  # noqa: E402  (wire helpers + Conn)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH_PORT = 25597

check = t.check
Fail = t.Fail


def drop_script(script):
    """Remove a temp .slp script AND the VM engine's bytecode cache beside
    it. libslpvm.so writes <script>.slpbc next to the script at load time
    (the M13 disk cache); the tree-walker engine never writes it, so the
    sibling may not exist. Best-effort on both — cleanup must not raise,
    and a leaked .slpbc is a per-run /tmp leak this helper exists to end.
    """
    for p in (script, script + ".slpbc"):
        try:
            os.unlink(p)
        except OSError:
            pass


class ScratchServer:
    """A second slopcraft instance with its own config file."""

    def __init__(self, conf_text, port):
        fd, self.conf = tempfile.mkstemp(prefix="slopcraft-m6-", suffix=".conf")
        with os.fdopen(fd, "w") as f:
            f.write(conf_text)
        self.port = port
        self.log = open(self.conf + ".log", "wb")
        self.proc = subprocess.Popen(
            [os.path.join(REPO, "slopcraft"), "-c", self.conf, str(port)],
            cwd=REPO, stdout=self.log, stderr=subprocess.STDOUT)
        self._wait_up()

    def _wait_up(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise Fail("scratch server exited early (code %s) — log:\n%s"
                           % (self.proc.returncode, self._log_tail()))
            try:
                s = socket.create_connection(("127.0.0.1", self.port), 0.5)
                s.close()
                return
            except OSError:
                time.sleep(0.1)
        raise Fail("scratch server never came up on %d — log:\n%s"
                   % (self.port, self._log_tail()))

    def _log_tail(self):
        try:
            with open(self.log.name, "rb") as f:
                return f.read().decode("utf-8", "replace")[-2000:]
        except OSError:
            return "(no log)"

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for p in (self.conf, self.log.name):
            try:
                os.unlink(p)
            except OSError:
                pass


# ---------------- packet readers ----------------

def read_batch(c, n=5):
    """The join-sequence batch: n packets, returned as (pid, body)[]."""
    out = []
    for _ in range(n):
        out.append(c.read_packet(timeout=10))
    return out


def parse_player_info_gamemode(body):
    """0x3a action-63 entry gamemode: skip action, count, uuid, profile,
    props, chatSession — the next VarInt is the gamemode."""
    i = 0
    action = body[i]
    i += 1
    check(action == 63, "player_info action is 63", action)
    count = 0
    shift = 0
    while True:
        b = body[i]
        i += 1
        count |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    check(count == 1, "one player_info entry", count)
    i += 16                          # uuid
    slen = 0
    shift = 0
    while True:                      # profile name
        b = body[i]
        i += 1
        slen |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    i += slen
    while True:                      # profile properties: zero
        b = body[i]
        i += 1
        if not b & 0x80:
            break
    i += 1                           # chatSession option: absent
    gm = 0
    shift = 0
    while True:
        b = body[i]
        i += 1
        gm |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    return gm


def join_and_check(c, name, expect_gamemode):
    """login_to_play + Join Game gamemode + batch shape + 0x3a gamemode."""
    t.handshake_login(c, name)
    # login flow: Login Success, Join Game (Set Compression omitted at -1)
    pids = []
    join_game = None
    for _ in range(2):
        pid, body = c.read_packet(timeout=10)
        pids.append(pid)
        if pid == 0x28:
            join_game = body
    # Set Compression omitted at threshold -1 — vanilla parity.
    check(pids == [0x02, 0x28], "login flow pids (no Set Compression at -1)",
          str(pids))
    gm = join_game[5]  # i32 entityId, bool isHardcore, u8 gameMode
    check(gm == expect_gamemode,
          "Join Game gameMode == %d" % expect_gamemode, gm)
    c.send(t.packet(0x00, t.varint(1)))  # teleport_confirm

    batch = read_batch(c, 5)
    check([p for p, _ in batch] == [0x0C, 0x3A, 0x3C, 0x5E, 0x34],
          "join batch shape unchanged", str([p for p, _ in batch]))
    gm2 = parse_player_info_gamemode(batch[1][1])
    check(gm2 == expect_gamemode,
          "player_info gamemode == %d" % expect_gamemode, gm2)
    # the rest of the join flow still works: inventory, welcome, chunks
    t.read_until(c, lambda p, b: p == 0x4D, what="SetCarriedItem")
    t.read_until(c, lambda p, b: p == 0x12, what="ContainerSetContent")
    t.read_until(c, lambda p, b: p == 0x64, what="welcome/chat")


# ---------------- scenarios ----------------

def scenario_survival_join(srv):
    t.PORT = srv.port
    c = t.Conn()
    try:
        join_and_check(c, "SurvJoin", 0)
    finally:
        c.close()
    print("  survival_join: Join Game + player_info carry gameMode 0, "
          "join flow intact")


def scenario_survival_play(srv):
    t.PORT = srv.port
    c = t.Conn()
    try:
        join_and_check(c, "SurvPlay", 0)
        # drain the join flow (chunks) so the 0x0a we expect is ours
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            t._pump(c, "join drain")
        # (12, 63, 8) sits one layer under the grass surface (y=64):
        # DIRT — hardness 0.5, harvestable by hand, so vanilla's
        # formula gives 0.5 * 1.5 * 20 = 15 ticks = 750 ms.
        def dig(status):
            c.send(t.packet(0x1D, t.varint(status)
                            + t.blockpos(12, 63, 8)
                            + bytes([1])          # face: UP
                            + t.varint(0)))       # sequence

        # 1. Too-fast break REJECTED: START, 100 ms, STOP. The gate
        #    (750 ms required, 200 ms slack) says no — no air broadcast;
        #    the actor gets a 0x0a resync of the current state instead.
        dig(0)
        time.sleep(0.1)
        dig(2)
        _, ub = t.read_until(c, lambda p, b: p == 0x0A,
                             what="reject resync")
        check(ub[:8] == t.blockpos(12, 63, 8), "resync coords",
              ub[:8].hex())
        check(ub[8] == 10, "resync state is dirt (10) — break rejected",
              ub[8])

        # 2. Timed break ACCEPTED: START again, wait past 750 ms, STOP
        #    -> 0x0a air to the world.
        dig(0)
        time.sleep(1.0)
        dig(2)
        _, ub = t.read_until(c, lambda p, b: p == 0x0A,
                             what="break broadcast")
        check(ub[:8] == t.blockpos(12, 63, 8), "0x0a coords", ub[:8].hex())
        check(ub[8] == 0, "0x0a state is air", ub[8])
        # place: switch to slot 2 (dirt), right-click the block below
        # the hole's top face -> the hole refills with dirt. Placement
        # is instant in every gamemode; same packets creative uses.
        c.set_carried(2)
        c.use_item_on(12, 62, 8, face=1)  # onto (12, 63, 8)
        _, ub = t.read_until(c, lambda p, b: p == 0x0A,
                             what="place broadcast")
        check(ub[:8] == t.blockpos(12, 63, 8), "0x0a place coords",
              ub[:8].hex())
        check(ub[8] == 10, "0x0a state is dirt (10)", ub[8])
    finally:
        c.close()
    print("  survival_play: fast break rejected (resync), timed break "
          "accepted, place broadcast")


def scenario_default_creative(srv=None):
    t.PORT = int(os.environ.get("TARGET_PORT", "25565"))
    c = t.Conn()
    try:
        join_and_check(c, "CreativeCheck", 1)
    finally:
        c.close()
    print("  default_creative: dev server still joins with gameMode 1")


def main():
    scenarios = [("survival_join", scenario_survival_join),
                 ("survival_play", scenario_survival_play),
                 ("default_creative", scenario_default_creative)]
    srv = ScratchServer("gamemode = survival\n"
                        "motd = M6 survival test\n"
                        "welcome_message = Welcome to the M6 test\n",
                        SCRATCH_PORT)
    try:
        for name, fn in scenarios:
            try:
                fn(srv)
            except Fail as e:
                print("FAIL %s: %s" % (name, e))
                print("--- scratch server log tail ---")
                print(srv._log_tail())
                sys.exit(1)
    finally:
        srv.stop()
    print("all M6 survival checks passed")


if __name__ == "__main__":
    main()