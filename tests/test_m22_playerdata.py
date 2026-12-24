#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M22 test: Track D2 persistence — PLAYERS survive restarts.

With the `player_save` key set, each player's position, gamemode, and
46-slot inventory ride a bounds-checked binary file (atomic tmp +
rename + fsync), keyed by the offline UUID: loaded at startup BEFORE
the first login, saved at shutdown + every 30 s while dirty (movement,
/give, placement consumption, /gamemode all mark it). A returning
player is teleported to their saved position with their saved
inventory instead of the spawn + join kit.

Two scenarios, each on a self-spawned scratch server (flat world —
the default — SURVIVAL gamemode, so placement consumption is live):

  restart  — Hero joins (kit baseline pinned byte-exact), places one
             stone from the hotbar (survival consumption: 64 -> 63),
             walks to (20.5, 65.0, 20.5), SIGTERM (shutdown save),
             restart, rejoin: the 0x3c teleport carries (20.5, 65.0,
             20.5) and the 0x12 ContainerSetContent shows stone x63 —
             the kit's other four stacks untouched. A Fresh joiner
             still gets spawn + full kit (the restore path doesn't
             leak into fresh joins).

  sigkill  — Hero2 walks to (30.5, 65.0, 30.5), the 30 s periodic
             save fires (log-pinned), SIGKILL (NO shutdown save),
             restart, rejoin: the teleport still carries (30.5,
             65.0, 30.5) — the periodic path alone carried it.

Log pins: first startup "loaded (0 records)" (missing file = normal
empty), shutdown "saved 1 records", restart "loaded (1 records)",
periodic "periodic save (1 records)".

Wire helpers (Conn, use_item_on, login_to_play, read_until, wait_bu,
the kit byte pin) come from test_m5_inventory.py — the inventory
suite's independent readers.

Usage:  python3 tests/test_m22_playerdata.py   (spawns its own server)
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m5_inventory as m5  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH_PORT = 25588

check = m5.check
Fail = m5.Fail

# The helpers read the module-level PORT at call time; point them at
# the scratch server (never 25565 — that is the acceptance server).
m5.PORT = SCRATCH_PORT

SPAWN = (8.0, 65.0, 8.0)  # flat spawn, slot 0


class PersistServer:
    """A scratch slopcraft with player_save set; stoppable by SIGTERM
    (clean shutdown save) and killable by SIGKILL (no shutdown save),
    restartable across both."""

    def __init__(self, save_path):
        self.save_path = save_path
        fd, self.conf = tempfile.mkstemp(prefix="slopcraft-m22-",
                                         suffix=".conf")
        with os.fdopen(fd, "w") as f:
            f.write("port = %d\n"
                    "gamemode = survival\n"
                    "player_save = %s\n" % (SCRATCH_PORT, save_path))
        self.log_path = self.conf + ".log"
        self._spawn()

    def _spawn(self):
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [os.path.join(REPO, "slopcraft"), "-c", self.conf,
             str(SCRATCH_PORT)],
            cwd=REPO, stdout=self.log, stderr=subprocess.STDOUT)
        self._wait_up()

    def _wait_up(self):
        # Key off OUR log's "listening" line, not just a connectable
        # port: a stale server on the port would make a plain connect
        # succeed while this process dies on "Address already in use".
        # The log file is per-process, so that line can only be ours.
        deadline = time.monotonic() + 10
        marker = "listening on 0.0.0.0:%d" % SCRATCH_PORT
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise Fail("scratch server exited early (code %s) — log:\n%s"
                           % (self.proc.returncode, self.log_text()))
            if marker in self.log_text():
                return
            time.sleep(0.1)
        raise Fail("scratch server never came up on %d — log:\n%s"
                   % (SCRATCH_PORT, self.log_text()))

    def log_text(self):
        # The server writes straight to the fd (Popen stdout); the
        # Python handle is only a holder — no flush needed, and the
        # handle may be closed after stop()/kill().
        try:
            with open(self.log_path, "rb") as f:
                return f.read().decode("utf-8", "replace")
        except OSError:
            return "(no log)"

    def stop(self):
        """SIGTERM: the clean shutdown path — the shutdown save runs."""
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.log.close()

    def kill(self):
        """SIGKILL: no shutdown save — only whatever periodic save
        already landed on disk carries the records."""
        self.proc.kill()
        self.proc.wait(timeout=5)
        self.log.close()

    def restart(self):
        self._spawn()

    def cleanup(self):
        # Stop whatever server is still alive (the restart path leaves
        # one listening), then remove the scratch files.
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        try:
            self.log.close()
        except Exception:
            pass
        try:
            os.unlink(self.conf)
            os.unlink(self.log_path)
        except OSError:
            pass


def fresh_save_path():
    fd, path = tempfile.mkstemp(prefix="slopcraft-m22-players-")
    os.close(fd)
    os.unlink(path)  # start from "missing file" — the fresh-server case
    return path


def send_move(c, x, y, z):
    """c2s 0x14 position {f64 x, f64 y, f64 z, bool on_ground}."""
    c.send(m5.packet(0x14, struct.pack(">dddB", x, y, z, 1)))


def read_join_stream(c, what):
    """After teleport_confirm: the 0x3c teleport, then the 0x4d
    SetCarriedItem + 0x12 ContainerSetContent. Returns (teleport xyz,
    0x12 body). Non-matching packets (batch siblings, feature flags,
    chunks) are skipped."""
    pos = m5.read_until(c, lambda pid, b: pid == 0x3C,
                        timeout=10, what=what + " teleport (0x3c)")
    x, y, z = struct.unpack_from(">ddd", pos[1], 0)
    carried = m5.read_until(c, lambda pid, b: pid == 0x4D,
                            timeout=10, what=what + " SetCarriedItem (0x4d)")
    content = m5.read_until(c, lambda pid, b: pid == 0x12,
                            timeout=10, what=what + " ContainerSetContent (0x12)")
    return (x, y, z), carried[1], content[1]


def kit_body():
    """The exact 0x12 body of a fresh join: the m5-pinned kit."""
    return m5.EXPECTED_SET_CONTENT


def consumed_kit_body():
    """The 0x12 body after ONE stone was consumed from hotbar slot 0
    (wire 36): stone x63, the other four kit stacks untouched."""
    return (bytes([0x00, 0x01, 0x2e])            # window, stateId, 46 slots
            + b"\x00" * 36                        # armor/crafting/main
            + m5.item(1, 63)                      # stone x63 (one spent)
            + m5.item(22) + m5.item(15)           # cobblestone, dirt
            + m5.item(23) + m5.item(166)          # oak planks, glass
            + b"\x00" * 4                         # hotbar 5..8
            + b"\x00"                             # crafting result
            + b"\x00")                            # trailing null ItemStack


def scenario_restart():
    save = fresh_save_path()
    srv = PersistServer(save)
    try:
        check("loaded (0 records)" in srv.log_text(),
              "first startup: missing save file loads empty",
              srv.log_text()[-400:])

        # --- Hero's first join: kit baseline + spawn teleport ---
        hero = m5.Conn()
        try:
            m5.login_to_play(hero, "Hero")
            xyz, _carried, body = read_join_stream(hero, "hero-first")
            check(xyz == SPAWN, "hero first join: teleport at spawn %s"
                  % (xyz,), xyz)
            check(body == kit_body(),
                  "hero first join: the kit rides byte-exact")
            # place one stone: click the grass at (9,64,8), face UP ->
            # the block lands at (9,65,8); survival spends one from the
            # held stack (hotbar 0 -> wire 36).
            hero.use_item_on(9, 64, 8, face=1, click=(0.5, 1.0, 0.5))
            m5.wait_bu(hero, (9, 65, 8), 1,
                       what="stone placement broadcast (9,65,8) state 1")
            send_move(hero, 20.5, 65.0, 20.5)
            time.sleep(0.2)  # let the movement packet land server-side
        finally:
            hero.close()

        srv.stop()  # SIGTERM: clean shutdown save
        check("saved 1 records" in srv.log_text(),
              "shutdown: the player table saved (1 record)",
              srv.log_text()[-400:])

        srv.restart()
        check("loaded (1 records)" in srv.log_text(),
              "restart: the saved record loaded back",
              srv.log_text()[-400:])

        # --- Hero returns: saved position + consumed inventory ---
        hero = m5.Conn()
        try:
            m5.login_to_play(hero, "Hero")
            xyz, _carried, body = read_join_stream(hero, "hero-return")
            check(xyz == (20.5, 65.0, 20.5),
                  "restart: the teleport carries the saved position", xyz)
            check(body == consumed_kit_body(),
                  "restart: stone x63 (one spent) + kit intact, byte-exact")
        finally:
            hero.close()

        # --- control: a Fresh joiner still gets spawn + full kit ---
        fresh = m5.Conn()
        try:
            m5.login_to_play(fresh, "Fresh")
            xyz, _carried, body = read_join_stream(fresh, "fresh")
            check(xyz == SPAWN, "fresh joiner: spawn teleport %s" % (xyz,),
                  xyz)
            check(body == kit_body(),
                  "fresh joiner: full kit (the restore path doesn't leak)")
        finally:
            fresh.close()
        print("[PASS] restart: position + inventory survive SIGTERM + "
              "restart (shutdown save path)")
    finally:
        srv.cleanup()
        try:
            os.unlink(save)
        except OSError:
            pass


def scenario_sigkill():
    save = fresh_save_path()
    srv = PersistServer(save)
    try:
        hero = m5.Conn()
        try:
            m5.login_to_play(hero, "Hero2")
            send_move(hero, 30.5, 65.0, 30.5)
            time.sleep(0.2)
        finally:
            hero.close()

        # wait for the 30 s periodic save to fire (loop wakes every 1 s)
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            if "periodic save" in srv.log_text():
                break
            time.sleep(0.5)
        else:
            raise Fail("periodic save never fired within 40 s — log:\n%s"
                       % srv.log_text()[-600:])
        check("periodic save (1 records)" in srv.log_text(),
              "periodic: the dirty table saved on the 30 s tick",
              srv.log_text()[-400:])

        srv.kill()  # SIGKILL: NO shutdown save — the periodic save is all

        srv.restart()
        check("loaded (1 records)" in srv.log_text(),
              "restart after SIGKILL: the periodic save loaded back",
              srv.log_text()[-400:])

        hero = m5.Conn()
        try:
            m5.login_to_play(hero, "Hero2")
            xyz, _carried, _body = read_join_stream(hero, "hero2-return")
            check(xyz == (30.5, 65.0, 30.5),
                  "SIGKILL: the saved position survived (periodic path)",
                  xyz)
        finally:
            hero.close()
        print("[PASS] sigkill: position survives SIGKILL + restart "
              "(periodic save path)")
    finally:
        srv.cleanup()
        try:
            os.unlink(save)
        except OSError:
            pass


def main():
    scenario_restart()
    scenario_sigkill()
    print("all M22 player-data checks passed")


if __name__ == "__main__":
    main()