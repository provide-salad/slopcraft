#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M21 test: Track D persistence — world edits survive RESTARTS.

The M4b suite pins persistence across disconnect + re-login (the
overlay lives as long as the process). Track D extends that to the
process itself: with the `world_save` key set, the overlay rides a
bounds-checked binary file (atomic tmp + rename + fsync), loaded at
startup BEFORE the first chunk build and saved at shutdown + every 30 s
while dirty.

Two scenarios, each on a self-spawned scratch server (flat world —
the default — creative gamemode, instant break):

  restart  — break grass at (30, 64, 30), SIGTERM the server (the clean
             shutdown save rides), restart, fresh join: the break is in
             the burst chunk (1, 1) and the neighbours are pristine.
             Log pins: startup "loaded (0 edits)" (missing file =
             normal empty), shutdown "saved 1 edits", second startup
             "loaded (1 edits)".

  sigkill  — break grass at (25, 64, 25), wait for the 30 s periodic
             save to fire (log-pinned), SIGKILL (NO shutdown save),
             restart, fresh join: the break is still there — the
             periodic path alone carried it.

The chunk decode reuses test_m4_blocks.py's independent structural
decoder (format-strict, content-permissive), so a serializer drift or
a lost edit both raise Fail.

Usage:  python3 tests/test_m21_persistence.py   (spawns its own server)
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_blocks as t  # noqa: E402  (wire helpers + Conn + decoder)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH_PORT = 25586

check = t.check
Fail = t.Fail
AIR, GRASS = t.AIR, t.GRASS

# The helpers read the module-level PORT at call time; point them at
# the scratch server (never 25565 — that is the acceptance server).
t.PORT = SCRATCH_PORT


class PersistServer:
    """A scratch slopcraft with world_save set; stoppable by SIGTERM
    (clean shutdown save) and killable by SIGKILL (no shutdown save),
    restartable across both."""

    def __init__(self, save_path):
        self.save_path = save_path
        fd, self.conf = tempfile.mkstemp(prefix="slopcraft-m21-",
                                         suffix=".conf")
        with os.fdopen(fd, "w") as f:
            f.write("port = %d\n"
                    "world_save = %s\n"
                    "gamemode = creative\n" % (SCRATCH_PORT, save_path))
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
        already landed on disk carries the edits."""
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
    fd, path = tempfile.mkstemp(prefix="slopcraft-m21-world-")
    os.close(fd)
    os.unlink(path)  # start from "missing file" — the fresh-server case
    return path


def scenario_restart():
    save = fresh_save_path()
    srv = PersistServer(save)
    try:
        # startup log: missing file = normal empty overlay
        check("loaded (0 edits)" in srv.log_text(),
              "first startup: missing save file loads empty",
              srv.log_text()[-400:])

        # break the grass in chunk (1, 1)
        a = t.Conn()
        try:
            t.login_to_play(a, "Breaker")
            a.player_action(0, 30, 64, 30, face=1)
            t.wait_bu(a, (30, 64, 30), AIR)
        finally:
            a.close()

        srv.stop()  # SIGTERM: clean shutdown save
        check("saved 1 edits" in srv.log_text(),
              "shutdown: the overlay saved (1 edit)",
              srv.log_text()[-400:])

        srv.restart()
        check("loaded (1 edits)" in srv.log_text(),
              "restart: the saved edit loaded back",
              srv.log_text()[-400:])

        c = t.Conn()
        try:
            t.login_to_play(c, "Fresh")
            burst = t.collect_burst(c, 25)
            _, _, get, _ = t.decode_chunk(t.find_chunk(burst, 1, 1, "restart"))
            check(get(30, 64, 30) == AIR,
                  "restart: the break survived the restart", get(30, 64, 30))
            check(get(31, 64, 30) == GRASS and get(30, 64, 31) == GRASS,
                  "restart: neighbouring grass is pristine")
        finally:
            c.close()
        print("[PASS] restart: edit survives SIGTERM + restart "
              "(shutdown save path)")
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
        a = t.Conn()
        try:
            t.login_to_play(a, "Breaker")
            a.player_action(0, 25, 64, 25, face=1)
            t.wait_bu(a, (25, 64, 25), AIR)
        finally:
            a.close()

        # wait for the 30 s periodic save to fire (loop wakes every 1 s)
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            if "periodic save" in srv.log_text():
                break
            time.sleep(0.5)
        else:
            raise Fail("periodic save never fired within 40 s — log:\n%s"
                       % srv.log_text()[-600:])
        check("periodic save (1 edits)" in srv.log_text(),
              "periodic: the dirty overlay saved on the 30 s tick",
              srv.log_text()[-400:])

        srv.kill()  # SIGKILL: NO shutdown save — the periodic save is all

        srv.restart()
        check("loaded (1 edits)" in srv.log_text(),
              "restart after SIGKILL: the periodic save loaded back",
              srv.log_text()[-400:])

        c = t.Conn()
        try:
            t.login_to_play(c, "Fresh")
            burst = t.collect_burst(c, 25)
            _, _, get, _ = t.decode_chunk(t.find_chunk(burst, 1, 1, "sigkill"))
            check(get(25, 64, 25) == AIR,
                  "SIGKILL: the edit survived (periodic save path)",
                  get(25, 64, 25))
            check(get(26, 64, 25) == GRASS,
                  "SIGKILL: neighbouring grass is pristine")
        finally:
            c.close()
        print("[PASS] sigkill: edit survives SIGKILL + restart "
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
    print("all M21 persistence checks passed")


if __name__ == "__main__":
    main()