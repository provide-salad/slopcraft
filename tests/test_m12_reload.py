#!/usr/bin/env python3
"""M12 hot-reload suite: script reload without a restart.

Three triggers, one deferred transaction (never mid-dispatch — the
reload runs at the tick boundary):

  sighup         — edit the script, SIGHUP the server, the log names
                   the reloaded file, a fresh join greets the NEW text
                   and the server never stopped
  broken-edit    — a syntax error in the edited file: the server
                   SURVIVES (the whole point vs. restarting), the
                   parse error + keep-previous outcome are logged,
                   fresh joins still greet the OLD text
  reload-cmd     — the /reload command (c2s 0x04) answers the
                   "Reload requested" ack, the reload lands at the
                   tick boundary, fresh joins greet the new text
  no-engine      — SIGHUP and /reload on a scriptless server: both
                   are logged no-ops ("no engine is loaded"), the
                   server keeps serving

The observable log contract pinned here: "[script] reloaded <path>"
on success (the bridge), and the engine's "reload failed — kept the
previous script" + the parse error on failure (via host->log, so the
[script] prefix rides along). Startup stays fatal on failure — this
softness is reload-only.

Run:  python3 tests/test_m12_reload.py   (spawns its own servers;
      libslp.so must exist — `make libslp` is idempotent)
"""

import os
import signal
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_m4_chat as t          # noqa: E402  Conn, login, 0x64 parsing
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO

check, Fail = t.check, t.Fail
REPO = m6s.REPO
PORT = 25586   # free across the suites (m9 uses 25584/25585)

FAILURES = 0


def passed(what):
    print("[PASS] %s" % what)


def ensure_engine():
    """libslp.so must exist (and be current) — `make libslp` is
    idempotent and a no-op when up to date."""
    import subprocess
    r = subprocess.run(["make", "libslp"], cwd=REPO,
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise Fail("make libslp failed:\n%s\n%s" % (r.stdout, r.stderr))
    if not os.path.exists(os.path.join(REPO, "libslp.so")):
        raise Fail("make libslp produced no libslp.so")


def wait_log(srv, frag, timeout=5.0):
    """Poll the server log for `frag`; None on timeout. The server
    writes to srv.log's file — reopen by name (the Python handle is
    just the pipe)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(srv.log.name, "rb") as f:
                out = f.read().decode("utf-8", "replace")
            if frag in out:
                return out
        except OSError:
            pass
        time.sleep(0.05)
    return None


def welcome(c, text, what):
    """The join-event say() carrying `text` arrives as a 0x64."""
    t.read_until(c, lambda pid, b: pid == 0x64 and text.encode() in b,
                 timeout=10, what=what)


def new_script_server(text):
    """A scratch server running a temp script with `text`."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m12-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    conf = "gamemode = creative\nscript = %s\n" % script
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


# ---------------- scenarios ----------------

def sc_sighup():
    """Edit + SIGHUP = the new script is live, no restart."""
    srv, script = new_script_server('on join(p) { say("hello v1") }\n')
    try:
        a = t.Conn()
        t.login_to_play(a, "RelA")
        welcome(a, "hello v1", "v1 welcome before the reload")
        a.close()

        with open(script, "w") as f:
            f.write('on join(p) { say("hello v2") }\n')
        os.kill(srv.proc.pid, signal.SIGHUP)

        out = wait_log(srv, "[script] reloaded %s" % script)
        check(out is not None,
              "SIGHUP reloads the script (log names the file)",
              srv._log_tail())
        check(srv.proc.poll() is None,
              "SIGHUP did NOT stop the server", srv._log_tail())

        b = t.Conn()
        t.login_to_play(b, "RelB")
        welcome(b, "hello v2", "v2 welcome after the SIGHUP reload")
        b.close()
        passed("sighup: edit + signal = new script, server never stopped")
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_broken_edit():
    """A syntax error in the edited file: reload fails loudly, the
    previous script keeps running, the server survives."""
    srv, script = new_script_server('on join(p) { say("hello v1") }\n')
    try:
        a = t.Conn()
        t.login_to_play(a, "RelC")
        welcome(a, "hello v1", "v1 welcome before the broken edit")
        a.close()

        with open(script, "w") as f:
            f.write('on join(p) { say("unterminated }\n')
        os.kill(srv.proc.pid, signal.SIGHUP)

        out = wait_log(srv, "reload failed")
        check(out is not None, "broken edit: the failure is logged",
              srv._log_tail())
        check("unterminated string" in out,
              "broken edit: the parse error is named", out[-400:])
        check("kept the previous script" in out,
              "broken edit: the keep-previous outcome is logged",
              out[-400:])
        check(srv.proc.poll() is None,
              "the server SURVIVED the broken reload", srv._log_tail())

        b = t.Conn()
        t.login_to_play(b, "RelD")
        welcome(b, "hello v1", "the OLD script still greets after failure")
        b.close()
        passed("broken-edit: loud failure, old script kept, server alive")
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_reload_command():
    """The /reload command (0x04): ack + deferred reload at the tick
    boundary."""
    srv, script = new_script_server('on join(p) { say("hello v1") }\n')
    try:
        a = t.Conn()
        t.login_to_play(a, "RelE")
        welcome(a, "hello v1", "v1 welcome before /reload")

        with open(script, "w") as f:
            f.write('on join(p) { say("hello v3") }\n')
        a.chat_command("reload")

        t.expect_chat(a, "Reload requested", "/reload ack", timeout=5.0)
        out = wait_log(srv, "[script] reloaded %s" % script)
        check(out is not None, "/reload lands at the tick boundary",
              srv._log_tail())
        a.close()

        b = t.Conn()
        t.login_to_play(b, "RelF")
        welcome(b, "hello v3", "v3 welcome after /reload")
        b.close()
        passed("reload-cmd: /reload acks, reloads, new script greets")
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_no_engine():
    """SIGHUP and /reload on a scriptless server: logged no-ops, the
    server keeps serving."""
    srv = m6s.ScratchServer("gamemode = creative\n", PORT)
    t.PORT = srv.port
    try:
        os.kill(srv.proc.pid, signal.SIGHUP)
        out = wait_log(srv, "no engine is loaded")
        check(out is not None, "SIGHUP without an engine is logged",
              srv._log_tail())

        a = t.Conn()
        t.login_to_play(a, "Plain")
        a.chat_command("reload")
        t.expect_chat(a, "Reload requested", "/reload ack (no engine)",
                      timeout=5.0)
        check(srv.proc.poll() is None,
              "the scriptless server survived both triggers",
              srv._log_tail())
        a.close()
        passed("no-engine: SIGHUP + /reload are logged no-ops; serves on")
    finally:
        srv.stop()


# ---------------- runner ----------------

def main():
    global FAILURES
    ensure_engine()

    steps = [
        ("sighup", sc_sighup),
        ("broken-edit", sc_broken_edit),
        ("reload-cmd", sc_reload_command),
        ("no-engine", sc_no_engine),
    ]
    for name, fn in steps:
        try:
            fn()
        except Fail as e:
            FAILURES += 1
            print("[FAIL] (%s) %s" % (name, e))
        except Exception as e:  # noqa: BLE001 — report, don't traceback
            FAILURES += 1
            print("[FAIL] (%s) unexpected %s: %s" % (name, type(e).__name__, e))

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M12 reload checks passed")


if __name__ == "__main__":
    main()