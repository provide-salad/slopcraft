# SPDX-License-Identifier: GPL-3.0-or-later

"""Full-server sanitizer gate — run via `make asan`.

Institutionalizes the manual full-server ASan integration pass (PLAN.md,
2026-12-21). This driver builds nothing — the Makefile's `slopcraft-asan`
target does — it:

  1. starts the ASan/UBSan server binary on the scratch port from
     tests/fixtures/asan-session.conf (flat, scriptless, no saves),
  2. drives a scripted session — two logins + chat + leave — the shape
     that exercises the presence-broadcast wbuf reuse, i.e. the leak
     class the manual pass found in send_player_present (the second
     player's join makes broadcast_player_join call it twice),
  3. SIGTERMs for the clean-shutdown path (g_stop -> return 0 -> exit(),
     which runs LeakSanitizer), and
  4. fails loudly on any leak, any UB, or a non-zero exit.

A leak is invisible to a byte-identical wire suite, so the sanitizer is
the detector and this gate is the regression net for that class. Wire
bytes are NOT checked here — that is the wire suites' job; this gate is
memory-safety only.

Exit: 0 on a clean pass, 1 on any finding. The server is always torn
down by its own pid (subprocess), never pkill -f.
"""
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
BIN = os.path.join(REPO, "slopcraft-asan")
CONF = os.path.join(HERE, "fixtures", "asan-session.conf")
PORT = 25597  # the designated ASan scratch port (matches the conf)

# Reuse the M4c wire helpers (Conn / login / chat / expect_chat). The
# suite is import-safe: its main() sits behind a __main__ guard. Conn and
# handshake_login read the module-level PORT at CALL time, so repointing
# m4.PORT aims every connection at the gate's scratch port.
sys.path.insert(0, HERE)
import test_m4_chat as m4

m4.PORT = PORT

# Sanitizer signatures. Any of these in the server's stderr is a finding:
#   AddressSanitizer / LeakSanitizer  — a memory error or leak report
#   UndefinedBehaviorSanitizer        — a UB banner
#   "runtime error"                   — UBSan prints and CONTINUES by
#                                       default, so the exit code alone
#                                       would miss UB; the stderr must be
#                                       checked.
#   "SUMMARY:"                        — the report trailer both emit.
SANITIZER_MARKS = (
    "AddressSanitizer",
    "LeakSanitizer",
    "UndefinedBehaviorSanitizer",
    "runtime error",
    "SUMMARY:",
)


class GateFail(Exception):
    pass


def port_free():
    """True if nothing is bound to the scratch port.

    Pre-flight guard: if a stale/wrong server already holds 25597, the
    gate must refuse rather than drive a non-ASan server and report a
    bogus pass. (TOCTOU-acceptable for a manual, single-run gate.)
    """
    try:
        s = socket.create_connection(("127.0.0.1", PORT), timeout=1.0)
        s.close()
        return False
    except OSError:
        return True


def wait_listening(timeout=15.0):
    """Poll the scratch port until the server accepts (startup contract)."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", PORT), timeout=1.0)
            s.close()
            return
        except OSError as e:
            last = e
            time.sleep(0.1)
    raise GateFail("server never listened on port %d (%s)" % (PORT, last))


def run_session():
    """Two logins + chat + leave — the presence-leak exercise shape."""
    a = m4.Conn()
    try:
        m4.login_to_play(a, "Digger")
        m4.drain_welcome(a, "asan/A")
        b = m4.Conn()
        try:
            m4.login_to_play(b, "Builder")
            m4.drain_welcome(b, "asan/B")
            a.chat("hello asan gate")
            m4.expect_chat(a, "<Digger> hello asan gate", "asan/actor")
            m4.expect_chat(b, "<Digger> hello asan gate", "asan/peer")
        finally:
            b.close()
    finally:
        a.close()


def shutdown(proc):
    """SIGTERM for the clean-shutdown path; drain pipes; return (rc, err).

    Kills by pid (subprocess owns it) on timeout — never pkill -f.
    """
    proc.terminate()
    try:
        _out, err = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        _out, err = proc.communicate()
        raise GateFail("server did not exit on SIGTERM within 30 s (killed "
                       "by pid)")
    return proc.returncode, err


def main():
    if not os.path.exists(BIN):
        raise GateFail("missing ASan binary %s — run `make asan` to build it"
                       % BIN)
    if not port_free():
        raise GateFail("port %d already bound — refusing to drive a "
                       "non-gate server; free it first" % PORT)

    proc = subprocess.Popen([BIN, "-c", CONF],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True)
    try:
        wait_listening()
        run_session()
    finally:
        rc, err = shutdown(proc)

    if rc != 0:
        raise GateFail("server exited %d (want 0)\nstderr:\n%s" % (rc, err))
    hits = [m for m in SANITIZER_MARKS if m in err]
    if hits:
        raise GateFail("sanitizer finding(s) %s in stderr:\n%s" % (hits, err))
    print("[PASS] asan gate: two logins + chat + leave; SIGTERM clean exit 0; "
          "no leak, no UB")


if __name__ == "__main__":
    try:
        main()
    except (GateFail, m4.Fail) as e:
        print("[FAIL] asan gate: %s" % e)
        sys.exit(1)