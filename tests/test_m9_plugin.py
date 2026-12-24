#!/usr/bin/env python3
"""M9 plugin suite: the interpreter as a dlopen(3) engine.

Since M9 the server binary does NOT contain the interpreter: `make`
builds libslp.so (one exported symbol, slp_api_v1 — src/slp_api.h),
and a config `script` key dlopens it at startup (default "libslp.so",
resolved next to the binary via the $ORIGIN run path; overridable
with the `script_engine` key). This suite pins the plugin boundary:

  happy path     — the default engine loads, the fixture script runs
                   through it (join welcome on the wire), and the log
                   names the engine + abi
  override       — script_engine = ./libslp.so (a slashed path is
                   cwd-relative to dlopen) works the same
  mismatch       — an engine lying about abi, struct size, AND
                   host-table size is a FATAL startup error naming
                   every number (the stale-.so-is-heap-corruption
                   lesson, at the plugin boundary)
  no symbol      — a .so without slp_api_v1 is the same loud failure
  missing engine — a dlopen that fails is the same loud failure
  opt-in         — script_engine WITHOUT a script key is never
                   dlopen'd: the server boots fine on a garbage path —
                   and the M10 contract holds: scriptless, /list is
                   the unknown-command pair (the commands exist only
                   in scripts/commands.slp)

The unit tests stay static (tests/test_script.c links script.c
directly); this is the integration half of the boundary's coverage.
The FULL wire regression against a .so-engine server is the PLAN's
M9 acceptance — run it with the script key in the conf.

Run:  python3 tests/test_m9_plugin.py     (no server needed; it
      spawns its own and builds the fixtures with the repo's cc)
"""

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
MISMATCH_SRC = os.path.join(REPO, "tests", "fixtures", "mismatch_engine.c")
ENGINE_PORT = 25584   # the happy-path + override servers (sequential)
BAD_PORT = 25585      # the must-refuse startups (never bind)

FAILURES = 0


def passed(what):
    print("[PASS] %s" % what)


# ---------------- build helpers ----------------

def ensure_engine():
    """libslp.so must exist (and be current) — `make libslp` is
    idempotent and a no-op when up to date."""
    r = subprocess.run(["make", "libslp"], cwd=REPO,
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise Fail("make libslp failed:\n%s\n%s" % (r.stdout, r.stderr))
    so = os.path.join(REPO, "libslp.so")
    if not os.path.exists(so):
        raise Fail("make libslp produced no libslp.so")


def build_shared(src_path, out_path):
    """Compile one .c into a shared object with the repo's headers."""
    r = subprocess.run(
        ["cc", "-std=c11", "-D_GNU_SOURCE", "-shared",
         "-I", os.path.join(REPO, "src"), "-o", out_path, src_path],
        capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise Fail("building %s failed:\n%s\n%s"
                   % (os.path.basename(src_path), r.stdout, r.stderr))


def build_empty_shared(out_path):
    """A valid .so WITHOUT slp_api_v1 (any old shared library): one
    dummy symbol, nothing the server can use."""
    fd, cpath = tempfile.mkstemp(prefix="slopcraft-m9-", suffix=".c")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("int slp_m9_dummy_symbol(void) { return 0; }\n")
        r = subprocess.run(
            ["cc", "-shared", "-o", out_path, cpath],
            capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("building the dummy .so failed:\n%s" % r.stderr)
    finally:
        try:
            os.unlink(cpath)
        except OSError:
            pass


def slp_probe():
    """(abi, struct_size, host_size) the server was built with — read
    straight out of the headers by a compile-time probe, so this test
    NEVER goes stale when SLP_ABI_VERSION or a struct grows (it rotted
    through M15/M16 hard-coding "abi 3"). The mismatch fixture lies by
    exactly these deltas (abi +100, struct one pointer short, host
    zero), so the same probe pins both sides of the boundary."""
    fd, cpath = tempfile.mkstemp(prefix="slopcraft-m9-probe-", suffix=".c")
    binp = cpath + ".bin"
    try:
        with os.fdopen(fd, "w") as f:
            f.write(
                "#include <stdio.h>\n"
                "#include \"slp_api.h\"\n"
                "int main(void) {\n"
                "    printf(\"%u %zu %zu\\n\", SLP_ABI_VERSION,\n"
                "           sizeof(slp_api), sizeof(slp_host));\n"
                "    return 0;\n"
                "}\n")
        r = subprocess.run(
            ["cc", "-std=c11", "-D_GNU_SOURCE",
             "-I", os.path.join(REPO, "src"), "-o", binp, cpath],
            capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("building the size probe failed:\n%s" % r.stderr)
        out = subprocess.run([binp], capture_output=True, text=True,
                             timeout=10)
        abi, struct_size, host_size = out.stdout.split()
        return int(abi), int(struct_size), int(host_size)
    finally:
        for p in (cpath, binp):
            try:
                os.unlink(p)
            except OSError:
                pass


# ---------------- must-refuse startups ----------------

def run_will_fail(conf_text, frags, what):
    """Start a server that must REFUSE to boot; assert the exit code
    and every reason fragment in the log."""
    fd, cpath = tempfile.mkstemp(prefix="slopcraft-m9-", suffix=".conf")
    with os.fdopen(fd, "w") as f:
        f.write(conf_text)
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
        for frag in frags:
            check(frag in out, "%s: log contains %r" % (what, frag),
                  out[-400:])
        passed("%s: fatal startup, reasons logged %r" % (what, frags))
    finally:
        if proc is not None:
            proc.kill()
        for p in (cpath, logf.name):
            try:
                os.unlink(p)
            except OSError:
                pass


def script_conf(engine_line):
    return ("gamemode = creative\n"
            "script = tests/fixtures/script_test.slp\n" + engine_line)


# ---------------- scenarios ----------------

def sc_engine_happy():
    """Default engine: no script_engine key -> libslp.so next to the
    binary, the fixture script runs through it, join welcome on the
    wire proves the hooks fire from inside the .so."""
    conf = "gamemode = creative\nscript = tests/fixtures/script_test.slp\n"
    srv = m6s.ScratchServer(conf, ENGINE_PORT)
    tb.PORT = srv.port
    try:
        abi, _struct, _host = slp_probe()
        with open(srv.log.name, "rb") as f:
            log = f.read().decode("utf-8", "replace")
        check("engine 'libslp.so' loaded (slp_api abi %d)" % abi in log,
              "default engine dlopens (abi %d logged)" % abi, log[-400:])
        check("script: tests/fixtures/script_test.slp loaded" in log,
              "script loads through the .so engine", log[-400:])
        a = tb.Conn()
        tb.login_to_play(a, "PlugA")
        tb.read_until(a, lambda pid, body: pid == 0x64 and
                      b"welcome PlugA (join #1)" in body,
                      timeout=10, what="join welcome via the .so engine")
        passed("happy path: engine loads, script runs, join greets")
        a.close()
    finally:
        srv.stop()


def sc_engine_override():
    """script_engine = ./libslp.so — a slashed path is cwd-relative
    to dlopen (ScratchServer runs with cwd=REPO), same result."""
    conf = ("gamemode = creative\n"
            "script = tests/fixtures/script_test.slp\n"
            "script_engine = ./libslp.so\n")
    srv = m6s.ScratchServer(conf, ENGINE_PORT)
    tb.PORT = srv.port
    try:
        abi, _struct, _host = slp_probe()
        with open(srv.log.name, "rb") as f:
            log = f.read().decode("utf-8", "replace")
        check("engine './libslp.so' loaded (slp_api abi %d)" % abi in log,
              "script_engine override dlopens the named .so", log[-400:])
        a = tb.Conn()
        tb.login_to_play(a, "PlugB")
        tb.read_until(a, lambda pid, body: pid == 0x64 and
                      b"welcome PlugB (join #1)" in body,
                      timeout=10, what="join welcome via the override")
        passed("override: ./libslp.so loads, hooks fire")
        a.close()
    finally:
        srv.stop()


def sc_mismatch():
    """The fixture engine lies about abi, struct size, AND host size
    (.host_size left zero): startup must die naming every number.
    This is the stale-.so check that keeps a header drift from
    becoming heap corruption. The fixture's lies are deltas on the
    probe's numbers (abi +100, struct one pointer short, host zero),
    so the fragments are derived — the test tracks the ABI forever."""
    fd, so = tempfile.mkstemp(prefix="slopcraft-m9-", suffix=".so")
    os.close(fd)
    try:
        build_shared(MISMATCH_SRC, so)
        abi, struct_size, host_size = slp_probe()
        frags = [
            "ABI mismatch",
            "engine says abi %d" % (abi + 100),        # the abi lie
            "struct %d" % (struct_size - 8),           # struct drift
            "host 0 bytes",                            # the host lie
            "built for abi %d" % abi,                  # server's abi
            "struct %d" % struct_size,                 # server's struct
            "host %d bytes" % host_size,               # server's host
        ]
        run_will_fail(script_conf("script_engine = %s\n" % so), frags,
                      "mismatched engine")
    finally:
        try:
            os.unlink(so)
        except OSError:
            pass


def sc_no_symbol():
    """A valid .so without slp_api_v1 (any old shared library):
    same loud failure, no silent no-op."""
    fd, so = tempfile.mkstemp(prefix="slopcraft-m9-", suffix=".so")
    os.close(fd)
    try:
        build_empty_shared(so)
        run_will_fail(script_conf("script_engine = %s\n" % so),
                      ["no slp_api_v1 symbol"],
                      "symbol-less engine")
    finally:
        try:
            os.unlink(so)
        except OSError:
            pass


def sc_missing_engine():
    """dlopen of a nonexistent path: fatal, reason logged."""
    run_will_fail(script_conf("script_engine = /nonexistent/libnope.so\n"),
                  ["dlopen('/nonexistent/libnope.so') failed"],
                  "missing engine")


def sc_opt_in():
    """script_engine WITHOUT a script key is never dlopen'd — the
    engine is a script-time concern only. Garbage path, server boots.
    And the M10 contract: with no script the six commands DO NOT
    EXIST — /list answers with the unknown-command pair."""
    conf = "gamemode = creative\nscript_engine = /nonexistent/garbage.so\n"
    srv = m6s.ScratchServer(conf, ENGINE_PORT)
    tb.PORT = srv.port
    try:
        with open(srv.log.name, "rb") as f:
            log = f.read().decode("utf-8", "replace")
        check("engine '" not in log,
              "no engine load without a script key", log[-400:])
        a = tb.Conn()
        tb.login_to_play(a, "Plain")
        # M10: scriptless /list must be the unknown-command pair, not
        # a reply (same 0x04 tail as the real client's).
        m = b"list"
        body = tb.varint(len(m)) + m
        body += struct.pack(">q", 0) + struct.pack(">q", 0)
        body += tb.varint(0) + b"\x00" * 4
        a.send(tb.packet(0x04, body))
        got_unknown = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not got_unknown:
            try:
                pid, pbody = a.read_packet(timeout=1.0)
            except (ConnectionError, TimeoutError):
                break
            if pid == 0x64 and b"command.unknown.command" in pbody:
                got_unknown = True
        check(got_unknown,
              "M10: scriptless server answers /list with the "
              "unknown-command pair", "")
        passed("opt-in: garbage script_engine ignored, server serves; "
               "scriptless /list is the unknown pair")
        a.close()
    finally:
        srv.stop()


# ---------------- runner ----------------

def main():
    global FAILURES
    if not os.path.exists(FIXTURE):
        raise Fail("fixture missing: %s" % FIXTURE)
    ensure_engine()

    steps = [
        ("engine-happy", sc_engine_happy),
        ("engine-override", sc_engine_override),
        ("mismatch", sc_mismatch),
        ("no-symbol", sc_no_symbol),
        ("missing-engine", sc_missing_engine),
        ("opt-in", sc_opt_in),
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
    print("\nall M9 plugin checks passed")


if __name__ == "__main__":
    main()