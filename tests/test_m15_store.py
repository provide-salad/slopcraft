# SPDX-License-Identifier: GPL-3.0-or-later

"""M15 persistent-storage test: the save/load/save_at/load_at builtins
over the wire.

Every scenario spawns its own scratch server (port 25587) running a
temp script that exercises the store; the store file is parsed
byte-for-byte (magic "SLPS", version 1, length-prefixed records) so the
on-disk format is verified, not just the in-memory behavior.

Scenarios:

  roundtrip  — fresh store path (missing file = empty store, NOT
              corrupt): A says "save hi" -> save("greeting",
              "store-hi-42") + say(load(...)); the reply 0x64 carries
              store-hi-42. "load hi" replies the same. The file on
              disk holds the record (server-wide ns "").
  restart    — SIGTERM the server (shutdown flush), start a NEW server
              on the SAME store path: "load hi" still replies
              store-hi-42 — durability across restarts.
  namespaces — per-player isolation: A save_at kills=77; B load_at ->
              empty; B save_at kills=33; A load_at -> 77; the
              server-wide load("kills") -> empty (the "" namespace is
              separate from every player's). The file holds two
              dashed-UUID-namespaced records.
  no-store   — no "store" key: save/load raise LOUDLY ("persistent
              storage is not configured" in the log); the server
              survives and chat still echoes (fail-open).
  corrupt    — garbage in the store file: loud WARNING + empty store;
              the server keeps running, save/load work from empty, and
              the next save rewrites the file valid.
  vm         — roundtrip + namespaces against libslpvm.so (the
              bytecode engine), byte-for-byte with the tree-walker.

Usage:  python3 tests/test_m15_store.py   (spawns its own servers)
"""
import os
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, 0x64 parsing
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO

check = t.check
Fail = t.Fail
PORT = 25587   # free across the suites (m12 uses 25586, m6-survival 25597)

FAILURES = 0

# The script every scenario runs. Replies carry a distinctive
# "greeting="/""kills=" prefix so they can never be confused with the
# chat echo broadcast of the triggering message.
SCRIPT = """on chat(p, msg) {
  if (msg == "save hi") {
    save("greeting", "store-hi-42")
    say("greeting=" + load("greeting"))
  }
  if (msg == "load hi") {
    if (load("greeting") == nil) { say("greeting=empty") }
    else { say("greeting=" + load("greeting")) }
  }
  if (msg == "save 77") {
    save_at(p, "kills", 77)
    say("kills=" + load_at(p, "kills"))
  }
  if (msg == "save 33") {
    save_at(p, "kills", 33)
    say("kills=" + load_at(p, "kills"))
  }
  if (msg == "load me") {
    if (load_at(p, "kills") == nil) { say("kills=empty") }
    else { say("kills=" + load_at(p, "kills")) }
  }
  if (msg == "load server kills") {
    if (load("kills") == nil) { say("kills=empty") }
    else { say("kills=" + load("kills")) }
  }
}
"""


def passed(what):
    print("[PASS] %s" % what)


def wait_log(srv, frag, timeout=5.0):
    """Poll the server log for `frag`; None on timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(srv.log.name, "rb") as f:
                out = f.read().decode("utf-8", "replace")
            if frag in out:
                return out
        except OSError:
            pass
        time.sleep(0.1)
    return None


def reply(c, frag, what):
    """The script's say() reply: a 0x64 whose body carries `frag`
    (the chat echo never contains it — the values are distinctive)."""
    t.read_until(c, lambda pid, b: pid == 0x64 and frag.encode() in b,
                 timeout=10, what=what)


def new_store_server(store_path, engine=None):
    """A scratch server running the M15 script; `store_path` is the
    durable file (may be missing/empty/corrupt — the scenarios test
    all three). `engine` adds a script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m15-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(SCRIPT)
    conf = "gamemode = creative\nscript = %s\nstore = %s\n" % (script, store_path)
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


# ---------------- the on-disk format reader ----------------

def read_records(path):
    """Parse the store file: [(ns, key, val)] or raise Fail on a
    malformed file. Mirrors src/store.c's layout exactly."""
    with open(path, "rb") as f:
        buf = f.read()
    if len(buf) < 8:
        raise Fail("store file too short (%d bytes)" % len(buf))
    if buf[:4] != b"SLPS":
        raise Fail("store file magic is %r, want b'SLPS'" % buf[:4])
    version = struct.unpack_from("<I", buf, 4)[0]
    if version != 1:
        raise Fail("store file version is %d, want 1" % version)
    out = []
    off = 8
    while off < len(buf):
        if off + 4 > len(buf):
            raise Fail("truncated length prefix at %d" % off)
        nslen = struct.unpack_from("<I", buf, off)[0]; off += 4
        if off + nslen > len(buf):
            raise Fail("ns runs off the end at %d" % off)
        ns = buf[off:off + nslen]; off += nslen
        keylen = struct.unpack_from("<I", buf, off)[0]; off += 4
        if off + keylen > len(buf):
            raise Fail("key runs off the end at %d" % off)
        key = buf[off:off + keylen]; off += keylen
        vallen = struct.unpack_from("<I", buf, off)[0]; off += 4
        if off + vallen > len(buf):
            raise Fail("val runs off the end at %d" % off)
        val = buf[off:off + vallen]; off += vallen
        out.append((ns, key, val))
    return out


def is_dashed_uuid(s):
    """36 chars, dashes at 8/13/18/23, lowercase hex elsewhere."""
    if len(s) != 36:
        return False
    for i in (8, 13, 18, 23):
        if s[i] != "-":
            return False
    for i in range(36):
        if s[i] == "-":
            continue
        if not ("0" <= s[i] <= "9" or "a" <= s[i] <= "f"):
            return False
    return True


# ---------------- scenarios ----------------

def sc_roundtrip(store_path, engine=None, what_prefix=""):
    srv, script = new_store_server(store_path, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "StoreA")

        a.chat("save hi")
        reply(a, "greeting=store-hi-42", "save->load reply")
        passed(what_prefix + "roundtrip: save(\"greeting\") then load() replies store-hi-42")

        a.chat("load hi")
        reply(a, "greeting=store-hi-42", "load reply")
        passed(what_prefix + "roundtrip: load() of a saved key replies store-hi-42")

        recs = read_records(store_path)
        check((b"", b"greeting", b"store-hi-42") in recs,
              what_prefix + "roundtrip: the file holds (ns=\"\", greeting, store-hi-42)",
              recs)
        check(len(recs) == 1, what_prefix + "roundtrip: exactly one record", recs)
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_restart(store_path):
    """Stop the server (SIGTERM -> shutdown flush), start a new one on
    the same store path: the data survived."""
    srv1, script1 = new_store_server(store_path)
    try:
        a = t.Conn()
        t.login_to_play(a, "StoreR")
        a.chat("save hi")
        reply(a, "greeting=store-hi-42", "save before the restart")
        a.close()
    finally:
        srv1.stop()          # SIGTERM: graceful shutdown flushes the store
        m6s.drop_script(script1)

    srv2, script2 = new_store_server(store_path)
    try:
        b = t.Conn()
        t.login_to_play(b, "StoreR2")
        b.chat("load hi")
        reply(b, "greeting=store-hi-42", "load after the restart")
        passed("restart: store-hi-42 survived SIGTERM + a fresh server on the same file")
        b.close()
    finally:
        srv2.stop()
        m6s.drop_script(script2)


def sc_namespaces(store_path, engine=None, what_prefix=""):
    srv, script = new_store_server(store_path, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "StoreN")
        b = t.Conn()
        t.login_to_play(b, "StoreN2")

        a.chat("save 77")
        reply(a, "kills=77", "A save_at reply")
        passed(what_prefix + "namespaces: A save_at(kills,77) replies 77")

        b.chat("load me")
        reply(b, "kills=empty", "B load_at reply")
        passed(what_prefix + "namespaces: B's own namespace is empty -> nil -> 'empty'")

        b.chat("save 33")
        reply(b, "kills=33", "B save_at reply")
        passed(what_prefix + "namespaces: B save_at(kills,33) replies 33")

        a.chat("load me")
        reply(a, "kills=77", "A load_at reply")
        passed(what_prefix + "namespaces: A still sees its own 77 (not B's 33)")

        a.chat("load server kills")
        reply(a, "kills=empty", "server-wide load(kills)")
        passed(what_prefix + "namespaces: the server-wide \"\" namespace has no kills")

        recs = read_records(store_path)
        uuids = {r[0] for r in recs}
        check(len(uuids) == 2 and all(is_dashed_uuid(u.decode()) for u in uuids),
              what_prefix + "namespaces: two dashed-UUID namespaces in the file",
              recs)
        kills = [r for r in recs if r[1] == b"kills"]
        check(len(kills) == 2 and {r[2] for r in kills} == {b"77", b"33"}
              and kills[0][0] != kills[1][0],
              what_prefix + "namespaces: kills 77 and 33 live in DIFFERENT namespaces",
              recs)
        a.close()
        b.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_no_store():
    """No `store` key: the builtins raise loudly; the server survives."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m15-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(SCRIPT)
    conf = "gamemode = creative\nscript = %s\n" % script   # NO store key
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    try:
        a = t.Conn()
        t.login_to_play(a, "StoreX")
        a.chat("save hi")
        out = wait_log(srv, "persistent storage is not configured")
        check(out is not None,
              "no-store: save raises loudly (the log names the missing store key)",
              srv._log_tail())
        check(srv.proc.poll() is None,
              "no-store: the server SURVIVED the error", srv._log_tail())
        # the chat echo still relays (fail-open: the script stays loaded)
        reply(a, "save hi", "chat echo after the error")
        passed("no-store: loud failure, server alive, chat still echoes")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_corrupt(store_path):
    """Garbage in the store file: loud WARNING + empty store; the
    server keeps running and the next save rewrites the file valid."""
    with open(store_path, "wb") as f:
        f.write(b"NOT-A-STORE-FILE" + os.urandom(64))
    srv, script = new_store_server(store_path)
    try:
        out = wait_log(srv, "corrupt")
        check(out is not None,
              "corrupt: the warning is logged at startup", srv._log_tail())
        check(srv.proc.poll() is None,
              "corrupt: the server SURVIVED (empty store)", srv._log_tail())

        a = t.Conn()
        t.login_to_play(a, "StoreC")
        a.chat("load hi")
        reply(a, "greeting=empty", "load from the emptied store")
        passed("corrupt: started empty (load -> nil -> 'empty')")

        a.chat("save hi")
        reply(a, "greeting=store-hi-42", "save from the emptied store")
        recs = read_records(store_path)   # the file is valid again
        check((b"", b"greeting", b"store-hi-42") in recs,
              "corrupt: the next save rewrote the file valid", recs)
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


# ---------------- runner ----------------

def ensure_engines():
    import subprocess
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=m6s.REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout, r.stderr))


def main():
    global FAILURES
    ensure_engines()
    work = tempfile.mkdtemp(prefix="slopcraft-m15-")
    try:
        steps = [
            ("roundtrip", lambda: sc_roundtrip(os.path.join(work, "rt.bin"))),
            ("restart", lambda: sc_restart(os.path.join(work, "rs.bin"))),
            ("namespaces", lambda: sc_namespaces(os.path.join(work, "ns.bin"))),
            ("no-store", sc_no_store),
            ("corrupt", lambda: sc_corrupt(os.path.join(work, "corrupt.bin"))),
            ("vm-roundtrip", lambda: sc_roundtrip(
                os.path.join(work, "vm.bin"), engine="./libslpvm.so",
                what_prefix="vm: ")),
            ("vm-namespaces", lambda: sc_namespaces(
                os.path.join(work, "vmns.bin"), engine="./libslpvm.so",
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
                print("[FAIL] (%s) unexpected %s: %s" % (name, type(e).__name__, e))
    finally:
        for f in os.listdir(work):
            try:
                os.unlink(os.path.join(work, f))
            except OSError:
                pass
        os.rmdir(work)

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M15 store checks passed")


if __name__ == "__main__":
    main()