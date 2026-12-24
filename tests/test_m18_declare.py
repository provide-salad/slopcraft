# SPDX-License-Identifier: GPL-3.0-or-later

"""M18 command registration test: over the wire.

Every scenario spawns its own scratch server (port 25591) running a
temp script; the client is a synthetic vanilla 1.20.1 that logs in. A
script's top-level `declare_command(name, description)` calls register
the server's command tree at load; every joining player is then sent a
declare_commands (play 0x10) advertising it.

The wire is the capture-proven + decompiled-vanilla shape
(protocol-763.json packet_declare_commands):

    {nodes: [count varint, command_node...], rootIndex: varint}

with each command_node

    {flags u8, children [count varint + varints],
     redirectNode varint (only if flags bit 3), extraNodeData}.

M18 v1 emits only the two capture-proven node shapes: a type-0 root
(flags 0x00, children = the literal indices, no extra) and one type-1
literal per command (flags 0x05 = type-1 | has_command, no children,
no redirect, extra = the name). has_command is "this node has its own
executor" — a script command's literal IS the terminal executable node,
so it carries the bit. Descriptions are NOT on the wire (763 carries no
description field), so they are not asserted here. rootIndex rides
AFTER the nodes and is 0 (the root is emitted first).

Scenarios:

  declare      — login: exactly one 0x10; rootIndex 0, 3 nodes (root +
                 2 literals), root flags 0x00 with children [1, 2],
                 each literal flags 0x05 with no children and the right
                 name, body 22 bytes.
  vm-declare   — the same against libslpvm.so (the bytecode engine),
                 byte-for-byte with the tree-walker.
  no-declare   — a script that declares nothing sends NO 0x10 (the
                 g_ncmds > 0 gate keeps a scriptless/no-command server's
                 wire exactly as it was before M18).

Usage:  python3 tests/test_m18_declare.py   (spawns its own servers)
"""
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, packet, check
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO
import test_m3_chunks as m3       # noqa: E402  uvarint

check = t.check
Fail = t.Fail
PORT = 25591   # m11 also spawns on 25590/25591/25592 — the self-spawning
               # suites run one at a time, so no live collision (m17b uses 25590)

FAILURES = 0

# The two declared commands: 5-char names so the byte-exact body length
# is unambiguous (name length 5 -> 1 length byte + 5 name bytes).
CMDS = [("slopo", "A slopcraft command"),
        ("sloop", "Another slopcraft command")]

# The observable script: register two commands at the top level.
SCRIPT_DECLARE = """declare_command("slopo", "A slopcraft command")
declare_command("sloop", "Another slopcraft command")
"""

# A script that loads but declares nothing: no 0x10 must ride the join.
SCRIPT_NO_DECLARE = """on join(p) { say("hello, no commands here") }
"""


def passed(what):
    print("[PASS] %s" % what)


def new_server(script_text, engine=None):
    """A scratch server running `script_text`; `engine` adds the
    script_engine key (the VM conf)."""
    fd, script = tempfile.mkstemp(prefix="slopcraft-m18-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(script_text)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv, script


def parse_declare(body):
    """A 0x10 body -> (nodes, rootIndex, consumed). Each node is a dict
    {flags, type, hc, hr, hs, children, redirect, name}. The wire:
    {nodes: [count varint, command_node...], rootIndex varint}; each
    command_node is {flags u8, children [count+varints], redirectNode
    varint iff flags bit 3, extra: name string for type 1}."""
    i = 0
    ncount, i = m3.uvarint(body, i)
    nodes = []
    for _ in range(ncount):
        start = i
        flags = body[i]; i += 1
        ctype = flags & 3
        hc = (flags >> 2) & 1
        hr = (flags >> 3) & 1
        hs = (flags >> 4) & 1
        nch, i = m3.uvarint(body, i)
        children = []
        for _ in range(nch):
            cidx, i = m3.uvarint(body, i)
            children.append(cidx)
        redirect = None
        if hr:
            redirect, i = m3.uvarint(body, i)
        name = None
        if ctype == 1:
            nlen, i = m3.uvarint(body, i)
            name = body[i:i + nlen].decode("utf-8")
            i += nlen
        nodes.append({"flags": flags, "type": ctype, "hc": hc, "hr": hr,
                      "hs": hs, "children": children, "redirect": redirect,
                      "name": name, "bytes": i - start})
    root_index, i = m3.uvarint(body, i)
    return nodes, root_index, i


def collect(c, quiet=1.5, timeout=20.0):
    """Read packets until the stream goes quiet (no packet for `quiet`
    seconds), answering keep-alives. Returns the list of 0x10
    declare_commands bodies."""
    declares = []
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
        if pid == 0x10:
            declares.append(body)
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
        # everything else (join batch, chunks, presence, chat): tolerated
    return declares


# ---------------- scenarios ----------------

def sc_declare(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_DECLARE, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M18Declare")
        declares = collect(a)

        # exactly one declare_commands
        check(len(declares) == 1,
              what_prefix + "declare: exactly one 0x10",
              "%d" % len(declares))
        body = declares[0]

        nodes, root_index, consumed = parse_declare(body)

        # node count: root + 2 literals = 3
        check(len(nodes) == 3,
              what_prefix + "declare: 3 nodes (root + 2 literals)",
              "%d" % len(nodes))

        # the root: type 0, flags 0x00, children [1, 2], no extra
        root = nodes[0]
        check(root["type"] == 0 and root["flags"] == 0x00,
              what_prefix + "declare: root is type 0, flags 0x00",
              "type %d flags 0x%02x" % (root["type"], root["flags"]))
        check(root["children"] == [1, 2],
              what_prefix + "declare: root children are [1, 2]",
              root["children"])
        check(root["name"] is None and root["redirect"] is None,
              what_prefix + "declare: root has no extra/redirect", "")

        # the two literals: type 1, flags 0x05, no children, right names
        for k, (name, _desc) in enumerate(CMDS, start=1):
            n = nodes[k]
            check(n["type"] == 1 and n["flags"] == 0x05,
                  what_prefix + "declare: literal '%s' is type 1, flags 0x05 "
                  "(has_command)" % name,
                  "type %d flags 0x%02x" % (n["type"], n["flags"]))
            check(n["children"] == [] and n["redirect"] is None,
                  what_prefix + "declare: literal '%s' has no children/redirect"
                  % name, "")
            check(n["name"] == name,
                  what_prefix + "declare: literal %d name is '%s'" % (k, name),
                  n["name"])

        # rootIndex is last and 0; the body is fully consumed
        check(root_index == 0,
              what_prefix + "declare: rootIndex is 0", root_index)
        check(consumed == len(body),
              what_prefix + "declare: body fully consumed",
              "%d of %d" % (consumed, len(body)))

        # byte-exact length: ncount(1) + root(1+1+2) + 2 literals
        # (1+1+1+5 each) + rootIndex(1) = 1+4+8+8+1 = 22
        check(len(body) == 22,
              what_prefix + "declare: body is exactly 22 bytes",
              "%d bytes" % len(body))

        passed(what_prefix + "declare: 0x10 byte-exact (rootIndex 0, root "
               "flags 0x00 children [1,2], 2 literals flags 0x05, 22 bytes)")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


def sc_no_declare(engine=None, what_prefix=""):
    srv, script = new_server(SCRIPT_NO_DECLARE, engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M18NoDeclare")
        declares = collect(a)
        check(len(declares) == 0,
              what_prefix + "no-declare: a script that declares nothing "
              "sends no 0x10", "%d" % len(declares))
        passed(what_prefix + "no-declare: no 0x10 (g_ncmds > 0 gate holds)")
        a.close()
    finally:
        srv.stop()
        m6s.drop_script(script)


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
            ("declare", sc_declare),
            ("vm-declare", lambda: sc_declare(engine="./libslpvm.so",
                                              what_prefix="vm: ")),
            ("no-declare", sc_no_declare),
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
    finally:
        pass
    if FAILURES:
        print("\n%d failure(s)" % FAILURES)
        return 1
    print("\nall M18 wire scenarios passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())