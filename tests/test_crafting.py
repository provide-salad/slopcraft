# SPDX-License-Identifier: GPL-3.0-or-later

"""M-item-6 crafting-table window test: over the wire.

Every scenario spawns its own scratch server (port 25639) running a temp
script; the client is a synthetic vanilla 1.20.1 that logs in. The script
declares three oak_planks recipes (the M19 registry the crafting matcher
reads) and setblocks a crafting_table two blocks off the classic spawn;
an `on join` handler gives the player exactly 4 oak_planks so the cursor
naturally empties after the 4 grid placements.

WHAT THIS PINS (byte-exact, against the 2026-12-23 vanilla_gm capture —
tools/craft_capture.py — with the wire shapes from protocol-763.json):

  open    use_item_on (0x31) landing on a crafting_table (block state
          4277) opens the window INSTEAD of placing:
            s2c 0x30 open_window {windowId 1, inventoryType 11, title}
            s2c 0x12 window_items {win 1, stateId 1, 46 slots, carried}
          The open_window body is the capture-pinned constant
          30 01 0b 22 {"translate":"container.crafting"}.
  pickup  left-click (button 0, mode 0) an inventory-mirror slot with an
          empty cursor: SetSlot(mirror, empty) + SetSlot(cursor, stack).
  place   right-click (button 1, mode 0) a grid slot, cursor N:
          SetSlot(result, recalc) + SetSlot(gridSlot, item) +
          SetSlot(cursor, N-1) — the recalc rides FIRST, and only when
          the result changed. The three recipe recalcs ride in order:
          1 plank -> oak_button (662), 2 -> oak_pressure_plate (677),
          3 -> none (empty), 4 in a 2x2 -> crafting_table (278).
  craft   left-click the result slot (0) with an empty cursor:
          SetSlot(0, empty) + a full window_items resync carrying the
          result (grid consumed). Vanilla's transient slot-0 SetSlots are
          prediction noise the resync supersedes — NOT reproduced (the
          net client state is identical; PLAN.md documents this).
  close   c2s 0x0c close_window: NO s2c packet; the leftover cursor stack
          returns to the inventory silently (verified by reopening).
  reopen  use_item_on again: a fresh 0x30 + window_items (stateId 1) whose
          mirror shows the crafted crafting_table back in the inventory.

The window-1 stateId counter is independent of window 0 and advances +1
per SetSlot / cursor SetSlot / window_items, starting at 1 on open.

Byte-exactness is proven TWO ways: an independent Python builder (assembled
from the protocol schema, NOT from the C code) reconstructs the exact
expected body and the actual body is compared byte-for-byte, AND the
open_window builder is cross-checked against the capture's pinned hex.

Usage:  python3 tests/test_crafting.py   (spawns its own servers)
"""
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, login, packet, check
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO

check = t.check
Fail = t.Fail
PORT = 25639   # free across the suites (run_wire goes up to 25637)

FAILURES = 0

# The item registry ids the wire carries (SLP_ITEMS, the /give vocabulary).
ITEM = {"oak_planks": 23, "crafting_table": 278, "oak_button": 662,
        "oak_pressure_plate": 677, "stone": 1, "cobblestone": 22,
        "dirt": 15, "glass": 166}

# The join kit (SLP_KIT): five 64-stacks in hotbar wire slots 36-40.
# The crafting window mirrors inv slots 9-44 at window slots 10-45
# (window-1 slot s = inv slot s-1), so the kit rides at mirror 37-41.
KIT = [(37, ITEM["stone"], 64), (38, ITEM["cobblestone"], 64),
       (39, ITEM["dirt"], 64), (40, ITEM["oak_planks"], 64),
       (41, ITEM["glass"], 64)]

# The classic spawn (spawn slot 0) and the table two blocks east of it.
SPAWN = (8.0, 65.0, 8.0)
TABLE = (10, 65, 8)

# The script: three oak_planks recipes + the table + a 4-plank give.
SCRIPT = """declare_shapeless("craft_button", 1, "oak_planks", "oak_button", 1)
declare_shaped("craft_plate", 2, "oak_planks oak_planks", 2, 1, "oak_pressure_plate", 1, true)
declare_shaped("craft_table", 0, "oak_planks oak_planks oak_planks oak_planks", 2, 2, "crafting_table", 1, true)
setblock(10, 65, 8, "crafting_table")
on join(p) {
    give(p, "oak_planks", 4)
}
"""

# The capture-pinned open_window body (full packet hex incl. pid 0x30):
CAPTURE_OPEN_WINDOW = ("30010b227b227472616e736c617465223a22636f6e7461696e"
                       "65722e6372616674696e67227d")


def passed(what):
    print("[PASS] %s" % what)


# ---------------- independent wire builders ----------------

def w_varint(buf, v):
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            buf.append(b | 0x80)
        else:
            buf.append(b)
            return


def w_string(buf, s):
    sb = s.encode("utf-8")
    w_varint(buf, len(sb))
    buf.extend(sb)


def w_slot(buf, item, count):
    """ItemStack slot: {present, itemId varint, itemCount i8, nbt 0}.
    item = (id, count)."""
    buf.append(1)
    w_varint(buf, item[0])
    buf.append(count & 0xFF)
    buf.append(0)


def build_open_window():
    """open_window body: {windowId varint, inventoryType varint, title}."""
    buf = bytearray()
    w_varint(buf, 1)     # windowId
    w_varint(buf, 11)    # inventoryType (crafting table)
    w_string(buf, '{"translate":"container.crafting"}')
    return bytes(buf)


def build_set_slot(win, state, slot, item):
    """SetSlot body: {windowId i8, stateId varint, slot i16, ItemStack?}.
    win is 1 (the crafting window) or -1 (the cursor); item is a
    (id, count) tuple or None (empty slot)."""
    buf = bytearray()
    buf.append(win & 0xFF)
    w_varint(buf, state)
    buf.extend(struct.pack(">h", slot))
    if item is None:
        buf.append(0)
    else:
        w_slot(buf, item, item[1])
    return bytes(buf)


def build_window_items(state, slots, carried):
    """window_items body: {windowId u8(1), stateId varint, 46 slots,
    carriedItem slot}. slots is a 46-list of (id,count) or None."""
    buf = bytearray()
    buf.append(1)
    w_varint(buf, state)
    w_varint(buf, 46)
    for s in slots:
        if s is None:
            buf.append(0)
        else:
            w_slot(buf, s, s[1])
    if carried is None:
        buf.append(0)
    else:
        w_slot(buf, carried, carried[1])
    return bytes(buf)


def build_window_click(window_id, state_id, slot, button, mode, cursor):
    """window_click c2s body: {windowId u8, stateId varint, slot i16,
    mouseButton u8, mode varint, changedSlots[] (empty), cursorItem slot}."""
    buf = bytearray()
    buf.append(window_id & 0xFF)
    w_varint(buf, state_id)
    buf.extend(struct.pack(">h", slot))
    buf.append(button & 0xFF)
    w_varint(buf, mode)
    w_varint(buf, 0)                 # changedSlots: empty (force full updates)
    if cursor is None:
        buf.append(0)
    else:
        w_slot(buf, cursor, cursor[1])
    return bytes(buf)


def enc_blockpos(x, y, z):
    """vanilla 1.20.1 BlockPos packing: x<<38 | z<<12 | y, 26/12/26 masked."""
    p = ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)
    return struct.pack(">Q", p & 0xFFFFFFFFFFFFFFFF)


def build_use_item_on(x, y, z, face=1, click=(0.5, 0.5, 0.5)):
    """use_item_on c2s body: {hand varint, blockpos, face varint,
    click f32 x3, inside_block u8, sequence varint}."""
    buf = bytearray()
    w_varint(buf, 0)                 # hand: main
    buf.extend(enc_blockpos(x, y, z))
    w_varint(buf, face)              # UP
    for c in click:
        buf.extend(struct.pack(">f", c))
    buf.append(0)                    # inside_block: false
    w_varint(buf, 0)                 # sequence
    return bytes(buf)


# ---------------- collectors ----------------

def drain_join(c, quiet=1.5, timeout=25.0):
    """Read the join burst until quiet; answer keep-alives; return the
    spawn (x,y,z) parsed from the 0x3c teleport.

    Background noise does NOT reset the quiet timer: keep-alives (0x23,
    answered) and the 1 Hz update_time world-clock broadcast (0x5e, the
    epoll pump's TIME_BROADCAST_MS) ride continuously and would otherwise
    keep the window alive forever. Only join-flow packets (chunks,
    health, presence, ...) count toward the trailing edge."""
    spawn = None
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
            raise Fail("server closed mid-join")
        if pid == 0x23:
            c.send(t.packet(0x12, body))
            continue
        if pid == 0x5e:
            continue
        quiet_until = time.monotonic() + quiet
        if pid == 0x1a:
            raise Fail("kicked during join")
        elif pid == 0x3c:
            spawn = struct.unpack_from(">ddd", body, 0)
    if spawn is None:
        raise Fail("no 0x3c teleport in the join burst")
    return spawn


def collect_craft(c, quiet=1.2, timeout=15.0):
    """Read until quiet; return the crafting packets in order:
    0x30 open_window, 0x12 window_items (win 1), 0x14 SetSlot (win 1 or
    the -1 cursor). Keep-alives (0x23) are answered and the 1 Hz
    update_time broadcast (0x5e) ignored WITHOUT resetting the quiet
    timer — the background pump would otherwise keep the window alive
    forever. Anything else counts toward the trailing edge."""
    out = []
    deadline = time.monotonic() + timeout
    # Seed the quiet timer so a SILENT stream (the close_window step,
    # where vanilla sends nothing) also breaks after `quiet` seconds
    # instead of burning the whole timeout.
    quiet_until = time.monotonic() + quiet
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            if quiet_until is not None and time.monotonic() >= quiet_until:
                break
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x23:
            c.send(t.packet(0x12, body))
            continue
        if pid == 0x5e:
            continue
        if pid == 0x1a:
            raise Fail("kicked mid-stream")
        quiet_until = time.monotonic() + quiet
        if pid == 0x30:
            out.append((pid, body))
        elif pid == 0x12 and body and body[0] == 1:
            out.append((pid, body))
        elif pid == 0x14 and body and body[0] in (1, 0xFF):
            out.append((pid, body))
    return out


# ---------------- expected window contents ----------------

def mirror_slots():
    """The 46-slot window contents for a fresh player: the join kit at
    mirror 37-41 plus the given 4 oak_planks at inv 41 -> mirror 42,
    grid/result empty, everything else empty."""
    slots = [None] * 46
    for s, iid, cnt in KIT:
        slots[s] = (iid, cnt)
    slots[42] = (ITEM["oak_planks"], 4)   # the give (inv 41 -> mirror 42)
    return slots


def craft_after_table():
    """The post-craft window: grid consumed (result slot empty), mirror
    42 empty (the planks were picked up), kit intact, carried = the
    crafted crafting_table (set by the caller)."""
    slots = mirror_slots()
    slots[42] = None                     # planks picked up; grid consumed
    return slots


# ---------------- the scenario ----------------

def sc_craft(engine=None, what_prefix=""):
    fd, script = tempfile.mkstemp(prefix="slopcraft-craft-", suffix=".slp")
    with os.fdopen(fd, "w") as f:
        f.write(SCRIPT)
    conf = "gamemode = creative\nscript = %s\n" % script
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    try:
        a = t.Conn()
        t.login_to_play(a, "CraftTest")

        # ---- join burst: parse the spawn, assert the classic slot 0 ----
        spawn = drain_join(a)
        check(spawn == SPAWN,
              what_prefix + "join: spawn is the classic slot-0 (8,65,8)",
              str(spawn))

        # ---- OPEN: use_item_on the table ----
        a.send(t.packet(0x31, build_use_item_on(*TABLE)))
        pkts = collect_craft(a)
        check(len(pkts) == 2 and pkts[0][0] == 0x30 and pkts[1][0] == 0x12,
              what_prefix + "open: exactly one 0x30 + one 0x12",
              "got %s" % [p[0] for p in pkts])

        # open_window: byte-exact vs the builder AND the capture pin
        expected_ow = build_open_window()
        check(pkts[0][1] == expected_ow,
              what_prefix + "open: 0x30 body byte-exact vs the schema-built "
              "expected", "got %s" % pkts[0][1].hex())
        # cross-check the builder against the capture's pinned hex
        check(("30" + expected_ow.hex()) == CAPTURE_OPEN_WINDOW,
              what_prefix + "open: builder reproduces the capture-pinned "
              "open_window hex", CAPTURE_OPEN_WINDOW)

        # window_items: stateId 1, kit + give mirror, empty carried
        expected_wi = build_window_items(1, mirror_slots(), None)
        check(pkts[1][1] == expected_wi,
              what_prefix + "open: 0x12 window_items byte-exact (stateId 1, "
              "kit+give mirror, empty carried)",
              "got %d bytes, expected %d" % (len(pkts[1][1]), len(expected_wi)))
        state = 1

        # ---- PICKUP: left-click mirror slot 42 (the 4 planks), empty cursor
        a.send(t.packet(0x0b, build_window_click(1, state, 42, 0, 0, None)))
        pkts = collect_craft(a)
        check(len(pkts) == 2,
              what_prefix + "pickup: exactly 2 SetSlots", "%d" % len(pkts))
        exp = [build_set_slot(1, 2, 42, None),
               build_set_slot(-1, 3, -1, (ITEM["oak_planks"], 4))]
        check([p[1] for p in pkts] == exp,
              what_prefix + "pickup: SetSlot(mirror,empty) + SetSlot(cursor,"
              "(23,4)) byte-exact",
              "got %s" % [p[1].hex() for p in pkts])
        state = 3

        # ---- PLACE x4: right-click grid slots 1,2,4,5 (top-left 2x2) ----
        # cursor 4 -> 3 -> 2 -> 1 -> 0; recalcs: button, plate, none, table.
        plans = [
            (1, (ITEM["oak_planks"], 4), 4, (ITEM["oak_button"], 1), 5,
             (ITEM["oak_planks"], 3)),
            (2, (ITEM["oak_planks"], 3), 7, (ITEM["oak_pressure_plate"], 1),
             8, (ITEM["oak_planks"], 2)),
            (4, (ITEM["oak_planks"], 2), 10, None, 11,
             (ITEM["oak_planks"], 1)),
            (5, (ITEM["oak_planks"], 1), 13, (ITEM["crafting_table"], 1), 14,
             None),
        ]
        for g, cursor, s_res, res, s_grid, cur_after in plans:
            a.send(t.packet(0x0b,
                            build_window_click(1, state, g, 1, 0, cursor)))
            pkts = collect_craft(a)
            exp = [build_set_slot(1, s_res, 0, res),
                   build_set_slot(1, s_grid, g, (ITEM["oak_planks"], 1)),
                   build_set_slot(-1, s_grid + 1, -1, cur_after)]
            check([p[1] for p in pkts] == exp,
                  what_prefix + "place grid slot %d: recalc + grid + cursor "
                  "byte-exact (states %d-%d)" % (g, s_res, s_grid + 1),
                  "got %s" % [p[1].hex() for p in pkts])
            state = s_grid + 1

        # ---- CRAFT: left-click the result slot (0), empty cursor ----
        a.send(t.packet(0x0b, build_window_click(1, state, 0, 0, 0, None)))
        pkts = collect_craft(a)
        check(len(pkts) == 2 and pkts[0][0] == 0x14 and pkts[1][0] == 0x12,
              what_prefix + "craft: SetSlot(0,empty) + window_items resync",
              "got %s" % [p[0] for p in pkts])
        exp_ss = build_set_slot(1, 16, 0, None)
        check(pkts[0][1] == exp_ss,
              what_prefix + "craft: SetSlot(0,empty) byte-exact (state 16)",
              "got %s" % pkts[0][1].hex())
        # resync: grid consumed, mirror 42 empty, kit intact, carried = table
        exp_wi = build_window_items(17, craft_after_table(),
                                    (ITEM["crafting_table"], 1))
        check(pkts[1][1] == exp_wi,
              what_prefix + "craft: window_items resync byte-exact "
              "(state 17, carried crafting_table x1)",
              "got %d bytes, expected %d" % (len(pkts[1][1]), len(exp_wi)))

        # ---- CLOSE: c2s 0x0c — NO s2c packet ----
        a.send(t.packet(0x0c, b"\x01"))
        pkts = collect_craft(a)
        check(pkts == [],
              what_prefix + "close: no s2c packet (vanilla sends none)",
              "got %s" % [p[0] for p in pkts])

        # ---- REOPEN: the crafted table is back in the inventory ----
        a.send(t.packet(0x31, build_use_item_on(*TABLE)))
        pkts = collect_craft(a)
        check(len(pkts) == 2 and pkts[0][0] == 0x30 and pkts[1][0] == 0x12,
              what_prefix + "reopen: 0x30 + 0x12 again",
              "got %s" % [p[0] for p in pkts])
        check(pkts[0][1] == expected_ow,
              what_prefix + "reopen: 0x30 byte-exact", "")
        # mirror 42 now holds the crafting_table (inv 41), kit intact
        slots = mirror_slots()
        slots[42] = (ITEM["crafting_table"], 1)
        exp_wi2 = build_window_items(1, slots, None)
        check(pkts[1][1] == exp_wi2,
              what_prefix + "reopen: window_items byte-exact (stateId 1, "
              "crafting_table back at mirror 42)",
              "got %d bytes, expected %d" % (len(pkts[1][1]), len(exp_wi2)))

        passed(what_prefix + "craft: full open/pickup/place/craft/close/"
               "reopen flow byte-exact on both engines")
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
    steps = [
        ("craft", sc_craft),
        ("vm-craft", lambda: sc_craft(engine="./libslpvm.so",
                                      what_prefix="vm: ")),
    ]
    for name, fn in steps:
        try:
            fn()
        except Fail as e:
            FAILURES += 1
            print("[FAIL] %s: %s" % (name, e))
        except Exception as e:
            FAILURES += 1
            import traceback
            print("[FAIL] %s: unexpected %s: %s" % (name, type(e).__name__, e))
            traceback.print_exc()
    if FAILURES:
        print("\n%d failure(s)" % FAILURES)
        return 1
    print("\nall M-item-6 crafting scenarios passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())