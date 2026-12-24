# SPDX-License-Identifier: GPL-3.0-or-later

"""M5 test: join-time inventory sync on the wire.

1.20.1 has NO SetInventory packet (that's 1.21+; s2c 0x37 here is
PlayerCombatEnter). The player's contents ride on:

  SetCarriedItem      s2c 0x4d {u8 selectedSlot}
  ContainerSetContent s2c 0x12 {u8 windowId, varint stateId,
                                varint slotCount, Slot[slotCount],
                                ItemStack trailing}
    Slot = {bool present; if present: varint itemId, u8 count,
            varint nbtLen (0 = no tag)}

Both forms decoded from the jar (vk/xr write methods) AND captured
byte-for-byte from the reference vanilla 1.20.1 server: a /give +
rejoin capture pinned the 46-slot window-0 layout
  [0-3] armor  [4] offhand  [5-8] 2x2 crafting
  [9-35] main  [36-44] hotbar  [45] crafting result
— /give filled wire slots 36..40 in hotbar order — and the item
registry ids (stone 1, dirt 15, cobblestone 22, oak_planks 23,
glass 166). The trailing byte is the packet's fourth field (an
ItemStack), always null in the join sync.

slopcraft sends, at join (after the strict join batch, before the
welcome message): 0x4d {0} then 0x12 with the join kit (stone/
cobblestone/dirt/planks/glass x64 at wire 36..40, everything else
empty — since M6 the kit lives in the per-connection inventory and
/give modifies it at runtime). That is what makes PLACING work from
a real client.

Scenarios:

  sync     — fresh login: after the five-packet join-sequence batch
             (0x0c 0x3a 0x3c 0x5e 0x34, in that order, nothing
             between) comes the feature_flags advertisement (0x6b,
             M20 — unconditional, vanilla parity), then 0x4d {0} then
             the byte-exact 0x12.
  place    — placement WITHOUT any 0x28: the default selection is
             hotbar slot 0 -> stone broadcast. Then 0x28 slot 2 ->
             dirt. Coordinates (12/13, ...) keep M4b's overlay
             edits out of the way.
  relogin  — disconnect + fresh login: the 0x12 bytes are
             identical (static content, no per-player state).

Usage:  ./slopcraft &   then   python3 tests/test_m5_inventory.py
"""
import os
import socket
import struct
import sys
import time

HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
PORT = int(os.environ.get("TARGET_PORT", "25565"))

STONE, DIRT, GLASS = 1, 10, 519  # global block-state ids (world.h)


class Fail(Exception):
    pass


def check(cond, what, detail=""):
    if not cond:
        raise Fail(what + (" — " + str(detail) if detail else ""))


# ---------------- wire basics ----------------

def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def string(s):
    b = s.encode("utf-8")
    return varint(len(b)) + b


def packet(pid, body=b""):
    payload = varint(pid) + body
    return varint(len(payload)) + payload


def blockpos(x, y, z):
    v = ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)
    return struct.pack(">Q", v)  # unsigned framing: same bytes, no overflow


def item(id_, count=64):
    """One present inventory slot: present, itemId, count, no NBT."""
    return b"\x01" + varint(id_) + bytes([count]) + b"\x00"


# The exact 0x12 body slopcraft must send (window 0, state 1, 46
# slots; hotbar wire 36..40 = stone/cobble/dirt/planks/glass; the
# trailing null ItemStack). Pinned byte-for-byte against the
# reference-server capture's shape.
EXPECTED_SET_CONTENT = (
    bytes([0x00, 0x01, 0x2e])            # windowId, stateId, 46 slots
    + b"\x00" * 36                       # main+armor+offhand+crafting
    + item(1) + item(22) + item(15)      # stone, cobblestone, dirt
    + item(23) + item(166)               # oak planks, glass (2B varint)
    + b"\x00" * 4                        # hotbar 5..8
    + b"\x00"                            # crafting result
    + b"\x00"                            # trailing null ItemStack
)


class Conn:
    """Synthetic client with a resumable packet reader."""

    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=5)
        self.buf = b""
        self.pend_len = None

    def send(self, data):
        self.s.sendall(data)

    def _fill(self, timeout):
        self.s.settimeout(timeout)
        chunk = self.s.recv(65536)
        if not chunk:
            raise ConnectionError("peer closed")
        self.buf += chunk

    def read_packet(self, timeout=None):
        if self.pend_len is None:
            num = 0
            shift = 0
            k = 0
            done = False
            while not done:
                while k >= len(self.buf):
                    self._fill(timeout)
                while k < len(self.buf):
                    b = self.buf[k]
                    k += 1
                    num |= (b & 0x7F) << shift
                    if not b & 0x80:
                        done = True
                        break
                    shift += 7
                    if shift > 63:
                        raise ValueError("varint overflow")
            self.pend_len = num
            self.buf = self.buf[k:]
        while len(self.buf) < self.pend_len:
            self._fill(timeout)
        payload = self.buf[:self.pend_len]
        self.buf = self.buf[self.pend_len:]
        self.pend_len = None

        pid = 0
        shift = 0
        i = 0
        while True:
            b = payload[i]
            i += 1
            pid |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
        return pid, payload[i:]

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    # --- senders ---

    def use_item_on(self, x, y, z, face=1, click=(0.5, 1.0, 0.5),
                    inside=0, hand=0):
        """c2s 0x31 {varint hand, pos, varint face, f32 click, bool, seq}."""
        body = (varint(hand) + blockpos(x, y, z) + varint(face)
                + struct.pack(">fffB", click[0], click[1], click[2], inside)
                + varint(self.seq))
        self.seq += 1
        self.send(packet(0x31, body))

    def player_action(self, status, x, y, z, face=1):
        """c2s 0x1d {varint status, pos, u8 face, varint seq}."""
        body = (varint(status) + blockpos(x, y, z) + bytes([face])
                + varint(self.seq))
        self.seq += 1
        self.send(packet(0x1d, body))

    def set_carried(self, slot):
        """c2s 0x28 {i16 slot}."""
        self.send(packet(0x28, struct.pack(">h", slot)))

    seq = 0


def handshake_login(c, name):
    hs = varint(763) + string("m5.test") + struct.pack(">H", PORT) + varint(2)
    c.send(packet(0x00, hs))
    c.send(packet(0x00, string(name) + b"\x00"))


def login_to_play(c, name):
    """handshake + login_start + teleport_confirm through Join Game."""
    handshake_login(c, name)
    pids = []
    for _ in (0x02, 0x28):
        pid, body = c.read_packet(timeout=10)
        pids.append(pid)
        if pid == 0x28:
            check(struct.unpack_from(">i", body, 0)[0] > 0,
                  "Join Game carries a positive entity id")
    # Set Compression omitted at threshold -1 — vanilla parity.
    check(pids == [0x02, 0x28],
          "login -> Login Success -> Join Game (no Set Compression at -1)",
          str(pids))
    c.send(packet(0x00, varint(1)))  # teleport_confirm


# ---------------- readers ----------------

def _pump(c, what):
    try:
        pid, body = c.read_packet(timeout=0.5)
    except TimeoutError:
        return None
    except ConnectionError:
        raise Fail("server closed mid-stream (%s)" % what)
    if pid == 0x23:
        c.send(packet(0x12, body))
        return None
    if pid == 0x1A:
        raise Fail("kicked mid-stream (%s)" % what)
    return pid, body


def read_until(c, pred, timeout=20.0, what="packet"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = _pump(c, what)
        if got is None:
            continue
        pid, body = got
        if pred(pid, body):
            return pid, body
    raise Fail("timeout waiting for %s" % what)


def block_update(body):
    """0x0a body -> ((x, y, z), state)."""
    v = struct.unpack(">q", body[:8])[0]
    x = (v >> 38) & 0x3FFFFFF
    z = (v >> 12) & 0x3FFFFFF
    y = v & 0xFFF
    if x >= 0x2000000:
        x -= 0x4000000
    if z >= 0x2000000:
        z -= 0x4000000
    if y >= 0x800:
        y -= 0x1000
    n = 0
    shift = 0
    i = 8
    while True:
        b = body[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    return (x, y, z), n


def wait_bu(c, pos, state, timeout=10.0, what=""):
    read_until(c, lambda pid, body: pid == 0x0a and block_update(body) == (pos, state),
               timeout=timeout,
               what=what or "block update %s state %d" % (pos, state))


# ---------------- scenarios ----------------

JOIN_BATCH = [0x0C, 0x3A, 0x3C, 0x5E, 0x34]


def sc_sync():
    """Join batch -> 0x50 -> 0x4d {0} -> byte-exact 0x12, in that order."""
    c = Conn()
    try:
        login_to_play(c, "InvSync")
        # Read until 0x12 lands; the pid stream up to and including it
        # must be exactly the join batch + the spawn-position packet +
        # the two inventory packets (chunks/welcome come later — nothing
        # may interleave). 0x50 (Set Default Spawn Position) sits between
        # the batch and the inventory: it is what lets a 1.19.3–1.20.2
        # client leave the "Loading terrain" screen, and vanilla sends it
        # in the join burst, before world contents.
        pids = []
        setinv = None
        carried = None
        spawn50 = None
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            got = _pump(c, "sync")
            if got is None:
                continue
            pid, body = got
            pids.append(pid)
            if pid == 0x50:
                spawn50 = body
            if pid == 0x4D:
                carried = body
            if pid == 0x12:
                setinv = body
                break
        # M20: feature_flags (0x6b) rides right behind the strict batch
        # (unconditional, vanilla parity) — it is the first packet after
        # the batch, before 0x50. Nothing else may interleave.
        check(pids == JOIN_BATCH + [0x6B, 0x50, 0x4D, 0x12],
              "join batch then 0x6b then 0x50 then SetCarriedItem then SetContent, nothing between",
              ["0x%02x" % p for p in pids])
        # 0x50 = {long BE packed block pos (x<<38 | z<<12 | (y & 0xfff)),
        # float BE angle} — shape captured from vanilla 1.20.1 (pinned via
        # /setworldspawn 100 70 200 on 25599). Ours: the spawn (8, 65, 8).
        import struct as _st
        check(spawn50 is not None and len(spawn50) == 12,
              "0x50 is 12 bytes", spawn50.hex() if spawn50 else "missing")
        if spawn50 and len(spawn50) == 12:
            L = _st.unpack(">q", spawn50[0:8])[0]
            ang = _st.unpack(">f", spawn50[8:12])[0]
            y12 = L & 0xFFF
            if y12 >= 0x800:
                y12 -= 0x1000
            check((L >> 38, (L >> 12) & 0x3FFFFFF, y12, ang) == (8, 8, 65, 0.0),
                  "0x50 packs spawn (8, 65, 8) with angle 0",
                  "x=%d z=%d y=%d angle=%r" % (L >> 38, (L >> 12) & 0x3FFFFFF, y12, ang))
        check(carried == b"\x00", "SetCarriedItem selects slot 0", carried.hex())
        check(setinv == EXPECTED_SET_CONTENT,
              "ContainerSetContent byte-exact (46 slots, hotbar 36..40)",
              "%d bytes: %s" % (len(setinv), setinv.hex()))
        print("[PASS] sync: batch -> 0x6b{feature_flags} -> 0x50{spawn} -> "
              "0x4d{0} -> byte-exact 0x12 "
              "(%d bytes, hotbar stone/cobble/dirt/planks/glass x64 at "
              "wire 36..40)" % len(setinv))
    finally:
        c.close()


def sc_place():
    """Default slot 0 places stone with no 0x28; slot 2 places dirt."""
    a, b = Conn(), Conn()
    try:
        login_to_play(a, "InvPlace")
        login_to_play(b, "InvWatch")
        # NOTE: no set_carried() on 'a' — the join inventory selected
        # slot 0, so the server's default must be stone.
        a.use_item_on(12, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        wait_bu(a, (12, 65, 8), STONE, what="default-slot place (actor)")
        wait_bu(b, (12, 65, 8), STONE, what="default-slot place (peer)")

        a.set_carried(2)  # dirt
        a.use_item_on(13, 64, 8, face=1, click=(0.5, 1.0, 0.5))
        wait_bu(a, (13, 65, 8), DIRT, what="slot-2 place (actor)")
        wait_bu(b, (13, 65, 8), DIRT, what="slot-2 place (peer)")

        # Cleanup: break the two placed blocks so the world stays flat for
        # suites that run after this one — m3_chunks expects the pristine
        # 6345-byte flat blob, and a leftover stone/dirt in the spawn chunk
        # would change it. Creative breaks instantly on START (status 0)
        # and broadcasts AIR (block state 0).
        for bx, by, bz in ((12, 65, 8), (13, 65, 8)):
            a.player_action(0, bx, by, bz)
            wait_bu(a, (bx, by, bz), 0, what="cleanup break -> air")

        print("[PASS] place: no-0x28 default = stone (slot 0); 0x28 slot 2 "
              "= dirt; both broadcast to actor AND peer")
    finally:
        a.close()
        b.close()


def sc_relogin():
    """The inventory is static: a fresh login gets identical bytes."""
    c1, c2 = Conn(), Conn()
    try:
        login_to_play(c1, "InvRel1")
        _, first = read_until(c1, lambda pid, body: pid == 0x12,
                              timeout=15.0, what="first login SetContent")
        c1.close()
        time.sleep(0.3)
        login_to_play(c2, "InvRel2")
        _, second = read_until(c2, lambda pid, body: pid == 0x12,
                               timeout=15.0, what="second login SetContent")
        check(first == second == EXPECTED_SET_CONTENT,
              "re-login SetContent identical", second.hex())
        print("[PASS] relogin: identical SetContent bytes on a fresh login")
    finally:
        c1.close()
        c2.close()


def main():
    scenarios = [("sync", sc_sync), ("place", sc_place),
                 ("relogin", sc_relogin)]
    failures = 0
    t0 = time.monotonic()
    print("--- M5 inventory suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (Fail, ConnectionError, OSError, ValueError, struct.error) as e:
            print("[FAIL] (%s) %s" % (name, e))
            failures += 1
    print("")
    if failures:
        sys.exit("%d scenario(s) failed" % failures)
    print("all M5 checks passed (%.0fs)" % (time.monotonic() - t0))


if __name__ == "__main__":
    main()
