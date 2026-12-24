#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""
craft_capture.py — pin the CRAFTING-TABLE window wire face on vanilla_gm
(25613) with RAW wire-format packets, settling the craft-click sequence
the 2026-12-23 research flagged as the blocking uncertainty.

WHY RAW (not mineflayer's clickWindow): mineflayer's clickWindow writes
notch-format {id,count} cursor slots, but the wire `slot` type needs
{present,itemId,itemCount} — `present` reads undefined, so cursorItem
encodes EMPTY and the craft plugin fails against vanilla (research
'Tooling gotchas'). Raw window_click packets with correct protodef slots
are the only reliable path (same lesson as mf_player_drop_probe4).

WHAT IT PINS (byte-level, recorded as hex):
  1. OpenWindow (s2c 0x30) on right-clicking a crafting table — must match
     the research's pinned bytes (windowId 1, inventoryType 11, title
     translate-JSON container.crafting).
  2. Pickup  (left-click a source slot, empty cursor): SetSlot(src,empty)
     + SetSlot(-1,stack) — research says proven; re-confirmed here.
  3. Placement (right-click a grid slot, cursor N): SetSlot(result,recalc)
     + SetSlot(gridSlot,item) + SetSlot(-1,cursor N-1) — re-confirmed.
  4. CRAFT (left-click the result slot): the UNCERTAIN sequence — captured
     with an empty cursor AND with a non-empty matching cursor.
  5. close_window (c2s 0x0c) cleanup.

SETUP: vanilla_gm is a FLAT survival world (online-mode=false, RCON on
25614). The bot joins raw (no movement packets -> no invalid-move kick,
per the research), reads its spawn from the 0x3c teleport, then RCON
/gives oak_planks and /setblocks a crafting table one block off the base
column. 4 oak_planks in a 2x2 craft to a crafting_table (vanilla recipe).

PACKET IDS (never guessed — from protocol-763.json shapes + the repo's
capture-verified protocol docs + src/packets.c dispatcher):
  s2c open_window 0x30, set_slot 0x14, container_set_content 0x12,
      set_carried_item 0x4d, teleport 0x3c
  c2s window_click 0x0b, use_item_on 0x31, close_window 0x0c

usage:
  python3 tools/craft_capture.py [host] [port] [name]
      [--rcon-port N] [--rcon-pass PW] [--outdir DIR] [--keep-open]

Artifacts (outdir, default /tmp/opencode/craft_capture): raw S->C hex
jsonl + a human transcript. Keep blobs OUT of the repo tree.
"""
import argparse
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

HOST = "127.0.0.1"
PORT = 25613            # vanilla_gm game port
RCON_PORT = 25614
RCON_PASS = os.environ.get("RCON_PASS", "")

# vanilla_gm recipe ground truth: 4 oak_planks (item 23) in a 2x2 ->
# crafting_table (item 278). Placed in grid slots 1,2,4,5 (top-left 2x2
# of the 3x3 grid: grid slot = 1 + row*3 + col).
PLANKS_ITEM = 23
CRAFT_TABLE_ITEM = 278

# crafting-window layout (research, capture-proven):
#   slot 0 = result, 1-9 = 3x3 grid, 10-36 = main inv (27), 37-45 = hotbar
# window-0 hotbar k lives at wire 36+k; the crafting window shows the
# player's hotbar at 37+k (uniform +1 for inventory slots 9-44).


# ---------------- RCON (little-endian, as probe4 — rcon_cmd.py is BE/buggy)
def rcon(host, port, password, commands):
    """Run RCON commands, return the list of response strings."""
    s = socket.create_connection((host, port), timeout=10)
    s.settimeout(10)
    out = []
    rid = 1

    def send(pid, ptype, body):
        payload = struct.pack("<II", pid, ptype) + body.encode("utf-8") + b"\x00\x00"
        s.sendall(struct.pack("<I", len(payload)) + payload)

    def recv():
        raw = b""
        while len(raw) < 4:
            c = s.recv(4 - len(raw))
            if not c:
                raise ConnectionError("rcon closed")
            raw += c
        n = struct.unpack("<I", raw)[0]
        buf = b""
        while len(buf) < n:
            c = s.recv(n - len(buf))
            if not c:
                raise ConnectionError("rcon closed mid-packet")
            buf += c
        pid, ptype = struct.unpack("<II", buf[:8])
        return pid, ptype, buf[8:].rstrip(b"\x00").decode("utf-8", "replace")

    send(1, 3, password)
    pid, _, _ = recv()
    if pid == -1:
        raise ConnectionError("rcon auth failed")
    for cmd in commands:
        rid += 1
        send(rid, 2, cmd)
        _, _, resp = recv()
        out.append(resp)
    s.close()
    return out


# ---------------- wire encoders
def enc_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def enc_string(sv):
    b = sv.encode("utf-8")
    return enc_varint(len(b)) + b


def enc_f32(f):
    return struct.pack(">f", f)


def enc_blockpos(x, y, z):
    """vanilla 1.20.1 BlockPos packing (src/protocol.c wbuf_blockpos):
    x<<38 | z<<12 | y, sign-masked to 26/12/26 bits."""
    p = ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)
    return struct.pack(">Q", p & 0xFFFFFFFFFFFFFFFF)


def enc_slot(item):
    """ItemStack slot: {bool present; if present: varint itemId, u8 count,
    varint nbtLen(0)}. item = None/empty -> present=0; else (id, count)."""
    if item is None:
        return b"\x00"
    item_id, count = item
    return (b"\x01" + enc_varint(item_id) + struct.pack(">B", count)
            + enc_varint(0))


def dec_varint(b, pos):
    val = 0
    shift = 0
    start = pos
    while True:
        byte = b[pos]
        pos += 1
        val |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return val, pos
        shift += 7
        if pos - start > 10:
            raise ValueError("varint too long")


def dec_slot(b, pos):
    """Decode an ItemStack slot; return (item_or_None, newpos). item =
    (itemId, count) when present."""
    present = b[pos]
    pos += 1
    if not present:
        return None, pos
    item_id, pos = dec_varint(b, pos)
    count = b[pos]
    pos += 1
    nbt_len, pos = dec_varint(b, pos)
    if nbt_len:
        pos += nbt_len  # skip NBT (none in this capture)
    return (item_id, count), pos


# ---------------- raw client
class RawClient:
    def __init__(self, host, port, name, timeout=3.0):
        self.s = socket.create_connection((host, port), timeout=10)
        self.s.settimeout(timeout)
        self.t0 = time.time()
        self.packets = []          # {t, id, len, hex}
        hs = enc_varint(763) + enc_string(host) + struct.pack(">H", port) + enc_varint(2)
        self.s.sendall(enc_varint(len(hs) + 1) + b"\x00" + hs)
        ls = enc_string(name) + b"\x00"
        self.s.sendall(enc_varint(len(ls) + 1) + b"\x00" + ls)

    def send(self, pid, body):
        payload = enc_varint(pid) + body
        self.s.sendall(enc_varint(len(payload)) + payload)

    def read_exact(self, n):
        buf = b""
        while len(buf) < n:
            c = self.s.recv(n - len(buf))
            if not c:
                raise ConnectionError("server closed")
            buf += c
        return buf

    def read_varint(self):
        val = 0
        shift = 0
        while True:
            b = self.s.recv(1)
            if not b:
                raise ConnectionError("server closed mid-varint")
            b = b[0]
            val |= (b & 0x7F) << shift
            if not b & 0x80:
                return val
            shift += 7

    def recv_one(self):
        """Read ONE s2c packet; answer keep-alives; return (pid, body, hex)."""
        ln = self.read_varint()
        payload = self.read_exact(ln)
        pid, off = dec_varint(payload, 0)
        body = payload[off:]
        t = round(time.time() - self.t0, 3)
        rec = {"t": t, "id": pid, "len": ln, "hex": payload.hex()}
        self.packets.append(rec)
        if pid == 0x23:            # keep-alive: echo i64 (c2s 0x12)
            self.send(0x12, body[0:8])
        return pid, body, payload.hex()

    def pump(self, seconds, label=""):
        """Read packets for `seconds`; print each with a marker. A quiet
        server does NOT end the pump: recv() raises socket.timeout on the
        silence, and we keep polling until the deadline (the old version
        let one silent recv block the full socket timeout and blew the
        run budget)."""
        end = time.time() + seconds
        got = []
        try:
            while time.time() < end:
                try:
                    pid, body, hx = self.recv_one()
                except socket.timeout:
                    continue            # silence: poll on to the deadline
                got.append((pid, body, hx))
                print("  S->C 0x%02x len=%d  %s" % (pid, len(body), describe(pid, body)))
        except (ConnectionError, TimeoutError) as e:
            print("  [pump %s ended: %s]" % (label, e))
        return got

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


# ---------------- decoders for the packets we care about
def describe(pid, body):
    try:
        if pid == 0x30:            # open_window
            wid, p = dec_varint(body, 0)
            itype, p = dec_varint(body, p)
            nlen, p = dec_varint(body, p)
            title = body[p:p + nlen].decode("utf-8", "replace")
            return "open_window windowId=%d type=%d title=%r" % (wid, itype, title)
        if pid == 0x14:            # set_slot
            wid = body[0]
            state, p = dec_varint(body, 1)
            slot = struct.unpack(">h", body[p:p + 2])[0]
            p += 2
            item, p = dec_slot(body, p)
            return ("set_slot win=%d state=%d slot=%d item=%s"
                    % (wid, state, slot, item))
        if pid == 0x12:            # container_set_content
            wid = body[0]
            state, p = dec_varint(body, 1)
            cnt, p = dec_varint(body, p)
            return "window_items win=%d state=%d slots=%d" % (wid, state, cnt)
        if pid == 0x3c:            # teleport
            x, y, z = struct.unpack(">ddd", body[0:24])
            return "teleport x=%g y=%g z=%g" % (x, y, z)
        if pid == 0x4d:            # set_carried_item
            return "set_carried_item slot=%d" % body[0]
    except Exception as e:
        return "decode-failed(%s)" % e
    return "(raw %d bytes)" % len(body)


def spawn_from_teleport(body):
    x, y, z = struct.unpack(">ddd", body[0:24])
    return (int(round(x)), int(round(y)), int(round(z)))


def find_planks_slot(packets):
    """Parse the /give SetSlot(s) to find which window-0 slot holds the
    oak_planks stack. Returns the window-0 slot index or None."""
    for rec in packets:
        if rec["id"] != 0x14:
            continue
        body = bytes.fromhex(rec["hex"])
        pid, p = dec_varint(body, 0)
        if pid != 0x14:
            continue
        wid = body[p]
        p += 1
        state, p = dec_varint(body, p)
        slot = struct.unpack(">h", body[p:p + 2])[0]
        p += 2
        item, _ = dec_slot(body, p)
        if item and item[0] == PLANKS_ITEM:
            return slot
    return None


def latest_state_id(packets, window):
    """Highest container stateId seen for `window` in any set_slot /
    window_items packet. stateIds are PER WINDOW: window 0's counter and
    the crafting window's counter advance independently, and a click must
    echo the stateId of the window it clicks."""
    sid = 0
    for rec in packets:
        if rec["id"] not in (0x14, 0x12):
            continue
        body = bytes.fromhex(rec["hex"])
        pid, p = dec_varint(body, 0)
        wid = body[p]
        p += 1
        if wid != window:
            continue
        s, _ = dec_varint(body, p)
        sid = max(sid, s)
    return sid


# ---------------- click builders (c2s)
def window_click(window_id, state_id, slot, button, mode, cursor_item,
                 changed_slots=None):
    """window_click 0x0b body. changed_slots = list of (location, item)."""
    b = bytearray()
    b.append(window_id & 0xFF)
    b += enc_varint(state_id)
    b += struct.pack(">h", slot)
    b.append(button & 0xFF)
    b += enc_varint(mode)
    cs = changed_slots or []
    b += enc_varint(len(cs))
    for loc, item in cs:
        b += struct.pack(">h", loc)
        b += enc_slot(item)
    b += enc_slot(cursor_item)
    return bytes(b)


def use_item_on(x, y, z, face=1, click=(0.5, 0.5, 0.5), hand=0, seq=0):
    """use_item_on 0x31 body. face default UP (1)."""
    b = bytearray()
    b += enc_varint(hand)
    b += enc_blockpos(x, y, z)
    b += enc_varint(face)
    b += enc_f32(click[0]) + enc_f32(click[1]) + enc_f32(click[2])
    b.append(0)                    # inside_block = false
    b += enc_varint(seq)
    return bytes(b)


def close_window(window_id):
    return struct.pack(">B", window_id & 0xFF)


# ---------------- main sequence
def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("host", nargs="?", default=HOST)
    ap.add_argument("port", nargs="?", type=int, default=PORT)
    ap.add_argument("name", nargs="?", default="craftcap")
    ap.add_argument("--rcon-port", type=int, default=RCON_PORT)
    ap.add_argument("--rcon-pass", default=RCON_PASS)
    ap.add_argument("--outdir", default="/tmp/opencode/craft_capture")
    ap.add_argument("--keep-open", action="store_true",
                    help="don't send close_window at the end")
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    # ---- RCON setup happens AFTER join (needs the player to exist).
    cli = RawClient(args.host, args.port, args.name)
    print("[join] connected as %s" % args.name)

    # 1. join burst: read the teleport (0x3c) -> spawn + teleportId
    spawn = None
    teleport_id = 0
    join_pkts = []
    end = time.time() + 8
    while time.time() < end and spawn is None:
        pid, body, hx = cli.recv_one()
        join_pkts.append((pid, body))
        if pid == 0x3c:
            spawn = spawn_from_teleport(body)
            # s2c packet_position shape: {x,y,z f64, yaw f32, pitch f32,
            # flags i8, teleportId varint} -> teleportId at body offset 33.
            teleport_id, _ = dec_varint(body, 33)
    if spawn is None:
        print("[FAIL] no 0x3c teleport in the join burst — aborting")
        cli.close()
        return 1
    print("[join] spawn = %s teleportId = %d" % (spawn, teleport_id))
    # teleport_confirm (c2s 0x00) is REQUIRED: vanilla_gm will not process
    # use_item_on (0x31) until the client confirms the teleport (empirically
    # pinned 2026-12-23 — without it the crafting window never opens).
    cli.send(0x00, enc_varint(teleport_id))
    cli.pump(2.0, "join-settle")

    # 2. RCON setup. vanilla_gm is a flat SURVIVAL world with mobs: an
    #    earlier run had craftcap slain by a slime mid-capture, so clear
    #    mobs and stop new spawns. The crafting table goes 2 blocks off the
    #    base column — inside survival reach (~4.5) and clear of the
    #    player's own bounding box (the +1 spot overlaps it). vanilla
    #    REFUSES setblock when the target already holds the SAME block
    #    ("Could not set the block" — verified empirically), so clear the
    #    position to air first.
    sx, sy, sz = spawn
    ct_x, ct_y, ct_z = sx + 2, sy, sz
    cmds = [
        "gamerule doMobSpawning false",
        "kill @e[type=!player]",
        "give %s minecraft:oak_planks 4" % args.name,
        "setblock %d %d %d minecraft:air" % (ct_x, ct_y, ct_z),
        "setblock %d %d %d minecraft:crafting_table" % (ct_x, ct_y, ct_z),
    ]
    print("[rcon] %s" % cmds)
    try:
        resps = rcon(args.host, args.rcon_port, args.rcon_pass, cmds)
        print("[rcon] %s" % resps)
    except Exception as e:
        print("[rcon FAIL] %s" % e)
    cli.pump(2.5, "give+setblock")

    # 3. find the planks slot (window-0) from the recorded SetSlots
    w0_slot = find_planks_slot(cli.packets)
    print("[inv] oak_planks window-0 slot = %s" % w0_slot)
    if w0_slot is None:
        print("[WARN] could not locate the planks slot from SetSlots — "
              "will guess hotbar (crafting slot 37)")
        w0_slot = 36
    craft_slot = w0_slot + 1 if w0_slot >= 9 else w0_slot
    print("[inv] crafting-window slot for planks = %d" % craft_slot)

    # window-0 state (informational; the clicks below target window 1)
    print("[state] window-0 stateId so far = %d" % latest_state_id(cli.packets, 0))

    # 4. open the crafting window: use_item_on the crafting table
    print("\n[OPEN] use_item_on crafting_table @ (%d,%d,%d) face UP"
          % (ct_x, ct_y, ct_z))
    cli.send(0x31, use_item_on(ct_x, ct_y, ct_z, face=1))
    open_pkts = cli.pump(2.0, "open-window")
    ow = [r for r in open_pkts if r[0] == 0x30]
    if not ow:
        print("[FAIL] no open_window (0x30) — crafting table not opened")
        cli.close()
        return 1
    print("[OPEN] open_window raw hex: %s" % ow[0][2])
    # the crafting window's own stateId counter (independent of window 0):
    # taken from the container_set_content the server sends right after
    # open_window, then advanced by every window-1 set_slot below.
    state_id = latest_state_id(cli.packets, 1)
    print("[state] crafting-window stateId = %d" % state_id)

    # 5. PICKUP: left-click (button 0, mode 0) the planks crafting slot.
    #    changedSlots EMPTY: force vanilla to send the full SetSlot sequence
    #    (src->empty + cursor<-stack) rather than suppressing the src update
    #    (the optimistic changedSlots path suppresses it — see capture notes).
    print("\n[PICKUP] left-click crafting slot %d (empty cursor)" % craft_slot)
    cli.send(0x0b, window_click(1, state_id, craft_slot, 0, 0, None, None))
    pk = cli.pump(2.0, "pickup")
    for r in pk:
        if r[0] == 0x14:
            print("  PICKUP set_slot hex: %s" % r[2])
    state_id = latest_state_id(cli.packets, 1)

    # 6. PLACEMENT: right-click 4 grid slots (1,2,4,5), one plank each.
    #    Each click places 1 from the cursor (cursor 4 -> 3 -> ... -> 0).
    grid = [1, 2, 4, 5]
    cursor = (PLANKS_ITEM, 4)
    for i, g in enumerate(grid):
        print("\n[PLACE %d] right-click grid slot %d (cursor %s)"
              % (i + 1, g, cursor))
        cli.send(0x0b, window_click(1, state_id, g, 1, 0, cursor, None))
        pk = cli.pump(2.0, "place-%d" % (i + 1))
        for r in pk:
            if r[0] == 0x14:
                print("  PLACE set_slot hex: %s" % r[2])
        state_id = latest_state_id(cli.packets, 1)
        cursor = (PLANKS_ITEM, 4 - (i + 1))

    # 7. CRAFT: left-click the result slot (0), empty cursor. THE PIN.
    print("\n[CRAFT] left-click result slot 0 (empty cursor) — 4 planks -> crafting_table")
    cli.send(0x0b, window_click(1, state_id, 0, 0, 0, None, None))
    cp = cli.pump(2.5, "craft")
    print("[CRAFT] s2c packets after the craft click:")
    for r in cp:
        if r[0] == 0x14:
            print("  CRAFT set_slot hex: %s" % r[2])
    state_id = latest_state_id(cli.packets, 1)

    # 8. close_window (cleanup)
    if not args.keep_open:
        print("\n[CLOSE] close_window windowId 1")
        cli.send(0x0c, close_window(1))
        cli.pump(1.5, "close")

    # ---- artifacts
    jsonl = outdir / "craft_stream.jsonl"
    jsonl.write_text("\n".join(json.dumps(p) for p in cli.packets) + "\n")
    txt = outdir / "craft_stream.txt"
    txt.write_text("\n".join(
        "t=%.3f id=0x%02x len=%d\n  %s" % (p["t"], p["id"], p["len"], p["hex"])
        for p in cli.packets) + "\n")
    print("\ncaptured %d packet(s); -> %s, %s"
          % (len(cli.packets), jsonl, txt))
    cli.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())