#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""
capture_joingame.py — one-off dev tool: record what a REAL vanilla 1.20.1
server sends right after login, so slopcraft can embed the exact
dimensionCodec NBT blob (and copy the join-sequence packet order/values).

Usage:
    # against a vanilla server (offline-mode) on localhost:
    python3 tools/capture_joingame.py [host] [port] [name]

Artifacts written next to the CWD (override with --outdir):
    dimension_codec.bin   the raw dimensionCodec NBT bytes from Join Game
    joingame_full.bin     the complete Join Game packet payload (id + body)
    sequence.json         every S->C packet: id, length, hex (truncated for big ones)

These artifacts are OPTIONAL dev inputs now: no test reads them from the
tree anymore (codec fidelity is guarded by golden fingerprints — length +
digest — in tests/test_nbt.c and tests/test_m2_login.py). The original
2026-12 captures were at c975d7f^, but that commit is a documented
ghost (PLAN.md: the pre-squash objects are unrecoverable), so they are
not retrievable from git; a fresh capture is needed to re-derive the
fingerprints or regenerate the codec builder.

The NBT walker handles every tag type; it only needs to find the *extent*
of the codec blob, not interpret it.
"""
import json
import socket
import struct
import sys
import time

# ---------------------------------------------------------------- wire basics

def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("server closed after %d/%d bytes" % (len(buf), n))
        buf += chunk
    return buf


def read_varint(sock):
    val = 0
    shift = 0
    for i in range(5):
        b = read_exact(sock, 1)[0]
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val
        shift += 7
    raise ValueError("varint too long")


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


def enc_string(s):
    b = s.encode("utf-8")
    return enc_varint(len(b)) + b


# ---------------------------------------------------------------- NBT extent

def nbt_skip_payload(buf, pos, tag):
    """Skip just the payload of an NBT tag of the given type (no type/name prefix).
    List elements are stored as bare payloads — no per-element type byte, no name."""
    if tag == 1:  # Byte
        pos += 1
    elif tag == 2:  # Short
        pos += 2
    elif tag in (3, 5):  # Int / Float
        pos += 4
    elif tag in (4, 6):  # Long / Double
        pos += 8
    elif tag == 7:  # ByteArray
        n = struct.unpack_from(">i", buf, pos)[0]
        pos += 4 + n
    elif tag == 8:  # String
        n = struct.unpack_from(">H", buf, pos)[0]
        pos += 2 + n
    elif tag == 9:  # List
        inner = buf[pos]
        pos += 1
        cnt = struct.unpack_from(">i", buf, pos)[0]
        pos += 4
        for _ in range(cnt):
            pos = nbt_skip_payload(buf, pos, inner)
    elif tag == 10:  # Compound
        while True:
            t = buf[pos]
            pos = nbt_skip(buf, pos)  # compound members ARE full tags
            if t == 0:
                break
    elif tag == 11:  # IntArray
        n = struct.unpack_from(">i", buf, pos)[0]
        pos += 4 + 4 * n
    elif tag == 12:  # LongArray
        n = struct.unpack_from(">i", buf, pos)[0]
        pos += 4 + 8 * n
    else:
        raise ValueError("unknown NBT tag type %d at offset %d" % (tag, pos))
    return pos


def nbt_skip(buf, pos):
    """Return the position just past the full NBT tag (type + name + payload) at `pos`."""
    tag = buf[pos]
    pos += 1
    if tag == 0:  # End
        return pos
    nlen = struct.unpack_from(">H", buf, pos)[0]
    pos += 2 + nlen  # tag name
    return nbt_skip_payload(buf, pos, tag)


# ---------------------------------------------------------------- Join Game

def parse_join_game(body):
    """body = Join Game payload after the packet ID. Returns a dict."""
    pos = 0
    out = {}
    out["entityId"] = struct.unpack_from(">i", body, pos)[0]; pos += 4
    out["isHardcore"] = body[pos]; pos += 1
    out["gameMode"] = body[pos]; pos += 1
    out["previousGameMode"] = struct.unpack_from(">b", body, pos)[0]; pos += 1
    count = 0
    shift = 0
    while True:
        b = body[pos]; pos += 1
        count |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    names = []
    for _ in range(count):
        n = 0
        shift = 0
        while True:
            b = body[pos]; pos += 1
            n |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        names.append(body[pos:pos + n].decode()); pos += n
    out["worldNames"] = names

    nbt_start = pos
    pos = nbt_skip(body, pos)
    out["dimensionCodec_offset"] = nbt_start
    out["dimensionCodec_length"] = pos - nbt_start
    out["dimensionCodec"] = body[nbt_start:pos]

    def rd_string():
        nonlocal pos
        n = 0
        shift = 0
        while True:
            b = body[pos]; pos += 1
            n |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        s = body[pos:pos + n].decode(); pos += n
        return s

    out["worldType"] = rd_string()
    out["worldName"] = rd_string()
    out["hashedSeed"] = struct.unpack_from(">q", body, pos)[0]; pos += 8

    def rd_varint():
        nonlocal pos
        n = 0
        shift = 0
        while True:
            b = body[pos]; pos += 1
            n |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        return n

    out["maxPlayers"] = rd_varint()
    out["viewDistance"] = rd_varint()
    out["simulationDistance"] = rd_varint()
    out["reducedDebugInfo"] = body[pos]; pos += 1
    out["enableRespawnScreen"] = body[pos]; pos += 1
    out["isDebug"] = body[pos]; pos += 1
    out["isFlat"] = body[pos]; pos += 1
    out["death"] = body[pos]; pos += 1  # option<bool>
    if out["death"]:
        dim = rd_string()
        # position bitfield: x:26 z:26 y:12 signed, 8 bytes total
        raw = int.from_bytes(body[pos:pos + 8], "big"); pos += 8
        mask = (1 << 26) - 1
        x = raw >> 38
        z = (raw >> 12) & mask
        y = raw & 0xFFF
        if x >= 1 << 25: x -= 1 << 26
        if z >= 1 << 25: z -= 1 << 26
        if y >= 1 << 11: y -= 1 << 12
        out["deathLocation"] = {"dimension": dim, "x": x, "y": y, "z": z}
    out["portalCooldown"] = rd_varint()
    out["_trailing_bytes"] = len(body) - pos
    return out


def parse_position(body):
    """body of a 0x3c position (player teleport) packet."""
    pos = 0
    x, y, z = struct.unpack_from(">ddd", body, pos); pos += 24
    yaw, pitch = struct.unpack_from(">ff", body, pos); pos += 8
    flags = struct.unpack_from(">b", body, pos)[0]; pos += 1
    tid = 0
    shift = 0
    while True:
        b = body[pos]; pos += 1
        tid |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return {"x": x, "y": y, "z": z, "yaw": yaw, "pitch": pitch,
            "flags": flags, "teleportId": tid}


# ---------------------------------------------------------------- main

def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 25599
    name = sys.argv[3] if len(sys.argv) > 3 else "CaptureBot"

    s = socket.create_connection((host, port), timeout=10)
    s.settimeout(10)

    # handshake: proto 763, next state 2 (login)
    hs = enc_varint(763) + enc_string(host) + struct.pack(">H", port) + enc_varint(2)
    s.sendall(enc_varint(len(hs) + 1) + b"\x00" + hs)

    # login start: name + option<uuid> = absent
    ls = enc_string(name) + b"\x00"
    s.sendall(enc_varint(len(ls) + 1) + b"\x00" + ls)

    sequence = []
    joingame_payload = None
    deadline = time.time() + 8
    try:
        while time.time() < deadline:
            try:
                plen = read_varint(s)
                payload = read_exact(s, plen)
            except (socket.timeout, TimeoutError):
                break
            pid = 0
            shift = 0
            i = 0
            while True:
                b = payload[i]; i += 1
                pid |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            body = payload[i:]
            entry = {"id": pid, "len": plen,
                     "hex_head": payload[:48].hex()}
            sequence.append(entry)
            print("S->C packet 0x%02x  len=%d  head=%s" % (pid, plen, payload[:24].hex()))
            if pid == 0x02:
                print("  login success! uuid=%s name=%s" % (
                    body[:16].hex(), body[16:16 + struct.unpack_from(">H", body, 16)[0]]
                    if False else "?"))
            if pid == 0x28 and joingame_payload is None:
                joingame_payload = payload
            if pid == 0x3c:
                entry["parsed"] = parse_position(body)
                print("  teleport: %r" % entry["parsed"])
    except ConnectionError as e:
        print("connection ended:", e)
    finally:
        s.close()

    with open("sequence.json", "w") as f:
        json.dump(sequence, f, indent=1)

    if joingame_payload is None:
        print("!! never saw a Join Game packet")
        return 1

    with open("joingame_full.bin", "wb") as f:
        f.write(joingame_payload)

    # strip the packet ID varint (0x28 = 1 byte) to get the body
    jg = parse_join_game(joingame_payload[1:])
    with open("dimension_codec.bin", "wb") as f:
        f.write(jg["dimensionCodec"])

    print("\n=== Join Game parsed ===")
    for k, v in jg.items():
        if k == "dimensionCodec":
            print("  dimensionCodec: %d bytes, first tag=0x%02x" % (
                len(v), v[0]))
        else:
            print("  %s: %r" % (k, v))
    print("\nwrote dimension_codec.bin (%d bytes), joingame_full.bin, sequence.json"
          % len(jg["dimensionCodec"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())