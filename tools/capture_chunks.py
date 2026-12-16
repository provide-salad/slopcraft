#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""
capture_chunks.py — record FULL chunk-data packets (S->C 0x24) from a real
vanilla 1.20.1 server, so slopcraft's M3 chunk serializer has byte-level
ground truth.

Why this exists: capture_joingame.py only kept 48-byte heads (fine for Join
Game, useless for chunks). The wire format these packets use is now pinned
in protocol/1.20.1-chunk-data.md — capture-verified byte-exact — and this
tool's walk_chunk() parses each captured chunk field by field against it:
heightmaps and block-entity NBT via nbt2snbt.py (the canonical reader,
never a second parser), paletted containers via walk_container() below.
The parse reports whether it lands on the packet's exact final byte.

usage:
    # against the reference vanilla server (offline-mode, compression off):
    tools/run_testserver.sh start
    python3 tools/capture_chunks.py [host] [port] [name] [--count N] [--outdir DIR]

Artifacts (outdir, default CWD — keep blobs OUT of the repo tree, see the
c975d7f "manual cleanup" note in PLAN.md):
    chunk_<i>.bin          full payload: packet-ID VarInt + body
    chunk_sequence.json    {id, len} of every packet seen until N chunks land

Keep-alives are answered so a slow stream doesn't kick the bot.
"""
import argparse
import json
import socket
import struct
import sys
import time
from pathlib import Path

# The canonical NBT reader + the (buf, pos) NBT extent walker from the
# Join Game capture tool. Running this as a script puts tools/ on sys.path,
# so plain imports work; add the fallback for odd invocations.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import nbt2snbt  # noqa: E402
from nbt2snbt import NbtError, TAG_NAMES, parse_nbt  # noqa: E402

# ---------------------------------------------------------------- wire basics (buffer-based)


def buf_varint(b, pos):
    """VarInt at pos -> (value, newpos). MC caps at 5 bytes; we don't."""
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
            raise ValueError("varint too long at offset %d" % start)


def buf_i32(b, pos):
    return struct.unpack_from(">i", b, pos)[0], pos + 4


def varint_len(v):
    n = 1
    v >>= 7
    while v:
        n += 1
        v >>= 7
    return n


# ------------------------------------------------------------- structure dumper


def compact(t, v, limit=60):
    """One-line summary of an NBT value — enough to ID a field, never the
    whole payload (a chunk NBT is tens of KB of LongArray)."""
    if t == nbt2snbt.TAG_LONG_ARRAY:
        return "LongArray[%d] head=%s" % (len(v), [x & 0xFFFFFFFFFFFFFFFF for x in v[:4]])
    if t == nbt2snbt.TAG_INT_ARRAY:
        return "IntArray[%d] head=%s" % (len(v), v[:8])
    if t == nbt2snbt.TAG_BYTE_ARRAY:
        return "ByteArray[%d] head=%s" % (len(v), v[:16])
    if t == nbt2snbt.TAG_LIST:
        et, els = v
        return "List<%s>[%d]" % (TAG_NAMES.get(et, et), len(els))
    if t == nbt2snbt.TAG_COMPOUND:
        return "Compound{%d members: %s}" % (
            len(v), ", ".join(n for n, _ in v[:8]))
    if t == nbt2snbt.TAG_STRING:
        s = v if len(v) <= limit else v[:limit] + "..."
        return repr(s)
    return str(v)


# ---------------------------------------------------------------- chunkData walk

def walk_container(b, pos):
    """Parse one paletted container, per protocol/1.20.1-chunk-data.md.
    The first byte selects the form:
        bits == 0   single value:  u8 0, VarInt value, u8 size (vestigial)
        bits >  8   direct:        u8 bits, VarInt dlen, dlen x i64 BE
        else        indirect:      u8 bits, VarInt plen, plen x VarInt,
                                   VarInt dlen, dlen x i64 BE
    Returns (info dict, newpos)."""
    bits = b[pos]
    pos += 1
    if bits == 0:
        val, pos = buf_varint(b, pos)
        size = b[pos]
        pos += 1
        return {"form": "single", "bits": 0, "value": val, "size": size}, pos
    if bits > 8:
        dlen, pos = buf_varint(b, pos)
        end = pos + dlen * 8
        return {"form": "direct", "bits": bits, "dlen": dlen,
                "data": bytes(b[pos:end])}, end
    plen, pos = buf_varint(b, pos)
    palette = []
    for _ in range(plen):
        v, pos = buf_varint(b, pos)
        palette.append(v)
    dlen, pos = buf_varint(b, pos)
    end = pos + dlen * 8
    return {"form": "indirect", "bits": bits, "palette": palette,
            "dlen": dlen, "data": bytes(b[pos:end])}, end


def container_summary(c):
    if c["form"] == "single":
        return "single value=%d (size byte=%d)" % (c["value"], c["size"])
    pal = c["palette"]
    pal_s = str(pal if len(pal) <= 6 else pal[:6] + ["..."])
    return "%s bits=%d pal=%s dlen=%d" % (c["form"], c["bits"], pal_s, c["dlen"])


def walk_chunk(payload):
    """Parse one chunk-data payload field by field, per the format pinned
    in protocol/1.20.1-chunk-data.md (capture-verified byte-exact):

        id | i32 x | i32 z | NBT heightmaps
        | VarInt len + chunkData blob: 24 x {i16 solid, block container,
          biome container}, plus vanilla's optional all-zero tail
        | VarInt blockEntityCount + entries
        | 4 light masks (VarInt count + i64 BE longs)
        | 2 light array fields (VarInt count + per-array VarInt len + bytes)

    NBT (heightmaps, block-entity data) goes through nbt2snbt — the
    canonical reader, never a second parser. Paletted containers are NOT
    NBT; walk_container() above is the only place they're parsed."""
    pid, pos = buf_varint(payload, 0)
    x, pos = buf_i32(payload, pos)
    z, pos = buf_i32(payload, pos)
    print("  packet 0x%02x  len=%d  chunk=(%d, %d)" % (pid, len(payload), x, z))

    # --- heightmaps NBT ---
    hm_name, hm_node, trailing = parse_nbt(payload, pos)
    print("    heightmaps: name=%r  %s" % (hm_name, compact(hm_node[0], hm_node[1])))
    pos = len(payload) - trailing

    # --- chunkData blob ---
    blob_len, pos = buf_varint(payload, pos)
    blob_end = pos + blob_len
    print("    chunkData: %d bytes" % blob_len)
    for sec in range(24):
        solid = struct.unpack_from(">h", payload, pos)[0]
        pos += 2
        blk, pos = walk_container(payload, pos)
        bio, pos = walk_container(payload, pos)
        print("      sec %2d: solid=%-5d blk=%-46s bio=%s"
              % (sec, solid, container_summary(blk), container_summary(bio)))
    tail = blob_end - pos
    if tail:
        tbytes = payload[pos:blob_end]
        print("    tail: %d byte(s) after the 24 sections "
              "(all-zero: %s): %s" % (tail, not any(tbytes), tbytes[:16].hex()))
    pos = blob_end

    # --- block entities ---
    be_count, pos = buf_varint(payload, pos)
    print("    blockEntities: count=%d" % be_count)
    for i in range(be_count):
        xz = payload[pos]
        pos += 1
        y = struct.unpack_from(">h", payload, pos)[0]
        pos += 2
        be_type, pos = buf_varint(payload, pos)
        # optionalNbt: an inline full tag; a lone TAG_End byte means absent.
        if payload[pos] == 0:
            pos += 1
            nbt_s = "absent (TAG_End root)"
        else:
            _, node, trailing = parse_nbt(payload, pos)
            pos = len(payload) - trailing
            nbt_s = compact(node[0], node[1], 40)
        print("      [%d] xz=%d (x=%d z=%d) y=%d type=%d  nbt=%s"
              % (i, xz, xz >> 4, xz & 0xF, y, be_type, nbt_s))

    # --- light: four masks, then two array fields ---
    def read_mask(label):
        nonlocal pos
        n, pos = buf_varint(payload, pos)
        masks = []
        for _ in range(n):
            masks.append(struct.unpack_from(">q", payload, pos)[0])
            pos += 8
        secs = []
        for m in masks:
            for bit in range(64):
                if m >> bit & 1:
                    secs.append(bit)
        print("    %-20s %d long(s): %s -> sections %s"
              % (label, n, [hex(m & 0xFFFFFFFFFFFFFFFF) for m in masks], secs))

    def read_arrays(label):
        nonlocal pos
        n, pos = buf_varint(payload, pos)
        print("    %-20s %d array(s)" % (label, n))
        for i in range(n):
            alen, pos = buf_varint(payload, pos)
            data = payload[pos:pos + alen]
            pos += alen
            hist = {}
            for byte in data:
                for nib in (byte & 0xF, byte >> 4):
                    hist[nib] = hist.get(nib, 0) + 1
            print("      [%d] len=%d nibble histogram=%s"
                  % (i, alen, dict(sorted(hist.items()))))

    read_mask("skyLightMask")
    read_mask("blockLightMask")
    read_mask("emptySkyLightMask")
    read_mask("emptyBlockLightMask")
    read_arrays("skyLight")
    read_arrays("blockLight")

    rest = len(payload) - pos
    print("    parse ended at %d/%d — %s"
          % (pos, len(payload), "EXACT (byte-perfect)" if rest == 0
             else "%d BYTES LEFT OVER" % rest))


# ---------------------------------------------------------------- capture


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("host", nargs="?", default="127.0.0.1")
    ap.add_argument("port", nargs="?", type=int, default=25599)
    ap.add_argument("name", nargs="?", default="CapBot")
    ap.add_argument("--count", type=int, default=3,
                    help="chunks to capture (default 3)")
    ap.add_argument("--outdir", default=".", help="where to write artifacts")
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    s = socket.create_connection((args.host, args.port), timeout=10)
    s.settimeout(args.timeout)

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

    def read_exact(n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("server closed after %d/%d bytes" % (len(buf), n))
            buf += chunk
        return buf

    # handshake: proto 763, next state 2 (login)
    hs = enc_varint(763) + enc_string(args.host) + struct.pack(">H", args.port) \
        + enc_varint(2)
    s.sendall(enc_varint(len(hs) + 1) + b"\x00" + hs)
    # login start: name + option<uuid> = absent
    ls = enc_string(args.name) + b"\x00"
    s.sendall(enc_varint(len(ls) + 1) + b"\x00" + ls)

    sequence = []
    chunks = []
    deadline = time.time() + args.timeout
    try:
        while time.time() < deadline and len(chunks) < args.count:
            # length-prefixed read
            ln = 0
            shift = 0
            hdr = b""
            while True:
                b = read_exact(1)[0]
                hdr += bytes([b])
                ln |= (b & 0x7F) << shift
                if not b & 0x80:
                    break
                shift += 7
            payload = read_exact(ln)
            pid, _ = buf_varint(payload, 0)
            sequence.append({"id": pid, "len": ln})
            print("S->C packet 0x%02x  len=%d" % (pid, ln))
            if pid == 0x23:  # keep-alive: echo the i64 back (C->S 0x12)
                ka = payload[1:9]
                body = b"\x12" + ka
                s.sendall(enc_varint(len(body)) + body)
            elif pid == 0x24 and len(chunks) < args.count:
                idx = len(chunks)
                path = outdir / ("chunk_%d.bin" % idx)
                path.write_bytes(payload)
                print("  -> saved %s" % path)
                walk_chunk(payload)
                chunks.append({"idx": idx, "len": ln, "file": str(path)})
    except (ConnectionError, TimeoutError, socket.timeout) as e:
        print("connection ended:", e)
    finally:
        s.close()

    seq_path = outdir / "chunk_sequence.json"
    seq_path.write_text(json.dumps(sequence, indent=1))
    print("\ncaptured %d chunk(s); sequence -> %s" % (len(chunks), seq_path))
    return 0 if chunks else 1


if __name__ == "__main__":
    sys.exit(main())
