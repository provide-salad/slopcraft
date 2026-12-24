#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""
capture_world.py — record the IN-WORLD packet stream (S->C) from a real
vanilla 1.20.1 server after login, so slopcraft's feature tracks (mobs,
damage/death, sounds, block actions) have byte-level ground truth.

Why this exists: capture_joingame.py kept only the Join Game burst, and
capture_chunks.py only kept chunk-data packets (0x24). Neither records the
in-world server-to-client traffic the feature tracks need: mob spawns
(spawn_entity 0x01), movement relays (0x2b/0x2c/0x2d), head rotation
(0x42), entity metadata (0x52), attributes (0x6a), destroy (0x3e), plus
damage/death, sounds and block actions. This tool records EVERY packet the
server sends after login, with a hex dump and a decoded packet id, so a
human (or prismarine) can read the exact wire shape. Packet ids/names are
cross-checked against the repo's capture-verified protocol docs
(protocol/*.md) and protocol-763.json — never guessed.

It joins as a plain player (online-mode=false reference server), answers
keep-alives so it is not kicked, and runs for a bounded window. Mob spawns
happen on their own in a survival world; the window is long enough to catch
the natural spawn/despawn traffic plus any player-driven events.

usage:
    tools/run_testserver.sh start
    python3 tools/capture_world.py [host] [port] [name] \
        [--seconds N] [--outdir DIR]

Artifacts (outdir, default CWD — keep blobs OUT of the repo tree):
    world_stream.jsonl   one JSON object per S->C packet:
                         {t, id, len, hex}  (t = seconds since start)
    world_stream.txt     human-readable transcript (id + hex per line)

Keep-alives (0x23) are answered (C->S 0x12). The bot does NOT send move
packets by default; it stands still at spawn so the capture is a clean
observation of server-driven traffic.
"""
import argparse
import json
import socket
import struct
import sys
import time
from pathlib import Path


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


def read_varint(sock):
    """Read a length-prefixed VarInt from the stream."""
    val = 0
    shift = 0
    while True:
        b = sock.recv(1)
        if not b:
            raise ConnectionError("server closed mid-varint")
        b = b[0]
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("server closed after %d/%d bytes" % (len(buf), n))
        buf += chunk
    return buf


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("host", nargs="?", default="127.0.0.1")
    ap.add_argument("port", nargs="?", type=int, default=25599)
    ap.add_argument("name", nargs="?", default="capturer")
    ap.add_argument("--seconds", type=float, default=60.0,
                    help="observation window (default 60)")
    ap.add_argument("--outdir", default=".", help="where to write artifacts")
    ap.add_argument("--timeout", type=float, default=30.0,
                    help="socket recv timeout")
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    s = socket.create_connection((args.host, args.port), timeout=10)
    s.settimeout(args.timeout)

    # handshake: proto 763, next state 2 (login)
    hs = enc_varint(763) + enc_string(args.host) + struct.pack(">H", args.port) \
        + enc_varint(2)
    s.sendall(enc_varint(len(hs) + 1) + b"\x00" + hs)
    # login start: name + option<uuid> = absent
    ls = enc_string(args.name) + b"\x00"
    s.sendall(enc_varint(len(ls) + 1) + b"\x00" + ls)

    t0 = time.time()
    packets = []
    deadline = t0 + args.seconds
    try:
        while time.time() < deadline:
            ln = read_varint(s)          # packet length (body)
            payload = read_exact(s, ln)  # packet id varint + body
            pid, off = decode_varint(payload, 0)  # packet id is a VarInt
            body = payload[off:]
            t = round(time.time() - t0, 3)
            packets.append({"t": t, "id": pid, "len": ln, "hex": payload.hex()})
            print("S->C 0x%02x  len=%d  t=%.3f" % (pid, ln, t))
            if pid == 0x23:  # keep-alive: echo the i64 back (C->S 0x12)
                ka = body[0:8]
                resp = b"\x12" + ka
                s.sendall(enc_varint(len(resp)) + resp)
    except (ConnectionError, TimeoutError, socket.timeout) as e:
        print("connection ended:", e)
    finally:
        s.close()

    jsonl = outdir / "world_stream.jsonl"
    jsonl.write_text("\n".join(json.dumps(p) for p in packets) + "\n")
    txt = outdir / "world_stream.txt"
    txt.write_text("\n".join(
        "t=%.3f  id=0x%02x  len=%d\n  %s" % (p["t"], p["id"], p["len"], p["hex"])
        for p in packets) + "\n")
    print("\ncaptured %d packet(s) in %.1fs; -> %s, %s"
          % (len(packets), args.seconds, jsonl, txt))
    return 0 if packets else 1


def decode_varint(b, pos):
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


if __name__ == "__main__":
    sys.exit(main())