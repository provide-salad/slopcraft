#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""
rcon_cmd.py — minimal Minecraft Java Edition RCON client.

Sends one or more commands to a vanilla server's RCON endpoint and prints the
server's response for each. Used to op a capture bot (the vanilla server only
hot-reloads ops.json at startup, so an already-connected player must be opped
via the console/RCON, not by editing ops.json).

RCON wire format (all big-endian):
    packet = uint32 length | uint32 id | uint32 type | body (null-terminated) | uint16 0x0000
    type 3 = login / login-response, type 2 = command / command-response.

usage:
    python3 tools/rcon_cmd.py <host> <port> <password> <command> [<command> ...]

exit 0 on success, non-zero on auth/protocol failure.
"""
import socket
import struct
import sys


def recv_packet(sock):
    """Read one RCON packet; return (id, type, body)."""
    raw_len = b""
    while len(raw_len) < 4:
        chunk = sock.recv(4 - len(raw_len))
        if not chunk:
            raise ConnectionError("server closed before length")
        raw_len += chunk
    length = struct.unpack(">I", raw_len)[0]
    buf = b""
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise ConnectionError("server closed mid-packet")
        buf += chunk
    pid, ptype = struct.unpack(">II", buf[:8])
    body = buf[8:]
    # strip the trailing null terminator(s) and the 2-byte padding
    body = body.rstrip(b"\x00")
    return pid, ptype, body.decode("utf-8", "replace")


def send_packet(sock, pid, ptype, body):
    payload = struct.pack(">II", pid, ptype) + body.encode("utf-8") + b"\x00\x00"
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def main():
    if len(sys.argv) < 5:
        print("usage: rcon_cmd.py <host> <port> <password> <command> [...]", file=sys.stderr)
        return 2
    host, port, password = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    commands = sys.argv[4:]

    try:
        s = socket.create_connection((host, port), timeout=10)
    except OSError as e:
        print("rcon connect failed: %s" % e, file=sys.stderr)
        return 1
    s.settimeout(10)

    # login
    send_packet(s, 1, 3, password)
    pid, ptype, resp = recv_packet(s)
    if pid == -1:
        print("rcon auth failed", file=sys.stderr)
        return 1

    rc = 0
    for cmd in commands:
        send_packet(s, 2, 2, cmd)
        pid, ptype, resp = recv_packet(s)
        print("RCON[%d] %s" % (pid, resp))
        if pid == -1:
            rc = 1
    s.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())