#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""M38 test: OPTIONAL login encryption (config "encryption", default off).

The wire ground truth (capture-proven against the 25599 reference and
cross-checked with minecraft-protocol's client/encrypt.js):

  Encryption Request (login 0x01, S->C, "encryption_begin"), PLAINTEXT:
      {serverId: "", publicKey: <162-byte SPKI DER>, verifyToken: <4 B>}
  Encryption Response (login 0x01, C->S), PLAINTEXT:
      {sharedSecret: <128-byte RSA cipher>, verifyToken: <128-byte RSA cipher>}
      — the secret and the token are RSA-encrypted SEPARATELY (two
      PKCS#1 v1.5 ENCRYPTION ops, block type 0x02, nonzero random PS),
      each exactly the key size (128 bytes for RSA-1024).
  The server decrypts both, checks the token echo, installs the 16-byte
  secret as the AES-128-CFB8 key = IV for BOTH directions, and from then
  on EVERY framed packet — outer length VarInt INCLUDED — is one
  continuous CFB8 stream (register advances across packets). Compression,
  when on, happens INSIDE the encrypted region.

Scenarios (one scratch server per config, port 25628 reused sequentially):

  encrypted-login     — encryption on, compression off: Encryption Request
                       shape pinned byte-exact; the first encrypted packet
                       is checked to be CIPHERTEXT on the wire (not the
                       plaintext frame); Login Success decrypts to the
                       offline UUID + name; the join sequence + 25-chunk
                       burst all decrypt over ONE continuous stream; an
                       encrypted keep-alive challenge/ack keeps it alive.
  encrypted-compression — encryption on, threshold 0: Set Compression goes
                       out ENCRYPTED but UNCOMPRESSED (03 00), everything
                       after is zlib-inside-CFB8 — decryption precedes
                       decompression, proving compression lives inside the
                       encrypted region.
  wrong-token         — the client echoes a DIFFERENT token: the server
                       kicks with a PLAINTEXT login Disconnect
                       ("Internal server error.") and closes — encryption
                       is never installed.
  bad-secret          — a random 128-byte ciphertext fails RSA padding
                       checks: same plaintext kick + close.
  off-regression      — no "encryption" key (default off): NO Encryption
                       Request, Login Success arrives immediately in
                       plaintext — the pre-M38 wire is untouched.

Run:  python3 tests/test_m38_encryption.py
      (self-contained: spawns its own server on 25628)"""

import hashlib
import os
import socket
import struct
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_m4_blocks as tb      # noqa: E402  check, Fail, varint, string, read_varint_at
import test_m6_survival as m6s   # noqa: E402  ScratchServer, REPO
import m38_crypto as m38         # noqa: E402  pure-Python AES-CFB8 + RSA client half

check, Fail = tb.check, tb.Fail
varint, string = tb.varint, tb.string
REPO = m6s.REPO
ScratchServer = m6s.ScratchServer

P = 25628   # M38 scratch port — one server per config, reused sequentially

ENC_ON = "motd = m38 encryption test\nencryption = on\n"
ENC_ON_COMP = "motd = m38 encryption test\nencryption = on\ncompression_threshold = 0\n"
ENC_OFF = "motd = m38 encryption test\n"

FAILURES = 0


def passed(what):
    print("[PASS] %s" % what)


def offline_uuid(name):
    """The vanilla offline UUID: MD5("OfflinePlayer:"+name) with the
    version-3 / RFC-4122 bit fixes (src/md5.c, pinned there)."""
    d = bytearray(hashlib.md5(("OfflinePlayer:" + name).encode("utf-8")).digest())
    d[6] = (d[6] & 0x0F) | 0x30
    d[8] = (d[8] & 0x3F) | 0x80
    return bytes(d)


# ---------------- the encryption-aware client ----------------

def split_pid(pay):
    """(pid, body-after-id) for a full packet payload."""
    pid, i = tb.read_varint_at(pay, 0)
    return pid, pay[i:]


class EncConn:
    """Synthetic client speaking the 1.20.1 encryption wire.

    `thr` is the compression threshold this server was configured with.
    The client is PLAINTEXT until it sends its Encryption Response; after
    that every inbound byte is unwrapped by the CFB8 decrypt stream and
    every outbound byte is wrapped by the CFB8 encrypt stream (key = IV =
    shared secret, one continuous register). It flips to compressed mode
    when it RECEIVES Set Compression with thr >= 0, exactly like the
    vanilla decoder. `raw_all` keeps every raw wire byte so scenarios can
    prove the wire is actually ciphertext, not plaintext."""

    def __init__(self, thr, port):
        self.thr = thr
        self.port = port
        self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf = b""
        self.pend = None        # outer-frame length of a half-read packet
        self.compressed = False
        self.encrypted = False
        self.enc_in = None      # Cfb8 decrypt stream (server -> client)
        self.enc_out = None     # Cfb8 encrypt stream (client -> server)
        self.secret = None
        self.raw_all = b""      # raw wire bytes, verbatim
        self.login = {}         # pid -> (dataLen, block) for the login packets

    def send_raw(self, data):
        self.s.sendall(data)

    def send_packet(self, pid, body=b""):
        pay = varint(pid) + body
        if self.compressed:
            if len(pay) < self.thr:
                block = varint(0) + pay            # raw marker
            else:
                block = varint(len(pay)) + zlib.compress(pay)
            frame = varint(len(block)) + block
        else:
            frame = varint(len(pay)) + pay
        if self.encrypted:
            frame = self.enc_out.encrypt(frame)
        self.send_raw(frame)

    def _fill(self, timeout):
        self.s.settimeout(timeout)
        chunk = self.s.recv(65536)
        if not chunk:
            raise ConnectionError("peer closed")
        self.raw_all += chunk
        if self.encrypted:
            chunk = self.enc_in.decrypt(chunk)
        self.buf += chunk

    def read_packet(self, timeout=None):
        """One framed packet -> (pid, body, block, dataLen).

        dataLen is None while compression is off; once on, it is the
        wire's dataLen VarInt (0 = raw marker). The block is the DECRYPTED
        outer-frame content, so scenarios pin exact wire bytes of the
        plaintext-inside-ciphertext."""
        if self.pend is None:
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
            self.pend = num
            self.buf = self.buf[k:]
        while len(self.buf) < self.pend:
            self._fill(timeout)
        block = self.buf[:self.pend]
        self.buf = self.buf[self.pend:]
        self.pend = None

        dlen = None
        if self.compressed:
            dlen, off = tb.read_varint_at(block, 0)
            data = block[off:]
            if dlen == 0:
                check(len(data) < self.thr,
                      "raw marker but payload %d >= threshold %d"
                      % (len(data), self.thr))
            else:
                try:
                    data = zlib.decompress(data)
                except zlib.error as e:
                    raise Fail("inbound zlib stream corrupt: %s" % e)
                check(len(data) == dlen,
                      "dataLen %d != inflated %d" % (dlen, len(data)))
                check(dlen >= self.thr,
                      "zlib packet but payload %d < threshold %d"
                      % (dlen, self.thr))
        else:
            data = block
        pid, body = split_pid(data)
        return pid, body, block, dlen

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


# ---------------- the encryption handshake ----------------

def enc_handshake_login(c, name):
    """handshake + login_start (identical whether encryption is on or off)."""
    hs = varint(763) + string("m38.test") + struct.pack(">H", c.port) + varint(2)
    c.send_packet(0x00, hs)
    c.send_packet(0x00, string(name) + b"\x00")


def read_encryption_request(c):
    """Read the PLAINTEXT Encryption Request; return (der, token)."""
    pid, body, block, dlen = c.read_packet(timeout=10)
    check(pid == 0x01, "Encryption Request packet id is 0x01", str(pid))
    check(dlen is None, "Encryption Request is plain-framed", str(dlen))
    off = 0
    slen, off = tb.read_varint_at(body, off)
    check(slen == 0, "serverId is the empty string (1.20.1)", str(slen))
    plen, off = tb.read_varint_at(body, off)
    check(plen == 162, "publicKey DER is 162 bytes", str(plen))
    der = body[off:off + plen]
    off += plen
    tlen, off = tb.read_varint_at(body, off)
    check(tlen == 4, "verifyToken is 4 bytes", str(tlen))
    token = body[off:off + tlen]
    # The DER must be a real SPKI: parse (n, e) out of it, n = 1024 bits.
    n, e = m38.parse_spki(der)
    check(n.bit_length() == 1024, "SPKI modulus is 1024 bits")
    check(e == 65537, "SPKI exponent is 65537", str(e))
    return der, token


def send_encryption_response(c, der, token, secret=None,
                             wrong_token=False, install=True):
    """Build + send the PLAINTEXT Encryption Response.

    `install` flips the client to the encrypted streams — pass False for
    the negative scenarios, where the server rejects the response and
    answers in plaintext (so the client must NOT try to decrypt)."""
    n, e = m38.parse_spki(der)
    if secret is None:
        secret = os.urandom(16)
    cs = m38.pkcs1_v15_encrypt(n, e, secret)
    check(len(cs) == 128, "shared-secret ciphertext is the key size (128)")
    echo = (bytes([token[0] ^ 0xFF]) + token[1:]) if wrong_token else token
    ct = m38.pkcs1_v15_encrypt(n, e, echo)
    check(len(ct) == 128, "verify-token ciphertext is the key size (128)")
    pay = varint(0x01) + varint(128) + cs + varint(128) + ct
    c.send_raw(varint(len(pay)) + pay)   # plaintext — encryption not yet on
    if install:
        c.secret = secret
        c.enc_in = m38.Cfb8(secret)
        c.enc_out = m38.Cfb8(secret)
        c.encrypted = True
    return secret


def finish_encrypted_login(c, name):
    """Read the ENCRYPTED login packets up to Join Game, verifying shape,
    and send teleport_confirm. Returns the entity id."""
    raw_mark = len(c.raw_all)   # first encrypted packet starts here
    first = True
    pids = []
    entity_id = None
    while True:
        pid, body, block, dlen = c.read_packet(timeout=10)
        if first:
            # The wire must be CIPHERTEXT, not the plaintext frame: CFB8
            # of this block under the secret must differ from the block's
            # plaintext framing (collision probability ~2^-8*len, i.e. nil).
            plain_frame = varint(len(block)) + block
            wire = c.raw_all[raw_mark:raw_mark + len(plain_frame)]
            check(len(wire) == len(plain_frame) and wire != plain_frame,
                  "first encrypted packet is ciphertext on the wire, "
                  "not the plaintext frame")
            first = False
        pids.append(pid)
        c.login[pid] = (dlen, block)
        if pid == 0x03:
            # Set Compression: encrypted but UNCOMPRESSED (the server sends
            # it before flipping its own compressor). Flip on receipt.
            if c.thr >= 0:
                c.compressed = True
        elif pid == 0x02:
            check(len(body) >= 21, "Login Success carries uuid + name + props")
            uuid = body[0:16]
            check(uuid == offline_uuid(name),
                  "Login Success uuid is the offline UUID", uuid.hex())
            ulen, off = tb.read_varint_at(body, 16)
            uname = body[off:off + ulen].decode("utf-8")
            check(uname == name, "Login Success username matches", uname)
            props, _ = tb.read_varint_at(body, off + ulen)
            check(props == 0, "Login Success has zero properties", str(props))
        elif pid == 0x28:
            check(len(body) >= 4, "Join Game carries an entity id")
            entity_id = struct.unpack_from(">i", body, 0)[0]
            break
    want = [0x03, 0x02, 0x28] if c.thr >= 0 else [0x02, 0x28]
    check(pids == want,
          "encrypted login flow (Set Compression %s at threshold %d)"
          % ("sent" if c.thr >= 0 else "omitted", c.thr), str(pids))
    c.send_packet(0x00, varint(1))  # teleport_confirm (encrypted, framed)
    return entity_id


def read_chunks(c, n):
    """Skip non-chunk traffic; collect n chunk-data (0x24) packets."""
    chunks = []
    while len(chunks) < n:
        pid, body, block, dlen = c.read_packet(timeout=10)
        if pid == 0x24:
            chunks.append((body, dlen))
        elif pid == 0x1a:
            raise Fail("kicked during chunk burst: %r" % body[:80])
    return chunks


def wait_keepalive(c, timeout=25):
    """Read until the first 0x23 challenge; None on timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.1, deadline - time.monotonic())
        try:
            pid, body, block, dlen = c.read_packet(timeout=remaining)
        except TimeoutError:
            continue
        except ConnectionError:
            check(False, "connection alive while waiting for keep-alive",
                  "server closed")
            return None
        if pid == 0x23:
            return body
    return None


def expect_alive(c, what):
    """The socket must still be open a moment later (no kick, no EOF)."""
    c.s.settimeout(1.0)
    try:
        chunk = c.s.recv(65536)
    except socket.timeout:
        return  # quiet = alive
    except ConnectionError:
        check(False, what, "server closed the socket")
        return
    if chunk == b"":
        check(False, what, "server closed the socket")
        return
    # alive and talking — feed it into the stream so state stays consistent
    c.raw_all += chunk
    if c.encrypted:
        chunk = c.enc_in.decrypt(chunk)
    c.buf += chunk


def expect_closed(c, what, timeout=5):
    """The server must close the socket within `timeout` (EOF or reset)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        c.s.settimeout(max(0.1, deadline - time.monotonic()))
        try:
            d = c.s.recv(65536)
        except socket.timeout:
            continue
        except ConnectionError:
            return True
        if d == b"":
            return True
    return False


def read_login_disconnect(c):
    """Read the PLAINTEXT login Disconnect (pid 0x00 + JSON reason)."""
    pid, body, block, dlen = c.read_packet(timeout=10)
    check(pid == 0x00, "login Disconnect packet id is 0x00", str(pid))
    rlen, off = tb.read_varint_at(body, 0)
    reason = body[off:off + rlen].decode("utf-8")
    return reason


# ---------------- scenarios ----------------

def sc_encrypted_login():
    """encryption on, compression off: full encrypted login + keep-alive."""
    c = EncConn(-1, P)
    try:
        enc_handshake_login(c, "EncLogin")
        der, token = read_encryption_request(c)
        send_encryption_response(c, der, token)
        finish_encrypted_login(c, "EncLogin")
        # Login Success was plain-framed but encrypted (thr -1): block pins
        dlen2, block2 = c.login[0x02]
        check(dlen2 is None, "Login Success is plain-framed (compression off)",
              str(dlen2))
        # the 25-chunk burst: every chunk decrypts over the SAME continuous
        # CFB8 register (a per-packet re-init would garbage chunk #2 onward)
        chunks = read_chunks(c, 25)
        check(len(chunks) == 25, "25 chunk packets decrypted", str(len(chunks)))
        passed("encryption on: login + join-sequence + 25 chunks decrypt "
               "over one continuous CFB8 stream")

        # keep-alive: encrypted challenge, encrypted ack, connection lives
        chal = wait_keepalive(c, timeout=25)
        check(chal is not None, "encrypted keep-alive challenge arrived")
        if chal is None:
            return
        c.send_packet(0x12, chal)  # encrypted ack
        expect_alive(c, "connection alive after the encrypted keep-alive ack")
        passed("encryption on: encrypted keep-alive challenge + ack, still alive")
    finally:
        c.close()


def sc_encrypted_compression():
    """encryption on, threshold 0: Set Compression encrypted+uncompressed,
    everything after zlib-inside-CFB8."""
    c = EncConn(0, P)
    try:
        enc_handshake_login(c, "EncComp")
        der, token = read_encryption_request(c)
        send_encryption_response(c, der, token)
        finish_encrypted_login(c, "EncComp")
        # Set Compression: ENCRYPTED but UNCOMPRESSED — exact decrypted
        # bytes 03 00 (threshold 0), no dataLen marker (sent pre-flip).
        dlen3, block3 = c.login[0x03]
        check(dlen3 is None, "Set Compression is uncompressed", str(dlen3))
        check(block3 == b"\x03\x00",
              "Set Compression decrypted bytes are 03 00 (threshold 0)",
              block3.hex())
        # Login Success (payload >= 0 -> zlib at thr 0): dataLen == payload len
        dlen2, block2 = c.login[0x02]
        check(dlen2 is not None and dlen2 > 0,
              "Login Success is zlib-compressed (inside the ciphertext)",
              str(dlen2))
        # chunks: all zlib, dataLen == payload len
        chunks = read_chunks(c, 25)
        for body, dlen in chunks:
            check(dlen is not None and dlen > 0,
                  "chunk packet is zlib-compressed", str(dlen))
            check(len(varint(0x24) + body) == dlen,
                  "chunk dataLen matches its payload", str(dlen))
        passed("encryption on + thr 0: Set Compression encrypted-uncompressed, "
               "Login Success + chunks zlib-inside-CFB8 (decrypt before decompress)")
    finally:
        c.close()


def sc_wrong_token():
    """the client echoes a DIFFERENT token: plaintext kick + close."""
    c = EncConn(-1, P)
    try:
        enc_handshake_login(c, "EncBadTok")
        der, token = read_encryption_request(c)
        send_encryption_response(c, der, token, wrong_token=True, install=False)
        reason = read_login_disconnect(c)
        check("Internal server error" in reason,
              "wrong-token kick reason is the server error JSON", reason)
        check(expect_closed(c, "socket closed after the wrong-token kick"),
              "server closed the socket after the wrong-token kick")
        passed("wrong verify token -> plaintext Disconnect + close "
               "(encryption never installed)")
    finally:
        c.close()


def sc_bad_secret():
    """a random 128-byte ciphertext fails RSA padding: plaintext kick + close."""
    c = EncConn(-1, P)
    try:
        enc_handshake_login(c, "EncBadSec")
        der, token = read_encryption_request(c)
        n, e = m38.parse_spki(der)
        cs = os.urandom(128)   # random bytes: ~never valid PKCS#1 padding
        ct = m38.pkcs1_v15_encrypt(n, e, token)
        pay = varint(0x01) + varint(128) + cs + varint(128) + ct
        c.send_raw(varint(len(pay)) + pay)   # plaintext, no stream install
        reason = read_login_disconnect(c)
        check("Internal server error" in reason,
              "bad-secret kick reason is the server error JSON", reason)
        check(expect_closed(c, "socket closed after the bad-secret kick"),
              "server closed the socket after the bad-secret kick")
        passed("undecryptable shared secret -> plaintext Disconnect + close")
    finally:
        c.close()


def sc_off_regression():
    """no "encryption" key (default off): the pre-M38 plaintext wire."""
    c = EncConn(-1, P)
    try:
        enc_handshake_login(c, "EncOff")
        # NO Encryption Request: Login Success arrives immediately
        pids = []
        while True:
            pid, body, block, dlen = c.read_packet(timeout=10)
            pids.append(pid)
            c.login[pid] = (dlen, block)
            if pid == 0x02:
                check(len(body) >= 16, "Login Success carries a uuid")
                uuid = body[0:16]
                check(uuid == offline_uuid("EncOff"),
                      "Login Success uuid is the offline UUID", uuid.hex())
            elif pid == 0x28:
                break
        check(pids == [0x02, 0x28],
              "plain login flow (encryption off): no Encryption Request",
              str(pids))
        check(0x01 not in c.login,
              "no Encryption Request when encryption is off",
              str(sorted(hex(p) for p in c.login)))
        chunks = read_chunks(c, 25)
        check(len(chunks) == 25, "25 chunks plain-framed", str(len(chunks)))
        passed("encryption off (default): plaintext wire, login untouched by M38")
    finally:
        c.close()


def _wait_port_free(port, deadline=10):
    """Wait until nothing is LISTENING on port (best-effort bind hygiene
    between the sequential servers this suite reuses on one port)."""
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.3)
            s.close()
            time.sleep(0.2)   # still up — keep waiting
        except OSError:
            return            # port free


def main():
    global FAILURES
    if not os.path.exists(os.path.join(REPO, "slopcraft")):
        raise Fail("slopcraft binary missing — run make first")

    # One server per config, started/stopped sequentially on the SAME port
    # (SO_REUSEADDR makes the rebind clean; _wait_port_free confirms it).
    phases = [
        ("enc", ENC_ON, [sc_encrypted_login, sc_wrong_token, sc_bad_secret]),
        ("enccomp", ENC_ON_COMP, [sc_encrypted_compression]),
        ("off", ENC_OFF, [sc_off_regression]),
    ]
    for label, conf, fns in phases:
        try:
            s = ScratchServer(conf, P)
        except Fail as e:
            FAILURES += 1
            print("[FAIL] (%s server) %s" % (label, e))
            continue
        try:
            for fn in fns:
                try:
                    fn()
                except Fail as e:
                    FAILURES += 1
                    print("[FAIL] (%s) %s" % (fn.__name__, e))
                except Exception as e:  # noqa: BLE001 — report, don't traceback
                    FAILURES += 1
                    print("[FAIL] (%s) unexpected %s: %s"
                          % (fn.__name__, type(e).__name__, e))
        finally:
            s.stop()
            _wait_port_free(P)

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M38 encryption checks passed")


if __name__ == "__main__":
    main()