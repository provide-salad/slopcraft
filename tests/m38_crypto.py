# SPDX-License-Identifier: GPL-3.0-or-later

"""m38_crypto.py — pure-Python crypto for the M38 wire suite.

No crypto libraries exist on this box (the server itself is integer-only
C with no OpenSSL), so the synthetic client re-implements exactly what
the handshake needs, cross-checked byte-for-byte against the same
ground-truth vectors src/crypto.c is pinned to (Node + captured vanilla):

  - AES-128 ECB block: FIPS-197 Appendix B.1 (69c4e0d8...) + the
    zero-key vector (66e94bd4...), both pinned in tests/test_crypto.c.
  - AES-128-CFB8: key = IV = the 16-byte shared secret, feedback = the
    CIPHERTEXT byte (same register rule as crypto.c's cfb8_encrypt /
    cfb8_decrypt), verified against the Node CFB8 vector
    (4bd4c902...) and the captured 25627 vanilla stream.
  - RSA-1024 PKCS#1 v1.5 ENCRYPT (client side): parse the server's SPKI
    DER (TLV walk), pad 0x00 0x01 PS 0x00 M with nonzero random PS,
    c = m^e mod n via the built-in pow().
  - SPKI DER parsing for (n, e) extraction.

Everything here is the CLIENT half of the handshake; the server half
lives in src/crypto.c. Keeping them in separate languages is the point:
two independent implementations agreeing on the wire is the fidelity
proof.
"""
import os

# ---------------- AES-128 ----------------

def _gf_mul(a, b):
    """Multiply in GF(2^8) mod 0x11B (Russian-peasant, like crypto.c).

    Accumulate r += a*b: for each set bit of b, XOR in a; a is doubled
    (with the 0x11B reduction) each step. The roles matter — the operand
    being doubled is the one reduced, and the accumulator takes `a`.
    """
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
    return r & 0xFF


def _gen_sbox():
    """The AES S-box, generated (not transcribed): multiplicative
    inverses in GF(2^8), then the affine transform b ^ rot1 ^ rot2 ^
    rot3 ^ rot4 ^ 0x63."""
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gf_mul(a, b) == 1:
                inv[a] = b
                break
    sbox = [0] * 256
    for a in range(256):
        x = inv[a]
        s = x
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            s ^= x
        sbox[a] = s ^ 0x63
    return sbox


_SBOX = _gen_sbox()
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)

# Precomputed GF(2^8) multiplies for the MixColumns coefficients 2 and 3.
# Identical math to _gf_mul, table-driven: CFB8 runs one FULL AES block per
# BYTE (~278k blocks for a chunk burst), so MixColumns — 32 _gf_mul calls per
# block, each an 8-iteration Russian-peasant loop — is the hot path. These
# tables turn each multiply into a single list lookup. Verified byte-identical
# to the FIPS-197 vectors aes128_encrypt_block is pinned to.
_MUL2 = [_gf_mul(2, a) for a in range(256)]
_MUL3 = [_gf_mul(3, a) for a in range(256)]


def _key_expansion(key):
    """AES-128 key schedule: 16 bytes -> 44 big-endian words."""
    w = [int.from_bytes(key[i * 4:i * 4 + 4], "big") for i in range(4)]
    for i in range(4, 44):
        tmp = w[i - 1]
        if i % 4 == 0:
            # RotWord then SubBytes on every byte, then Rcon
            tmp = ((tmp << 8) | (tmp >> 24)) & 0xFFFFFFFF
            tmp = (_SBOX[(tmp >> 24) & 0xFF] << 24) | \
                  (_SBOX[(tmp >> 16) & 0xFF] << 16) | \
                  (_SBOX[(tmp >> 8) & 0xFF] << 8) | _SBOX[tmp & 0xFF]
            tmp ^= _RCON[i // 4 - 1] << 24
        w.append(w[i - 4] ^ tmp)
    return w


def _aes_block(kw, block):
    """AES-128 block with a PRE-EXPANDED key schedule `kw` (44 words).

    Byte-identical to aes128_encrypt_block; the schedule is hoisted out of
    the hot loop because CFB8 calls this once per BYTE. MixColumns uses the
    precomputed _MUL2/_MUL3 tables (the same GF(2^8) math as _gf_mul).

    Flat state convention: s[4c + r] = state[r][c] (COLUMN-major, the way
    AES fills the state from the input: input byte i -> column i//4, row
    i%4). MixColumns then works on each contiguous 4-byte column, and
    ShiftRows moves between columns within a row.
    """
    s = list(block)
    for c in range(4):                      # AddRoundKey(0)
        k = kw[c]
        for r in range(4):
            s[4 * c + r] ^= (k >> (24 - 8 * r)) & 0xFF
    for rnd in range(1, 11):
        for i in range(16):                 # SubBytes
            s[i] = _SBOX[s[i]]
        ns = [0] * 16                       # ShiftRows: row r shifts left by r
        for r in range(4):
            for c in range(4):
                ns[4 * c + r] = s[4 * ((c + r) % 4) + r]
        s = ns
        if rnd != 10:                       # MixColumns (per column)
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
                s[4 * c] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
                s[4 * c + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
                s[4 * c + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
                s[4 * c + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]
        for c in range(4):                  # AddRoundKey
            k = kw[4 * rnd + c]
            for r in range(4):
                s[4 * c + r] ^= (k >> (24 - 8 * r)) & 0xFF
    return bytes(s)


def aes128_encrypt_block(key, block):
    """AES-128 ECB encrypt one block. key/block: 16 bytes each.

    Expands the key schedule and runs _aes_block — the public entry point
    pinned to the FIPS-197 Appendix B.1 and zero-key vectors (module
    docstring / tests/test_crypto.c).
    """
    return _aes_block(_key_expansion(key), block)


class Cfb8:
    """The continuous AES-128-CFB8 stream (key = IV = shared secret).

    Feedback register: shift left, append the CIPHERTEXT byte — the same
    rule crypto.c's cfb8_encrypt/cfb8_decrypt use, so the stream is one
    continuous register across every packet and every read chunk.
    """

    def __init__(self, key):
        self.key = bytes(key)
        self.kw = _key_expansion(self.key)   # schedule hoisted: once per stream
        self.reg = bytes(key)

    def encrypt(self, data):
        out = bytearray()
        reg = self.reg
        kw = self.kw
        for b in data:
            ks = _aes_block(kw, reg)
            c = b ^ ks[0]
            out.append(c)
            reg = reg[1:] + bytes([c])
        self.reg = reg
        return bytes(out)

    def decrypt(self, data):
        out = bytearray()
        reg = self.reg
        kw = self.kw
        for b in data:
            ks = _aes_block(kw, reg)
            p = b ^ ks[0]
            out.append(p)
            reg = reg[1:] + bytes([b])
        self.reg = reg
        return bytes(out)


# ---------------- RSA (client half) ----------------

def _tlv(buf, i):
    """DER TLV walk: (tag, value, next_index)."""
    tag = buf[i]
    i += 1
    l = buf[i]
    i += 1
    if l & 0x80:
        nb = l & 0x7F
        l = int.from_bytes(buf[i:i + nb], "big")
        i += nb
    return tag, buf[i:i + l], i + l


def parse_spki(der):
    """SPKI DER -> (n, e). Walks SEQUENCE { alg-id, BIT STRING {
    SEQUENCE { INTEGER n, INTEGER e } } }. Raises ValueError on any
    structural surprise (loud, like everything else in this repo)."""
    tag, seq, _ = _tlv(der, 0)
    if tag != 0x30:
        raise ValueError("SPKI: outer is not a SEQUENCE")
    i = 0
    tag, _alg, i = _tlv(seq, i)
    if tag != 0x30:
        raise ValueError("SPKI: algorithm identifier missing")
    tag, bs, i = _tlv(seq, i)
    if tag != 0x03 or bs[0] != 0:
        raise ValueError("SPKI: BIT STRING malformed")
    tag, pk, _ = _tlv(bs, 1)
    if tag != 0x30:
        raise ValueError("SPKI: RSAPublicKey SEQUENCE missing")
    tag, nb, j = _tlv(pk, 0)
    if tag != 0x02:
        raise ValueError("SPKI: n is not an INTEGER")
    n = int.from_bytes(nb, "big")
    tag, eb, j = _tlv(pk, j)
    if tag != 0x02:
        raise ValueError("SPKI: e is not an INTEGER")
    e = int.from_bytes(eb, "big")
    if n.bit_length() != 1024:
        raise ValueError("SPKI: n is not 1024 bits")
    return n, e


def pkcs1_v15_encrypt(n, e, msg, k=128):
    """PKCS#1 v1.5 ENCRYPTION (RFC 8017 §7.2): EM = 0x00 0x02 PS 0x00 M,
    PS pseudorandom NONZERO octets (>= 8), c = m^e mod n, k-byte
    big-endian ciphertext. The block type for a public-key operation is
    0x02 (0x01 is the private-key/signature format). Vanilla /
    minecraft-protocol encrypt the shared secret and the verify token
    SEPARATELY (two ops), each a k-byte buffer — this is one op.
    Cross-checked against a live Node RSA_PKCS1_PADDING encryption: its
    EM is 0x00 0x02 <random nonzero> 0x00 <msg>, identical structure."""
    ps_len = k - 3 - len(msg)
    if ps_len < 8:
        raise ValueError("PKCS#1 v1.5: message too long for this key size")
    ps = bytearray()
    while len(ps) < ps_len:
        b = os.urandom(1)[0]
        if b != 0:
            ps.append(b)
    block = b"\x00\x02" + bytes(ps) + b"\x00" + msg
    c = pow(int.from_bytes(block, "big"), e, n)
    return c.to_bytes(k, "big")