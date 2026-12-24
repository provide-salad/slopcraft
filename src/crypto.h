// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * crypto.h — the encryption primitives the 1.20.1 login handshake needs
 * (roadmap item #11), in pure C: no OpenSSL, no libm, libc + the project's
 * own bignum only (the build links -lz and nothing else).
 *
 * WHAT THE WIRE ACTUALLY IS (capture-proven 2026-12-22 against a vanilla
 * online-mode server on 25627, cross-checked against minecraft-protocol
 * 1.54 — the library mineflayer uses):
 *
 *   Handshake -> Login Start -> [Encryption Request  S->C login 0x01] ->
 *   [Encryption Response C->S login 0x01] -> [Login Success S->C 0x02,
 *   encrypted] -> everything after is encrypted.
 *
 *   - Encryption Request body = { serverId: string ("" since 1.7.x),
 *     publicKey: buffer (the ASN.1 DER SubjectPublicKeyInfo of a 1024-bit
 *     RSA key — 162 bytes on the wire), verifyToken: buffer (4 random
 *     bytes, capture-pinned) }.
 *   - Encryption Response body = { sharedSecret: buffer, verifyToken:
 *     buffer }. The client RSA-encrypts the 16-byte shared secret and the
 *     4-byte verify token SEPARATELY (two PKCS#1 v1.5 public-key
 *     operations — minecraft-protocol/src/client/encrypt.js does exactly
 *     two crypto.publicEncrypt calls), so each buffer is a 128-byte
 *     ciphertext. The server RSA-decrypts each and checks the token echo.
 *   - From Login Success on, EVERY packet in BOTH directions is wrapped by
 *     one continuous AES-128-CFB8 stream with key = IV = the 16-byte
 *     shared secret. The outer length VarInt is INSIDE the encrypted
 *     region (verified by decrypting a captured vanilla disconnect whole:
 *     the plaintext starts 0x3c 0x00 0x3a ... = length / packet-id /
 *     reason-len). Compression, when on, happens INSIDE the encrypted
 *     region (compressor -> framer -> cipher, per minecraft-protocol).
 *
 * The CFB8 feedback register updates one byte at a time: keystream =
 * AES_ECB(key, reg), out = in XOR keystream[0], then reg shifts left one
 * byte and the ciphertext byte (decrypt) / plaintext-produced ciphertext
 * byte (encrypt) enters the low position. Verified byte-identical against
 * Node's aes-128-cfb8 on the captured stream.
 */
#ifndef SLOPCRAFT_CRYPTO_H
#define SLOPCRAFT_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- AES-128 ---- */

/* Encrypt one 16-byte block: key[16], in[16] -> out[16]. The FIPS-197
 * vector (key 000102..0f, pt 00112233..ff -> 69c4e0d8..99) is pinned in
 * tests/test_crypto.c. */
void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16],
                          uint8_t out[16]);

/* ---- AES-128-CFB8 stream (continuous feedback register) ---- */

typedef struct {
    uint8_t key[16]; /* the AES key */
    uint8_t reg[16]; /* feedback register; cfb8_init sets reg = key (= IV) */
} cfb8_stream;

/* Start a stream: key = IV = the 16-byte shared secret (vanilla's rule). */
void cfb8_init(cfb8_stream *s, const uint8_t key[16]);

/* Encrypt `len` bytes IN PLACE; advances s->reg. */
void cfb8_encrypt(cfb8_stream *s, uint8_t *data, size_t len);

/* Decrypt `len` bytes IN PLACE; advances s->reg. */
void cfb8_decrypt(cfb8_stream *s, uint8_t *data, size_t len);

/* ---- CSPRNG ---- */

/* Fill `out` with `len` cryptographically-strong random bytes (getrandom,
 * /dev/urandom fallback). Returns false only if the OS refuses. */
bool slp_rand_bytes(uint8_t *out, size_t len);

/* ---- RSA-1024 ---- */

#define SLP_RSA_BITS 1024
#define SLP_RSA_LIMBS (SLP_RSA_BITS / 32) /* 32 uint32 limbs, little-endian */
#define SLP_RSA_PUBKEY_DER_MAX 200        /* SPKI DER of a 1024-bit key ~162 */

typedef struct {
    uint32_t n[SLP_RSA_LIMBS]; /* modulus = p * q */
    uint32_t e[SLP_RSA_LIMBS]; /* public exponent (65537) */
    uint32_t d[SLP_RSA_LIMBS]; /* private exponent = e^-1 mod (p-1)(q-1) */
    uint32_t n0;               /* Montgomery constant: (-n^-1) mod 2^32 */
    uint8_t  der[SLP_RSA_PUBKEY_DER_MAX]; /* SubjectPublicKeyInfo DER */
    size_t   der_len;
    bool     ok;
} slp_rsa1024;

/* ---- bignum primitives (exposed so the unit suite can pin Montgomery
 * modexp against independently-computed vectors, not just round-trips) ---- */

/* (-mod[0]^-1) mod 2^32 — the Montgomery constant for an odd modulus. */
uint32_t bn_n0(const uint32_t *mod, int N);

/* result = base^exp mod mod (little-endian uint32 limbs, N limbs each;
 * mod odd, base < mod). Montgomery square-and-multiply. */
void bn_modexp(uint32_t *result, const uint32_t *base, const uint32_t *exp,
               const uint32_t *mod, int N, uint32_t n0);

/* The server's keypair, generated once at startup when encryption is on. */
extern slp_rsa1024 slp_rsa_global;

/* Generate a fresh 1024-bit keypair into `k` (random primes, DER export).
 * Returns false if the OS RNG fails or generation gives up. */
bool slp_rsa1024_generate(slp_rsa1024 *k);

/* PKCS#1 v1.5 RSA-decrypt `cipher` (clen bytes == the key size, 128) with
 * the private key, strip the padding, and write the message to `msg`, which
 * must be able to hold at least `msg_cap` bytes. *mlen is an OUTPUT only: it
 * is set to the decrypted message length. (The destination capacity is the
 * separate `msg_cap` parameter — never fold it into *mlen, or a caller that
 * initializes *mlen to 0 will reject every valid message.) Returns false on
 * a bad ciphertext length, a padding-format violation, or a message longer
 * than `msg_cap` — the caller treats any false as "the client did not
 * encrypt properly" and kicks, exactly like vanilla/minecraft-protocol do. */
bool slp_rsa1024_pkcs1_decrypt(const slp_rsa1024 *k, const uint8_t *cipher,
                               size_t clen, uint8_t *msg, size_t msg_cap,
                               size_t *mlen);

#endif /* SLOPCRAFT_CRYPTO_H */