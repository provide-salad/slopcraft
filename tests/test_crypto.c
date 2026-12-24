// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_crypto.c — unit vectors for src/crypto.c (roadmap item #11).
 *
 * Every expected value here was computed INDEPENDENTLY of the C code:
 *   - AES-128 block: the FIPS-197 vector (Node's aes-128-ecb confirms).
 *   - CFB8: Node's aes-128-cfb8 round-trip + a captured vanilla stream
 *     decrypted whole (the 25627 disconnect packet).
 *   - modexp: Python's pow() (a small vector + a 1024-bit vector).
 *   - RSA: a generated keypair, PKCS#1 v1.5 encrypt-then-decrypt round
 *     trip, DER structure/length pinned against a Node SPKI.
 * If any drift, the encryption handshake either fails against real
 * clients or (worse) silently corrupts the wire.
 *
 * Build & run: gcc -Isrc -o /tmp/t tests/test_crypto.c src/crypto.c && /tmp/t
 */
#include <stdio.h>
#include <string.h>

#include "crypto.h"

static int failures = 0;

static void check(bool ok, const char *what)
{
    if (ok) {
        printf("[PASS] %s\n", what);
    } else {
        printf("[FAIL] %s\n", what);
        failures++;
    }
}

/* Parse a (possibly spaced) big-endian hex string into bytes. */
static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = 0;
    int hi = -1;
    for (const char *p = hex; *p; p++) {
        int v;
        if (*p >= '0' && *p <= '9') v = *p - '0';
        else if (*p >= 'a' && *p <= 'f') v = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') v = *p - 'A' + 10;
        else continue; /* skip spaces */
        if (hi < 0) {
            hi = v;
        } else {
            if (n < cap)
                out[n++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    return n;
}

/* Fill out[0..n) with pseudo-random NONZERO octets — the PKCS#1 v1.5
 * encryption PS. A zero byte would be the separator, so re-draw it. */
static void fill_nonzero(uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        uint8_t b;
        do {
            slp_rand_bytes(&b, 1);
        } while (b == 0);
        out[i] = b;
    }
}

/* Big-endian bytes -> little-endian uint32 limbs. */
static void be_to_limbs(const uint8_t *b, uint32_t *limbs, int nlimbs)
{
    for (int i = 0; i < nlimbs; i++) {
        const uint8_t *p = b + 4 * (nlimbs - 1 - i);
        limbs[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                   ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    }
}

/* Little-endian limbs -> big-endian bytes. */
static void limbs_to_be(const uint32_t *limbs, uint8_t *b, int nlimbs)
{
    for (int i = 0; i < nlimbs; i++) {
        uint8_t *p = b + 4 * (nlimbs - 1 - i);
        p[0] = (uint8_t)(limbs[i] >> 24);
        p[1] = (uint8_t)(limbs[i] >> 16);
        p[2] = (uint8_t)(limbs[i] >> 8);
        p[3] = (uint8_t)limbs[i];
    }
}

int main(void)
{
    /* ---- 1. AES-128 block: FIPS-197 Appendix B.1 ---- */
    {
        uint8_t key[16], pt[16], ct[16];
        hex_to_bytes("000102030405060708090a0b0c0d0e0f", key, 16);
        hex_to_bytes("00112233445566778899aabbccddeeff", pt, 16);
        aes128_encrypt_block(key, pt, ct);
        uint8_t want[16];
        hex_to_bytes("69c4e0d86a7b0430d8cdb78070b4c55a", want, 16);
        check(memcmp(ct, want, 16) == 0, "AES-128 FIPS-197 block vector");
    }

    /* A second block vector: all-zero key + all-zero plaintext, pinned
     * against Node's aes-128-ecb update() output. */
    {
        uint8_t key[16] = {0}, pt[16] = {0}, ct[16];
        aes128_encrypt_block(key, pt, ct);
        uint8_t want[16];
        hex_to_bytes("66e94bd4ef8a2c3b884cfa59ca342b2e", want, 16);
        check(memcmp(ct, want, 16) == 0, "AES-128 zero-key block vector");
    }

    /* ---- 2. CFB8 stream: round-trip + the captured vanilla stream ---- */
    {
        uint8_t secret[16], data[16];
        hex_to_bytes("000102030405060708090a0b0c0d0e0f", secret, 16);
        hex_to_bytes("4142434445464748494a4b4c4d4e4f50", data, 16);
        uint8_t orig[16];
        memcpy(orig, data, 16);
        cfb8_stream s;
        cfb8_init(&s, secret);
        cfb8_encrypt(&s, data, 16);
        uint8_t want_enc[16];
        hex_to_bytes("4bd4c90237d46e07969ee28f5bad5201", want_enc, 16);
        check(memcmp(data, want_enc, 16) == 0, "CFB8 encrypt vector (Node)");
        /* Re-init: the encrypt pass advanced the feedback register, so a
         * decrypt must start from the same initial state to undo it. */
        cfb8_init(&s, secret);
        cfb8_decrypt(&s, data, 16);
        check(memcmp(data, orig, 16) == 0, "CFB8 decrypt round-trip");
    }

    /* The captured 25627 stream: decrypt whole, expect the framed
     * disconnect packet [0x3c len][0x00 id][0x3a reasonlen][58B JSON]. */
    {
        uint8_t secret[16], enc[61];
        hex_to_bytes("b583e2bc83b982989a95316789fcfdbf", secret, 16);
        size_t el = hex_to_bytes(
            "0e7978f8a3dd410d29eb7b92430fc68342c1d519dd2bbe3d7b0786a48978d"
            "d4e2fa739c47ac0084e319a12fde6a2de4e4f5e58ce49ce24775f8713cbd2",
            enc, sizeof enc);
        check(el == 61, "captured stream is 61 bytes");
        cfb8_stream s;
        cfb8_init(&s, secret);
        cfb8_decrypt(&s, enc, el);
        /* Expected plaintext: 3c 00 3a + the 58-byte JSON reason. */
        uint8_t want[61];
        want[0] = 0x3c;
        want[1] = 0x00;
        want[2] = 0x3a;
        memcpy(want + 3,
               "{\"translate\":\"multiplayer.disconnect.unverified_username\"}",
               58);
        check(memcmp(enc, want, 61) == 0,
              "CFB8 decrypts captured vanilla stream to the disconnect packet");
    }

    /* ---- 3. Montgomery modexp vs Python pow() ---- */
    {
        /* Small: 12345678901234567890^65537 mod 1000000007 = 58004581. */
        uint32_t mod[2], base[2], exp[2], res[2], got[2];
        /* 1000000007 = 0x3B9AC0CF -> limbs (LE): [0x3B9AC0CF & 0xffffffff] */
        mod[0] = 1000000007u; mod[1] = 0;
        /* base = 12345678901234567890 mod 1000000007 */
        uint64_t b = 12345678901234567890ull % 1000000007ull;
        base[0] = (uint32_t)b; base[1] = 0;
        exp[0] = 65537u; exp[1] = 0;
        uint32_t n0 = bn_n0(mod, 2);
        bn_modexp(got, base, exp, mod, 2, n0);
        res[0] = 58004581u; res[1] = 0;
        check(got[0] == res[0] && got[1] == res[1],
              "modexp small vector (Python pow)");
    }

    /* Big 1024-bit vector (Python pow, seed 20261222). */
    {
        static const char *MOD_HEX =
            "995cbe97cd5ce40e6de1bbfd0bab2507d730e1a517e329cdb2c809253b1c7ee9"
            "7aec2104a87c27f029be1266c60749689b05b220fd7c52abd22312d3571a0b95"
            "2a316487a9a50186d862699e18758a1d625da021a49567d326efe80b8ba901b9"
            "851cd0e77a3806d6370a0745847ae8af174d1eed309021adeaf879637e702bd3";
        static const char *BASE_HEX =
            "2a5e6875086026f411801e4e0b3091b08d628ef89132502a6ba7c2c6ad1615df"
            "f2cef60a3354db1fe3d6adadf519a9e661d0d5973a601946b31d919bdfd709d5"
            "f635114a6cdff415787c2f2482e7ad01fb61203d8ee38a0a149bd683bb82f62f"
            "1eaadf0c914bccd81c13008d80e29f31f8f92a9c02e8f216091c2e1b0102b0aa";
        static const char *EXP_HEX =
            "b8aca406bbb6963280a995b3e450a572f4468611ec6f11900a3b67eb16fb22fb"
            "b8960da41ac58694770ccb72b9c4ad11bd04a433994edb8ca5aeb121fca6596d"
            "c2c52b3de90d22f1fca679db798f1bc885ae419a2ff035684cf189dcece6affd"
            "80dee6b4834a2643ed2bc079b0b3c304ea169ff1e62f79aa0c78414203bb8075";
        static const char *RES_HEX =
            "582adb9d5e488edcbd645e03836ea6f75488f7f89403ffeed3741272c7a6ff25"
            "7a8df16681a0590854960dec89fe9142a8dd39f747eabb78366f4a2ace0b01e6"
            "2de60310906f1939263370cd38cd9069d910bdec382497aee7c6675372aa89c0"
            "88cf9e3a7cfba71358dad30aef0660c0744400fa46f849a25c5a3bdbc0f11b83";

        uint8_t modb[128], baseb[128], expb[128], resb[128];
        size_t ml = hex_to_bytes(MOD_HEX, modb, 128);
        size_t bl = hex_to_bytes(BASE_HEX, baseb, 128);
        size_t el = hex_to_bytes(EXP_HEX, expb, 128);
        size_t rl = hex_to_bytes(RES_HEX, resb, 128);
        check(ml == 128 && bl == 128 && el == 128 && rl == 128,
              "big vectors are 128 bytes each");

        uint32_t mod[32], base[32], exp[32], got[32];
        be_to_limbs(modb, mod, 32);
        be_to_limbs(baseb, base, 32);
        be_to_limbs(expb, exp, 32);
        uint32_t n0 = bn_n0(mod, 32);
        bn_modexp(got, base, exp, mod, 32, n0);
        uint8_t gotb[128];
        limbs_to_be(got, gotb, 32);
        check(memcmp(gotb, resb, 128) == 0,
              "modexp 1024-bit vector (Python pow)");
    }

    /* ---- 4. RSA-1024: keygen + PKCS#1 round-trip + DER ---- */
    {
        slp_rsa1024 k;
        memset(&k, 0, sizeof k);
        bool ok = slp_rsa1024_generate(&k);
        check(ok && k.ok, "RSA-1024 keygen succeeds");
        if (!ok) {
            printf("cannot continue RSA checks without a keypair\n");
        } else {
            /* DER: 162 bytes, pinned head, parses as SPKI. The first 20
             * bytes are pinned against a Node/OpenSSL 1024-bit SPKI:
             * 30 81 9f | 30 0d | 06 09 | <rsaEncryption OID> | 05 00 |
             * 03 81 ... (BIT STRING long-form length). */
            check(k.der_len == 162, "SPKI DER is 162 bytes");
            {
                static const uint8_t head[20] = {
                    0x30, 0x81, 0x9F, 0x30, 0x0D, 0x06, 0x09,
                    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
                    0x05, 0x00, 0x03, 0x81
                };
                check(memcmp(k.der, head, 20) == 0,
                      "DER head matches a Node SPKI (30 81 9f ... 03 81)");
            }

            /* e must be 65537. */
            check(k.e[0] == 65537u && k.e[1] == 0, "public exponent is 65537");

            /* PKCS#1 v1.5 encrypt-then-decrypt round trip for a 16-byte
             * secret and a 4-byte token (the two wire buffers). */
            uint8_t secret[16], token[4];
            slp_rand_bytes(secret, 16);
            slp_rand_bytes(token, 4);

            /* Encrypt: EM = 0x00 0x02 <nonzero PS> 0x00 <M>, c = EM^e mod n.
             * This is the PKCS#1 v1.5 ENCRYPTION block (RFC 8017 §7.2) — the
             * block type a public-key operation uses is 0x02 (NOT 0x01, which
             * is the private-key/signature format), and PS is nonzero. This is
             * exactly what a vanilla / minecraft-protocol client sends. */
            uint8_t em[128], cipher[128], back[32];
            size_t backlen;

            /* secret (16 bytes): PS = 128 - 2 - 1 - 16 = 109 nonzero bytes.
             * EM = 00 02 <109x nonzero> 00 <16B secret>  (2+109+1+16 = 128). */
            em[0] = 0x00; em[1] = 0x02;
            fill_nonzero(em + 2, 109);
            em[111] = 0x00;
            memcpy(em + 112, secret, 16);
            uint32_t eml[32], cl[32];
            be_to_limbs(em, eml, 32);
            uint32_t n0 = bn_n0(k.n, 32);
            bn_modexp(cl, eml, k.e, k.n, 32, n0);
            limbs_to_be(cl, cipher, 32);
            bool dok = slp_rsa1024_pkcs1_decrypt(&k, cipher, 128, back, sizeof back, &backlen);
            check(dok && backlen == 16 && memcmp(back, secret, 16) == 0,
                  "PKCS#1 decrypt recovers a 16-byte shared secret");

            /* token (4 bytes): PS = 128 - 3 - 4 = 121 nonzero bytes.
             * EM = 00 02 <121x nonzero> 00 <4B token>  (2+121+1+4 = 128). */
            em[0] = 0x00; em[1] = 0x02;
            fill_nonzero(em + 2, 121);
            em[2 + 121] = 0x00;
            memcpy(em + 124, token, 4);
            be_to_limbs(em, eml, 32);
            bn_modexp(cl, eml, k.e, k.n, 32, n0);
            limbs_to_be(cl, cipher, 32);
            dok = slp_rsa1024_pkcs1_decrypt(&k, cipher, 128, back, sizeof back, &backlen);
            check(dok && backlen == 4 && memcmp(back, token, 4) == 0,
                  "PKCS#1 decrypt recovers a 4-byte verify token");

            /* Negative: the SIGNATURE block format (0x00 0x01 <FF*> 0x00 M,
             * EMSA-PKCS1-V1_5) is NOT valid encryption padding — the block
             * type for a public-key operation must be 0x02, so reject it. */
            em[0] = 0x00; em[1] = 0x01;
            memset(em + 2, 0xFF, 109);
            em[111] = 0x00;
            memcpy(em + 112, secret, 16);
            be_to_limbs(em, eml, 32);
            bn_modexp(cl, eml, k.e, k.n, 32, n0);
            limbs_to_be(cl, cipher, 32);
            dok = slp_rsa1024_pkcs1_decrypt(&k, cipher, 128, back, sizeof back, &backlen);
            check(!dok, "PKCS#1 decrypt rejects the signature block type (0x01)");

            /* Negative (deterministic): an all-zero ciphertext decrypts to
             * m = 0, whose EM starts 00 00 — the 0x02 marker is missing,
             * so the padding check must reject it. */
            uint8_t zero_cipher[128] = {0};
            dok = slp_rsa1024_pkcs1_decrypt(&k, zero_cipher, 128, back, sizeof back, &backlen);
            check(!dok, "PKCS#1 decrypt rejects a zero ciphertext (bad marker)");

            /* Negative: wrong ciphertext length. */
            dok = slp_rsa1024_pkcs1_decrypt(&k, cipher, 127, back, sizeof back, &backlen);
            check(!dok, "PKCS#1 decrypt rejects wrong ciphertext length");
        }
    }

    /* ---- 5. CSPRNG ---- */
    {
        uint8_t buf[64];
        memset(buf, 0, sizeof buf);
        bool ok = slp_rand_bytes(buf, sizeof buf);
        bool nonzero = false;
        for (size_t i = 0; i < sizeof buf; i++)
            if (buf[i]) { nonzero = true; break; }
        check(ok && nonzero, "slp_rand_bytes fills non-zero bytes");
    }

    printf("\n%d failure(s)\n", failures);
    return failures ? 1 : 0;
}