// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * crypto.c — the 1.20.1 login-encryption primitives (roadmap item #11),
 * in pure C: libc only, no OpenSSL, no libm (the build links -lz and
 * nothing else; every operation here is integer arithmetic).
 *
 * Pieces, each pinned by tests/test_crypto.c against independently
 * computed vectors (Node's crypto for AES/CFB8, Python's pow() for
 * modexp/RSA — see the delivery record in PLAN.md):
 *
 *   aes128_encrypt_block  — FIPS-197 AES-128 (runtime-built S-box).
 *   cfb8_init/encrypt/decrypt — the continuous AES-128-CFB8 stream the
 *       wire uses (key = IV = shared secret; feedback register shifts one
 *       byte per ciphertext byte). Verified byte-identical to Node's
 *       aes-128-cfb8 on a captured vanilla stream.
 *   slp_rand_bytes        — getrandom(2) with a /dev/urandom fallback.
 *   bn_* / mont_*         — little-endian uint32-limb bignum + Montgomery
 *       modular arithmetic (the RSA engine).
 *   slp_rsa1024_generate  — fresh 1024-bit keypair (random 512-bit primes,
 *       trial division + Miller-Rabin, DER SubjectPublicKeyInfo export).
 *   slp_rsa1024_pkcs1_decrypt — PKCS#1 v1.5 RSA-decrypt (the Encryption
 *       Response's sharedSecret + verifyToken buffers).
 *
 * The private exponent is computed WITHOUT a big extended-Euclid: with
 * e = 65537 (prime), find k in [0, e) with k*(phi mod e) == e-1 (mod e)
 * — i.e. k == -(phi^-1) mod e, which exists and is unique because e is
 * prime and gcd(phi, e) = 1 — then d = (1 + k*phi) / e divides exactly and
 * e*d == 1 (mod phi). e*d == 1 mod phi implies e*d == 1 mod lambda(n)
 * (lambda | phi), so m^(e*d) == m (mod n) for EVERY m, not just those
 * coprime to n — the property RSA decryption needs.
 */
#include "crypto.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* ================= AES-128 ================= */

static uint8_t aes_sbox[256];
static bool    aes_ready = false;

/* Multiply in GF(2^8) with the AES reduction polynomial x^8+x^4+x^3+x+1
 * (0x11B). `av` must be wider than uint8_t so the transient 9th bit of the
 * doubled value survives the overflow check; when bit 8 is set, x^8 reduces
 * to x^4+x^3+x+1, i.e. XOR out the whole polynomial (0x11B), which clears
 * bit 8 AND folds in 0x1B. (XORing only 0x1B would leave bit 8 set.) */
static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    unsigned int av = a;
    for (int i = 0; i < 8; i++) {
        if (b & 1)
            r ^= (uint8_t)av;
        av <<= 1;
        if (av & 0x100)
            av ^= 0x11B;
        b >>= 1;
    }
    return r;
}

static uint8_t rotl8(uint8_t x, int n)
{
    n &= 7;
    return (uint8_t)((x << n) | (x >> (8 - n)));
}

/*
 * Build the AES S-box at runtime: S[x] = affine(multiplicative_inverse(x)).
 * The affine map is b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ 0x63
 * (FIPS-197 §5.2.2... the wiki formula). Inverses by brute force — 256*256
 * GF mults, microseconds, once per process. The formula was independently
 * verified in Python (permutation + S[0x01]=0x7c + S[0x53]=0xed).
 */
static void aes_build_sbox(void)
{
    for (int x = 0; x < 256; x++) {
        uint8_t inv = 0;
        if (x != 0) {
            for (int y = 1; y < 256; y++) {
                if (gf_mul((uint8_t)x, (uint8_t)y) == 1) {
                    inv = (uint8_t)y;
                    break;
                }
            }
        }
        uint8_t b = inv;
        aes_sbox[x] = (uint8_t)(b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^
                                rotl8(b, 4) ^ 0x63);
    }
}

/* Expand a 16-byte key into the 44 AES-128 schedule words (big-endian). */
static void aes128_expand(const uint8_t key[16], uint32_t w[44])
{
    for (int i = 0; i < 4; i++)
        w[i] = ((uint32_t)key[4 * i] << 24) | ((uint32_t)key[4 * i + 1] << 16) |
               ((uint32_t)key[4 * i + 2] << 8) | (uint32_t)key[4 * i + 3];
    /* RC[1..10]; index 0 is a dummy so rcon[i/4] (i/4 = 1..10) is in bounds. */
    static const uint8_t rcon[11] = {
        0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
    };
    for (int i = 4; i < 44; i++) {
        uint32_t t = w[i - 1];
        if (i % 4 == 0) {
            t = (t << 8) | (t >> 24); /* RotWord */
            t = ((uint32_t)aes_sbox[t >> 24] << 24) |
                ((uint32_t)aes_sbox[(t >> 16) & 0xFF] << 16) |
                ((uint32_t)aes_sbox[(t >> 8) & 0xFF] << 8) |
                (uint32_t)aes_sbox[t & 0xFF]; /* SubWord */
            /* Rcon XORs into the MOST-significant byte of the big-endian
             * schedule word (the byte position OpenSSL/aes-js use). Pinned
             * against Node's aes-128-ecb: w[4] for key 000102..0e0f must be
             * d6aa74fd, not d7aa74fc. */
            t ^= ((uint32_t)rcon[i / 4] << 24);
        }
        w[i] = w[i - 4] ^ t;
    }
}

void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16],
                          uint8_t out[16])
{
    if (!aes_ready) {
        aes_build_sbox();
        aes_ready = true;
    }
    uint32_t w[44];
    aes128_expand(key, w);

    /* State, column-major: s[r][c] = in[4c + r] (FIPS-197 figure 10). */
    uint8_t s[4][4];
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++)
            s[r][c] = in[4 * c + r];

    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++)
            s[r][c] ^= (uint8_t)(w[c] >> (24 - 8 * r)); /* AddRoundKey(0) */

    for (int round = 1; round <= 10; round++) {
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                s[r][c] = aes_sbox[s[r][c]]; /* SubBytes */

        uint8_t tmp[4];
        for (int r = 1; r < 4; r++) {       /* ShiftRows: row r <<= r */
            for (int c = 0; c < 4; c++)
                tmp[c] = s[r][(c + r) & 3];
            for (int c = 0; c < 4; c++)
                s[r][c] = tmp[c];
        }

        if (round < 10) {                   /* MixColumns */
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = s[0][c], a1 = s[1][c], a2 = s[2][c], a3 = s[3][c];
                uint8_t b0 = gf_mul(a0, 2), b1 = gf_mul(a1, 2);
                uint8_t b2 = gf_mul(a2, 2), b3 = gf_mul(a3, 2);
                s[0][c] = b0 ^ (b1 ^ a1) ^ a2 ^ a3;          /* 2a0 ^ 3a1 ^ a2 ^ a3 */
                s[1][c] = a0 ^ b1 ^ (b2 ^ a2) ^ a3;
                s[2][c] = a0 ^ a1 ^ b2 ^ (b3 ^ a3);
                s[3][c] = (b0 ^ a0) ^ a1 ^ a2 ^ b3;
            }
        }

        for (int c = 0; c < 4; c++)
            for (int r = 0; r < 4; r++)
                s[r][c] ^= (uint8_t)(w[round * 4 + c] >> (24 - 8 * r));
    }

    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++)
            out[4 * c + r] = s[r][c];
}

/* ================= AES-128-CFB8 stream ================= */

void cfb8_init(cfb8_stream *s, const uint8_t key[16])
{
    memcpy(s->key, key, 16);
    memcpy(s->reg, key, 16); /* vanilla: IV == key == shared secret */
}

void cfb8_encrypt(cfb8_stream *s, uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        uint8_t ks[16];
        aes128_encrypt_block(s->key, s->reg, ks);
        uint8_t c = (uint8_t)(data[i] ^ ks[0]);
        data[i] = c;
        memmove(s->reg, s->reg + 1, 15); /* feedback: shift left, append CIPHERTEXT */
        s->reg[15] = c;
    }
}

void cfb8_decrypt(cfb8_stream *s, uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        uint8_t ks[16];
        aes128_encrypt_block(s->key, s->reg, ks);
        uint8_t c = data[i];             /* the ciphertext byte (input) */
        data[i] = (uint8_t)(c ^ ks[0]);  /* plaintext */
        memmove(s->reg, s->reg + 1, 15); /* feedback uses the CIPHERTEXT byte */
        s->reg[15] = c;
    }
}

/* ================= CSPRNG ================= */

bool slp_rand_bytes(uint8_t *out, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = syscall(SYS_getrandom, out + got, len - got, 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        break; /* getrandom unavailable/refused — fall through to urandom */
    }
    if (got == len)
        return true;

    /* Fallback: /dev/urandom (blocks forever on entropy starvation — the
     * same contract getrandom(0 flags) gives; a server that cannot get
     * randomness cannot mint keys or tokens anyway). */
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f)
        return false;
    bool ok = true;
    while (got < len) {
        size_t n = fread(out + got, 1, len - got, f);
        if (n == 0) {
            ok = false;
            break;
        }
        got += n;
    }
    fclose(f);
    return ok;
}

/* ================= bignum (little-endian uint32 limbs) ================= */

/* Compare two n-limb numbers: -1 / 0 / 1. */
static int bn_cmp(const uint32_t *a, const uint32_t *b, int n)
{
    for (int i = n - 1; i >= 0; i--) {
        if (a[i] != b[i])
            return a[i] > b[i] ? 1 : -1;
    }
    return 0;
}

/* dst = a - b (n limbs), requires a >= b. */
static void bn_sub(uint32_t *dst, const uint32_t *a, const uint32_t *b, int n)
{
    uint64_t borrow = 0;
    for (int i = 0; i < n; i++) {
        uint64_t x = (uint64_t)a[i] - b[i] - borrow;
        dst[i] = (uint32_t)x;
        borrow = (x >> 63) & 1;
    }
}

/* dst[na+nb] = a * b (schoolbook, full carry propagation). */
static void bn_mul(uint32_t *dst, const uint32_t *a, int na,
                   const uint32_t *b, int nb)
{
    memset(dst, 0, (size_t)(na + nb) * 4);
    for (int i = 0; i < na; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < nb; j++) {
            uint64_t t = (uint64_t)a[i] * b[j] + carry;
            uint64_t lo = (uint64_t)dst[i + j] + (t & 0xFFFFFFFFull);
            dst[i + j] = (uint32_t)lo;
            carry = (t >> 32) + (lo >> 32);
        }
        int k = i + nb;
        while (carry) {
            uint64_t lo = (uint64_t)dst[k] + carry;
            dst[k] = (uint32_t)lo;
            carry = lo >> 32;
            k++;
        }
    }
}

/* dst[n+1] = a * m. */
static void bn_mul_small(uint32_t *dst, const uint32_t *a, int n, uint32_t m)
{
    uint64_t carry = 0;
    for (int i = 0; i < n; i++) {
        uint64_t t = (uint64_t)a[i] * m + carry;
        dst[i] = (uint32_t)t;
        carry = t >> 32;
    }
    dst[n] = (uint32_t)carry;
}

/* dst[n+1] = a + v. */
static void bn_add_small(uint32_t *dst, const uint32_t *a, int n, uint32_t v)
{
    uint64_t carry = v;
    for (int i = 0; i < n; i++) {
        uint64_t t = (uint64_t)a[i] + carry;
        dst[i] = (uint32_t)t;
        carry = t >> 32;
    }
    dst[n] = (uint32_t)carry;
}

/* a mod m (m < 2^32). */
static uint32_t bn_mod_small(const uint32_t *a, int n, uint32_t m)
{
    uint64_t rem = 0;
    for (int i = n - 1; i >= 0; i--) {
        rem = (rem << 32) | a[i];
        rem %= m;
    }
    return (uint32_t)rem;
}

/* q = a / m, *rem = a % m (m < 2^32); q has n limbs. */
static void bn_div_small(uint32_t *q, uint32_t *rem, const uint32_t *a,
                         int n, uint32_t m)
{
    uint64_t r = 0;
    for (int i = n - 1; i >= 0; i--) {
        uint64_t cur = (r << 32) | a[i];
        q[i] = (uint32_t)(cur / m);
        r = cur % m;
    }
    *rem = (uint32_t)r;
}

/* a >>= 1 (n limbs). Walk high -> low so each limb's bit 0 lands on the
 * NEXT-HIGHER limb's bit 31 (the direction a right shift carries). */
static void bn_shiftr1(uint32_t *a, int n)
{
    uint32_t carry = 0;
    for (int i = n - 1; i >= 0; i--) {
        uint32_t nb = a[i] & 1u;
        a[i] = (a[i] >> 1) | (carry << 31);
        carry = nb;
    }
}

static int bn_getbit(const uint32_t *a, int i)
{
    return (a[i >> 5] >> (i & 31)) & 1;
}

/* Highest set bit index + 1 (0 if a == 0). */
static int bn_bitlen(const uint32_t *a, int n)
{
    for (int i = n * 32 - 1; i >= 0; i--) {
        if (bn_getbit(a, i))
            return i + 1;
    }
    return 0;
}

/* Big-endian wire bytes <-> little-endian limbs. */
static void limbs_from_be(const uint8_t *bytes, uint32_t *limbs, int nlimbs)
{
    for (int i = 0; i < nlimbs; i++) {
        const uint8_t *p = bytes + 4 * (nlimbs - 1 - i);
        limbs[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                   ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    }
}

static void limbs_to_be(const uint32_t *limbs, uint8_t *bytes, int nlimbs)
{
    for (int i = 0; i < nlimbs; i++) {
        uint8_t *p = bytes + 4 * (nlimbs - 1 - i);
        p[0] = (uint8_t)(limbs[i] >> 24);
        p[1] = (uint8_t)(limbs[i] >> 16);
        p[2] = (uint8_t)(limbs[i] >> 8);
        p[3] = (uint8_t)limbs[i];
    }
}

/* ================= Montgomery arithmetic ================= */

uint32_t bn_n0(const uint32_t *mod, int N)
{
    (void)N; /* the constant depends only on mod[0]; N keeps the API uniform */
    /* Newton iteration for mod[0]^-1 mod 2^32: x <- x*(2 - mod[0]*x),
     * doubling correct bits each step (1 -> 2 -> 4 -> 8 -> 16 -> 32).
     * All arithmetic is mod 2^32, so uint32 wraparound is the math. */
    uint32_t x = 1;
    for (int i = 0; i < 5; i++) {
        uint32_t t = mod[0] * x;
        x = x * (2u - t);
    }
    return (uint32_t)(0u - x); /* -x mod 2^32 */
}

/*
 * Montgomery reduction. P (2N limbs) -> G (N+1 limbs) with
 *   G == P * R^-1 (mod mod),  G < (N+1) * mod,  R = 2^(32N).
 * Each step i kills limb i by adding m*mod*R^i with m = (P[i]*n0) mod 2^32,
 * preserving the value mod mod; carries dropped above limb 2N-1 land in
 * G[N] (the dropped bit is at position 2N == R^2 ... which after the /R of
 * the whole reduction is exactly limb N — see the header comment's
 * derivation).
 */
static void mont_reduce(uint32_t *G, const uint32_t *P, const uint32_t *mod,
                        int N, uint32_t n0)
{
    uint32_t tmp[2 * N]; /* VLA: callers pass N <= SLP_RSA_LIMBS */
    memcpy(tmp, P, (size_t)2 * N * 4);
    uint64_t extra = 0;
    for (int i = 0; i < N; i++) {
        /* m must be the LOW 32 BITS of tmp[i]*n0: only those bits matter
         * for killing limb i (tmp[i] + m*mod[0] == 0 mod 2^32). Using the
         * full 64-bit product corrupts every subsequent limb. */
        uint32_t m = (uint32_t)((uint64_t)tmp[i] * n0);
        uint64_t carry = 0;
        for (int j = 0; j < N; j++) {
            uint64_t t = (uint64_t)tmp[i + j] + m * (uint64_t)mod[j] + carry;
            tmp[i + j] = (uint32_t)t;
            carry = t >> 32;
        }
        uint64_t t = (uint64_t)tmp[i + N] + carry; /* carry <= 2^32-1 */
        tmp[i + N] = (uint32_t)t;
        carry = t >> 32;                           /* <= 1 */
        for (int k = i + N + 1; k < 2 * N; k++) {
            uint64_t t2 = (uint64_t)tmp[k] + carry;
            tmp[k] = (uint32_t)t2;
            carry = t2 >> 32;                      /* <= 1 */
        }
        extra += carry; /* dropped carry out of limb 2N-1 */
    }
    for (int j = 0; j < N; j++)
        G[j] = tmp[N + j];
    G[N] = (uint32_t)extra; /* extra <= N <= 2^32 */
}

/* result = a * b * R^-1 (mod mod), a, b < mod. result < mod. */
static void mont_mul(uint32_t *result, const uint32_t *a, const uint32_t *b,
                     const uint32_t *mod, int N, uint32_t n0)
{
    uint32_t P[2 * SLP_RSA_LIMBS];
    bn_mul(P, a, N, b, N);
    uint32_t G[N + 1];
    mont_reduce(G, P, mod, N, n0); /* G == a*b*R^-1 mod mod, G < (N+1)*mod */
    /* Reduce G mod mod by repeated subtraction (at most N iterations,
     * since G < (N+1)*mod). */
    while (G[N] > 0 || bn_cmp(G, mod, N) >= 0) {
        uint64_t borrow = 0;
        for (int i = 0; i < N; i++) {
            uint64_t x = (uint64_t)G[i] - mod[i] - borrow;
            G[i] = (uint32_t)x;
            borrow = (x >> 63) & 1;
        }
        G[N] = (uint32_t)(G[N] - borrow);
    }
    memcpy(result, G, (size_t)N * 4);
}

/* t = (t << 1) mod mod; t has N+1 limbs, invariant t < mod (< 2^(32N)). */
static void dbl_mod(uint32_t *t, const uint32_t *mod, int N)
{
    uint32_t carry = 0;
    for (int i = 0; i < N; i++) {
        uint32_t nb = t[i] >> 31;
        t[i] = (t[i] << 1) | carry;
        carry = nb;
    }
    t[N] = carry;
    /* t (N+1 limbs) = 2*old < 2*mod; if >= mod, subtract once. */
    if (t[N] > 0 || bn_cmp(t, mod, N) >= 0) {
        uint64_t borrow = 0;
        for (int i = 0; i < N; i++) {
            uint64_t x = (uint64_t)t[i] - mod[i] - borrow;
            t[i] = (uint32_t)x;
            borrow = (x >> 63) & 1;
        }
        t[N] = (uint32_t)(t[N] - borrow);
    }
}

void bn_modexp(uint32_t *result, const uint32_t *base, const uint32_t *exp,
               const uint32_t *mod, int N, uint32_t n0)
{
    uint32_t Rm[N + 1], R2m[N + 1], base_m[N], acc[N], tmp[N], one[N];

    /* Rm = 2^(32N) mod mod, R2m = 2^(64N) mod mod — repeated doubling. */
    memset(Rm, 0, sizeof Rm);
    Rm[0] = 1;
    for (int i = 0; i < 32 * N; i++)
        dbl_mod(Rm, mod, N);
    memset(R2m, 0, sizeof R2m);
    R2m[0] = 1;
    for (int i = 0; i < 64 * N; i++)
        dbl_mod(R2m, mod, N);

    /* base in Montgomery form: base_m = base * R2 * R^-1 = base * R mod mod. */
    mont_mul(base_m, base, R2m, mod, N, n0);

    /* acc = Montgomery "1" = R mod mod. */
    memcpy(acc, Rm, (size_t)N * 4);

    int bl = bn_bitlen(exp, N);
    for (int i = bl - 1; i >= 0; i--) {
        mont_mul(acc, acc, acc, mod, N, n0);
        if (bn_getbit(exp, i))
            mont_mul(acc, acc, base_m, mod, N, n0);
    }

    /* Convert back: result = acc * 1 * R^-1 = acc * R^-1 mod mod. */
    memset(one, 0, sizeof one);
    one[0] = 1;
    mont_mul(result, acc, one, mod, N, n0);
    (void)tmp;
}

/* result = a * b mod mod (raw, not Montgomery). */
static void bn_modmul(uint32_t *result, const uint32_t *a, const uint32_t *b,
                      const uint32_t *mod, int N, uint32_t n0)
{
    uint32_t R2m[N + 1], a_m[N];
    memset(R2m, 0, sizeof R2m);
    R2m[0] = 1;
    for (int i = 0; i < 64 * N; i++)
        dbl_mod(R2m, mod, N);
    mont_mul(a_m, a, R2m, mod, N, n0);  /* a_m = a * R mod mod */
    mont_mul(result, a_m, b, mod, N, n0); /* a_m * b * R^-1 = a*b mod mod */
}

/* ================= primality + key generation ================= */

/* Sieve of primes < SIEVE_LIMIT, built once. pi(65536) = 6542, so the
 * array must hold at least that many — sized generously. */
#define SIEVE_LIMIT 65536
static uint32_t sieve_primes[7000];
static int      sieve_n = 0;
static bool     sieve_ready = false;

static void sieve_build(void)
{
    static bool comp[SIEVE_LIMIT + 1];
    memset(comp, 0, sizeof comp);
    sieve_n = 0;
    for (int i = 2; i <= SIEVE_LIMIT; i++) {
        if (!comp[i]) {
            sieve_primes[sieve_n++] = (uint32_t)i;
            for (int j = i * 2; j <= SIEVE_LIMIT; j += i)
                comp[j] = true;
        }
    }
    sieve_ready = true;
}

/* Trial division: false if p has a prime factor < SIEVE_LIMIT. */
static bool trial_divide_small(const uint32_t *p)
{
    if (!sieve_ready)
        sieve_build();
    for (int i = 0; i < sieve_n; i++) {
        if (bn_mod_small(p, 16, sieve_primes[i]) == 0)
            return false;
    }
    return true;
}

/* One Miller-Rabin round for odd n (16 limbs): true = probably prime. */
static bool mr_round(const uint32_t *a, const uint32_t *t, int s,
                     const uint32_t *n, uint32_t n0)
{
    uint32_t one[16], n_minus_1[16], w[16];
    memset(one, 0, sizeof one);
    one[0] = 1;
    memcpy(n_minus_1, n, sizeof n_minus_1);
    bn_sub(n_minus_1, n_minus_1, one, 16);

    bn_modexp(w, a, t, n, 16, n0);
    if (bn_cmp(w, one, 16) == 0 || bn_cmp(w, n_minus_1, 16) == 0)
        return true;
    for (int r = 0; r < s - 1; r++) {
        bn_modmul(w, w, w, n, 16, n0);
        if (bn_cmp(w, n_minus_1, 16) == 0)
            return true;
        if (bn_cmp(w, one, 16) == 0)
            return false; /* square root of 1 that isn't +/-1 => composite */
    }
    return false;
}

/* Miller-Rabin on a 512-bit odd n: 12 fixed bases + 16 random. A composite
 * that survives all (with no small prime factor) is a ~2^-56 event — far
 * beyond what a game-server keypair needs. */
static bool is_prime_mr(const uint32_t *n)
{
    uint32_t n0 = bn_n0(n, 16);
    uint32_t t[16];
    uint32_t one[16];
    memset(one, 0, sizeof one);
    one[0] = 1;
    memcpy(t, n, sizeof t);
    bn_sub(t, t, one, 16); /* t = n - 1 */
    int s = 0;
    while ((t[0] & 1u) == 0) {
        bn_shiftr1(t, 16);
        s++;
    }

    static const uint32_t fixed_bases[12] = {
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37
    };
    uint32_t a[16];
    for (int i = 0; i < 12; i++) {
        memset(a, 0, sizeof a);
        a[0] = fixed_bases[i];
        if (!mr_round(a, t, s, n, n0))
            return false;
    }
    for (int i = 0; i < 16; i++) {
        uint8_t buf[64];
        for (;;) {
            if (!slp_rand_bytes(buf, 64))
                return false;
            limbs_from_be(buf, a, 16); /* little-endian fill from random bytes */
            if (bn_cmp(a, n, 16) < 0 && bn_cmp(a, one, 16) > 0)
                break; /* 1 < a < n */
        }
        if (!mr_round(a, t, s, n, n0))
            return false;
    }
    return true;
}

/* Generate a random 512-bit prime (MSB set, odd) into p (16 limbs). */
static bool gen_prime512(uint32_t *p)
{
    uint8_t buf[64];
    for (;;) {
        if (!slp_rand_bytes(buf, 64))
            return false;
        for (int i = 0; i < 16; i++)
            p[i] = (uint32_t)buf[4 * i] | ((uint32_t)buf[4 * i + 1] << 8) |
                   ((uint32_t)buf[4 * i + 2] << 16) |
                   ((uint32_t)buf[4 * i + 3] << 24);
        p[15] |= 0x80000000u; /* MSB set => exactly 512 bits */
        p[0] |= 1u;           /* odd */
        if (!trial_divide_small(p))
            continue;
        if (is_prime_mr(p))
            return true;
    }
}

/* DER length bytes (long form for >= 128). Returns the byte count written. */
static size_t der_len(size_t len, uint8_t *out)
{
    if (len < 128) {
        out[0] = (uint8_t)len;
        return 1;
    }
    uint8_t tmp[4];
    int n = 0;
    size_t v = len;
    while (v) {
        tmp[n++] = (uint8_t)(v & 0xFF);
        v >>= 8;
    }
    out[0] = (uint8_t)(0x80 | n);
    for (int i = n - 1; i >= 0; i--)
        out[1 + (n - 1 - i)] = tmp[i];
    return (size_t)n + 1;
}

/*
 * Encode the SubjectPublicKeyInfo DER for an RSA-1024 key:
 *   SEQUENCE { SEQUENCE { OID rsaEncryption, NULL },
 *              BIT STRING { SEQUENCE { INTEGER n, INTEGER e } } }
 * Layout pinned byte-exact against a Node/OpenSSL 1024-bit SPKI (162 bytes,
 * head 30819f300d06092a864886f70d01010105000381...). The encoder is generic
 * (minimal INTEGER, DER long-form lengths); for a full 1024-bit n with the
 * MSB set it reproduces the 162-byte layout exactly.
 */
static void rsa1024_encode_der(slp_rsa1024 *k)
{
    uint8_t *der = k->der;
    size_t o = 0;

    /* AlgorithmIdentifier (fixed 15 bytes): SEQUENCE { OID rsaEncryption,
     * NULL }. The OID 1.2.840.113549.1.1.1 encodes to the 9 bytes
     * 2A 86 48 86 F7 0D 01 01 01 (pinned against Node's SPKI head). */
    static const uint8_t algid[15] = {
        0x30, 0x0D,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
        0x05, 0x00
    };

    /* INTEGER n: minimal big-endian; MSB set => leading 0x00 (129 bytes). */
    uint8_t nbe[128];
    limbs_to_be(k->n, nbe, 32);
    uint8_t nint[130];
    size_t nn = 0;
    if (nbe[0] & 0x80)
        nint[nn++] = 0x00;
    memcpy(nint + nn, nbe, 128);
    nn += 128;
    uint8_t int_n[134];
    size_t in = 0;
    int_n[in++] = 0x02;
    in += der_len(nn, int_n + in);
    memcpy(int_n + in, nint, nn);
    in += nn;

    /* INTEGER e = 65537 = 0x010001. */
    static const uint8_t int_e[5] = { 0x02, 0x03, 0x01, 0x00, 0x01 };

    /* RSAPublicKey SEQUENCE { int_n, int_e }. */
    uint8_t rsapub[146];
    size_t rp = 0;
    rsapub[rp++] = 0x30;
    rp += der_len(in + 5, rsapub + rp);
    memcpy(rsapub + rp, int_n, in);
    rp += in;
    memcpy(rsapub + rp, int_e, sizeof int_e);
    rp += sizeof int_e;

    /* BIT STRING (0 unused bits) { rsapub }. */
    uint8_t bitstr[149];
    size_t bs = 0;
    bitstr[bs++] = 0x03;
    bs += der_len(1 + rp, bitstr + bs);
    bitstr[bs++] = 0x00;
    memcpy(bitstr + bs, rsapub, rp);
    bs += rp;

    /* Outer SEQUENCE { algid, bitstr }. For a full 1024-bit MSB-set n this
     * is exactly the pinned 162-byte layout: 30 81 9F | algid | 03 81 8D 00
     * | 30 81 89 | 02 81 81 00 <n> | 02 03 01 00 01. */
    der[o++] = 0x30;
    o += der_len((sizeof algid) + bs, der + o);
    memcpy(der + o, algid, sizeof algid);
    o += sizeof algid;
    memcpy(der + o, bitstr, bs);
    o += bs;

    k->der_len = o;
}

slp_rsa1024 slp_rsa_global;

bool slp_rsa1024_generate(slp_rsa1024 *k)
{
    const uint32_t E = 65537;
    uint32_t one32[32];
    memset(one32, 0, sizeof one32);
    one32[0] = 1;

    for (int attempt = 0; attempt < 128; attempt++) {
        /* p and q are 512-bit primes: gen_prime512 fills the LOW 16 limbs
         * (MSB set, odd) and leaves the high 16 untouched, so they MUST be
         * zero-initialized here — otherwise the 32-limb bn_mul below folds
         * stack garbage into the high limbs and corrupts n (and phi, and d).
         * With the high limbs zero, n = p*q is the correct 1024-bit product. */
        uint32_t p[32] = {0}, q[32] = {0};
        if (!gen_prime512(p))
            return false; /* OS RNG failure — loud, not retryable */
        if (!gen_prime512(q))
            return false;
        if (bn_cmp(p, q, 32) == 0)
            continue;

        uint32_t n[64];
        bn_mul(n, p, 32, q, 32);
        /* Require n to be a full 1024 bits (MSB set) so the DER is the
         * pinned 162-byte layout; otherwise retry. */
        if (n[31] < 0x80000000u)
            continue;

        /* phi = (p-1)(q-1). */
        uint32_t pm1[32], qm1[32];
        memcpy(pm1, p, sizeof p);
        bn_sub(pm1, pm1, one32, 32);
        memcpy(qm1, q, sizeof q);
        bn_sub(qm1, qm1, one32, 32);
        uint32_t phi[64];
        bn_mul(phi, pm1, 32, qm1, 32);

        /* d = e^-1 mod phi via the k-trick (e prime, gcd(phi,e)=1). */
        uint32_t phi_mod_e = bn_mod_small(phi, 64, E);
        if (phi_mod_e == 0)
            continue; /* gcd(phi, e) != 1 — retry keygen */
        uint32_t kk = 0;
        bool found = false;
        for (uint32_t x = 0; x < E; x++) {
            if ((uint64_t)x * phi_mod_e % E == (uint64_t)(E - 1)) {
                kk = x;
                found = true;
                break;
            }
        }
        if (!found)
            continue; /* cannot happen: E prime, phi_mod_e != 0 */

        uint32_t dnum[66];
        bn_mul_small(dnum, phi, 64, kk); /* dnum = kk*phi (65 limbs) */
        bn_add_small(dnum, dnum, 65, 1); /* dnum = 1 + kk*phi (66 limbs) */
        uint32_t d[66], rem;
        bn_div_small(d, &rem, dnum, 66, E);
        if (rem != 0)
            continue; /* not exact — cannot happen, but loud-fail safe */

        memcpy(k->n, n, sizeof k->n);
        memset(k->e, 0, sizeof k->e);
        k->e[0] = E;
        memcpy(k->d, d, sizeof k->d); /* d < phi < 2^1024 => fits 32 limbs */
        k->n0 = bn_n0(k->n, 32);
        rsa1024_encode_der(k);
        k->ok = true;
        return true;
    }
    /* 128 failed attempts: statistically impossible; fail loudly. */
    fprintf(stderr, "[slopcraft] crypto: RSA-1024 keygen failed after 128 "
                    "attempts\n");
    return false;
}

/* ================= PKCS#1 v1.5 RSA-decrypt ================= */

bool slp_rsa1024_pkcs1_decrypt(const slp_rsa1024 *k, const uint8_t *cipher,
                               size_t clen, uint8_t *msg, size_t msg_cap,
                               size_t *mlen)
{
    if (clen != 128) /* RSA-1024 ciphertext is exactly the key size */
        return false;

    uint32_t c[32], m[32];
    limbs_from_be(cipher, c, 32);
    bn_modexp(m, c, k->d, k->n, 32, k->n0); /* m = c^d mod n */

    uint8_t em[128];
    limbs_to_be(m, em, 32);

    /*
     * PKCS#1 v1.5 ENCRYPTION block (RFC 8017 §7.2, RSAES-PKCS1-V1_5):
     *     EM = 0x00 || 0x02 || PS || 0x00 || M
     * PS is pseudorandomly generated NONZERO octets, at least 8 of them.
     * The block type for a public-key (encryption) operation is 0x02 —
     * that is exactly what a vanilla / minecraft-protocol client puts on
     * the wire in its Encryption Response (Node's RSA_PKCS1_PADDING emits
     * 0x02; verified against RFC 8017 and a live Node encryption).
     * The 0x01 block type with 0xFF padding is the PRIVATE-KEY / signature
     * format (EMSA-PKCS1-V1_5) and is NOT what an Encryption Response
     * carries — accepting it here would be unfaithful to the wire.
     */
    if (em[0] != 0x00 || em[1] != 0x02)
        return false;
    size_t i = 2;
    while (i < 128 && em[i] != 0x00)
        i++;                   /* skip the nonzero PS up to the 0x00 separator */
    if (i >= 128)
        return false;          /* no separator: bad padding */
    if (i - 2 < 8)
        return false;          /* padding shorter than 8 bytes */
    size_t mlen_actual = 128 - i - 1;
    if (mlen_actual == 0)
        return false;          /* empty message */
    if (mlen_actual > msg_cap)
        return false;          /* destination buffer too small */

    memcpy(msg, em + i + 1, mlen_actual);
    *mlen = mlen_actual;
    return true;
}