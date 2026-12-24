// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_fuzz.c — packet-body codec fuzzing (roadmap item #14, M41).
 *
 * WHAT THIS FUZZES
 *     Every reader primitive in src/protocol.c — the codec that parses the
 *     body of EVERY inbound packet: the VarInt packet id, VarInt/VarLong
 *     fields, big-endian fixed-width ints (u8/u16/u64), IEEE-754 floats,
 *     VarInt-length-prefixed UTF-8 strings, and the packed BlockPos. The
 *     handlers in packets.c TRUST these primitives to reject malformed or
 *     truncated input without reading out of bounds, so the primitives are
 *     the packet-body defense line. tests/test_protocol.c pins the KNOWN
 *     defensive paths by hand-computed literals; this suite feeds
 *     RANDOMIZED byte sequences to hunt the edges nobody hand-computed.
 *
 * THE CONTRACT (asserted every iteration)
 *     1. No crash / no out-of-bounds read. The suite is rebuilt and run
 *        under AddressSanitizer + UBSan (make asan-test), so any OOB read
 *        or UB aborts loudly with a report — that is the real detector.
 *     2. Cursor restoration: a reader_* call that returns false leaves
 *        r.pos EXACTLY where it was. protocol.h's contract: "a failed parse
 *        never leaves the reader half-consumed."
 *     3. r.pos never exceeds r.len (the cursor can never run past the end).
 *     4. reader_left() is true iff r.pos < r.len.
 *     5. Round trips: a value encoded by wbuf_* decodes back identical
 *        through the matching reader_* — encoder and decoder must agree.
 *
 * DETERMINISM
 *     A splitmix64 PRNG seeded from argv[1] (default FIXED_SEED) makes every
 *     run reproducible: a contract violation prints the seed, the iteration,
 *     and the offending bytes, so it can be re-run and minimized. argv[2]
 *     overrides the iteration count. This is a regression gate, not a
 *     coverage black box — the same seed always exercises the same inputs.
 *
 * Build & run:  make test        (plain)
 *               make asan-test   (AddressSanitizer + UBSan — the detector)
 *   or by hand: gcc -Isrc -o /tmp/fuzz tests/test_fuzz.c src/protocol.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "protocol.h"

/* ---------------- deterministic PRNG (splitmix64) ---------------- */

static uint64_t g_seed;

static uint64_t prng(void)
{
    g_seed += 0x9E3779B97F4A7C15ULL;
    uint64_t z = g_seed;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/*
 * A byte with varint pressure: half the bytes are high (0x80-0xFF, i.e.
 * continuation bytes or a terminal byte with bits set high), half are low
 * (0x00-0x7F). The high bias drives truncated / over-long / overflow varint
 * encodings and string-length prefixes that declare more than remains — the
 * malformed-input classes a packet body can carry.
 */
static uint8_t rand_byte(void)
{
    uint64_t r = prng();
    if (r & 1)
        return (uint8_t)(0x80 | ((r >> 1) & 0x7F));
    return (uint8_t)((r >> 1) & 0x7F);
}

static size_t rand_len(size_t max)
{
    return (size_t)(prng() % (max + 1));
}

/* ---------------- failure reporting ---------------- */

static long g_iter = 0;

/* Print the offending input and abort: a gate fails fast and reproducibly. */
static void fuzz_die(const char *what, const uint8_t *buf, size_t n)
{
    fprintf(stderr,
            "[FAIL] fuzz contract violated (iter %ld, seed 0x%llx):\n"
            "       %s\n       bytes (%zu): ",
            g_iter, (unsigned long long)g_seed, what, n);
    for (size_t i = 0; i < n; i++)
        fprintf(stderr, "%02X ", buf[i]);
    fprintf(stderr, "\n");
    exit(1);
}

/* ---------------- per-iteration battery ---------------- */

/*
 * Run every reader primitive once against `buf`/`n`, checking the contract.
 * Each primitive gets a fresh reader over the same bytes (independent parses
 * from offset 0), so one bad buffer exercises all of them.
 */
static void fuzz_reader_battery(const uint8_t *buf, size_t n)
{
    reader r;

    /* --- VarInt --- */
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        uint32_t v = 0xDEAD;
        bool ok = reader_varint(&r, &v);
        if (!ok && r.pos != save)
            fuzz_die("reader_varint failed but moved the cursor", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_varint left pos > len", buf, n);
        if (reader_left(&r) != (r.pos < r.len))
            fuzz_die("reader_left inconsistent after reader_varint", buf, n);
    }

    /* --- VarLong --- */
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        uint64_t v = 0xDEAD;
        bool ok = reader_varlong(&r, &v);
        if (!ok && r.pos != save)
            fuzz_die("reader_varlong failed but moved the cursor", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_varlong left pos > len", buf, n);
    }

    /* --- fixed-width ints (u8 / u16 / u64) --- */
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        uint8_t v = 0;
        bool ok = reader_u8(&r, &v);
        if (!ok && r.pos != save)
            fuzz_die("reader_u8 failed but moved the cursor", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_u8 left pos > len", buf, n);
    }
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        uint16_t v = 0;
        bool ok = reader_u16(&r, &v);
        if (!ok && r.pos != save)
            fuzz_die("reader_u16 failed but moved the cursor", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_u16 left pos > len", buf, n);
    }
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        uint64_t v = 0;
        bool ok = reader_u64(&r, &v);
        if (!ok && r.pos != save)
            fuzz_die("reader_u64 failed but moved the cursor", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_u64 left pos > len", buf, n);
    }

    /* --- floats (f32 / f64) --- */
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        float v = 0;
        bool ok = reader_f32(&r, &v);
        if (!ok && r.pos != save)
            fuzz_die("reader_f32 failed but moved the cursor", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_f32 left pos > len", buf, n);
    }
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        double v = 0;
        bool ok = reader_f64(&r, &v);
        if (!ok && r.pos != save)
            fuzz_die("reader_f64 failed but moved the cursor", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_f64 left pos > len", buf, n);
    }

    /* --- string (random cap; cap 0 must fail soft, never write) --- */
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        size_t cap = rand_len(100);          /* 0..100 */
        char out[128];                        /* >= cap+1 for the NUL */
        size_t olen = 0xFFFF;
        bool ok = reader_string(&r, out, cap, &olen);
        if (!ok && r.pos != save)
            fuzz_die("reader_string failed but moved the cursor", buf, n);
        if (ok) {
            if (olen >= cap)
                fuzz_die("reader_string succeeded with olen >= cap", buf, n);
            if (out[olen] != '\0')
                fuzz_die("reader_string succeeded without NUL terminator",
                         buf, n);
            if (r.pos > r.len)
                fuzz_die("reader_string left pos > len", buf, n);
        }
    }

    /* --- skip_string --- */
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        bool ok = reader_skip_string(&r);
        if (!ok && r.pos != save)
            fuzz_die("reader_skip_string failed but moved the cursor", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_skip_string left pos > len", buf, n);
    }

    /* --- skip(n) --- */
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        size_t k = rand_len(n ? n : 1);
        bool ok = reader_skip(&r, k);
        if (!ok && r.pos != save)
            fuzz_die("reader_skip failed but moved the cursor", buf, n);
        if (ok && r.pos != save + k)
            fuzz_die("reader_skip succeeded but pos != save + n", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_skip left pos > len", buf, n);
    }

    /* --- BlockPos --- */
    reader_init(&r, buf, n);
    {
        size_t save = r.pos;
        int x = 0, y = 0, z = 0;
        bool ok = reader_blockpos(&r, &x, &y, &z);
        if (!ok && r.pos != save)
            fuzz_die("reader_blockpos failed but moved the cursor", buf, n);
        if (r.pos > r.len)
            fuzz_die("reader_blockpos left pos > len", buf, n);
    }
}

/*
 * Round-trip battery: encode a random value with wbuf_*, decode it with the
 * matching reader_*, and require exact agreement. This is the encoder/decoder
 * oracle — a divergence means one side drifted from the wire format.
 */
static void fuzz_roundtrip_battery(void)
{
    /* VarInt */
    {
        uint32_t v = (uint32_t)prng();
        wbuf w;
        wbuf_init(&w);
        if (!wbuf_varint(&w, v) || w.oom) {
            wbuf_free(&w);
            fuzz_die("wbuf_varint OOM on round trip", NULL, 0);
        }
        reader r;
        reader_init(&r, w.data, w.len);
        uint32_t got = 0;
        bool ok = reader_varint(&r, &got) && !reader_left(&r) && got == v;
        wbuf_free(&w);
        if (!ok)
            fuzz_die("VarInt round trip mismatch", NULL, 0);
    }
    /* VarLong */
    {
        uint64_t v = prng();
        wbuf w;
        wbuf_init(&w);
        if (!wbuf_varlong(&w, v) || w.oom) {
            wbuf_free(&w);
            fuzz_die("wbuf_varlong OOM on round trip", NULL, 0);
        }
        reader r;
        reader_init(&r, w.data, w.len);
        uint64_t got = 0;
        bool ok = reader_varlong(&r, &got) && !reader_left(&r) && got == v;
        wbuf_free(&w);
        if (!ok)
            fuzz_die("VarLong round trip mismatch", NULL, 0);
    }
    /* u16 / u64 fixed-width */
    {
        uint16_t v = (uint16_t)prng();
        wbuf w;
        wbuf_init(&w);
        wbuf_u16(&w, v);
        reader r;
        reader_init(&r, w.data, w.len);
        uint16_t got = 0;
        bool ok = reader_u16(&r, &got) && !reader_left(&r) && got == v;
        wbuf_free(&w);
        if (!ok)
            fuzz_die("u16 round trip mismatch", NULL, 0);
    }
    {
        uint64_t v = prng();
        wbuf w;
        wbuf_init(&w);
        wbuf_u64(&w, v);
        reader r;
        reader_init(&r, w.data, w.len);
        uint64_t got = 0;
        bool ok = reader_u64(&r, &got) && !reader_left(&r) && got == v;
        wbuf_free(&w);
        if (!ok)
            fuzz_die("u64 round trip mismatch", NULL, 0);
    }
    /* f32 / f64 bit-preserving (write the bits, read them back) */
    {
        uint32_t bits = (uint32_t)prng();
        float v;
        memcpy(&v, &bits, sizeof v);
        wbuf w;
        wbuf_init(&w);
        wbuf_f32(&w, v);
        reader r;
        reader_init(&r, w.data, w.len);
        float got;
        bool ok = reader_f32(&r, &got) && !reader_left(&r);
        uint32_t gotbits;
        memcpy(&gotbits, &got, sizeof gotbits);
        wbuf_free(&w);
        if (!ok || gotbits != bits)
            fuzz_die("f32 round trip mismatch", NULL, 0);
    }
    {
        uint64_t bits = prng();
        double v;
        memcpy(&v, &bits, sizeof v);
        wbuf w;
        wbuf_init(&w);
        wbuf_f64(&w, v);
        reader r;
        reader_init(&r, w.data, w.len);
        double got;
        bool ok = reader_f64(&r, &got) && !reader_left(&r);
        uint64_t gotbits;
        memcpy(&gotbits, &got, sizeof gotbits);
        wbuf_free(&w);
        if (!ok || gotbits != bits)
            fuzz_die("f64 round trip mismatch", NULL, 0);
    }
    /* string (no embedded NUL — wbuf_string uses strlen) */
    {
        size_t len = rand_len(64);
        char s[65];
        for (size_t i = 0; i < len; i++)
            s[i] = (char)(0x20 + (prng() % 0x5F));  /* printable, no NUL */
        s[len] = '\0';
        wbuf w;
        wbuf_init(&w);
        if (!wbuf_string(&w, s) || w.oom) {
            wbuf_free(&w);
            fuzz_die("wbuf_string OOM on round trip", NULL, 0);
        }
        reader r;
        reader_init(&r, w.data, w.len);
        char out[65];
        size_t olen = 0;
        bool ok = reader_string(&r, out, sizeof out, &olen) && !reader_left(&r)
                  && olen == len && strcmp(out, s) == 0;
        wbuf_free(&w);
        if (!ok)
            fuzz_die("string round trip mismatch", NULL, 0);
    }
    /* BlockPos */
    {
        int x = (int)(prng() % 60000000) - 30000000;
        int y = (int)(prng() % 384) - 64;
        int z = (int)(prng() % 60000000) - 30000000;
        wbuf w;
        wbuf_init(&w);
        wbuf_blockpos(&w, x, y, z);
        reader r;
        reader_init(&r, w.data, w.len);
        int gx = 0, gy = 0, gz = 0;
        bool ok = reader_blockpos(&r, &gx, &gy, &gz) && !reader_left(&r)
                  && gx == x && gy == y && gz == z;
        wbuf_free(&w);
        if (!ok)
            fuzz_die("BlockPos round trip mismatch", NULL, 0);
    }
}

int main(int argc, char **argv)
{
    uint64_t seed = 0x9E3779B97F4A7C15ULL;   /* default fixed seed */
    if (argc > 1)
        seed = strtoull(argv[1], NULL, 0);
    long iters = 20000;
    if (argc > 2) {
        long n = atol(argv[2]);
        if (n > 0)
            iters = n;
    }
    g_seed = seed;

    uint8_t buf[128];

    for (long i = 0; i < iters; i++) {
        g_iter = i;
        size_t n = rand_len(96);             /* 0..96 bytes per buffer */
        for (size_t j = 0; j < n; j++)
            buf[j] = rand_byte();
        fuzz_reader_battery(buf, n);
        fuzz_roundtrip_battery();
    }

    printf("[PASS] codec fuzz: %ld iterations, seed 0x%llx — no OOB, no UB, "
           "cursor-restore + round-trip contract held\n",
           iters, (unsigned long long)seed);
    return 0;
}