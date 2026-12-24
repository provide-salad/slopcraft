// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_protocol.c — wire-codec unit tests for src/protocol.c.
 *
 * protocol.c is the foundation of every packet on the wire: VarInt/VarLong
 * (length prefix + packet id), big-endian fixed-width ints, IEEE-754 floats,
 * and VarInt-length-prefixed UTF-8 strings. The wire suites under tests/
 * pin the codec end-to-end for the packets they exercise, but the codec's
 * own defensive paths — varint overflow, truncated encodings, string cap /
 * truncation, cursor restoration on a bad read — are unreachable from there.
 * This suite pins those directly.
 *
 * Ground truth: the Minecraft 1.20.1 primitive formats (protocol 763):
 *   VarInt   1-5 bytes, LSB-first groups of 7 bits, high bit = "more bytes".
 *   VarLong  1-10 bytes, same scheme, uint64.
 *   u8/i8    1 byte; u16/i16, i32, u64 big-endian fixed-width.
 *   f32/f64  IEEE-754 bits, big-endian.
 *   string   VarInt byte-length + raw UTF-8.
 *   bool     1 byte 0x00/0x01. uuid = 16 raw bytes.
 *
 * The byte layouts below are HAND-COMPUTED literals transcribed from those
 * formats, not read back from the encoder, so the test is not circular: if
 * wbuf_varint ever emitted the wrong bytes, the hand-computed pin catches
 * it even though a round trip alone would not.
 *
 * Build & run:  make test   (or gcc -Isrc -o /tmp/t tests/test_protocol.c src/protocol.c)
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "protocol.h"

static int failures;
static int checks;

static void check(bool ok, const char *what)
{
    checks++;
    if (ok) {
        printf("[PASS] %s\n", what);
    } else {
        printf("[FAIL] %s\n", what);
        failures++;
    }
}

/* True iff w holds exactly the n bytes in want. */
static bool bytes_eq(const wbuf *w, const uint8_t *want, size_t n)
{
    if (n == 0)
        return w->len == 0;
    if (w->data == NULL || w->len != n)
        return false;
    return memcmp(w->data, want, n) == 0;
}

/* ---------------- VarInt ---------------- */

static void test_varint(void)
{
    /* Round-trip across the field extremes and the 7-bit-group boundaries. */
    static const uint32_t vals[] = {
        0, 1, 127, 128, 255, 256, 300, 16383, 16384,
        0x7FFFFFFFu, 0xFFFFFFFFu,
    };
    bool rt = true;
    for (size_t i = 0; i < sizeof vals / sizeof vals[0] && rt; i++) {
        wbuf w;
        wbuf_init(&w);
        rt = wbuf_varint(&w, vals[i]) && !w.oom;
        if (rt) {
            reader r;
            reader_init(&r, w.data, w.len);
            uint32_t got = 0xdead;
            rt = reader_varint(&r, &got) && !reader_left(&r) && got == vals[i];
        }
        wbuf_free(&w);
        if (!rt)
            printf("       varint round trip failed for %u\n", vals[i]);
    }
    check(rt, "VarInt round trip across field extremes (exact consumption)");

    /* Hand-computed byte layouts (spec literals, not encoder output). */
    static const struct { uint32_t v; const uint8_t bytes[5]; size_t n; } pins[] = {
        {          0, {0x00},                                1 },
        {        127, {0x7F},                                1 },
        {        128, {0x80, 0x01},                          2 },
        {        255, {0xFF, 0x01},                          2 },
        {        256, {0x80, 0x02},                          2 },
        {        300, {0xAC, 0x02},                          2 },
        {      16384, {0x80, 0x80, 0x01},                    3 },
        {0xFFFFFFFFu, {0xFF, 0xFF, 0xFF, 0xFF, 0x0F},        5 },
    };
    bool lay = true;
    for (size_t i = 0; i < sizeof pins / sizeof pins[0] && lay; i++) {
        wbuf w;
        wbuf_init(&w);
        lay = wbuf_varint(&w, pins[i].v) && !w.oom
              && bytes_eq(&w, pins[i].bytes, pins[i].n);
        wbuf_free(&w);
        if (!lay)
            printf("       varint(%u) layout mismatch\n", pins[i].v);
    }
    check(lay, "VarInt hand-computed byte layouts (0/127/128/255/256/300/16384/max)");

    /* Truncated encoding (continuation bit set, no more bytes): false AND
     * the cursor is restored, so a bad packet reads as "nothing consumed". */
    {
        static const uint8_t trunc[1] = {0x80};
        reader r;
        reader_init(&r, trunc, sizeof trunc);
        uint32_t got = 0xdead;
        bool ok = !reader_varint(&r, &got);
        check(ok && r.pos == 0,
              "VarInt truncated: false + cursor restored (nothing consumed)");
    }

    /* Over-long encoding: 5 continuation bytes then a 6th. reader_var caps
     * at 5 bytes, runs out, restores the cursor. */
    {
        static const uint8_t over[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01};
        reader r;
        reader_init(&r, over, sizeof over);
        uint32_t got = 0xdead;
        bool ok = !reader_varint(&r, &got);
        check(ok && r.pos == 0,
              "VarInt 6-byte encoding: false + cursor restored");
    }

    /* Overflow: a 5-byte encoding whose 5th byte carries bits beyond uint32
     * (0x7F << 28 puts bit 34 into v). reader_varint rejects it AND restores
     * the cursor, per the header's "a failed parse never leaves the reader
     * half-consumed" contract. (This branch is the one reader_var's own
     * save/restore can't cover — reader_var SUCCEEDED, consuming the 5 bytes,
     * then the magnitude check fires — so reader_varint restores explicitly.) */
    {
        static const uint8_t ovf[5] = {0xFF, 0xFF, 0xFF, 0xFF, 0x7F};
        reader r;
        reader_init(&r, ovf, sizeof ovf);
        uint32_t got = 0xdead;
        bool ok = !reader_varint(&r, &got);
        check(ok && r.pos == 0,
              "VarInt overflow (5th byte > uint32 range): false + cursor restored");
    }
}

/* ---------------- VarLong ---------------- */

static void test_varlong(void)
{
    static const uint64_t vals[] = {
        0, 1, 127, 128, 0xFFFFFFFFull, 0x100000000ull,
        0xFFFFFFFFFFFFFFFFull,
    };
    bool rt = true;
    for (size_t i = 0; i < sizeof vals / sizeof vals[0] && rt; i++) {
        wbuf w;
        wbuf_init(&w);
        rt = wbuf_varlong(&w, vals[i]) && !w.oom;
        if (rt) {
            reader r;
            reader_init(&r, w.data, w.len);
            uint64_t got = 0xdead;
            rt = reader_varlong(&r, &got) && !reader_left(&r) && got == vals[i];
        }
        wbuf_free(&w);
        if (!rt)
            printf("       varlong round trip failed for %llu\n",
                   (unsigned long long)vals[i]);
    }
    check(rt, "VarLong round trip incl. uint64 max (exact consumption)");

    /* Hand-computed small layouts + the uint64-max length pin. */
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_varlong(&w, 0) && bytes_eq(&w, (const uint8_t[]){0x00}, 1);
        wbuf_free(&w);
        check(ok, "VarLong 0 = 0x00 (hand-computed)");
    }
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_varlong(&w, 128)
                  && bytes_eq(&w, (const uint8_t[]){0x80, 0x01}, 2);
        wbuf_free(&w);
        check(ok, "VarLong 128 = 80 01 (hand-computed)");
    }
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_varlong(&w, 0xFFFFFFFFFFFFFFFFull) && w.len == 10;
        wbuf_free(&w);
        check(ok, "VarLong uint64 max encodes to exactly 10 bytes");
    }
    {
        /* Hand-computed decode of the uint64-max encoding: nine 0x7F
         * groups (bits 0..62) + a final 0x01 (bit 63). The boundary the
         * overflow pin below sits exactly one byte-value away from. */
        static const uint8_t mx[10] = {
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0x01,
        };
        reader r;
        reader_init(&r, mx, sizeof mx);
        uint64_t got = 0;
        bool ok = reader_varlong(&r, &got) && got == 0xFFFFFFFFFFFFFFFFull;
        check(ok, "VarLong uint64 max decodes byte-exact (hand-computed)");
    }

    /* Overflow: a 10-byte encoding whose 10th byte carries bits beyond
     * uint64 — 0x02 at shift 63 is bit 64, so the encoding represents
     * a value >= 2^64. reader_varlong rejects it AND restores the
     * cursor. (Before the fix this path silently shifted the high bits
     * OUT of the uint64 and returned a wrong truncated value — silent
     * corruption, worse than a cursor drift.) */
    {
        static const uint8_t ovf[10] = {
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0x02,
        };
        reader r;
        reader_init(&r, ovf, sizeof ovf);
        uint64_t got = 0xdead;
        bool ok = !reader_varlong(&r, &got);
        check(ok && r.pos == 0,
              "VarLong overflow (10th byte > uint64 range): false + cursor restored");
    }

    /* Over-long (>10 bytes): false + cursor restored. */
    {
        static const uint8_t over[11] = {
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0x01,
        };
        reader r;
        reader_init(&r, over, sizeof over);
        uint64_t got = 0xdead;
        bool ok = !reader_varlong(&r, &got);
        check(ok && r.pos == 0,
              "VarLong 11-byte encoding: false + cursor restored");
    }

    /* Truncated: false + cursor restored. */
    {
        static const uint8_t trunc[1] = {0x80};
        reader r;
        reader_init(&r, trunc, sizeof trunc);
        uint64_t got = 0xdead;
        bool ok = !reader_varlong(&r, &got);
        check(ok && r.pos == 0, "VarLong truncated: false + cursor restored");
    }
}

/* ---------------- fixed-width ints ---------------- */

static void test_fixed_ints(void)
{
    /* u8 / i8: one byte, i8 two's complement. */
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_u8(&w, 0xAB) && bytes_eq(&w, (const uint8_t[]){0xAB}, 1);
        wbuf_free(&w);
        check(ok, "u8 0xAB = AB");
    }
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_i8(&w, -1) && bytes_eq(&w, (const uint8_t[]){0xFF}, 1);
        wbuf_free(&w);
        check(ok, "i8 -1 = FF (two's complement)");
    }
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_i8(&w, -128) && bytes_eq(&w, (const uint8_t[]){0x80}, 1);
        wbuf_free(&w);
        check(ok, "i8 -128 = 80");
    }

    /* u16 / i16: big-endian, same bytes signed. */
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_u16(&w, 0x1234)
                  && bytes_eq(&w, (const uint8_t[]){0x12, 0x34}, 2);
        wbuf_free(&w);
        check(ok, "u16 0x1234 = 12 34 (big-endian)");
    }
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_i16(&w, -1)
                  && bytes_eq(&w, (const uint8_t[]){0xFF, 0xFF}, 2);
        wbuf_free(&w);
        check(ok, "i16 -1 = FF FF");
    }

    /* i32: big-endian fixed 4. */
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_i32(&w, 0x12345678)
                  && bytes_eq(&w, (const uint8_t[]){0x12, 0x34, 0x56, 0x78}, 4);
        wbuf_free(&w);
        check(ok, "i32 0x12345678 = 12 34 56 78 (big-endian)");
    }
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_i32(&w, -1)
                  && bytes_eq(&w, (const uint8_t[]){0xFF, 0xFF, 0xFF, 0xFF}, 4);
        wbuf_free(&w);
        check(ok, "i32 -1 = FF FF FF FF");
    }

    /* u64: big-endian fixed 8 — a "Long", NOT a VarLong. */
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_u64(&w, 0x0102030405060708ull)
                  && bytes_eq(&w, (const uint8_t[]){
                        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, 8);
        wbuf_free(&w);
        check(ok, "u64 0x0102...08 = 8 big-endian bytes");
    }

    /* Round trips for the widths that have a reader (u8/u16/u64). The signed
     * writers (i8/i16/i32) have NO dedicated reader — callers read the
     * unsigned twin and cast — so those are pinned by write layout only. */
    {
        wbuf w;
        wbuf_init(&w);
        wbuf_u8(&w, 0x42);
        reader r;
        reader_init(&r, w.data, w.len);
        uint8_t got = 0;
        bool ok = reader_u8(&r, &got) && !reader_left(&r) && got == 0x42;
        wbuf_free(&w);
        check(ok, "u8 round trip");
    }
    {
        wbuf w;
        wbuf_init(&w);
        wbuf_u16(&w, 0xBEEF);
        reader r;
        reader_init(&r, w.data, w.len);
        uint16_t got = 0;
        bool ok = reader_u16(&r, &got) && !reader_left(&r) && got == 0xBEEF;
        wbuf_free(&w);
        check(ok, "u16 round trip");
    }
    {
        wbuf w;
        wbuf_init(&w);
        wbuf_u64(&w, 0xFFFFFFFFFFFFFFFFull);
        reader r;
        reader_init(&r, w.data, w.len);
        uint64_t got = 0;
        bool ok = reader_u64(&r, &got) && !reader_left(&r)
                  && got == 0xFFFFFFFFFFFFFFFFull;
        wbuf_free(&w);
        check(ok, "u64 round trip (all-ones)");
    }
    /* An i32 write, read back through the unsigned twin + cast (the way
     * callers actually decode a signed 4-byte field): -123456. */
    {
        wbuf w;
        wbuf_init(&w);
        wbuf_i32(&w, -123456);
        reader r;
        reader_init(&r, w.data, w.len);
        uint32_t u = 0;
        /* read 4 bytes big-endian manually via u64 is wrong (8 bytes); use
         * two u16 reads and recombine — the caller-side decode pattern. */
        uint16_t hi = 0, lo = 0;
        bool ok = reader_u16(&r, &hi) && reader_u16(&r, &lo) && !reader_left(&r);
        u = ((uint32_t)hi << 16) | lo;
        ok = ok && (int32_t)u == -123456;
        wbuf_free(&w);
        check(ok, "i32 write decoded via unsigned twin (two u16 reads) == -123456");
    }

    /* Truncation: each fixed read fails soft on a short buffer. */
    {
        static const uint8_t one[1] = {0x12};
        reader r;
        reader_init(&r, one, sizeof one);
        uint16_t got = 0;
        check(!reader_u16(&r, &got), "u16 truncated (1 byte): false");
    }
    {
        static const uint8_t seven[7] = {0};
        reader r;
        reader_init(&r, seven, sizeof seven);
        uint64_t got = 0;
        check(!reader_u64(&r, &got), "u64 truncated (7 bytes): false");
    }
    {
        reader r;
        static const uint8_t empty[1] = {0};
        reader_init(&r, empty, sizeof empty);
        uint8_t got = 0xFF;
        bool ok = reader_u8(&r, &got);
        check(ok && got == 0x00, "u8 reads one full byte (0x00)");
    }
}

/* ---------------- floats (IEEE-754 big-endian, bit-preserving) ---------------- */

/* Bit-preserving f32 round trip: write the bits, read them back, compare. */
static bool rt_f32_bits(uint32_t bits, uint32_t *out)
{
    wbuf w;
    wbuf_init(&w);
    float v;
    memcpy(&v, &bits, sizeof v);
    bool ok = wbuf_f32(&w, v) && !w.oom;
    if (ok) {
        reader r;
        reader_init(&r, w.data, w.len);
        float got;
        ok = reader_f32(&r, &got) && !reader_left(&r);
        memcpy(out, &got, sizeof got);
    }
    wbuf_free(&w);
    return ok && *out == bits;
}

static bool rt_f64_bits(uint64_t bits, uint64_t *out)
{
    wbuf w;
    wbuf_init(&w);
    double v;
    memcpy(&v, &bits, sizeof v);
    bool ok = wbuf_f64(&w, v) && !w.oom;
    if (ok) {
        reader r;
        reader_init(&r, w.data, w.len);
        double got;
        ok = reader_f64(&r, &got) && !reader_left(&r);
        memcpy(out, &got, sizeof got);
    }
    wbuf_free(&w);
    return ok && *out == bits;
}

static void test_floats(void)
{
    /* Hand-computed 1.5 layouts. */
    {
        wbuf w;
        wbuf_init(&w);
        float v = 1.5f;
        bool ok = wbuf_f32(&w, v)
                  && bytes_eq(&w, (const uint8_t[]){0x3F, 0xC0, 0x00, 0x00}, 4);
        wbuf_free(&w);
        check(ok, "f32 1.5 = 3F C0 00 00 (IEEE-754 big-endian)");
    }
    {
        wbuf w;
        wbuf_init(&w);
        double v = 1.5;
        bool ok = wbuf_f64(&w, v)
                  && bytes_eq(&w, (const uint8_t[]){
                        0x3F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 8);
        wbuf_free(&w);
        check(ok, "f64 1.5 = 3F F8 00*6 (IEEE-754 big-endian)");
    }

    /* Bit-preserving round trips, incl. the values memcpy-through-int exists
     * to protect: -0.0, NaN, +/-INF. */
    {
        uint32_t got;
        check(rt_f32_bits(0x3FC00000u, &got) && got == 0x3FC00000u,
              "f32 1.5 bit-preserving round trip");
        check(rt_f32_bits(0x80000000u, &got) && got == 0x80000000u,
              "f32 -0.0 preserves the sign bit");
        check(rt_f32_bits(0x7FC00000u, &got) && got == 0x7FC00000u,
              "f32 quiet NaN preserves its payload");
        check(rt_f32_bits(0x7F800000u, &got) && got == 0x7F800000u,
              "f32 +INF preserves bits");
        check(rt_f32_bits(0xFF800000u, &got) && got == 0xFF800000u,
              "f32 -INF preserves bits");
    }
    {
        uint64_t got;
        check(rt_f64_bits(0x3FF8000000000000ull, &got)
                  && got == 0x3FF8000000000000ull,
              "f64 1.5 bit-preserving round trip");
        check(rt_f64_bits(0x8000000000000000ull, &got)
                  && got == 0x8000000000000000ull,
              "f64 -0.0 preserves the sign bit");
        check(rt_f64_bits(0x7FF8000000000000ull, &got)
                  && got == 0x7FF8000000000000ull,
              "f64 quiet NaN preserves its payload");
        check(rt_f64_bits(0x7FF0000000000000ull, &got)
                  && got == 0x7FF0000000000000ull,
              "f64 +INF preserves bits");
    }

    /* Truncation. */
    {
        static const uint8_t three[3] = {0x3F, 0xC0, 0x00};
        reader r;
        reader_init(&r, three, sizeof three);
        float got;
        check(!reader_f32(&r, &got), "f32 truncated (3 bytes): false");
    }
    {
        static const uint8_t seven[7] = {0};
        reader r;
        reader_init(&r, seven, sizeof seven);
        double got;
        check(!reader_f64(&r, &got), "f64 truncated (7 bytes): false");
    }
}

/* ---------------- strings ---------------- */

static void test_string(void)
{
    /* Hand-computed layouts: VarInt length + raw UTF-8. */
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_string(&w, "hello")
                  && bytes_eq(&w, (const uint8_t[]){
                        0x05, 'h', 'e', 'l', 'l', 'o'}, 6);
        wbuf_free(&w);
        check(ok, "string \"hello\" = 05 68 65 6C 6C 6F");
    }
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_string(&w, "") && bytes_eq(&w, (const uint8_t[]){0x00}, 1);
        wbuf_free(&w);
        check(ok, "string \"\" = 00 (empty, length 0)");
    }
    {
        /* UTF-8: "héllo" — é is C3 A9 (2 bytes), so 6 bytes total. */
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_string(&w, "h\xC3\xA9llo")
                  && bytes_eq(&w, (const uint8_t[]){
                        0x06, 'h', 0xC3, 0xA9, 'l', 'l', 'o'}, 7);
        wbuf_free(&w);
        check(ok, "string UTF-8 \"h\\u00e9llo\" = 06 68 C3 A9 6C 6C 6F");
    }

    /* Round trip. */
    {
        wbuf w;
        wbuf_init(&w);
        wbuf_string(&w, "minecraft:vanilla");
        reader r;
        reader_init(&r, w.data, w.len);
        char out[64];
        size_t len = 0;
        bool ok = reader_string(&r, out, sizeof out, &len) && !reader_left(&r)
                  && len == 17 && strcmp(out, "minecraft:vanilla") == 0;
        wbuf_free(&w);
        check(ok, "string round trip (\"minecraft:vanilla\")");
    }

    /* Cap: the NUL terminator must fit, so len + 1 > cap fails soft AND
     * restores the cursor. */
    {
        wbuf w;
        wbuf_init(&w);
        wbuf_string(&w, "hello");           /* 05 68 65 6C 6C 6F */
        reader r;
        reader_init(&r, w.data, w.len);
        char out[5];                        /* cap 5: len+1 = 6 > 5 */
        size_t len = 0;
        bool ok = !reader_string(&r, out, sizeof out, &len);
        check(ok && r.pos == 0,
              "string cap too small (len+1 > cap): false + cursor restored");
        wbuf_free(&w);
    }
    {
        wbuf w;
        wbuf_init(&w);
        wbuf_string(&w, "hello");
        reader r;
        reader_init(&r, w.data, w.len);
        char out[6];                        /* cap 6: fits exactly */
        size_t len = 0;
        bool ok = reader_string(&r, out, sizeof out, &len) && !reader_left(&r)
                  && len == 5 && out[5] == '\0';
        wbuf_free(&w);
        check(ok, "string cap == len+1 fits (NUL terminator)");
    }

    /* Truncation: declared length > remaining bytes fails soft + restores. */
    {
        static const uint8_t trunc[3] = {0x05, 'h', 'e'};  /* says 5, has 2 */
        reader r;
        reader_init(&r, trunc, sizeof trunc);
        char out[16];
        size_t len = 0;
        bool ok = !reader_string(&r, out, sizeof out, &len);
        check(ok && r.pos == 0,
              "string truncated (declared > remaining): false + cursor restored");
    }

    /* skip_string: advances past it without copying; truncation fails soft. */
    {
        wbuf w;
        wbuf_init(&w);
        wbuf_string(&w, "hello");
        reader r;
        reader_init(&r, w.data, w.len);
        bool ok = reader_skip_string(&r) && !reader_left(&r);
        wbuf_free(&w);
        check(ok, "skip_string consumes the whole string");
    }
    {
        static const uint8_t trunc[3] = {0x05, 'h', 'e'};
        reader r;
        reader_init(&r, trunc, sizeof trunc);
        bool ok = !reader_skip_string(&r);
        check(ok && r.pos == 0,
              "skip_string truncated: false + cursor restored");
    }
}

/* ---------------- bool / uuid / bytes / skip ---------------- */

static void test_misc(void)
{
    {
        wbuf w;
        wbuf_init(&w);
        bool ok = wbuf_bool(&w, true) && wbuf_bool(&w, false)
                  && bytes_eq(&w, (const uint8_t[]){0x01, 0x00}, 2);
        wbuf_free(&w);
        check(ok, "bool true/false = 01 00");
    }
    {
        wbuf w;
        wbuf_init(&w);
        static const uint8_t u[16] = {
            0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
        };
        bool ok = wbuf_uuid(&w, u) && bytes_eq(&w, u, 16);
        wbuf_free(&w);
        check(ok, "uuid = 16 raw bytes, no dashes");
    }
    {
        /* bytes round trip via skip + exact consumption. */
        wbuf w;
        wbuf_init(&w);
        static const uint8_t payload[5] = {1, 2, 3, 4, 5};
        bool ok = wbuf_bytes(&w, payload, sizeof payload) && !w.oom;
        if (ok) {
            reader r;
            reader_init(&r, w.data, w.len);
            ok = reader_skip(&r, sizeof payload) && !reader_left(&r);
        }
        wbuf_free(&w);
        check(ok, "bytes round trip via skip (exact consumption)");
    }
    {
        /* reader_skip: truncation fails soft, cursor unchanged. */
        static const uint8_t two[2] = {1, 2};
        reader r;
        reader_init(&r, two, sizeof two);
        bool ok = !reader_skip(&r, 3);
        check(ok && r.pos == 0, "skip(n > remaining): false + cursor unchanged");
    }
    {
        /* reader_left boundary. */
        static const uint8_t one[1] = {0};
        reader r;
        reader_init(&r, one, sizeof one);
        bool left0 = reader_left(&r);
        reader_skip(&r, 1);
        bool left1 = reader_left(&r);
        check(left0 && !left1, "reader_left: true before, false after consuming");
    }
}

int main(void)
{
    test_varint();
    test_varlong();
    test_fixed_ints();
    test_floats();
    test_string();
    test_misc();

    printf("\n%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}