// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * protocol.c — VarInt/VarLong/string codec + growable write buffer.
 *
 * VarInt (Minecraft style): little-endian groups of 7 bits, high bit set
 * means "more bytes follow". A uint32 fits in 5 bytes, a uint64 in 10.
 */
#include "protocol.h"

#include <stdlib.h>
#include <string.h>

/* ---------------- writing ---------------- */

void wbuf_init(wbuf *w)
{
    w->data = NULL;
    w->len = 0;
    w->cap = 0;
    w->oom = false;
}

void wbuf_free(wbuf *w)
{
    free(w->data);
    w->data = NULL;
    w->len = w->cap = 0;
}

static bool wbuf_room(wbuf *w, size_t extra)
{
    if (w->oom)
        return false;
    if (w->len + extra <= w->cap)
        return true;
    size_t ncap = w->cap ? w->cap : 128;
    while (ncap < w->len + extra)
        ncap *= 2;
    uint8_t *p = realloc(w->data, ncap);
    if (!p) {
        w->oom = true;
        return false;
    }
    w->data = p;
    w->cap = ncap;
    return true;
}

bool wbuf_u8(wbuf *w, uint8_t v)
{
    if (!wbuf_room(w, 1))
        return false;
    w->data[w->len++] = v;
    return true;
}

bool wbuf_i8(wbuf *w, int8_t v)
{
    return wbuf_u8(w, (uint8_t)v);
}

bool wbuf_u16(wbuf *w, uint16_t v)
{
    if (!wbuf_room(w, 2))
        return false;
    w->data[w->len++] = (uint8_t)(v >> 8);
    w->data[w->len++] = (uint8_t)(v & 0xFF);
    return true;
}

bool wbuf_i16(wbuf *w, int16_t v)
{
    return wbuf_u16(w, (uint16_t)v); /* two's complement: same bytes */
}

bool wbuf_i32(wbuf *w, int32_t v)
{
    if (!wbuf_room(w, 4))
        return false;
    uint32_t u = (uint32_t)v;
    for (int i = 3; i >= 0; i--)
        w->data[w->len++] = (uint8_t)(u >> (i * 8));
    return true;
}

bool wbuf_u64(wbuf *w, uint64_t v)
{
    if (!wbuf_room(w, 8))
        return false;
    for (int i = 7; i >= 0; i--)
        w->data[w->len++] = (uint8_t)(v >> (i * 8));
    return true;
}

bool wbuf_varint(wbuf *w, uint32_t v)
{
    uint8_t tmp[5];
    int n = 0;
    while (v >= 0x80) {
        tmp[n++] = (uint8_t)((v & 0x7F) | 0x80);
        v >>= 7;
    }
    tmp[n++] = (uint8_t)v;
    return wbuf_bytes(w, tmp, (size_t)n);
}

bool wbuf_varlong(wbuf *w, uint64_t v)
{
    uint8_t tmp[10];
    int n = 0;
    while (v >= 0x80) {
        tmp[n++] = (uint8_t)((v & 0x7F) | 0x80);
        v >>= 7;
    }
    tmp[n++] = (uint8_t)v;
    return wbuf_bytes(w, tmp, (size_t)n);
}

bool wbuf_bytes(wbuf *w, const void *data, size_t len)
{
    if (!wbuf_room(w, len))
        return false;
    memcpy(w->data + w->len, data, len);
    w->len += len;
    return true;
}

/*
 * Floats travel as raw IEEE-754 bits, big-endian — same byte order as the
 * ints, just a different interpretation. memcpy through the integer type
 * keeps the compiler from getting clever about NaNs and -0.0.
 */
bool wbuf_f32(wbuf *w, float v)
{
    uint32_t bits;
    memcpy(&bits, &v, sizeof bits);
    return wbuf_i32(w, (int32_t)bits);
}

bool wbuf_f64(wbuf *w, double v)
{
    uint64_t bits;
    memcpy(&bits, &v, sizeof bits);
    if (!wbuf_room(w, 8))
        return false;
    for (int i = 7; i >= 0; i--)
        w->data[w->len++] = (uint8_t)(bits >> (i * 8));
    return true;
}

bool wbuf_bool(wbuf *w, bool v)
{
    return wbuf_u8(w, v ? 1 : 0);
}

bool wbuf_uuid(wbuf *w, const uint8_t u[16])
{
    return wbuf_bytes(w, u, 16);
}

/*
 * VarInt length prefix + raw UTF-8 bytes. The prefix is a uint32 VarInt:
 * a strlen over UINT32_MAX would silently truncate it. Unreachable here —
 * wire-input strings are capped on read (the 256-byte chat cap), MOTD and
 * script strings are bounded by their sources — and reader_string rejects
 * any prefix larger than the buffer, so the read side stays honest. See
 * the protocol.h note; documented rather than defended (an unreachable
 * path gets a comment, not untestable guard code).
 */
bool wbuf_string(wbuf *w, const char *s)
{
    size_t len = strlen(s);
    if (!wbuf_varint(w, (uint32_t)len))
        return false;
    return wbuf_bytes(w, s, len);
}

/* ---------------- reading ---------------- */

void reader_init(reader *r, const uint8_t *data, size_t len)
{
    r->data = data;
    r->len = len;
    r->pos = 0;
}

bool reader_left(const reader *r)
{
    return r->pos < r->len;
}

bool reader_u8(reader *r, uint8_t *out)
{
    if (r->len - r->pos < 1)
        return false;
    *out = r->data[r->pos];
    r->pos += 1;
    return true;
}

bool reader_u16(reader *r, uint16_t *out)
{
    if (r->len - r->pos < 2)
        return false;
    *out = (uint16_t)(((uint16_t)r->data[r->pos] << 8) |
                      (uint16_t)r->data[r->pos + 1]);
    r->pos += 2;
    return true;
}

bool reader_u64(reader *r, uint64_t *out)
{
    if (r->len - r->pos < 8)
        return false;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | r->data[r->pos + i];
    r->pos += 8;
    *out = v;
    return true;
}

/* IEEE-754 floats/doubles, raw bits big-endian — the read-side twin of
 * wbuf_f32/wbuf_f64. memcpy through the integer type keeps the compiler
 * from getting clever about NaNs and -0.0. */
bool reader_f32(reader *r, float *out)
{
    if (r->len - r->pos < 4)
        return false;
    uint32_t bits = 0;
    for (int i = 0; i < 4; i++)
        bits = (bits << 8) | r->data[r->pos + i];
    r->pos += 4;
    memcpy(out, &bits, sizeof bits);
    return true;
}

bool reader_f64(reader *r, double *out)
{
    uint64_t bits;
    if (!reader_u64(r, &bits))
        return false;
    memcpy(out, &bits, sizeof bits);
    return true;
}

/*
 * Shared VarInt/VarLong decoder. max_bytes caps the encoding length;
 * on failure the cursor is restored so callers can treat a bad packet
 * as "nothing consumed". Also rejects MAGNITUDE overflow: a 7-bit
 * group at `shift` must fit in the uint64 — only possible when
 * shift > 57 do all 7 bits not fit, and the group's top bits must
 * then be zero. VarInt (max 5 bytes, shift <= 28) never trips this;
 * its caller's magnitude check catches the rest. VarLong's 10th byte
 * (shift 63) may carry at most ONE bit — 0x02+ means the encoding
 * represents a value >= 2^64, i.e. malformed: reject loudly instead
 * of silently shifting bits out of the uint64 (that was the old
 * behavior — a wrong truncated value, worse than a cursor drift).
 */
static bool reader_var(reader *r, uint64_t *out, int max_bytes)
{
    size_t save = r->pos;
    uint64_t v = 0;
    int shift = 0;
    for (int i = 0; i < max_bytes; i++) {
        uint8_t b;
        if (!reader_u8(r, &b)) {
            r->pos = save;
            return false;
        }
        uint8_t grp = (uint8_t)(b & 0x7F);
        if (shift > 57 && grp >= (1u << (64 - shift))) {
            r->pos = save; /* group's bits exceed uint64 */
            return false;
        }
        v |= (uint64_t)grp << shift;
        if ((b & 0x80) == 0) {
            *out = v;
            return true;
        }
        shift += 7;
    }
    r->pos = save; /* ran out of bytes: encoding longer than allowed */
    return false;
}

bool reader_varint(reader *r, uint32_t *out)
{
    uint64_t v = 0;
    size_t save = r->pos;
    if (!reader_var(r, &v, 5))
        return false; /* reader_var already restored the cursor */
    if (v > 0xFFFFFFFFu) { /* 5th byte carried bits we can't represent */
        r->pos = save; /* restore, per the header's "never half-consumed"
                        * contract — this branch is the one reader_var's
                        * own save/restore can't cover (it succeeded). */
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

bool reader_varlong(reader *r, uint64_t *out)
{
    return reader_var(r, out, 10);
}

bool reader_string(reader *r, char *out, size_t cap, size_t *out_len)
{
    size_t save = r->pos;
    uint32_t len = 0;
    if (!reader_varint(r, &len))
        return false;
    if (len > r->len - r->pos || len + 1 > cap) {
        r->pos = save;
        return false;
    }
    memcpy(out, r->data + r->pos, len);
    out[len] = '\0';
    r->pos += len;
    if (out_len)
        *out_len = len;
    return true;
}

bool reader_skip_string(reader *r)
{
    size_t save = r->pos;
    uint32_t len = 0;
    if (!reader_varint(r, &len))
        return false;
    if (len > r->len - r->pos) {
        r->pos = save;
        return false;
    }
    r->pos += len;
    return true;
}

bool reader_skip(reader *r, size_t n)
{
    if (n > r->len - r->pos)
        return false;
    r->pos += n;
    return true;
}
/* ---------------- BlockPos ---------------- */

/*
 * Sign-extend the low `bits` bits of v to an int32. All fields are at
 * most 26 bits wide, so the truncated result always fits int32 and the
 * correction step can't overflow it. Plain unsigned shifts + one
 * conditional subtract — no implementation-defined shift behavior
 * anywhere (left-shifting a negative signed value is UB in C11).
 */
static int32_t blockpos_sext(uint64_t v, int bits)
{
    uint64_t mask = (bits >= 64) ? ~0ULL : (((uint64_t)1 << bits) - 1);
    uint64_t sign = (uint64_t)1 << (bits - 1);
    int32_t r = (int32_t)(v & mask); /* fits: bits <= 26 < 31 */
    if ((int32_t)(v & sign))
        r -= (int32_t)(sign << 1);
    return r;
}

void wbuf_blockpos(wbuf *w, int x, int y, int z)
{
    uint64_t p = ((uint64_t)(int64_t)x & 0x3FFFFFFULL) << 38
               | ((uint64_t)(int64_t)z & 0x3FFFFFFULL) << 12
               | ((uint64_t)(int64_t)y & 0xFFFULL);
    wbuf_u64(w, p);
}

bool reader_blockpos(reader *r, int *x, int *y, int *z)
{
    uint64_t p = 0;
    if (!reader_u64(r, &p))
        return false;
    *x = blockpos_sext(p >> 38, 26);
    *y = blockpos_sext(p, 12);
    *z = blockpos_sext(p >> 12, 26);
    return true;
}
