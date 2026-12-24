// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * protocol.h — wire-format primitives for Minecraft Java 1.20.1 (protocol 763).
 *
 * VarInt / VarLong / strings / a growable write buffer. No opinions here
 * about what packets *mean* — that lives in packets.c. This file is just
 * "bytes in, bytes out, per the wiki".
 */
#ifndef SLOPCRAFT_PROTOCOL_H
#define SLOPCRAFT_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---------------- writing ---------------- */

/*
 * Growable byte buffer. Every wbuf_* call sets w->oom on allocation failure
 * and becomes a no-op afterwards, so callers can build a packet without
 * checking every single field (then check w->oom once at the end).
 */
typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    bool     oom;
} wbuf;

void wbuf_init(wbuf *w);
void wbuf_free(wbuf *w);
bool wbuf_u8(wbuf *w, uint8_t v);
bool wbuf_i8(wbuf *w, int8_t v);         /* one byte, signed on the wire */
bool wbuf_u16(wbuf *w, uint16_t v);      /* big-endian, like everything else in MC */
bool wbuf_i16(wbuf *w, int16_t v);       /* same bytes as u16, signed on the wire (NBT Short) */
bool wbuf_i32(wbuf *w, int32_t v);       /* big-endian, fixed 4 bytes */
bool wbuf_u64(wbuf *w, uint64_t v);      /* big-endian, fixed 8 bytes — a "Long", NOT a VarLong */
bool wbuf_f32(wbuf *w, float v);         /* IEEE-754 big-endian */
bool wbuf_f64(wbuf *w, double v);        /* IEEE-754 big-endian */
bool wbuf_varint(wbuf *w, uint32_t v);
bool wbuf_varlong(wbuf *w, uint64_t v);
bool wbuf_bytes(wbuf *w, const void *data, size_t len);
bool wbuf_string(wbuf *w, const char *s); /* VarInt length + raw UTF-8 bytes.
    NOTE: the length prefix is a VarInt (uint32). A string longer than
    UINT32_MAX would silently truncate that prefix — no slopcraft caller
    produces one (wire-input strings are capped on read, e.g. the 256-byte
    chat cap; MOTD/script strings are bounded by their sources), and the
    reader rejects any length prefix larger than the buffer. Documented,
    not defended: an unreachable path gets a comment, not untestable code. */
bool wbuf_bool(wbuf *w, bool v);          /* a single 0x00/0x01 byte */
bool wbuf_uuid(wbuf *w, const uint8_t u[16]); /* 16 raw bytes, no dashes */

/* ---------------- reading ---------------- */

/*
 * Cursor over a contiguous byte range. All reader_* calls return false on
 * truncation or malformed input and restore the cursor, so a failed parse
 * never leaves the reader half-consumed.
 */
typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} reader;

void reader_init(reader *r, const uint8_t *data, size_t len);
bool reader_left(const reader *r);
bool reader_u8(reader *r, uint8_t *out);
bool reader_u16(reader *r, uint16_t *out);   /* big-endian */
bool reader_u64(reader *r, uint64_t *out);   /* big-endian, fixed 8 bytes — a "Long" */
bool reader_f32(reader *r, float *out);      /* IEEE-754 big-endian */
bool reader_f64(reader *r, double *out);     /* IEEE-754 big-endian */
bool reader_varint(reader *r, uint32_t *out);
bool reader_varlong(reader *r, uint64_t *out);
bool reader_string(reader *r, char *out, size_t cap, size_t *out_len);
bool reader_skip_string(reader *r);          /* advance past a string without copying */
bool reader_skip(reader *r, size_t n);       /* advance past n raw bytes */

/* ---------------- BlockPos (1.20.1 wire form) ---------------- */

/*
 * A BlockPos travels as ONE packed big-endian int64 — NOT three VarInts
 * (that's the pre-1.13 form). Layout, decoded from the jar's BlockPos
 * class constants (gu.<clinit>: 26/12/26-bit fields at shifts 38/0/12):
 *
 *   pack:   ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)
 *   unpack: x = sign-extend 26 bits @38, y = 12 bits @0, z = 26 bits @12
 *
 * The 26-bit fields cover the ±30,000,000 world border (25 bits + sign);
 * y's 12 bits cover -64..319 with room to spare.
 */
void wbuf_blockpos(wbuf *w, int x, int y, int z);
bool reader_blockpos(reader *r, int *x, int *y, int *z);

#endif /* SLOPCRAFT_PROTOCOL_H */