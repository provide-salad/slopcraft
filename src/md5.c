// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * md5.c — RFC 1321 MD5 + Minecraft's offline UUID.
 *
 * The K table is floor(|sin(i+1)| * 2^32), pasted in as hex so no
 * libm dependency and no float weirdness at runtime. The round
 * structure is the textbook one: four 16-step rounds, each step
 *   a = b + rotl(a + F(b,c,d) + K[i] + M[g], s)
 * with F rotating through AND/OR/XOR shapes.
 */
#include "md5.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint32_t MD5_K[64] = {
    0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE,
    0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
    0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE,
    0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821,
    0xF61E2562, 0xC040B340, 0x265E5A51, 0xE9B6C7AA,
    0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
    0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED,
    0xA9E3E905, 0xFCEFA3F8, 0x676F02D9, 0x8D2A4C8A,
    0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C,
    0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70,
    0x289B7EC6, 0xEAA127FA, 0xD4EF3085, 0x04881D05,
    0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
    0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039,
    0x655B59C3, 0x8F0CCC92, 0xFFEFF47D, 0x85845DD1,
    0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1,
    0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391,
};

/* Per-step left-rotation amounts, by round. */
static const uint8_t MD5_S[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
};

static uint32_t rotl32(uint32_t x, int c)
{
    return (x << c) | (x >> (32 - c));
}

static uint32_t ld_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void st_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void md5(const void *data, size_t len, uint8_t out[16])
{
    /* Pad to a multiple of 64: 0x80, zeros, then the 64-bit LE bit length. */
    size_t total = ((len + 8) / 64 + 1) * 64;
    uint8_t *buf = calloc(total, 1);
    if (!buf)
        return; /* OOM: out stays untouched; caller's problem (we never OOM here) */

    memcpy(buf, data, len);
    buf[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++)
        buf[total - 8 + i] = (uint8_t)(bits >> (8 * i));

    uint32_t a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;

    for (size_t off = 0; off < total; off += 64) {
        uint32_t M[16];
        for (int i = 0; i < 16; i++)
            M[i] = ld_le32(buf + off + 4 * (size_t)i);

        uint32_t A = a0, B = b0, C = c0, D = d0;
        for (int i = 0; i < 64; i++) {
            uint32_t F;
            int g;
            if (i < 16) {
                F = (B & C) | (~B & D);
                g = i;
            } else if (i < 32) {
                F = (D & B) | (~D & C);
                g = (5 * i + 1) % 16;
            } else if (i < 48) {
                F = B ^ C ^ D;
                g = (3 * i + 5) % 16;
            } else {
                F = C ^ (B | ~D);
                g = (7 * i) % 16;
            }
            F += A + MD5_K[i] + M[g];
            A = D;
            D = C;
            C = B;
            B += rotl32(F, MD5_S[i]);
        }
        a0 += A;
        b0 += B;
        c0 += C;
        d0 += D;
    }

    st_le32(out, a0);
    st_le32(out + 4, b0);
    st_le32(out + 8, c0);
    st_le32(out + 12, d0);
    free(buf);
}

void offline_uuid(const char *name, uint8_t out[16])
{
    /*
     * "OfflinePlayer:" is 14 chars; vanilla usernames max out at 16, but
     * a hostile client can send whatever it likes, so size for the worst
     * case the login handler allows (see packets.c: MAX_NAME_LEN 16) plus
     * slack. 64 bytes is plenty and keeps this off the heap.
     */
    char prefixed[80];
    int n = snprintf(prefixed, sizeof prefixed, "OfflinePlayer:%s", name);
    if (n < 0 || (size_t)n >= sizeof prefixed) {
        memset(out, 0, 16); /* name was absurd; deterministic zero UUID */
        return;
    }
    md5(prefixed, (size_t)n, out);
    out[6] = (uint8_t)((out[6] & 0x0F) | 0x30); /* version 3 (name-based MD5) */
    out[8] = (uint8_t)((out[8] & 0x3F) | 0x80); /* RFC 4122 variant */
}

void ghost_uuid(const char *name, uint8_t out[16])
{
    /*
     * M42: md5(name + "*") — the ghost-identity recipe (md5.h). A demo
     * ghost carries the recorded player's NAME but this DIFFERENT uuid,
     * so ghost and original never collide on the client. Same name cap
     * (16) + slack as offline_uuid; 80 bytes is plenty, stack-allocated.
     */
    char suffixed[80];
    int n = snprintf(suffixed, sizeof suffixed, "%s*", name);
    if (n < 0 || (size_t)n >= sizeof suffixed) {
        memset(out, 0, 16); /* name was absurd; deterministic zero UUID */
        return;
    }
    md5(suffixed, (size_t)n, out);
    out[6] = (uint8_t)((out[6] & 0x0F) | 0x30); /* version 3 (name-based MD5) */
    out[8] = (uint8_t)((out[8] & 0x3F) | 0x80); /* RFC 4122 variant */
}