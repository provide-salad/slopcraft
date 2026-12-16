// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_chunk.c — unit tests for the flat-world chunk serializer
 * (src/world.c + src/chunk.c).
 *
 * The wire format is pinned in protocol/1.20.1-chunk-data.md (capture-
 * verified against a real 1.20.1 server); these tests check the C
 * encoder against that spec's rules, independently re-parsing what it
 * emits:
 *
 *   1. world_block_at(): the layer boundaries and x/z independence.
 *   2. Bit packing: neededBits, longs-needed math, LSB-first packing,
 *      no straddling long boundaries (the 5-bit case: 12 values/long).
 *   3. The full 0x24 packet for chunk (0,0): field order, heightmap
 *      NBT (37-long arrays, +64-biased value 129), the chunkData blob
 *      (exact size, per-section solid counts, palettes, packed rows,
 *      single-value biome sections, no tail), block entities, and the
 *      light masks/arrays.
 *   4. Translation invariance: chunk (5,-3) must be byte-identical to
 *      chunk (0,0) except for the x/z fields — the flat world has no
 *      horizontal structure.
 *
 * Build & run:  make test
 */
#include <stdio.h>
#include <string.h>

#include "chunk.h"
#include "protocol.h"
#include "world.h"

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

/* ---- a tiny independent parser over the emitted bytes ---- */

static const uint8_t *cur;
static size_t left;

static void p_reset(const uint8_t *data, size_t len)
{
    cur = data;
    left = len;
}

static bool p_u8(uint8_t *out)
{
    if (left < 1) return false;
    *out = *cur++;
    left--;
    return true;
}

static bool p_varint(uint32_t *out)
{
    uint32_t v = 0;
    int shift = 0;
    for (int i = 0; i < 5; i++) {
        uint8_t b;
        if (!p_u8(&b)) return false;
        v |= (uint32_t)(b & 0x7F) << shift;
        if (!(b & 0x80)) {
            *out = v;
            return true;
        }
        shift += 7;
    }
    return false;
}

static bool p_i16(int16_t *out)
{
    uint8_t b[2];
    if (left < 2) return false;
    b[0] = *cur++;
    b[1] = *cur++;
    left -= 2;
    *out = (int16_t)((b[0] << 8) | b[1]);
    return true;
}

static bool p_i32(int32_t *out)
{
    uint8_t b[4];
    if (left < 4) return false;
    memcpy(b, cur, 4);
    cur += 4;
    left -= 4;
    *out = (int32_t)((uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 |
                     (uint32_t)b[2] << 8 | (uint32_t)b[3]);
    return true;
}

static bool p_u64(uint64_t *out)
{
    uint64_t v = 0;
    if (left < 8) return false;
    for (int i = 0; i < 8; i++) v = (v << 8) | *cur++;
    left -= 8;
    *out = v;
    return true;
}

static bool p_skip(size_t n)
{
    if (left < n) return false;
    cur += n;
    left -= n;
    return true;
}

static uint64_t p_be_long(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

typedef struct {
    int      bits;
    uint32_t palette[8];
    size_t   pal_len;
    size_t   dlen;
    const uint8_t *data; /* dlen longs, big-endian; NULL when dlen == 0 */
} tcontainer;

/* Parse one container per the spec. The flat world only emits the
 * single-value and 4-bit-indirect forms; anything else fails here. */
static bool p_container(tcontainer *c)
{
    memset(c, 0, sizeof *c);
    uint8_t bits;
    if (!p_u8(&bits)) return false;
    c->bits = bits;
    if (bits == 0) {
        uint32_t v;
        uint8_t size;
        if (!p_varint(&v) || !p_u8(&size)) return false;
        if (size != 0) return false; /* vestigial size byte must be 0 */
        c->palette[0] = v;
        c->pal_len = 1;
        return true;
    }
    if (bits < 4 || bits > 8) return false; /* no direct containers here */
    uint32_t plen;
    if (!p_varint(&plen) || plen > 8) return false;
    c->pal_len = plen;
    for (size_t i = 0; i < plen; i++)
        if (!p_varint(&c->palette[i])) return false;
    uint32_t dl;
    if (!p_varint(&dl)) return false;
    c->dlen = dl;
    c->data = cur;
    return p_skip(dl * 8);
}

/* ---- 1. the world model ---- */

static void test_world(void)
{
    check(world_block_at(0, -65, 0) == BL_AIR, "y=-65 (below world) is air");
    check(world_block_at(0, -64, 0) == BL_BEDROCK, "y=-64 is bedrock (79)");
    check(world_block_at(0, -63, 0) == BL_STONE, "y=-63 is stone (1)");
    check(world_block_at(0, 56, 0) == BL_STONE, "y=56 is stone");
    check(world_block_at(0, 57, 0) == BL_DIRT, "y=57 is dirt (10)");
    check(world_block_at(0, 63, 0) == BL_DIRT, "y=63 is dirt");
    check(world_block_at(0, 64, 0) == BL_GRASS_BLOCK, "y=64 is grass (9)");
    check(world_block_at(0, 65, 0) == BL_AIR, "y=65 is air");
    check(world_block_at(0, 319, 0) == BL_AIR, "y=319 is air");
    check(world_block_at(0, 320, 0) == BL_AIR, "y=320 (above world) is air");
    check(world_block_at(12345, 64, -999) == BL_GRASS_BLOCK,
          "x/z don't matter — the world is flat");
}

/* ---- 2. bit packing ---- */

static void test_bits(void)
{
    check(chunk_needed_bits(0) == 0, "neededBits(0) = 0");
    check(chunk_needed_bits(1) == 1, "neededBits(1) = 1");
    check(chunk_needed_bits(5) == 3, "neededBits(5) = 3");
    check(chunk_needed_bits(7) == 3, "neededBits(7) = 3");
    check(chunk_needed_bits(8) == 4, "neededBits(8) = 4");
    check(chunk_needed_bits(15) == 4, "neededBits(15) = 4");
    check(chunk_needed_bits(16) == 5, "neededBits(16) = 5");
    check(chunk_needed_bits(21) == 5, "neededBits(21) = 5");

    check(chunk_longs_needed(4096, 4) == 256, "4096 values @4 bits = 256 longs");
    check(chunk_longs_needed(4096, 5) == 342, "4096 values @5 bits = 342 longs");
    check(chunk_longs_needed(4096, 8) == 512, "4096 values @8 bits = 512 longs");
    check(chunk_longs_needed(64, 1) == 1, "64 biome values @1 bit = 1 long");
    check(chunk_longs_needed(4096, 1) == 64, "4096 values @1 bit = 64 longs");

    /* 4 bits: three values pack LSB-first into one long. */
    uint64_t longs[4];
    uint32_t vals4[3] = {1, 2, 3};
    chunk_pack_bits(longs, vals4, 3, 4);
    check(longs[0] == 0x321ULL, "4-bit pack: [1,2,3] -> 0x321");

    /* 5 bits: 12 values per long; the 13th starts long 1 at bit 0 —
     * values never straddle a long boundary. */
    uint32_t vals5[13];
    for (int i = 0; i < 13; i++) vals5[i] = (uint32_t)(i + 1);
    chunk_pack_bits(longs, vals5, 13, 5);
    uint64_t expect0 = 0;
    for (int i = 0; i < 12; i++) expect0 |= (uint64_t)(i + 1) << (5 * i);
    check(longs[0] == expect0, "5-bit pack: long 0 holds values 0..11");
    check(longs[1] == 13, "5-bit pack: value 12 starts long 1 (no straddle)");

    /* Values are masked to `bits`. */
    uint32_t big[1] = {0xFF};
    chunk_pack_bits(longs, big, 1, 4);
    check(longs[0] == 0xF, "4-bit pack masks to 0xF");
}

/* ---- 3+4. the full packet ---- */

static void test_packet(void)
{
    wbuf w;
    wbuf_init(&w);
    chunk_build(&w, 0, 0);
    check(!w.oom, "chunk_build(0,0) did not OOM");

    p_reset(w.data, w.len);

    uint32_t pid;
    int32_t cx, cz;
    bool ok = p_varint(&pid) && pid == 0x24
           && p_i32(&cx) && cx == 0
           && p_i32(&cz) && cz == 0;
    check(ok, "packet id 0x24, chunk (0,0)");

    /* Heightmaps NBT: compound "" { MOTION_BLOCKING: LongArray[37],
     * WORLD_SURFACE: LongArray[37] }, 9-bit LSB-first, value 129. */
    uint8_t root_type, name_len_hi, name_len_lo;
    ok = p_u8(&root_type) && root_type == 0x0a
       && p_u8(&name_len_hi) && name_len_hi == 0
       && p_u8(&name_len_lo) && name_len_lo == 0;
    check(ok, "heightmaps root: TAG_Compound, empty name");

    uint64_t expect7 = 0; /* all seven 9-bit slots = 129 */
    for (int k = 0; k < 7; k++) expect7 |= 129ULL << (9 * k);
    uint64_t expect4 = 0; /* last long: only four real values */
    for (int k = 0; k < 4; k++) expect4 |= 129ULL << (9 * k);

    for (int pass = 0; pass < 2 && ok; pass++) {
        const char *hm_name = pass == 0 ? "MOTION_BLOCKING" : "WORLD_SURFACE";
        size_t name_cap = strlen(hm_name) + 1;
        uint8_t tag, nlen_hi, nlen_lo;
        ok = p_u8(&tag) && tag == 0x0c; /* TAG_LongArray */
        /* name: VarInt length + bytes */
        ok = ok && p_u8(&nlen_hi) && nlen_hi == 0;
        ok = ok && p_u8(&nlen_lo) && nlen_lo == (uint8_t)name_cap - 1;
        for (size_t i = 0; ok && i < name_cap - 1; i++) {
            uint8_t b;
            ok = p_u8(&b) && b == (uint8_t)hm_name[i];
        }
        int32_t count;
        ok = ok && p_i32(&count) && count == 37;
        for (int i = 0; ok && i < 37; i++) {
            uint64_t v = 0;
            ok = p_u64(&v);
            uint64_t want = (i == 36) ? expect4 : expect7;
            ok = ok && v == want;
            if (!ok) printf("       hm[%s][%d] = %llx, want %llx\n",
                            hm_name, i, (unsigned long long)v,
                            (unsigned long long)want);
        }
        check(ok, pass == 0 ? "MOTION_BLOCKING: 37 longs of 9-bit 129s"
                            : "WORLD_SURFACE: 37 longs of 9-bit 129s");
    }
    uint8_t tag_end;
    check(ok && p_u8(&tag_end) && tag_end == 0x00, "heightmaps compound ends");

    /* chunkData: VarInt length + blob. */
    uint32_t blob_len = 0;
    check(ok && p_varint(&blob_len), "chunkData length prefix present");
    check(blob_len == 6345, "chunkData blob is exactly 6345 bytes "
                             "(3 palette sections + 21 single + 24 biomes)");

    /* Walk the 24 (block + biome) pairs. */
    size_t blob_start = left; /* bytes remaining before the blob */
    bool blob_ok = ok;
    for (int sec = 0; sec < WORLD_SECTIONS && blob_ok; sec++) {
        int16_t solid;
        tcontainer blk, bio;
        memset(&blk, 0, sizeof blk);
        memset(&bio, 0, sizeof bio);
        blob_ok = p_i16(&solid);
        if (!blob_ok) break;

        /* expected solid count + container shape per the flat-world table:
         * sections 0..7 fully solid; section 8 = the 16x16 grass layer
         * (256 blocks) with air above; 9..23 all air. */
        int want_solid = (sec <= 7) ? 4096 : (sec == 8 ? 256 : 0);
        blob_ok = solid == want_solid;

        blob_ok = blob_ok && p_container(&blk);
        if (!blob_ok) break;

        if (sec == 0) {
            blob_ok = blk.bits == 4 && blk.pal_len == 2
                   && blk.palette[0] == BL_BEDROCK && blk.palette[1] == BL_STONE
                   && blk.dlen == 256;
            /* y=0 row (bedrock, index 0): longs 0..15 = 0;
             * y>=1 (stone, index 1): longs 16..255 = 0x1111... */
            for (int i = 0; blob_ok && i < 256; i++) {
                uint64_t v = p_be_long(blk.data + i * 8);
                uint64_t want = (i < 16) ? 0ULL : 0x1111111111111111ULL;
                blob_ok = v == want;
            }
        } else if (sec == 7) {
            blob_ok = blk.bits == 4 && blk.pal_len == 2
                   && blk.palette[0] == BL_STONE && blk.palette[1] == BL_DIRT
                   && blk.dlen == 256;
            /* local y 0..8 stone (index 0), y 9..15 dirt (index 1):
             * 9 rows * 16 longs = 144 zero longs, then 0x1111... */
            for (int i = 0; blob_ok && i < 256; i++) {
                uint64_t v = p_be_long(blk.data + i * 8);
                uint64_t want = (i < 144) ? 0ULL : 0x1111111111111111ULL;
                blob_ok = v == want;
            }
        } else if (sec == 8) {
            blob_ok = blk.bits == 4 && blk.pal_len == 2
                   && blk.palette[0] == BL_GRASS_BLOCK && blk.palette[1] == BL_AIR
                   && blk.dlen == 256;
            /* y=0 grass (index 0): longs 0..15 = 0; air above (index 1) */
            for (int i = 0; blob_ok && i < 256; i++) {
                uint64_t v = p_be_long(blk.data + i * 8);
                uint64_t want = (i < 16) ? 0ULL : 0x1111111111111111ULL;
                blob_ok = v == want;
            }
        } else if (sec >= 1 && sec <= 6) {
            blob_ok = blk.bits == 0 && blk.pal_len == 1
                   && blk.palette[0] == BL_STONE;
        } else { /* 9..23: all air */
            blob_ok = blk.bits == 0 && blk.pal_len == 1
                   && blk.palette[0] == BL_AIR;
        }

        blob_ok = blob_ok && p_container(&bio);
        blob_ok = blob_ok && bio.bits == 0 && bio.pal_len == 1
                && bio.palette[0] == BIOME_PLAINS;
    }
    check(blob_ok, "all 24 section pairs: solid counts, palettes, "
                   "packed rows, single-value plains biomes");
    check(blob_ok && blob_len == blob_start - left,
          "blob fully consumed — no trailing bytes");

    /* block entities: zero. */
    uint32_t be_count;
    check(blob_ok && p_varint(&be_count) && be_count == 0,
          "zero block entities");

    /* light masks. Wire bit b = chunk section b-1 (bit 0 = the virtual
     * section below the world): sky = sections 8..9 -> bits 9..10,
     * emptySky = sections -1..7 -> bits 0..8, emptyBlock = sections
     * -1..9 -> bits 0..10 (the empty masks cover [-1, T], T = topmost
     * lit section). */
    uint32_t n;
    uint64_t mask;
    bool light_ok = p_varint(&n) && n == 1 && p_u64(&mask)
                 && mask == 0x0000000000000600ULL; /* sky: secs 8..9 */
    light_ok = light_ok && p_varint(&n) && n == 0;  /* block: none */
    light_ok = light_ok && p_varint(&n) && n == 1 && p_u64(&mask)
            && mask == 0x00000000000001FFULL;       /* empty sky: -1..7 */
    light_ok = light_ok && p_varint(&n) && n == 1 && p_u64(&mask)
            && mask == 0x00000000000007FFULL;       /* empty block: -1..9 */
    check(light_ok, "light masks: sky secs 8..9 (bits 9..10), block none, "
                    "emptySky bits 0..8, emptyBlock bits 0..10");

    /* sky light arrays: 2 x 2048 bytes (sections 8 and 9). */
    light_ok = p_varint(&n) && n == 2;
    for (uint32_t i = 0; light_ok && i < n; i++) {
        uint32_t alen;
        light_ok = p_varint(&alen) && alen == 2048;
        if (!light_ok) break;
        int dark = (i == 0) ? 128 : 0; /* section 8: grass layer first */
        for (size_t b = 0; b < 2048; b++) {
            uint8_t byte;
            light_ok = p_u8(&byte);
            if (!light_ok) break;
            uint8_t want = (b < (size_t)dark) ? 0x00 : 0xFF;
            light_ok = byte == want;
        }
    }
    check(light_ok, "2 sky arrays: section 8 = 0x00x128+0xFFx1920, "
                    "section 9 all 0xFF");

    light_ok = p_varint(&n) && n == 0; /* no block-light arrays */
    check(light_ok && left == 0, "no block-light arrays; packet ends exactly");

    wbuf_free(&w);

    /* ---- translation invariance ---- */
    wbuf wa, wb;
    wbuf_init(&wa);
    wbuf_init(&wb);
    chunk_build(&wa, 0, 0);
    chunk_build(&wb, 5, -3);
    bool same = wa.len == wb.len && !wa.oom && !wb.oom;
    for (size_t i = 0; same && i < wa.len; i++)
        if (i >= 1 && i < 9)      /* x field */
            continue;
        else if (i >= 9 && i < 13) /* z field */
            continue;
        else
            same = wa.data[i] == wb.data[i];
    check(same, "chunk (5,-3) == chunk (0,0) except x/z fields");
    int32_t xc, zc;
    p_reset(wb.data, wb.len);
    uint32_t pid2;
    same = p_varint(&pid2) && pid2 == 0x24 && p_i32(&xc) && xc == 5
        && p_i32(&zc) && zc == -3;
    check(same, "chunk (5,-3) carries x=5, z=-3");
    wbuf_free(&wa);
    wbuf_free(&wb);
}

int main(void)
{
    test_world();
    test_bits();
    test_packet();

    printf("\n%d check(s), %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}
