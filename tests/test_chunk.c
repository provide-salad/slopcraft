// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_chunk.c — unit tests for the flat-world chunk serializer
 * (src/world.c + src/world_overlay.c + src/chunk.c) and the wire
 * primitives they lean on (src/protocol.c).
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
 *   5. BlockPos wire form: the packed-long round trip (incl. the field
 *      extremes) and one hand-computed byte pattern.
 *   6. The M4b overlay: edit semantics (set/replace/reject), the
 *      chunk gather, and the serializer generalization — edited
 *      sections switch container form both ways (single-value gains a
 *      second state -> indirect; a palette section losing its variety
 *      -> single-value), with edits staying inside their chunk column.
 *      Runs LAST: the overlay is process-global with no clear, and
 *      tests 3/4 need it empty.
 *
 * Build & run:  make test
 */
#include <stdio.h>
#include <string.h>

#include "chunk.h"
#include "protocol.h"
#include "world.h"
#include "world_overlay.h"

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

/* ---- 5. BlockPos wire form ---- */

static void test_blockpos(void)
{
    /* The 26/12/26-bit field extremes (world border ±33554431, y
     * ±2047/-2048) plus the everyday case. */
    static const int32_t cases[][3] = {
        { 8, 64, 8 },
        { 0, 0, 0 },
        { -1, -1, -1 },
        { 33554431, 2047, -33554432 },
        { -33554432, -2048, 33554431 },
        { 12345, -64, -999 },
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0] && ok; i++) {
        wbuf w;
        wbuf_init(&w);
        wbuf_blockpos(&w, cases[i][0], cases[i][1], cases[i][2]);
        ok = !w.oom && w.len == 8;
        reader r;
        reader_init(&r, w.data, w.len);
        int x = 0xdead, y = 0xdead, z = 0xdead;
        ok = ok && reader_blockpos(&r, &x, &y, &z) && !reader_left(&r);
        ok = ok && x == cases[i][0] && y == cases[i][1] && z == cases[i][2];
        if (!ok)
            printf("       case %zu: got (%d, %d, %d)\n", i, x, y, z);
        wbuf_free(&w);
    }
    check(ok, "BlockPos packed-long round trip (incl. field extremes)");

    /* One hand-computed pattern, so the test isn't circular: (8, 64, 8)
     * packs as (8 << 38) | (8 << 12) | 64 = 00 00 02 00 00 00 80 40. */
    wbuf w;
    wbuf_init(&w);
    wbuf_blockpos(&w, 8, 64, 8);
    static const uint8_t want[8] = {0x00, 0x00, 0x02, 0x00,
                                    0x00, 0x00, 0x80, 0x40};
    check(w.len == 8 && memcmp(w.data, want, 8) == 0,
          "BlockPos (8, 64, 8) = 00 00 02 00 00 00 80 40 (hand-computed)");
    wbuf_free(&w);

    /* Truncated input fails soft. */
    uint8_t short_buf[7] = {0};
    reader r;
    reader_init(&r, short_buf, sizeof short_buf);
    int x, y, z;
    check(!reader_blockpos(&r, &x, &y, &z), "truncated BlockPos fails");
}

/* ---- 6. the M4b overlay + the serializer generalization ---- */

/* Unpack a 4-bit indirect section's data longs into state ids, index
 * (y<<8)|(z<<4)|x (LSB-first within each long, no straddling). */
static void unpack4(const uint8_t *data, size_t dlen,
                    const uint32_t *pal, uint32_t *out)
{
    for (size_t i = 0; i < dlen; i++) {
        uint64_t v = p_be_long(data + i * 8);
        for (int k = 0; k < 16; k++) {
            size_t idx = i * 16 + (size_t)k;
            if (idx < 4096)
                out[idx] = pal[(v >> (4 * k)) & 0xF];
        }
    }
}

/* NBT payload skipper (generic — the heightmap compound only uses
 * LongArrays, but a drift in the NBT shape should fail, not desync). */
static bool nbt_skip_payload(uint8_t t);

static bool nbt_skip_tagged(uint8_t t)
{
    uint8_t hi, lo;
    if (!p_u8(&hi) || !p_u8(&lo))
        return false;
    if (!p_skip((size_t)(hi << 8 | lo)))
        return false;
    return nbt_skip_payload(t);
}

static bool nbt_skip_payload(uint8_t t)
{
    switch (t) {
    case 0x00: return true; /* TAG_End: no payload */
    case 0x01: { uint8_t b; return p_u8(&b); }
    case 0x02: return p_skip(2);
    case 0x03: return p_skip(4);
    case 0x04: return p_skip(8);
    case 0x05: return p_skip(4);
    case 0x06: return p_skip(8);
    case 0x07: { int32_t n; return p_i32(&n) && p_skip((size_t)n); }
    case 0x08: {
        uint8_t a, b;
        return p_u8(&a) && p_u8(&b) && p_skip((size_t)(a << 8 | b));
    }
    case 0x09: { /* list: element type + count + payload-only elements */
        uint8_t et;
        int32_t n;
        if (!p_u8(&et) || !p_i32(&n))
            return false;
        for (int32_t i = 0; i < n; i++)
            if (!nbt_skip_payload(et))
                return false;
        return true;
    }
    case 0x0a: { /* compound: tagged values until TAG_End */
        for (;;) {
            uint8_t t2;
            if (!p_u8(&t2))
                return false;
            if (t2 == 0x00)
                return true;
            if (!nbt_skip_tagged(t2))
                return false;
        }
    }
    case 0x0b: { int32_t n; return p_i32(&n) && p_skip((size_t)n * 4); }
    case 0x0c: { int32_t n; return p_i32(&n) && p_skip((size_t)n * 8); }
    default:
        return false;
    }
}

/* Walk an emitted chunk's header + heightmaps + blob, returning
 * section `sec`'s solid count + block container. Every section pair
 * must parse clean; a drift fails the check. */
static bool find_section(const uint8_t *data, size_t len, int sec,
                         int16_t *solid, tcontainer *out)
{
    p_reset(data, len);
    uint32_t pid;
    int32_t cx, cz;
    if (!p_varint(&pid) || pid != 0x24 || !p_i32(&cx) || !p_i32(&cz))
        return false;
    uint8_t t;
    if (!p_u8(&t) || t != 0x0a || !nbt_skip_tagged(0x0a))
        return false; /* heightmaps root compound */

    uint32_t blob_len;
    if (!p_varint(&blob_len))
        return false;

    bool ok = true;
    for (int s = 0; s < WORLD_SECTIONS && ok; s++) {
        int16_t sol;
        tcontainer blk, bio;
        memset(&blk, 0, sizeof blk);
        memset(&bio, 0, sizeof bio);
        ok = p_i16(&sol);
        if (!ok) break;
        ok = ok && p_container(&blk);
        if (!ok) break;
        ok = ok && p_container(&bio);
        if (!ok) break;
        if (s == sec) {
            *solid = sol;
            *out = blk;
        }
    }
    return ok;
}

static void test_overlay(void)
{
    static uint32_t vals[4096]; /* unpacked-section scratch */

    /* Baseline: chunk (5,-3) with an EMPTY overlay — the locality
     * comparison at the end rebuilds it after the edits. */
    wbuf base53;
    wbuf_init(&base53);
    chunk_build(&base53, 5, -3);
    check(!base53.oom, "baseline chunk (5,-3) built");

    /* --- edit semantics --- */
    check(world_overlay_at(0, 64, 0) == -1, "no edit at spawn surface yet");
    check(world_overlay_block_at(0, 64, 0) == BL_GRASS_BLOCK,
          "generator shows through with no edit");
    check(world_overlay_set(0, 64, 0, BL_AIR), "set: break the grass");
    check(world_overlay_at(0, 64, 0) == BL_AIR, "edit reads back");
    check(world_overlay_block_at(0, 64, 0) == BL_AIR,
          "effective block = the edit");
    check(world_overlay_block_at(1, 64, 1) == BL_GRASS_BLOCK,
          "neighbouring blocks untouched");
    check(world_overlay_set(0, 64, 0, 519), "re-edit accepted");
    check(world_overlay_at(0, 64, 0) == 519, "re-edit replaces in place");
    check(!world_overlay_set(0, WORLD_MAX_Y, 0, 1),
          "y = WORLD_MAX_Y (above world) rejected");
    check(!world_overlay_set(0, WORLD_MIN_Y - 1, 0, 1),
          "y below the world rejected");
    check(world_overlay_set(0, WORLD_MIN_Y, 0, BL_STONE),
          "y = WORLD_MIN_Y accepted (bedrock layer editable)");
    check(world_overlay_set(0, WORLD_MAX_Y - 1, 0, BL_STONE),
          "y = WORLD_MAX_Y - 1 accepted (top air editable)");

    /* --- the gather is per-chunk-column --- */
    world_edit gathered[WORLD_OVERLAY_MAX];
    size_t n = world_overlay_chunk_edits(0, 0, gathered, WORLD_OVERLAY_MAX);
    check(n == 3, "chunk (0,0) gather: exactly the 3 edits");
    check(world_overlay_chunk_edits(5, -3, gathered, WORLD_OVERLAY_MAX) == 0,
          "chunk (5,-3) gather: nothing");

    /* The generalization's OTHER direction: break the ENTIRE grass
     * layer of chunk (1,0) — its section 8 must collapse from
     * [grass, air] indirect back to single-value air. */
    bool swept = true;
    for (int lx = 0; lx < 16; lx++)
        for (int lz = 0; lz < 16; lz++)
            swept = swept && world_overlay_set(16 + lx, 64, lz, BL_AIR);
    check(swept, "broke the whole grass layer of chunk (1,0) (256 edits)");
    check(world_overlay_chunk_edits(1, 0, gathered, WORLD_OVERLAY_MAX) == 256,
          "chunk (1,0) gather: all 256");

    /* --- more edits, then the serializer generalization --- */
    check(world_overlay_set(5, -40, 5, BL_AIR),
          "E4: stone section loses a block (single -> indirect)");
    check(world_overlay_set(5, 100, 5, 519),
          "E5: all-air section gains a block (single -> indirect)");

    wbuf w;
    wbuf_init(&w);
    chunk_build(&w, 0, 0);
    check(!w.oom, "edited chunk (0,0) built");

    int16_t solid;
    tcontainer blk;
    bool ok;

    /* Section 0 (bedrock layer + stone): the edit (0,-64,0) -> stone
     * swaps the palette's FIRST value (scan order: index 0 first), so
     * the palette re-orders to [stone, bedrock] — first appearance
     * wins — and the edited cell reads stone. */
    ok = find_section(w.data, w.len, 0, &solid, &blk);
    check(ok && blk.bits == 4 && blk.pal_len == 2
          && blk.palette[0] == BL_STONE && blk.palette[1] == BL_BEDROCK
          && solid == 4096 && blk.dlen == 256,
          "sec 0: bedrock-layer edit re-orders the palette to [stone, bedrock]");
    if (ok) {
        unpack4(blk.data, blk.dlen, blk.palette, vals);
        size_t bedrock = 0;
        for (size_t i = 0; i < 4096; i++)
            if (vals[i] == BL_BEDROCK)
                bedrock++;
        check(vals[0] == BL_STONE && vals[1] == BL_BEDROCK
              && vals[256] == BL_STONE && bedrock == 255,
              "sec 0: edited cell stone, the other 255 bedrock blocks remain");
    }

    /* Section 1 (was single-value stone): E4 makes it stone + air. */
    ok = find_section(w.data, w.len, 1, &solid, &blk);
    check(ok && blk.bits == 4 && blk.pal_len == 2
          && blk.palette[0] == BL_STONE && blk.palette[1] == BL_AIR
          && solid == 4095 && blk.dlen == 256,
          "sec 1: single stone + one air -> indirect [stone, air], 4095 solid");
    if (ok) {
        unpack4(blk.data, blk.dlen, blk.palette, vals);
        size_t idx = (size_t)(((-40) - (WORLD_MIN_Y + 16)) << 8 | (5 << 4) | 5);
        check(vals[idx] == BL_AIR, "sec 1: the edited cell is air");
        bool rest_stone = true;
        for (size_t i = 0; i < 4096; i++)
            if (vals[i] != (i == idx ? BL_AIR : BL_STONE))
                rest_stone = false;
        check(rest_stone, "sec 1: every other cell is still stone");
    }

    /* Section 8 (grass + air): E1' turned (0,64,0) into glass — the
     * FIRST scanned value, so the palette leads with it. */
    ok = find_section(w.data, w.len, 8, &solid, &blk);
    check(ok && blk.bits == 4 && blk.pal_len == 3
          && blk.palette[0] == 519 && blk.palette[1] == BL_GRASS_BLOCK
          && blk.palette[2] == BL_AIR && solid == 256 && blk.dlen == 256,
          "sec 8: glass edit -> [glass, grass, air], 256 solid");
    if (ok) {
        unpack4(blk.data, blk.dlen, blk.palette, vals);
        check(vals[0] == 519 && vals[1] == BL_GRASS_BLOCK,
              "sec 8: cell (0,64,0) is glass, its neighbour grass");
    }

    /* Section 10 (was single-value air): E5 adds glass. */
    ok = find_section(w.data, w.len, 10, &solid, &blk);
    check(ok && blk.bits == 4 && blk.pal_len == 2
          && blk.palette[0] == BL_AIR && blk.palette[1] == 519
          && solid == 1 && blk.dlen == 256,
          "sec 10: air + one glass -> indirect [air, glass], 1 solid");
    if (ok) {
        unpack4(blk.data, blk.dlen, blk.palette, vals);
        size_t idx = (size_t)((100 - (WORLD_MIN_Y + 160)) << 8 | (5 << 4) | 5);
        check(vals[idx] == 519, "sec 10: the placed cell is glass");
    }

    /* Section 23 (was single-value air): the top-layer edit adds stone. */
    ok = find_section(w.data, w.len, 23, &solid, &blk);
    check(ok && blk.bits == 4 && blk.pal_len == 2
          && blk.palette[0] == BL_AIR && blk.palette[1] == BL_STONE
          && solid == 1,
          "sec 23: air + one stone -> indirect [air, stone]");

    /* Sections 2..7, 9, 11..22: untouched by any edit. */
    ok = true;
    for (int s = 2; s <= 7 && ok; s++) {
        ok = find_section(w.data, w.len, s, &solid, &blk);
        ok = ok && ((s >= 2 && s <= 6)
                    ? (blk.bits == 0 && blk.pal_len == 1
                       && blk.palette[0] == BL_STONE && solid == 4096)
                    : (blk.bits == 4 && blk.pal_len == 2
                       && blk.palette[0] == BL_STONE
                       && blk.palette[1] == BL_DIRT && solid == 4096));
    }
    for (int s = 9; s <= 22 && ok; s += 1) {
        if (s == 10)
            continue;
        ok = find_section(w.data, w.len, s, &solid, &blk);
        ok = ok && blk.bits == 0 && blk.pal_len == 1
             && blk.palette[0] == BL_AIR && solid == 0;
    }
    check(ok, "untouched sections keep their pristine container forms");

    /* Chunk (1,0): the swept section 8 collapsed to single-value air;
     * its other sections are untouched. */
    wbuf w10;
    wbuf_init(&w10);
    chunk_build(&w10, 1, 0);
    ok = find_section(w10.data, w10.len, 8, &solid, &blk);
    check(ok && blk.bits == 0 && blk.pal_len == 1
          && blk.palette[0] == BL_AIR && solid == 0,
          "chunk (1,0) sec 8: whole-layer break collapses to single air");
    ok = find_section(w10.data, w10.len, 1, &solid, &blk);
    check(ok && blk.bits == 0 && blk.pal_len == 1
          && blk.palette[0] == BL_STONE && solid == 4096,
          "chunk (1,0) sec 1: untouched single stone");
    wbuf_free(&w10);

    /* --- locality: chunk (5,-3) is byte-identical before and after
     * the edits in chunks (0,0) and (1,0). --- */
    wbuf after53;
    wbuf_init(&after53);
    chunk_build(&after53, 5, -3);
    bool same = after53.len == base53.len && !after53.oom;
    for (size_t i = 0; same && i < base53.len; i++)
        same = base53.data[i] == after53.data[i];
    check(same, "edits elsewhere leave chunk (5,-3) byte-identical");
    wbuf_free(&base53);
    wbuf_free(&after53);
    wbuf_free(&w);
}

int main(void)
{
    test_world();
    test_bits();
    test_packet();
    test_blockpos();
    test_overlay(); /* LAST: the overlay is global and never cleared */

    printf("\n%d check(s), %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}
