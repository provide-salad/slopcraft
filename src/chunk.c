// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * chunk.c — the 0x24 Chunk Data serializer. See chunk.h and
 * protocol/1.20.1-chunk-data.md for the format this implements.
 */
#include "chunk.h"

#include <string.h>

#include "nbt.h"
#include "world.h"
#include "world_overlay.h"

/* ---------------- bit packing ---------------- */

int chunk_needed_bits(uint32_t v)
{
    /* 32 - clz32(v), v = 0 -> 0 (matches prismarine's neededBits). */
    return v ? 32 - __builtin_clz(v) : 0;
}

size_t chunk_longs_needed(size_t count, int bits)
{
    size_t per_long = (size_t)64 / (size_t)bits;
    return (count + per_long - 1) / per_long;
}

void chunk_pack_bits(uint64_t *out, const uint32_t *values,
                     size_t count, int bits)
{
    size_t per_long = (size_t)64 / (size_t)bits;
    uint64_t mask = bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
    memset(out, 0, chunk_longs_needed(count, bits) * sizeof out[0]);
    for (size_t i = 0; i < count; i++) {
        size_t li = i / per_long;
        int off = (int)(i % per_long) * bits;
        out[li] |= ((uint64_t)values[i] & mask) << off;
    }
}

/* ---------------- heightmaps ---------------- */

#define HM_VALUES   256
#define HM_PER_LONG 7   /* floor(64 / 9) */
#define HM_BITS     9
#define HM_LONGS    37  /* ceil(256 * 9 / 64) */

/*
 * Heightmaps — capture-proven convention (protocol/1.20.1-chunk-data.md):
 * values are biased +64, 256 column values packed 9 bits / 7 per long.
 *
 * Flat world: the top non-air block is the grass block at y=64, and it
 * is motion-blocking, so both maps are "first empty y above the
 * reference block" = 65, biased by +64 to 129 for every column.
 *
 * M4b v1 limitation (extended for Track A): edits and trees do NOT move
 * the heightmaps. Vanilla would lower WORLD_SURFACE where the surface
 * layer is broken and raise MOTION_BLOCKING where a block is placed;
 * the maps describe the generated terrain, not what stands on it.
 * Clients tolerate the small lie (they use the maps for culling/spawning
 * heuristics, not for collision). Real heightmap recomputation is M5+
 * material.
 */
#define HM_FLAT_VALUE 129

static void chunk_write_heightmaps(wbuf *w, int cx, int cz)
{
    int64_t motion[HM_LONGS];
    int64_t surface[HM_LONGS];
    memset(motion, 0, sizeof motion);
    memset(surface, 0, sizeof surface);

    if (!world_is_seeded()) {
        for (int v = 0; v < HM_VALUES; v++) {
            size_t li = (size_t)v / HM_PER_LONG;
            int off = (v % HM_PER_LONG) * HM_BITS;
            motion[li] |= (int64_t)HM_FLAT_VALUE << off;
            surface[li] |= (int64_t)HM_FLAT_VALUE << off;
        }
    } else {
        /* Seeded: per-column values.
         *   MOTION_BLOCKING = terrain surface + 65 — the seafloor in
         *     water columns (water is not motion-blocking);
         *   WORLD_SURFACE   = max(terrain, sea level) + 65 — the water
         *     surface tops out at sea level, land at its terrain.
         * Column index order: (z << 4) | x — the same reading order as
         * the section data (wiki chunk-format page: rows are z, columns
         * are x). */
        for (int v = 0; v < HM_VALUES; v++) {
            int lx = v & 15;
            int lz = v >> 4;
            int h = world_terrain_height(cx * 16 + lx, cz * 16 + lz);
            int mb = h + 65;
            int ws = (h > WORLD_SEA_LEVEL ? h : WORLD_SEA_LEVEL) + 65;
            size_t li = (size_t)v / HM_PER_LONG;
            int off = (v % HM_PER_LONG) * HM_BITS;
            motion[li] |= (int64_t)mb << off;
            surface[li] |= (int64_t)ws << off;
        }
    }

    nbt nb;
    nbt_init(&nb, w);
    nbt_compound_begin(&nb, "");
    nbt_long_array(&nb, "MOTION_BLOCKING", motion, HM_LONGS);
    nbt_long_array(&nb, "WORLD_SURFACE", surface, HM_LONGS);
    nbt_compound_end(&nb);
}

/* ---------------- containers ---------------- */

/*
 * Single-value container: u8 0x00, VarInt value, u8 0x00. The trailing
 * byte is the vestigial "size" field — captures prove it's on the wire
 * in 763 and byte-exact tiling desyncs without it.
 */
static void write_container_single(wbuf *w, uint32_t value)
{
    wbuf_u8(w, 0);
    wbuf_varint(w, value);
    wbuf_u8(w, 0);
}

/*
 * Indirect block container (palette of >1 block states):
 *   u8 bits, VarInt palette len, palette (VarInts, global state ids),
 *   VarInt data len (longs), data (longs, big-endian).
 *
 * `values` holds the 4096 global block-state ids, index
 * (y<<8)|(z<<4)|x. The pristine flat world tops out at 2 distinct
 * states per section; player edits (M4b overlay) can add more, so the
 * palette cap is headroom for that — blowing it means the world model
 * changed without this file being revisited.
 */
#define MAX_PALETTE 64
#define MAX_SECTION_LONGS 512 /* 4096 values at bits=4 -> 256; bits=8 -> 512 */

/*
 * One block section. `values` is filled from the flat generator, then
 * the column's overlay edits (M4b) overwrite their positions — an edit
 * is the last word on a block. The uniform/palette split below runs on
 * the EDITED values, so a single-value section that gains a second
 * state (break stone -> stone+air) automatically ships as an indirect
 * container, and one that loses its variety (break the only grass in
 * an otherwise-air section... or break the grass layer everywhere)
 * collapses back to single-value. That generalization is the whole
 * point: the container form is a pure function of the final values.
 */
static void chunk_write_block_section(wbuf *w, int cx, int cz, int sec,
                                      uint32_t *values,
                                      const world_edit *edits, size_t n_edits)
{
    int base_y = WORLD_MIN_Y + sec * 16;
    size_t idx = 0;

    for (int ly = 0; ly < 16; ly++)
        for (int lz = 0; lz < 16; lz++)
            for (int lx = 0; lx < 16; lx++)
                values[idx++] = (uint32_t)world_block_at(cx * 16 + lx,
                                                         base_y + ly,
                                                         cz * 16 + lz);

    /* Overlay edits for this column: keep the ones landing in this
     * section, map to the section-local index, overwrite. */
    for (size_t e = 0; e < n_edits; e++) {
        int ly = edits[e].y - base_y;
        if (ly < 0 || ly > 15)
            continue;
        size_t i = (size_t)((ly << 8) | ((edits[e].z & 15) << 4) |
                            (edits[e].x & 15));
        values[i] = edits[e].state;
    }

    size_t non_air = 0;
    for (size_t i = 0; i < 4096; i++)
        if (values[i] != BL_AIR)
            non_air++;

    /* i16 BE: non-air block count (the wiki's definition — any block
     * other than air/cave air/void air; edits only ever produce real
     * blocks or air, so "!= air" is exact here). */
    wbuf_i16(w, (int16_t)non_air);

    /* Uniform section -> single-value container. */
    bool uniform = true;
    for (size_t i = 1; i < 4096; i++)
        if (values[i] != values[0]) {
            uniform = false;
            break;
        }
    if (uniform) {
        write_container_single(w, values[0]);
        return;
    }

    /* Palette: distinct ids in order of first appearance. */
    uint32_t palette[MAX_PALETTE];
    size_t pal_len = 0;
    for (size_t i = 0; i < 4096; i++) {
        bool seen = false;
        for (size_t p = 0; p < pal_len; p++)
            if (palette[p] == values[i]) {
                seen = true;
                break;
            }
        if (!seen) {
            if (pal_len == MAX_PALETTE) {
                w->oom = true; /* can't happen for the flat world */
                return;
            }
            palette[pal_len++] = values[i];
        }
    }

    int bits = chunk_needed_bits((uint32_t)(pal_len - 1));
    if (bits < 4)
        bits = 4; /* blocks have a 4-bit floor; biomes don't */

    uint32_t indices[4096];
    for (size_t i = 0; i < 4096; i++)
        for (size_t p = 0; p < pal_len; p++)
            if (palette[p] == values[i]) {
                indices[i] = (uint32_t)p;
                break;
            }

    size_t n_longs = chunk_longs_needed(4096, bits);
    if (n_longs > MAX_SECTION_LONGS) {
        w->oom = true;
        return;
    }
    uint64_t longs[MAX_SECTION_LONGS];
    chunk_pack_bits(longs, indices, 4096, bits);

    wbuf_u8(w, (uint8_t)bits);
    wbuf_varint(w, (uint32_t)pal_len);
    for (size_t p = 0; p < pal_len; p++)
        wbuf_varint(w, palette[p]);
    wbuf_varint(w, (uint32_t)n_longs);
    for (size_t i = 0; i < n_longs; i++)
        wbuf_u64(w, longs[i]);
}

/* Biome sections: the flat world is plains everywhere — single value,
 * all 24 sections. (Biome containers cover a 4x4x4 grid = 64 values,
 * index (y<<4)|(z<<2)|x; irrelevant for single-value sections.) */
static void chunk_write_biome_section(wbuf *w)
{
    write_container_single(w, BIOME_PLAINS);
}

/* The chunkData blob: 24 interleaved (block + biome) section pairs,
 * bottom first, no tail (see chunk.h). The column's overlay edits are
 * gathered ONCE per build (one linear scan of the overlay — the v1
 * cost model from PLAN.md) and handed to every section. */
static void chunk_write_blob(wbuf *w, int cx, int cz)
{
    world_edit edits[WORLD_OVERLAY_MAX]; /* the cap bounds any column:
                                          * this gather never truncates */
    size_t n_edits = world_overlay_chunk_edits(cx, cz, edits,
                                               WORLD_OVERLAY_MAX);
    uint32_t values[4096];
    for (int sec = 0; sec < WORLD_SECTIONS; sec++) {
        chunk_write_block_section(w, cx, cz, sec, values, edits, n_edits);
        chunk_write_biome_section(w);
    }
}

/* ---------------- light ---------------- */

/* Section bitmask: bits `first`..`last` (inclusive) set. */
static uint64_t section_mask(int first, int last)
{
    uint64_t m = 0;
    for (int s = first; s <= last; s++)
        m |= 1ULL << s;
    return m;
}

/*
 * The section holding the grass block: (WORLD_SURFACE_Y - WORLD_MIN_Y)
 * / 16 = (64 + 64) / 16 = 8. It covers y 64..79 — grass at local y=0,
 * open sky above. (An earlier revision used 4 here, forgetting the -64
 * world offset: section 4 is y 0..15, pure stone.)
 */
#define SEC_SURFACE 8

/*
 * The topmost section vanilla lights. On the reference flat world the
 * light engine emits exactly two sections: the surface section and the
 * one air section directly above it. Capture-verified: fresh generation
 * and disk-loaded chunks are byte-identical, the state is stable over
 * a 10-minute hold, and the empty masks line up with [-1, T], T = 1.
 * See protocol/1.20.1-chunk-data.md for the full evidence.
 */
#define SEC_LIT_TOP (SEC_SURFACE + 1)

/*
 * Flat-world light — the exact wire shape the reference vanilla server
 * sends for a flat world (unchanged; the byte pins ride on it):
 *
 *   - Mask bit b refers to chunk section b-1: bit 0 is the virtual
 *     section below the world (-1), bit 1 is the bottom section
 *     (y=-64..-49). Capture-verified across every 1.20.1 capture.
 *   - sky light: sections SEC_SURFACE..SEC_LIT_TOP carry arrays — the
 *     surface section (light 0 on the grass layer, 15 in the air above)
 *     and the one air section over it (all 15). Everything above
 *     SEC_LIT_TOP is in NEITHER mask: vanilla's light engine stops
 *     there and the client renders the unlit upper air fine — that is
 *     exactly what a vanilla superflat world ships.
 *   - The empty masks cover the contiguous range [-1, T], T = topmost
 *     section with any light data (= SEC_LIT_TOP here), minus the
 *     sections of that type that carry arrays:
 *       emptySky:   sections -1..SEC_SURFACE-1  -> bits 0..8
 *       emptyBlock: sections -1..SEC_LIT_TOP    -> bits 0..10
 *   - block light: none anywhere (no light sources yet), so the block
 *     mask is empty and every section in [-1, T] lands in emptyBlock.
 *
 * Arrays are 2048 bytes, y-major indexing ((y<<8)|(z<<4)|x), so the
 * grass layer is the first 128 bytes. They go out in ascending section
 * order, one per set bit of the sky mask. Every layer is uniform, which
 * makes the within-byte nibble order moot (documented open question).
 */
static void chunk_write_light_flat(wbuf *w)
{
    /* sky mask: sections SEC_SURFACE..SEC_LIT_TOP -> bits +1 */
    wbuf_varint(w, 1);
    wbuf_u64(w, section_mask(SEC_SURFACE + 1, SEC_LIT_TOP + 1));

    wbuf_varint(w, 0); /* no block light */

    /* empty sky: sections -1..SEC_SURFACE-1 -> bits 0..SEC_SURFACE */
    wbuf_varint(w, 1);
    wbuf_u64(w, section_mask(0, SEC_SURFACE));

    /* empty block: sections -1..SEC_LIT_TOP -> bits 0..SEC_LIT_TOP+1 */
    wbuf_varint(w, 1);
    wbuf_u64(w, section_mask(0, SEC_LIT_TOP + 1));

    /* sky arrays: one per sky-mask bit, ascending section order */
    wbuf_varint(w, (uint32_t)(SEC_LIT_TOP - SEC_SURFACE + 1));
    for (int sec = SEC_SURFACE; sec <= SEC_LIT_TOP; sec++) {
        uint8_t arr[2048];
        wbuf_varint(w, (uint32_t)sizeof arr);
        if (sec == SEC_SURFACE) {
            memset(arr, 0x00, 128);               /* grass layer: light 0 */
            memset(arr + 128, 0xFF, 2048 - 128);  /* open sky: light 15 */
        } else {
            memset(arr, 0xFF, sizeof arr);        /* pure air: light 15 */
        }
        wbuf_bytes(w, arr, sizeof arr);
    }

    wbuf_varint(w, 0); /* no block-light arrays */
}

/*
 * Seeded-world light (Track A) — a plausible band model, not vanilla's
 * propagation engine:
 *
 *   - The lit band runs from sec_low (the section of the chunk's lowest
 *     column top) to sec_high (the highest). Column tops come from
 *     world_column_top: terrain, water surface, or treetop.
 *   - sky mask: sections sec_low..sec_high carry arrays; sections
 *     -1..sec_low-1 land in emptySky (all-solid underground, including
 *     cave sections — the client renders those dark, which is right);
 *     sections above sec_high are in NEITHER mask, exactly like the
 *     flat world's upper air — the wiki chunk-format page documents the
 *     client's fallback there (look above; the top section is fully
 *     bright), which is why unlit upper air renders fine.
 *   - array values: 15 where the cell is sky-exposed air (air above the
 *     column's top). WATER conducts skylight but dims it one step per
 *     block of depth below the surface (sea level), so the water band
 *     shades 15 -> 0 with depth instead of shipping one all-zero —
 *     pitch-black — section array (the reported "light level = 0 in the
 *     entire section" bug: an ocean/underwater chunk's water band used
 *     to be emitted entirely 0). 0 everywhere else — solid terrain, tree
 *     cells, and cave air. Cave air sits below the column top so it
 *     never lights up; vanilla propagates light into cave mouths, v1
 *     does not (documented cut).
 *   - block light: none anywhere (no light sources yet), so the block
 *     mask is empty and every section in [-1, sec_high] lands in
 *     emptyBlock — the flat world's shape, extended.
 *   - nibble packing per the wiki chunk-format page: even block indices
 *     take the low nibble of their byte, odd indices the high nibble
 *     (the flat world's uniform layers made this moot; seeded layers do
 *     not).
 */
static void chunk_write_light_seeded(wbuf *w, int cx, int cz)
{
    int tops[256]; /* column tops, indexed (z << 4) | x */
    int sec_low = WORLD_SECTIONS;
    int sec_high = 0;
    for (int lz = 0; lz < 16; lz++) {
        for (int lx = 0; lx < 16; lx++) {
            int top = world_column_top(cx * 16 + lx, cz * 16 + lz);
            tops[(lz << 4) | lx] = top;
            int s = (top - WORLD_MIN_Y) / 16;
            if (s < sec_low)
                sec_low = s;
            if (s > sec_high)
                sec_high = s;
        }
    }

    /* sky mask: sections sec_low..sec_high -> bits +1 */
    wbuf_varint(w, 1);
    wbuf_u64(w, section_mask(sec_low + 1, sec_high + 1));

    wbuf_varint(w, 0); /* no block light */

    /* empty sky: sections -1..sec_low-1 -> bits 0..sec_low */
    wbuf_varint(w, 1);
    wbuf_u64(w, section_mask(0, sec_low));

    /* empty block: sections -1..sec_high -> bits 0..sec_high+1 */
    wbuf_varint(w, 1);
    wbuf_u64(w, section_mask(0, sec_high + 1));

    /* sky arrays: one per sky-mask bit, ascending section order */
    wbuf_varint(w, (uint32_t)(sec_high - sec_low + 1));
    for (int sec = sec_low; sec <= sec_high; sec++) {
        uint8_t arr[2048];
        memset(arr, 0, sizeof arr);
        int base_y = WORLD_MIN_Y + sec * 16;
        for (int ly = 0; ly < 16; ly++) {
            int y = base_y + ly;
            for (int lz = 0; lz < 16; lz++) {
                for (int lx = 0; lx < 16; lx++) {
                    size_t j = (size_t)((ly << 8) | (lz << 4) | lx);
                    int blk = world_block_at(cx * 16 + lx, y, cz * 16 + lz);
                    int light = 0;
                    if (y > tops[(lz << 4) | lx] && blk == BL_AIR) {
                        light = 15; /* sky-exposed air: full skylight */
                    } else if (blk == BL_WATER) {
                        /* Water conducts skylight but dims one step per
                         * block of depth below the surface, so the water
                         * band shades 15 (surface) -> 0 (deep) instead of
                         * shipping one all-zero, pitch-black array. */
                        int d = WORLD_SEA_LEVEL - y;
                        light = (d >= 15) ? 0 : 15 - d;
                    }
                    if (light)
                        arr[j >> 1] |=
                            (uint8_t)(light << ((j & 1) ? 4 : 0));
                }
            }
        }
        wbuf_varint(w, (uint32_t)sizeof arr);
        wbuf_bytes(w, arr, sizeof arr);
    }

    wbuf_varint(w, 0); /* no block-light arrays */
}

static void chunk_write_light(wbuf *w, int cx, int cz)
{
    if (!world_is_seeded()) {
        chunk_write_light_flat(w);
        return;
    }
    chunk_write_light_seeded(w, cx, cz);
}

/* ---------------- the packet ---------------- */

void chunk_build(wbuf *w, int cx, int cz)
{
    wbuf_varint(w, 0x24);
    wbuf_i32(w, cx);
    wbuf_i32(w, cz);

    chunk_write_heightmaps(w, cx, cz);

    /* chunkData: VarInt byte length + bytes. Build into a scratch wbuf
     * first — the length isn't known until the blob is done. */
    wbuf blob;
    wbuf_init(&blob);
    chunk_write_blob(&blob, cx, cz);
    wbuf_varint(w, (uint32_t)blob.len);
    wbuf_bytes(w, blob.data, blob.len);
    wbuf_free(&blob);

    wbuf_varint(w, 0); /* zero block entities */

    chunk_write_light(w, cx, cz);
}
