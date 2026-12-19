// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * chunk.h — the 0x24 Chunk Data packet serializer for the flat world.
 *
 * The wire format is pinned (and the reasoning documented) in
 * protocol/1.20.1-chunk-data.md — read that first. The short version:
 *
 *   - chunkData = 24 interleaved (block section + biome section) pairs,
 *     bottom section first, and NOTHING after them. Vanilla appends a
 *     12-13 byte all-zero tail (MC-131684-style over-reported size);
 *     clients parse a fixed 24 sections and skip the slack, so we omit
 *     the tail entirely.
 *   - Each block section: i16 BE non-air count + a container. Biome
 *     sections: a container only, over a 4x4x4 grid (64 values).
 *   - Containers: single-value (bits byte 0), or indirect palette
 *     (bits 4..8 for blocks). Values pack LSB-first within 64-bit longs,
 *     floor(64/bits) per long, never straddling; longs go out big-endian.
 *   - Block index in a section: (y<<8)|(z<<4)|x. Palette entries are
 *     global block-state ids.
 *   - Heightmaps: MOTION_BLOCKING + WORLD_SURFACE, LongArray[37] each,
 *     9 bits per column value, 7 per long, LSB-first, biased +64 (the
 *     overworld's minimum build height).
 *   - Light: four section bitmasks + per-section 2048-byte nibble
 *     arrays. Mask bit b refers to chunk section b-1 (bit 0 = the
 *     virtual section below the world). The flat world lights the
 *     surface section + the one air section above it and leaves the
 *     rest of the column in neither mask — the exact shape vanilla
 *     superflat ships.
 */
#ifndef SLOPCRAFT_CHUNK_H
#define SLOPCRAFT_CHUNK_H

#include <stddef.h>
#include <stdint.h>

#include "protocol.h"

/*
 * Build a complete Chunk Data packet (packet-id VarInt 0x24 + full body)
 * for chunk column (cx, cz) into w. Check w->oom once at the end, per
 * the wbuf contract. The packet is a pure function of (cx, cz) and the
 * world overlay (M4b edits) — the flat generator itself is stateless,
 * but player edits ride on top (world_overlay.h) and every build
 * reflects them.
 */
void chunk_build(wbuf *w, int cx, int cz);

/*
 * The bit-packing primitives, exposed for tests/test_chunk.c:
 *
 * chunk_longs_needed: how many 64-bit longs hold `count` values at
 * `bits` bits each (ceil(count / floor(64/bits))).
 *
 * chunk_pack_bits: pack `count` values (each < 2^bits) into out[0..n),
 * LSB-first within each long, floor(64/bits) values per long, values
 * never straddling a long (each long pads its unused high bits).
 * out must have room for chunk_longs_needed(count, bits) longs.
 */
size_t chunk_longs_needed(size_t count, int bits);
void   chunk_pack_bits(uint64_t *out, const uint32_t *values,
                       size_t count, int bits);

/* Bits needed to represent palette index v: 32 - clz32(v), v=0 -> 0.
 * Block palettes use max(4, needed_bits(len-1)); biome palettes have no
 * 4-bit floor (captures show biome bits of 1 and 2). */
int chunk_needed_bits(uint32_t v);

#endif /* SLOPCRAFT_CHUNK_H */
