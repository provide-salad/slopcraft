// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * world.h — the world model. M3: an infinite flat world.
 *
 * One pure function, world_block_at(): absolute (x, y, z) -> global
 * block-state id. No state, no generation, no persistence — the whole
 * world is a lookup table of five blocks. This is deliberately tiny:
 * M3's job is "the terrain renders", and a flat world is the cheapest
 * honest way to prove the chunk pipeline (serialization, streaming,
 * lighting) end to end against a real client.
 *
 * Block-state ids are the GLOBAL 1.20.1 ids (what chunk palettes carry,
 * what minecraft-data's blocks.json calls defaultState/minStateId —
 * capture-verified: bedrock=79 turns up verbatim in real palettes).
 * They are NOT the small per-block "block ids" (stone is block id 1 but
 * state id 1; dirt is block id 9 but state id 10; grass_block's snowy
 * state is 9). Getting this wrong renders the wrong blocks or crashes
 * the client's palette lookup.
 */
#ifndef SLOPCRAFT_WORLD_H
#define SLOPCRAFT_WORLD_H

/* Overworld vertical bounds (1.20.1): sections 0..23 cover -64..319. */
#define WORLD_MIN_Y    (-64)
#define WORLD_MAX_Y    320 /* exclusive — highest block y is 319 */
#define WORLD_SECTIONS 24  /* (WORLD_MAX_Y - WORLD_MIN_Y) / 16 */

/* Global block-state ids for the flat world's five blocks. */
#define BL_AIR         0
#define BL_STONE       1
#define BL_GRASS_BLOCK 9  /* grass_block, snowy=false (states 8..9) */
#define BL_DIRT        10
#define BL_BEDROCK     79

/* Global biome id: plains (1.20 numbering; capture-verified neighbors:
 * meadow=32, grove=25, deep_dark=10). */
#define BIOME_PLAINS 39

/* The grass block's y. Everything at this y is grass; above is air. */
#define WORLD_SURFACE_Y 64

/*
 * The block at absolute (x, y, z) as a global block-state id.
 *
 *   y = -64            bedrock
 *   y = -63 .. 56      stone
 *   y = 57 .. 63       dirt
 *   y = 64             grass_block
 *   y > 64 or y < -64  air
 *
 * x and z never matter — the world is flat in every direction.
 */
int world_block_at(int x, int y, int z);

#endif /* SLOPCRAFT_WORLD_H */
