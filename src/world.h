// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * world.h — the world model: flat by default, seeded on request (Track A).
 *
 * One pure function, world_block_at(): absolute (x, y, z) -> global
 * block-state id. No state, no generation, no persistence — the whole
 * world is a function of its coordinates. M3's job was "the terrain
 * renders", and a flat world is the cheapest honest way to prove the
 * chunk pipeline (serialization, streaming, lighting) end to end against
 * a real client; Track A (world_seed/world_type config keys) swaps the
 * flat generator for a seeded one — hills, caves, ores, trees, water at
 * sea level, beaches — behind the SAME function, so the chunk serializer
 * and the overlay need no changes.
 *
 * Flat stays the DEFAULT: the byte-exact flat pins (tests/test_chunk.c,
 * tests/test_m3_chunks.py) only hold while world_is_seeded() is false.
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

#include <stdbool.h>
#include <stdint.h>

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

/* Global block-state ids for the seeded generator's blocks (Track A).
 * Source: minecraft-data 1.20.1 defaultState ids — cross-verified this
 * session against the six capture-verified ids above (air 0, stone 1,
 * grass 9, dirt 10, bedrock 79, glass 519 all match the 1.20.1 snapshot,
 * so the id space is the real one). These ride chunk palettes verbatim. */
#define BL_WATER       80
#define BL_SAND        112
#define BL_GRAVEL      118
#define BL_GOLD_ORE    123
#define BL_IRON_ORE    125
#define BL_COAL_ORE    127
#define BL_OAK_LOG     131
#define BL_OAK_LEAVES  264
#define BL_DIAMOND_ORE 4274
#define BL_COPPER_ORE  21567

/* Global biome id: plains (1.20 numbering; capture-verified neighbors:
 * meadow=32, grove=25, deep_dark=10). */
#define BIOME_PLAINS 39

/* Sea level (1.20.1). Wiki ground truth (Terrain features page, fetched
 * 2026-12-20): "Air on altitude Y=63 and lower is replaced by water."
 * Water fills every air cell from just above the terrain up to Y=63. */
#define WORLD_SEA_LEVEL 63

/* The grass block's y. Everything at this y is grass; above is air. */
#define WORLD_SURFACE_Y 64

/*
 * Track A: the generator switch. world_configure() flips the world
 * between the flat default and the seeded generator; main.c calls it
 * once at startup from the world_type/world_seed config keys, and tests
 * call it directly. Everything else (chunk.c, the overlay, spawn) reads
 * world_block_at() and adapts — no other integration point exists.
 */
void world_configure(bool seeded, int64_t seed);
bool world_is_seeded(void);

/* The column's solid surface: the topmost solid block's y — the terrain
 * height on land, the seafloor in water columns. Flat world:
 * WORLD_SURFACE_Y everywhere. Used by spawn search and the heightmaps. */
int world_terrain_height(int x, int z);

/* The column's topmost non-air y: terrain, water surface, or treetop —
 * whichever is highest. Flat world: WORLD_SURFACE_Y everywhere. Used by
 * the seeded light bands. */
int world_column_top(int x, int z);

/* True when column (x, z) carries an oak trunk. Spawn search avoids
 * trunk columns; flat world: always false. */
bool world_column_has_tree(int x, int z);

/*
 * The block at absolute (x, y, z) as a global block-state id.
 *
 * Flat world (the default):
 *
 *   y = -64            bedrock
 *   y = -63 .. 56      stone
 *   y = 57 .. 63       dirt
 *   y = 64             grass_block
 *   y > 64 or y < -64  air
 *
 * x and z never matter — the world is flat in every direction.
 *
 * Seeded world (world_configure(true, seed)): see world.c for the full
 * layer story (bedrock gradient, terrain fbm, surface rules by depth,
 * ore bands, blob caves, oak trees, water at sea level).
 */
int world_block_at(int x, int y, int z);

#endif /* SLOPCRAFT_WORLD_H */
