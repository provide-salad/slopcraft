// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * world.c — the world model: flat by default, seeded on request (Track A).
 *
 * Flat path: the original M3 generator, byte-for-byte unchanged — the
 * pinned flat chunks (tests/test_chunk.c, tests/test_m3_chunks.py) only
 * hold while world_is_seeded() is false.
 *
 * Seeded path: a deterministic generator built from one pure idea —
 * every block is a function of its absolute coordinates and the world
 * seed, via a splitmix64-style hash. No state, no chunk caches, no
 * persistence: world_block_at() is still the single function the chunk
 * serializer consumes, and the overlay still sits on top of it.
 *
 * Ground truth (the ROADMAP's bar is "plausible", not byte-exact):
 *   - sea level Y=63: "Air on altitude Y=63 and lower is replaced by
 *     water" (minecraft.wiki Terrain features, fetched 2026-12-20).
 *   - block-state ids: minecraft-data 1.20.1 defaultState ids,
 *     cross-verified against the six capture-verified ids in world.h.
 *   - surface rules (grass/dirt on land, sand at the shore, gravel in
 *     deep water), the bedrock gradient, oak trees, ore bands and blob
 *     caves: plausible shapes documented here, not vanilla's exact
 *     algorithms.
 *
 * v1 scope cuts (docs/ROADMAP.md Track A): no structures, single plains
 * biome, no rivers/lakes carving, no lava level, no world border.
 */
#include "world.h"

#include <stdint.h>

/* ---------------- configuration ---------------- */

static int64_t g_seed = 0;
static bool g_seeded = false;

void world_configure(bool seeded, int64_t seed)
{
    g_seeded = seeded;
    g_seed = seed;
}

bool world_is_seeded(void)
{
    return g_seeded;
}

/* ---------------- deterministic hash ---------------- */

/* splitmix64's finalizer: a well-mixed 64-bit avalanche of one input. */
static uint64_t mix64(uint64_t v)
{
    v += 0x9E3779B97F4A7C15ULL;
    v = (v ^ (v >> 30)) * 0xBF58476D1CE4E5B9ULL;
    v = (v ^ (v >> 27)) * 0x94D049BB133111EBULL;
    return v ^ (v >> 31);
}

/*
 * hash3: a well-mixed 32-bit value of (x, y, z, salt). Negative
 * coordinates are safe: the int32 -> uint32 cast is defined wraparound,
 * and every consumer treats the result as an unsigned mix, never as a
 * signed quantity. Same seed => same value, always (the determinism
 * contract the chunk bytes ride on).
 */
static uint32_t hash3(int x, int y, int z, int64_t salt)
{
    uint64_t h = (uint64_t)salt;
    h = mix64(h ^ ((uint64_t)(uint32_t)x * 0x9E3779B97F4A7C15ULL));
    h = mix64(h ^ ((uint64_t)(uint32_t)y * 0x85EBCA77B628A327ULL));
    h = mix64(h ^ ((uint64_t)(uint32_t)z * 0xC2B2AE3D27D4EB4FULL));
    return (uint32_t)h;
}

/* hash3 as a float in [0, 1). */
static double hash01(int x, int y, int z, int64_t salt)
{
    return (double)hash3(x, y, z, salt) / 4294967296.0;
}

/* ---------------- value noise ---------------- */

/* Smoothstep easing on the cell fraction — the classic value-noise
 * corner blend. */
static double smoothstep(double t)
{
    return t * t * (3.0 - 2.0 * t);
}

/*
 * vnoise2/vnoise3: bilinear/trilinear interpolation of hash01 over a
 * power-of-two lattice (cell size 1<<k), output in [0, 1]. The lattice
 * coordinate uses >> k — arithmetic shift is gcc's floor division for
 * negatives (the build is gcc-only: -std=c11 -D_GNU_SOURCE, zero-warning
 * -Wall -Wextra -Wpedantic). The fraction is the low-k-bits remainder
 * x & ((1<<k)-1): algebraically identical to the shifted-back remainder
 * x - (x>>k)<<k, but it never left-shifts a negative value, which is UB.
 * (The UBSan gate caught exactly that shift — PLAN.md, 2026-12-21.) Either
 * way, negative coordinates interpolate correctly.
 */
static double vnoise2(int x, int z, int k, int64_t salt)
{
    int gx = x >> k;
    int gz = z >> k;
    double fx = smoothstep((double)(x & ((1 << k) - 1)) / (double)(1 << k));
    double fz = smoothstep((double)(z & ((1 << k) - 1)) / (double)(1 << k));
    double a = hash01(gx,     0, gz,     salt);
    double b = hash01(gx + 1, 0, gz,     salt);
    double c = hash01(gx,     0, gz + 1, salt);
    double d = hash01(gx + 1, 0, gz + 1, salt);
    double ab = a + (b - a) * fx;
    double cd = c + (d - c) * fx;
    return ab + (cd - ab) * fz;
}

static double vnoise3(int x, int y, int z, int k, int64_t salt)
{
    int gx = x >> k, gy = y >> k, gz = z >> k;
    double fx = smoothstep((double)(x & ((1 << k) - 1)) / (double)(1 << k));
    double fy = smoothstep((double)(y & ((1 << k) - 1)) / (double)(1 << k));
    double fz = smoothstep((double)(z & ((1 << k) - 1)) / (double)(1 << k));
    double c000 = hash01(gx,     gy,     gz,     salt);
    double c100 = hash01(gx + 1, gy,     gz,     salt);
    double c010 = hash01(gx,     gy + 1, gz,     salt);
    double c110 = hash01(gx + 1, gy + 1, gz,     salt);
    double c001 = hash01(gx,     gy,     gz + 1, salt);
    double c101 = hash01(gx + 1, gy,     gz + 1, salt);
    double c011 = hash01(gx,     gy + 1, gz + 1, salt);
    double c111 = hash01(gx + 1, gy + 1, gz + 1, salt);
    double x00 = c000 + (c100 - c000) * fx;
    double x10 = c010 + (c110 - c010) * fx;
    double x01 = c001 + (c101 - c001) * fx;
    double x11 = c011 + (c111 - c011) * fx;
    double y0 = x00 + (x10 - x00) * fy;
    double y1 = x01 + (x11 - x01) * fy;
    return y0 + (y1 - y0) * fz;
}

/* ---------------- terrain ---------------- */

/*
 * terrain_height: the column's solid surface y. Three octaves of value
 * noise around base 67, amplitude 14 — hills in the 53..81 band. The
 * base sits a few blocks above sea level (63) so water and the beach
 * land in the distribution's tails rather than its dense middle:
 * roughly a seventh water, a fourteenth beach, most of the world land
 * (the ROADMAP's bar is "plausible", and an endless sand coast is not).
 * Truncation toward zero is deterministic and documented; the clamp
 * keeps heights inside the buildable world with room for a 3-block
 * surface layer and the cave roof.
 */
#define TERRAIN_BASE 67
#define TERRAIN_AMP  14

static int terrain_height(int x, int z)
{
    double n = 0.65 * (2.0 * vnoise2(x, z, 6, g_seed) - 1.0)
             + 0.25 * (2.0 * vnoise2(x, z, 3, g_seed + 101) - 1.0)
             + 0.10 * (2.0 * vnoise2(x, z, 1, g_seed + 202) - 1.0);
    int h = TERRAIN_BASE + (int)(TERRAIN_AMP * n);
    if (h < WORLD_MIN_Y + 8)
        h = WORLD_MIN_Y + 8;
    if (h > WORLD_MAX_Y - 16)
        h = WORLD_MAX_Y - 16;
    return h;
}

/* ---------------- trees ---------------- */

/*
 * Oak placement: 1 column in TREE_ODD of grassy land (h >= sea + 3, so
 * no trees on beaches or underwater) carries an oak; trunk height 4..6.
 * tree_at reports the trunk's base and top y. The canopy is stylized,
 * not vanilla's exact shape (see tree_block_at).
 */
#define TREE_SALT 303
#define TREE_ODD  48

static bool tree_at(int x, int z, int *base, int *top)
{
    uint32_t r = hash3(x, 0, z, TREE_SALT);
    if (r % TREE_ODD != 0)
        return false;
    int h = terrain_height(x, z);
    if (h < WORLD_SEA_LEVEL + 3)
        return false;
    *base = h + 1;
    *top = h + 4 + (int)((r / TREE_ODD) % 3);
    return true;
}

/*
 * The tree overlay: a cell that terrain says is air may be claimed by a
 * nearby oak. Trunks win over leaves (a trunk column's own canopy cells
 * are log). Canopy: 5x5 (corners cut) at the top two trunk layers, 3x3
 * one layer above — a plausible oak silhouette. Leaves only ever replace
 * air: tree_block_at is called only when the terrain cell is air, so
 * water and solid terrain under a canopy stay untouched.
 */
static int tree_block_at(int x, int y, int z)
{
    bool trunk = false, canopy = false;
    for (int dx = -2; dx <= 2; dx++) {
        for (int dz = -2; dz <= 2; dz++) {
            int base, top;
            if (!tree_at(x + dx, z + dz, &base, &top))
                continue;
            if (dx == 0 && dz == 0) {
                if (y >= base && y <= top)
                    trunk = true;
                else if (y == top + 1)
                    canopy = true; /* the leaf cap directly above the
                                    * trunk — the trunk column's own top */
                continue;
            }
            int adx = dx < 0 ? -dx : dx;
            int adz = dz < 0 ? -dz : dz;
            if ((y == top - 1 || y == top) && adx <= 2 && adz <= 2 &&
                !(adx == 2 && adz == 2))
                canopy = true;
            else if (y == top + 1 && adx <= 1 && adz <= 1)
                canopy = true;
        }
    }
    if (trunk)
        return BL_OAK_LOG;
    if (canopy)
        return BL_OAK_LEAVES;
    return BL_AIR;
}

/* ---------------- ores and caves ---------------- */

/*
 * Ore bands (v1, approximate — not vanilla's vein algorithms): each ore
 * is an independent per-cell roll; first match wins, rarest and deepest
 * first, so a cell never carries two ores. Bands are depth-gated:
 * diamond deepest, coal highest.
 */
static int ore_at(int x, int y, int z)
{
    if (y <= -16 && hash3(x, y, z, g_seed + 505) % 100 == 0)
        return BL_DIAMOND_ORE;   /* 1%  */
    if (y <= 0 && hash3(x, y, z, g_seed + 506) % 50 == 0)
        return BL_GOLD_ORE;      /* 2%  */
    if (y <= 24 && hash3(x, y, z, g_seed + 507) % 25 == 0)
        return BL_COPPER_ORE;    /* 4%  */
    if (y <= 32 && hash3(x, y, z, g_seed + 508) % 20 == 0)
        return BL_IRON_ORE;      /* 5%  */
    if (y <= 60 && hash3(x, y, z, g_seed + 509) % 14 == 0)
        return BL_COAL_ORE;      /* ~7% */
    return BL_STONE;
}

/*
 * Caves: blob caves from a 3D value noise (8-block lattice), carved to
 * air wherever the noise exceeds the threshold — below a 3-block roof
 * (y <= h-4) and above the bedrock gradient (y >= CAVE_MIN_Y). Plausible
 * pockets and tunnels, not vanilla's spaghetti/carve generators; v1
 * scope cut per the ROADMAP (no river/lake carving, so no surface
 * breaches either).
 */
#define CAVE_SALT      606
#define CAVE_THRESHOLD 0.78
#define CAVE_MIN_Y     (-56)

static bool cave_at(int x, int y, int z)
{
    return vnoise3(x, y, z, 3, g_seed + CAVE_SALT) > CAVE_THRESHOLD;
}

/* ---------------- the flat generator (unchanged) ---------------- */

static int flat_block_at(int x, int y, int z)
{
    (void)x;
    (void)z; /* flat world: no horizontal structure */

    if (y < WORLD_MIN_Y)
        return BL_AIR;            /* below the world */
    if (y == WORLD_MIN_Y)
        return BL_BEDROCK;        /* the one bedrock layer */
    if (y > WORLD_SURFACE_Y)
        return BL_AIR;            /* open sky */
    if (y == WORLD_SURFACE_Y)
        return BL_GRASS_BLOCK;    /* the surface */
    if (y >= WORLD_SURFACE_Y - 7)
        return BL_DIRT;           /* 57..63 */
    return BL_STONE;              /* -63..56 */
}

/* ---------------- the public lookup ---------------- */

int world_block_at(int x, int y, int z)
{
    if (!g_seeded)
        return flat_block_at(x, y, z);

    if (y < WORLD_MIN_Y || y >= WORLD_MAX_Y)
        return BL_AIR;

    /* Bedrock: the floor layer, plus a jagged gradient up to Y=-59
     * (75% fill — plausible raggedness, not vanilla's exact shape). */
    if (y == WORLD_MIN_Y)
        return BL_BEDROCK;
    if (y <= WORLD_MIN_Y + 5) /* -63..-59 */
        return (hash3(x, y, z, g_seed + 404) & 3u) != 0u
                   ? BL_BEDROCK
                   : BL_STONE;

    int h = terrain_height(x, z);

    if (y > h) {
        /* Above the column's solid surface: sea water fills every cell
         * up to sea level; higher is open sky — which trees may claim. */
        if (y <= WORLD_SEA_LEVEL)
            return BL_WATER;
        return tree_block_at(x, y, z);
    }

    /* Solid column. */
    int block;
    if (y == h) {
        if (h < WORLD_SEA_LEVEL) {
            /* Submerged: sand in the shallows, dirt mid-depth, gravel
             * in the deep (wiki surface rules, v1 approximation). */
            block = (h >= WORLD_SEA_LEVEL - 3) ? BL_SAND
                  : (h >= WORLD_SEA_LEVEL - 9) ? BL_DIRT
                  : BL_GRAVEL;
        } else if (h == WORLD_SEA_LEVEL) {
            block = BL_SAND; /* the beach: the single water-edge block
                              * (y=63) — a narrow sandy ring at the
                              * shoreline, like vanilla's, not a wide
                              * sandy shelf */
        } else {
            block = BL_GRASS_BLOCK;
        }
    } else if (y >= h - 3) {
        block = BL_DIRT; /* three layers under every surface */
    } else {
        block = ore_at(x, y, z);
        /* Caves carve stone and ore to air. */
        if (y >= CAVE_MIN_Y && y <= h - 4 && cave_at(x, y, z))
            return BL_AIR;
    }
    return block;
}

/* ---------------- column helpers (spawn + heightmaps + light) ---------------- */

int world_terrain_height(int x, int z)
{
    return g_seeded ? terrain_height(x, z) : WORLD_SURFACE_Y;
}

int world_column_top(int x, int z)
{
    if (!g_seeded)
        return WORLD_SURFACE_Y;
    int h = terrain_height(x, z);
    int top = h;
    if (h < WORLD_SEA_LEVEL)
        top = WORLD_SEA_LEVEL; /* the water surface tops out at sea level */
    int base, tt;
    if (tree_at(x, z, &base, &tt) && tt + 1 > top)
        top = tt + 1; /* the leaf cap sits one above the trunk top */
    return top;
}

bool world_column_has_tree(int x, int z)
{
    if (!g_seeded)
        return false;
    int base, top;
    return tree_at(x, z, &base, &top);
}