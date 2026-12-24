// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_worldgen.c — Track A: structural invariants of the seeded world
 * generator (src/world.c). No server, no serializer — the generator is a
 * pure function, so the tests are pure assertions on it.
 *
 * The flat DEFAULT path is pinned here too (the byte-exact flat suite —
 * test_chunk.c / test_m3_chunks.py — only holds while flat is the
 * default; these pins are the generator-side half of that guarantee).
 *
 * Seeded invariants, all deterministic per seed (seed 42 is the fixed
 * corpus — once green, always green):
 *
 *   1. determinism: same seed => identical blocks across reconfiguration;
 *      a different seed differs somewhere.
 *   2. layer monotonicity: bedrock floor -> jagged bedrock gradient ->
 *      stone core (with ores and cave air) -> dirt underlayer -> surface
 *      block by depth rule; nothing solid above the column top.
 *   3. water: columns below sea level carry water up to Y=63 (wiki:
 *      "air on altitude Y=63 and lower is replaced by water"), air above.
 *   4. ore bands: every ore sits in its depth band, in the stone region
 *      (y <= h-4, never the surface layers); all five ores appear.
 *   5. caves: cave air exists underground, bounded to [-56, h-4] —
 *      never breaching the surface or the bedrock gradient. Cave
 *      connectivity (ROADMAP test plan): flood-fill the underground
 *      air volume — caves are connected networks (a >= 1000-cell main
 *      network, >= 90% of cave air in components of >= 17 cells),
 *      not isolated single-cell pockets.
 *   6. trees: oak trunks stand on grass (h >= sea+3), trunk height 4..6,
 *      a canopy of leaves exists around the trunk top; no trees in water
 *      or the beach band.
 *   7. column helpers: world_column_top >= terrain height; water columns
 *      top out at sea level; tree columns at the trunk top.
 *
 * Build & run:  make test
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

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

/* Deterministic sample coordinates: no rand(), no order dependence. */
#define SAMPLE_N 5000
static int sx[SAMPLE_N], sz[SAMPLE_N];

static void init_samples(void)
{
    for (int i = 0; i < SAMPLE_N; i++) {
        sx[i] = (i * 73) % 128 - 64;
        sz[i] = (i * 151) % 128 - 64;
    }
}

int main(void)
{
    init_samples();

    /* ---- 1. Flat is the default: the generator-side pins. ---- */
    check(!world_is_seeded(), "flat is the default");
    check(world_block_at(0, -65, 0) == BL_AIR, "flat: below world is air");
    check(world_block_at(0, -64, 0) == BL_BEDROCK, "flat: y=-64 is bedrock");
    check(world_block_at(0, 56, 0) == BL_STONE, "flat: y=56 is stone");
    check(world_block_at(0, 63, 0) == BL_DIRT, "flat: y=63 is dirt");
    check(world_block_at(0, 64, 0) == BL_GRASS_BLOCK, "flat: y=64 is grass");
    check(world_block_at(0, 65, 0) == BL_AIR, "flat: y=65 is air");
    check(world_block_at(12345, 64, -999) == BL_GRASS_BLOCK,
          "flat: x/z never matter");
    check(world_terrain_height(7, -3) == WORLD_SURFACE_Y,
          "flat: terrain height is the surface everywhere");
    check(world_column_top(7, -3) == WORLD_SURFACE_Y,
          "flat: column top is the surface everywhere");
    check(!world_column_has_tree(7, -3), "flat: no trees anywhere");

    /* ---- 2. Seeded seed 42: determinism. ---- */
    world_configure(true, 42);
    check(world_is_seeded(), "world_configure(true, 42) seeds the world");

    static int recorded[SAMPLE_N];
    for (int i = 0; i < SAMPLE_N; i++)
        recorded[i] = world_block_at(sx[i], 60 + (i % 30), sz[i]);

    world_configure(true, 42); /* reconfigure: same seed */
    bool same = true;
    for (int i = 0; i < SAMPLE_N; i++)
        if (world_block_at(sx[i], 60 + (i % 30), sz[i]) != recorded[i]) {
            same = false;
            break;
        }
    check(same, "determinism: same seed => identical blocks");

    world_configure(true, 43); /* a different seed */
    bool differs = false;
    for (int i = 0; i < SAMPLE_N && !differs; i++)
        differs = world_block_at(sx[i], 60 + (i % 30), sz[i]) != recorded[i];
    check(differs, "a different seed changes the world somewhere");

    world_configure(true, 42); /* back to the fixed corpus */

    /* ---- 3. Layer monotonicity + surface rules (200 sample columns). ---- */
    long bad_bedrock = 0, bad_core = 0, bad_dirt = 0, bad_surface = 0;
    long bad_above = 0, water_cols = 0, land_cols = 0, beach_cols = 0;

    for (int i = 0; i < 200; i++) {
        int x = (i * 37) % 96 - 48;
        int z = (i * 91) % 96 - 48;
        int h = world_terrain_height(x, z);

        /* bedrock floor + jagged gradient */
        if (world_block_at(x, WORLD_MIN_Y, z) != BL_BEDROCK)
            bad_bedrock++;
        for (int y = WORLD_MIN_Y + 1; y <= WORLD_MIN_Y + 5; y++) {
            int b = world_block_at(x, y, z);
            if (b != BL_BEDROCK && b != BL_STONE)
                bad_bedrock++;
        }

        /* stone core: stone, ore, or cave air — never dirt/grass/etc. */
        for (int y = WORLD_MIN_Y + 6; y <= h - 4; y++) {
            int b = world_block_at(x, y, z);
            bool ok = (b == BL_STONE || b == BL_AIR ||
                       b == BL_COAL_ORE || b == BL_IRON_ORE ||
                       b == BL_COPPER_ORE || b == BL_GOLD_ORE ||
                       b == BL_DIAMOND_ORE);
            if (!ok)
                bad_core++;
        }

        /* dirt underlayer: three blocks under the surface */
        if (h - 3 > WORLD_MIN_Y + 5) {
            for (int y = h - 3; y <= h - 1; y++)
                if (world_block_at(x, y, z) != BL_DIRT)
                    bad_dirt++;
        }

        /* surface block by depth rule */
        int top = world_block_at(x, h, z);
        if (h < WORLD_SEA_LEVEL) {
            water_cols++;
            bool ok = (top == BL_SAND || top == BL_DIRT || top == BL_GRAVEL);
            if (!ok)
                bad_surface++;
            /* water fills up to sea level; air above it (no trees under
             * water: trees need h >= sea+3) */
            for (int y = h + 1; y <= WORLD_SEA_LEVEL; y++)
                if (world_block_at(x, y, z) != BL_WATER)
                    bad_surface++;
            if (world_block_at(x, WORLD_SEA_LEVEL + 1, z) != BL_AIR)
                bad_surface++;
        } else {
            land_cols++;
            if (h == WORLD_SEA_LEVEL) {
                beach_cols++;
                if (top != BL_SAND)
                    bad_surface++;
            } else {
                if (top != BL_GRASS_BLOCK)
                    bad_surface++;
            }
            /* nothing solid above the column top — except tree blocks:
             * world_column_top covers the column's OWN tree, but a
             * neighbor's canopy (and the 3x3 cap over a trunk) can put
             * leaves above this column's top. Any other solid block up
             * there would be a generator bug. */
            int ct = world_column_top(x, z);
            for (int y = ct + 1; y <= ct + 10 && y < WORLD_MAX_Y; y++) {
                int b = world_block_at(x, y, z);
                if (b != BL_AIR && b != BL_OAK_LEAVES)
                    bad_above++;
            }
        }
    }
    check(bad_bedrock == 0, "bedrock floor + jagged gradient hold");
    check(bad_core == 0, "stone core holds (stone/ore/cave air only)");
    check(bad_dirt == 0, "dirt underlayer holds (3 blocks)");
    check(bad_surface == 0, "surface rules hold (grass/sand/water/gravel/dirt)");
    check(bad_above == 0, "nothing solid above the column top");
    check(water_cols > 0, "sample contains water columns");
    check(land_cols > 0, "sample contains land columns");
    check(beach_cols > 0, "sample contains beach-band columns");

    /* ---- 4. Ore bands (a 96x96x112 underground volume). ---- */
    long n_coal = 0, n_iron = 0, n_copper = 0, n_gold = 0, n_diamond = 0;
    long bad_band = 0, bad_surface_ore = 0;
    for (int x = -48; x < 48; x++) {
        for (int z = -48; z < 48; z++) {
            int h = world_terrain_height(x, z);
            for (int y = WORLD_MIN_Y + 6; y <= h - 4; y++) {
                int b = world_block_at(x, y, z);
                switch (b) {
                case BL_COAL_ORE:
                    n_coal++;
                    if (y > 60) bad_band++;
                    break;
                case BL_IRON_ORE:
                    n_iron++;
                    if (y > 32) bad_band++;
                    break;
                case BL_COPPER_ORE:
                    n_copper++;
                    if (y > 24) bad_band++;
                    break;
                case BL_GOLD_ORE:
                    n_gold++;
                    if (y > 0) bad_band++;
                    break;
                case BL_DIAMOND_ORE:
                    n_diamond++;
                    if (y > -16) bad_band++;
                    break;
                default:
                    break;
                }
            }
            /* ores never in the surface or dirt layers */
            int surf = world_block_at(x, h, z);
            if (surf == BL_COAL_ORE || surf == BL_IRON_ORE ||
                surf == BL_COPPER_ORE || surf == BL_GOLD_ORE ||
                surf == BL_DIAMOND_ORE)
                bad_surface_ore++;
            for (int y = h - 3; y <= h - 1; y++) {
                int b = world_block_at(x, y, z);
                if (b == BL_COAL_ORE || b == BL_IRON_ORE ||
                    b == BL_COPPER_ORE || b == BL_GOLD_ORE ||
                    b == BL_DIAMOND_ORE)
                    bad_surface_ore++;
            }
        }
    }
    check(bad_band == 0, "every ore sits in its depth band");
    check(bad_surface_ore == 0, "ores never in the surface/dirt layers");
    check(n_coal > 0 && n_iron > 0 && n_copper > 0 && n_gold > 0 &&
          n_diamond > 0, "all five ores appear (seed 42)");

    /* ---- 5. Caves: existence + bounds. ---- */
    long cave_cells = 0, bad_cave = 0;
    for (int x = -48; x < 48; x++) {
        for (int z = -48; z < 48; z++) {
            int h = world_terrain_height(x, z);
            for (int y = WORLD_MIN_Y + 6; y <= h - 1; y++) {
                if (world_block_at(x, y, z) != BL_AIR)
                    continue;
                /* underground air = cave air: bounded, never breaching */
                if (y < -56 || y > h - 4) {
                    /* y in [h-3, h-1] air would be a surface breach;
                     * y < -56 would be inside the bedrock gradient */
                    bad_cave++;
                } else {
                    cave_cells++;
                }
            }
        }
    }
    check(cave_cells > 0, "caves exist underground (seed 42)");
    check(bad_cave == 0, "cave air stays in [-56, h-4] — no breaches");

    /* ---- 5b. Cave connectivity (ROADMAP test plan): flood-fill the
     * underground cave-air volume with a 26-neighborhood. The bar is
     * "connected networks, not isolated pockets": a largest component
     * of >= 1000 cells, and >= 90% of all cave air belonging to
     * components of >= 17 cells. Threshold carving does leave small
     * pockets — they must stay a small minority. Seed 42 measures:
     * largest component 5970 cells, ~99.5% of cave air networked. */
    #define CG 96 /* the sample region is [-48, 47] in x and z */
    #define CY0 (WORLD_MIN_Y + 6)
    static int ch[CG * CG];
    int cave_max_y = CY0;
    for (int x = -48; x < 48; x++)
        for (int z = -48; z < 48; z++) {
            int h = world_terrain_height(x, z);
            ch[(x + 48) * CG + (z + 48)] = h;
            if (h - 4 > cave_max_y)
                cave_max_y = h - 4;
        }
    int cd = cave_max_y - CY0 + 1; /* y values CY0..cave_max_y */
    size_t ccells = (size_t)CG * CG * cd;
    unsigned char *cg = calloc(ccells, 1);
    unsigned char *cs = calloc(ccells, 1);
    int *cst = malloc(ccells * sizeof(int));
    check(cg && cs && cst, "cave connectivity grids allocated");
    if (cg && cs && cst) {
        long total_air = 0, biggest = 0, net_air = 0;
        for (int x = -48; x < 48; x++)
            for (int z = -48; z < 48; z++) {
                int h = ch[(x + 48) * CG + (z + 48)];
                for (int y = CY0; y <= h - 4; y++)
                    if (world_block_at(x, y, z) == BL_AIR) {
                        cg[((x + 48) * CG + (z + 48)) * cd + (y - CY0)] = 1;
                        total_air++;
                    }
            }
        for (size_t i = 0; i < ccells; i++) {
            if (!cg[i] || cs[i])
                continue;
            long sz = 0, sp = 0;
            cst[sp++] = (int)i;
            cs[i] = 1;
            while (sp) {
                int v = cst[--sp];
                int yy = v % cd, t = v / cd, zz = t % CG, xx = t / CG;
                sz++;
                for (int dx = -1; dx <= 1; dx++)
                    for (int dz = -1; dz <= 1; dz++)
                        for (int dy = -1; dy <= 1; dy++) {
                            if (!dx && !dy && !dz)
                                continue;
                            int nx = xx + dx, nz = zz + dz, ny = yy + dy;
                            if (nx < 0 || nx >= CG || nz < 0 || nz >= CG ||
                                ny < 0 || ny >= cd)
                                continue;
                            int ni = (nx * CG + nz) * cd + ny;
                            if (!cg[ni] || cs[ni])
                                continue;
                            cs[ni] = 1;
                            cst[sp++] = ni;
                        }
            }
            if (sz > biggest)
                biggest = sz;
            if (sz >= 17)
                net_air += sz;
        }
        check(biggest >= 1000,
              "cave connectivity: a >= 1000-cell main network exists");
        check(net_air * 10 >= total_air * 9,
              "cave connectivity: >= 90% of cave air is networked "
              "(components of >= 17 cells — pockets stay a minority)");
        free(cg);
        free(cs);
        free(cst);
    }

    /* ---- 6. Trees: trunks on grass, canopy present, height 4..6. ---- */
    long tree_cols = 0, bad_tree = 0, bad_canopy = 0, bad_height = 0;
    for (int x = -48; x < 48; x++) {
        for (int z = -48; z < 48; z++) {
            if (!world_column_has_tree(x, z))
                continue;
            tree_cols++;
            int h = world_terrain_height(x, z);
            if (h < WORLD_SEA_LEVEL + 3) {
                bad_tree++; /* trees never on beaches or underwater */
                continue;
            }
            if (world_block_at(x, h, z) != BL_GRASS_BLOCK)
                bad_tree++; /* trunk stands on grass */

            /* find the trunk: scan up from h+1 for logs */
            int trunk_top = 0;
            for (int y = h + 1; y <= h + 12; y++) {
                int b = world_block_at(x, y, z);
                if (b == BL_OAK_LOG) {
                    trunk_top = y;
                } else if (b == BL_AIR && trunk_top) {
                    break; /* trunk ended */
                }
            }
            if (!trunk_top) {
                bad_tree++;
                continue;
            }
            int th = trunk_top - h;
            if (th < 4 || th > 6)
                bad_height++;

            /* the leaf cap directly above the trunk top — the own-column
             * branch of tree_block_at. Regression: this cell used to be
             * left as air (the canopy scan below skips the trunk column,
             * so the cap was never checked). */
            if (world_block_at(x, trunk_top + 1, z) != BL_OAK_LEAVES)
                bad_canopy++;

            /* a canopy of leaves exists around the trunk top */
            bool leaves = false;
            for (int dy = -1; dy <= 1 && !leaves; dy++)
                for (int dx = -2; dx <= 2 && !leaves; dx++)
                    for (int dz = -2; dz <= 2 && !leaves; dz++) {
                        if (dx == 0 && dz == 0)
                            continue; /* trunk column */
                        if (world_block_at(x + dx, trunk_top + dy, z + dz) ==
                            BL_OAK_LEAVES)
                            leaves = true;
                    }
            if (!leaves)
                bad_canopy++;
        }
    }
    check(tree_cols > 0, "trees exist (seed 42)");
    check(bad_tree == 0, "trunks stand on grass, h >= sea+3");
    check(bad_height == 0, "trunk heights are 4..6");
    check(bad_canopy == 0, "every trunk has a leaf canopy");

    /* ---- 7. Column helpers. ---- */
    long bad_top = 0;
    for (int i = 0; i < 200; i++) {
        int x = (i * 37) % 96 - 48;
        int z = (i * 91) % 96 - 48;
        int h = world_terrain_height(x, z);
        int ct = world_column_top(x, z);
        if (ct < h)
            bad_top++;
        if (h < WORLD_SEA_LEVEL && ct != WORLD_SEA_LEVEL)
            bad_top++; /* water columns top out at sea level */
        if (h >= WORLD_SEA_LEVEL && !world_column_has_tree(x, z) &&
            ct != h)
            bad_top++; /* treeless land columns top at the terrain */
    }
    check(bad_top == 0, "column tops: terrain / sea level / treetop");

    /* ---- 8. Flat comes back: the default is restorable. ---- */
    world_configure(false, 0);
    check(!world_is_seeded(), "world_configure(false, 0) restores flat");
    check(world_block_at(0, 64, 0) == BL_GRASS_BLOCK,
          "flat pins hold after reconfiguration");
    check(world_terrain_height(12, -5) == WORLD_SURFACE_Y,
          "flat terrain helper holds after reconfiguration");

    printf("%d checks, %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}