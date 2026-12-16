// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * world.c — the flat world. See world.h for the layout and the id story.
 */
#include "world.h"

int world_block_at(int x, int y, int z)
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
