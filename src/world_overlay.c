// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * world_overlay.c — the sparse edit layer. See world_overlay.h.
 *
 * One static array, three linear scans (set / at / chunk gather). The
 * scans are O(WORLD_OVERLAY_MAX) worst case; at the 4096-entry cap that
 * is a few microseconds per call, and calls happen per edit and per
 * chunk build — nowhere near hot enough to matter.
 */
#include "world_overlay.h"

static world_edit edits[WORLD_OVERLAY_MAX];
static size_t n_edits;

bool world_overlay_set(int x, int y, int z, uint32_t state)
{
    if (y < WORLD_MIN_Y || y >= WORLD_MAX_Y)
        return false; /* outside the world: nothing to edit */

    for (size_t i = 0; i < n_edits; i++) {
        if (edits[i].x == x && edits[i].y == y && edits[i].z == z) {
            edits[i].state = state; /* re-edit: replace in place */
            return true;
        }
    }
    if (n_edits == WORLD_OVERLAY_MAX)
        return false; /* full — caller logs; never drop silently */

    edits[n_edits].x = x;
    edits[n_edits].y = y;
    edits[n_edits].z = z;
    edits[n_edits].state = state;
    n_edits++;
    return true;
}

int world_overlay_at(int x, int y, int z)
{
    for (size_t i = 0; i < n_edits; i++)
        if (edits[i].x == x && edits[i].y == y && edits[i].z == z)
            return (int)edits[i].state;
    return -1;
}

size_t world_overlay_chunk_edits(int cx, int cz, world_edit *out, size_t max)
{
    /* Chunk columns extend into the negatives: [cx*16, cx*16+15]. The
     * bounds go through int64 so a near-INT32_MIN/MAX cx can't wrap. */
    int64_t min_x = (int64_t)cx * 16, min_z = (int64_t)cz * 16;
    size_t n = 0;
    for (size_t i = 0; i < n_edits && n < max; i++) {
        int64_t x = edits[i].x, z = edits[i].z;
        if (x >= min_x && x < min_x + 16 && z >= min_z && z < min_z + 16)
            out[n++] = edits[i];
    }
    return n;
}

int world_overlay_block_at(int x, int y, int z)
{
    int e = world_overlay_at(x, y, z);
    return e >= 0 ? e : world_block_at(x, y, z);
}
