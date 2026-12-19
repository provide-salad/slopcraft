// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * world_overlay.h — sparse block edits on top of the stateless flat
 * generator (M4b: block place/break).
 *
 * The flat world (world.c) is a pure function — infinite, stateless,
 * identical everywhere. Players change it: breaking the grass under
 * spawn has to stay broken when the chunk is re-serialized for a new
 * joiner, a re-center, or a window growth. The overlay is that delta:
 * a growable array of edited positions, consulted by the chunk
 * serializer before it emits a section (chunk.c) and by the edit
 * handlers in packets.c for dedupe ("already air? say nothing").
 *
 * v1 shape, per PLAN.md: linear scans, in-memory only (no persistence —
 * edits live as long as the process; "survives re-login" means across
 * connections, not restarts). The upgrade path if it ever matters is a
 * hash bucket per chunk column; at toy scale a 4096-entry linear scan
 * per chunk build is invisible next to the serialization itself.
 */
#ifndef SLOPCRAFT_WORLD_OVERLAY_H
#define SLOPCRAFT_WORLD_OVERLAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "world.h"

/* Hard cap on total edits. The chunk serializer gathers a whole chunk's
 * edits into an array of this size, so the cap is also what guarantees
 * that gather can never truncate — a full overlay rejects new edits
 * (world_overlay_set returns false) instead of silently dropping them. */
#define WORLD_OVERLAY_MAX 4096

/* One edited position. `state` is a GLOBAL block-state id (the palette
 * space — same ids world.h's BL_* constants and the chunk palettes use). */
typedef struct {
    int32_t  x, y, z; /* absolute block coordinates */
    uint32_t state;
} world_edit;

/*
 * Register an edit at absolute (x, y, z). Replaces any existing edit at
 * the same position (an edit is the LAST word on a block, generator
 * included). Returns false when y is outside [WORLD_MIN_Y, WORLD_MAX_Y)
 * or the overlay is full — callers log and drop the edit.
 */
bool world_overlay_set(int x, int y, int z, uint32_t state);

/* The edited state at (x, y, z), or -1 when no edit is registered. */
int world_overlay_at(int x, int y, int z);

/*
 * Every edit in chunk column (cx, cz), in insertion order, at most `max`
 * entries; returns how many were written. Pass an array of
 * WORLD_OVERLAY_MAX and you always get the column's complete set (the
 * total cap bounds any single column).
 */
size_t world_overlay_chunk_edits(int cx, int cz, world_edit *out, size_t max);

/*
 * The block the world currently shows at (x, y, z): the edit when there
 * is one, the flat generator otherwise. This is what the dedupe checks
 * ("is it already air?") and anything else asking "what's there now".
 */
int world_overlay_block_at(int x, int y, int z);

#endif /* SLOPCRAFT_WORLD_OVERLAY_H */
