// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * world_overlay.h — sparse block edits on top of the generator (flat by
 * default, seeded on request — Track A). M4b: block place/break.
 *
 * The flat world (world.c) is a pure function — infinite, stateless,
 * identical everywhere. Players change it: breaking the grass under
 * spawn has to stay broken when the chunk is re-serialized for a new
 * joiner, a re-center, or a window growth. The overlay is that delta:
 * a growable array of edited positions, consulted by the chunk
 * serializer before it emits a section (chunk.c) and by the edit
 * handlers in packets.c for dedupe ("already air? say nothing").
 *
 * v1 shape, per PLAN.md: linear scans; the edit table is a delta on
 * top of the generator, consulted by the chunk serializer before it
 * emits a section (chunk.c) and by the edit handlers in packets.c for
 * dedupe ("already air? say nothing"). Track D (persistence) adds the
 * save/load pair below: the table rides a bounds-checked binary file
 * (magic + version + fixed 16-byte records, the store.c discipline —
 * atomic tmp + rename + fsync, loud corruption warnings, missing file
 * = normal empty), so edits survive restarts. In-memory stays the
 * default (no `world_save` key = no persistence, zero behavior
 * change). The upgrade path if it ever matters is a hash bucket per
 * chunk column; at toy scale a 4096-entry linear scan per chunk build
 * is invisible next to the serialization itself.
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

/*
 * Track D: persistence. The on-disk format is a bounds-checked binary
 * blob, the store.c discipline:
 *
 *   header : "SLPW" (4-byte magic) + uint32 version (1), little-endian
 *   count  : uint32 — the number of records, capped at WORLD_OVERLAY_MAX
 *   body   : `count` fixed 16-byte records, little-endian:
 *              int32 x | int32 y | int32 z | uint32 state
 *
 * world_overlay_save writes it ATOMICALLY (tmp + rename + fsync — the
 * M13/M15 durability discipline) and clears the dirty flag only on
 * success, so a failed save retries at the next periodic tick.
 * world_overlay_load REPLACES the table: missing file = empty and true
 * (perfectly normal on a fresh server); ANY malformation (bad magic,
 * bad version, a count past the cap, a record that runs off the end, a
 * y outside the world) = false with *corrupt set — the caller logs a
 * loud warning and the overlay starts empty. Loaded state is never
 * dirty (it matches the file).
 */
bool world_overlay_save(const char *path);
bool world_overlay_load(const char *path, bool *corrupt);

/* The number of registered edits (for the startup/shutdown log lines). */
size_t world_overlay_count(void);

/* True when an edit landed since the last successful save — the main
 * loop's periodic-save trigger. */
bool world_overlay_is_dirty(void);

#endif /* SLOPCRAFT_WORLD_OVERLAY_H */
