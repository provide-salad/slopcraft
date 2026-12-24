// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * player_store.h — Track D2: per-player persistence.
 *
 * The world overlay (world_overlay.h) remembers BLOCK EDITS. This
 * module remembers PLAYERS: one record per offline UUID holding the
 * position, gamemode, and the 46-slot window-0 inventory, so a
 * reconnect (or a server restart) restores the player instead of
 * re-seeding the join kit at spawn.
 *
 * The discipline mirrors world_overlay.c / store.c exactly:
 *
 *   - the table is REPLACED on load, never appended; loaded state is
 *     not dirty;
 *   - a MISSING file is a normal empty table (fresh server);
 *   - ANY malformation (bad magic, bad version, count past the cap,
 *     short file, out-of-range gamemode, non-finite / absurd position,
 *     duplicate UUID) is a LOUD failure: load returns false with
 *     *corrupt set, and the table ends EMPTY — a corrupt file never
 *     half-loads;
 *   - saves are atomic (tmp + rename + fsync); the dirty flag clears
 *     only on a successful save, so a failed save retries next tick.
 *
 * File format (little-endian throughout):
 *
 *   header : "SLPP" magic, uint32 version (1), uint32 count
 *   record : fixed 278 bytes each:
 *     [0..15]   UUID (raw 16 bytes)
 *     [16..23]  x   (float64)
 *     [24..31]  y   (float64)
 *     [32..39]  z   (float64)
 *     [40]      gamemode (u8, 0..3)
 *     [41..47]  padding (seven zero bytes — layout alignment)
 *     [48..231] inv_item[46]  (uint32 each — item registry id, 0 = empty)
 *     [232..277] inv_count[46] (u8 each — stack size, 0 = empty)
 *
 * No vanilla player.dat compatibility (Track D v1 scope cut): this is
 * slopcraft's own bounded blob, like the overlay.
 *
 * Health is NOT stored: the server has no health state (the HUD is
 * client-side; Track C owns damage). Yaw/pitch are NOT stored either —
 * a reconnect restores position with yaw/pitch 0, like a fresh join.
 */
#ifndef SLP_PLAYER_STORE_H
#define SLP_PLAYER_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PLAYER_INV_SLOTS   46    /* the window-0 player container */
#define PLAYER_SAVE_MAX    4096  /* record cap — same order as the overlay */
#define PLAYER_RECORD_SIZE 278   /* the fixed record size above */

typedef struct {
    uint8_t  uuid[16];
    double   x, y, z;
    uint8_t  gamemode;                    /* 0..3 */
    uint32_t inv_item[PLAYER_INV_SLOTS];  /* item registry id; 0 = empty */
    uint8_t  inv_count[PLAYER_INV_SLOTS]; /* stack size; 0 = empty */
} player_record;

/* Load the save file into the table. Returns true on success (including
 * a missing file = empty table); false on any failure, with *corrupt
 * set when the file EXISTS but is malformed or unreadable. The table is
 * REPLACED: on any failure path it ends EMPTY. Marks the store enabled
 * (path non-empty) even when the file is missing/corrupt — persistence
 * keeps working from the next touch/save. */
bool player_store_load(const char *path, bool *corrupt);

/* Write the whole table atomically (tmp + rename + fsync). True on
 * success (clears dirty); false on failure (stays dirty — retry next
 * tick). */
bool player_store_save(const char *path);

/* True when a touch changed the table since the last successful save. */
bool player_store_is_dirty(void);

/* Records in the table. */
size_t player_store_count(void);

/* Look up a UUID; copies the record into *out when found. False when
 * absent (or the store is disabled). */
bool player_store_find(const uint8_t uuid[16], player_record *out);

/* Upsert: copy the given state into the UUID's record (creating it when
 * absent) and mark dirty. No-op returning false when the store is
 * disabled or the table is full (the caller logs the full case). */
bool player_store_touch(const uint8_t uuid[16],
                        double x, double y, double z, int gamemode,
                        const uint32_t inv_item[PLAYER_INV_SLOTS],
                        const uint8_t inv_count[PLAYER_INV_SLOTS]);

#endif /* SLP_PLAYER_STORE_H */