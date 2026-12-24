// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * slp_api.h — the plugin boundary (M9).
 *
 * The interpreter (src/script.c) builds as a shared object, libslp.so,
 * exporting exactly ONE symbol: slp_api_v1, this struct. The server
 * dlopen(3)s the engine when slopcraft.conf has a `script` key,
 * dlsyms slp_api_v1, checks abi, struct size, AND host-table size,
 * and refuses startup on any mismatch — the no-silent-script contract
 * extends to the plugin boundary. A stale .so is a startup error, not
 * heap corruption: the 2026-12-16 struct-drift incident (the Makefile's
 * -include fix) is the cautionary tale this design exists for.
 *
 * The coupling is total, and that is the point of the version check:
 * the engine reads struct conn / net_server fields directly (script.c
 * was written against them), so ANY net.h layout change rides the
 * same ABI version bump as a change to this struct.
 *
 * Unit tests stay static: tests/test_script.c links script.c directly
 * (same source, mock host). The .so path is integration-only, covered
 * by the wire suites against a dlopen-loaded server and by
 * tests/test_m9_plugin.py's mismatch startup checks.
 */
#ifndef SLOPCRAFT_SLP_API_H
#define SLOPCRAFT_SLP_API_H

#include <stdbool.h>
#include <stdint.h>

#include "script.h" /* slp_host + the conn/net_server the hooks carry */

/*
 * Bump on ANY change to this struct's layout, to slp_host, or to the
 * net.h layouts the signatures ride on. 1 = the M8 shape (the
 * claim-returning command hook and the full 20-field host table).
 * 2 = M12 (hot reload): the api gains reload() and slp_host gains
 * request_reload(). 3 = M14 (world query): slp_host gains get_block()
 * (the read path behind the getBlock builtin); the api struct itself
 * is unchanged, but a new slp_host field is a new ABI. 4 = M15
 * (persistent storage): slp_host gains the five store callbacks
 * (store_ready / store_set / store_get / store_set_at / store_get_at)
 * behind the save/load/save_at/load_at builtins; the api struct itself
 * is unchanged, but a new slp_host field is a new ABI. 5 = M16
 * (chunk_load event): the api struct gains chunk_load() — the event is
 * bridge→engine direction, slp_host is unchanged. 6 = M17 (entity
 * registry + player control): slp_host gains entity_find() (the
 * registry lookup behind entity(id)) and teleport_face() (the
 * rotation-explicit 0x3c behind teleport_face); the api struct itself
 * is unchanged, but a new slp_host field is a new ABI. 7 = M17b
 * (non-player spawning): slp_host gains spawn_entity() (the
 * capture-proven 0x01 spawn broadcast behind the spawn builtin); the
 * api struct itself is unchanged, but a new slp_host field is a new
 * ABI. 8 = M18 (command registration): slp_host gains
 * declare_command() (the registration behind the declare_command
 * builtin) and cmd_tree_reset() (the per-load tree wipe init_mem
 * performs before re-running top-level code); the api struct itself
 * is unchanged, but a new slp_host field is a new ABI. sizeof(slp_host)
 * grows 224 -> 240. 9 = M19 (recipe registration): slp_host gains
 * declare_shapeless() / declare_shaped() / declare_smelting() /
 * declare_stonecutting() (the registrations behind the declare_*
 * recipe builtins) and recipe_reset() (the per-load recipe wipe
 * init_mem performs, exactly like cmd_tree_reset); the api struct
 * itself is unchanged, but a new slp_host field is a new ABI.
 * sizeof(slp_host) grows 240 -> 280. 10 = M23 (Track B mob tracking
 * + destroy): slp_host gains destroy_entity() (the mob-registry
 * removal behind the destroy builtin — M17b's spawn now records every
 * mob, and destroy_entity(entity_id) removes it via RemoveEntities
 * 0x3e); the api struct itself is unchanged, but a new slp_host field
 * is a new ABI. sizeof(slp_host) grows 280 -> 288. 11 = M32 (status
 * event): the api struct gains status() — the claim-returning hook
 * behind the on-status event (the first handler returning a string
 * claims the server-list status JSON; the bridge validates it and
 * falls open to the built-in default). slp_host is unchanged;
 * sizeof(slp_api) grows 104 -> 112. 12 = M33 (loot-table registration):
 * slp_host gains declare_loot() (the registration behind the
 * declare_loot builtin — block loot tables resolved server-side at
 * break time) and loot_reset() (the per-load loot wipe init_mem
 * performs, exactly like recipe_reset); the api struct itself is
 * unchanged, but a new slp_host field is a new ABI. sizeof(slp_host)
 * grows 288 -> 304. 13 = M36 (fake players): slp_host gains
 * spawn_fake_player() / fake_player_move() / fake_player_set_hand() /
 * fake_player_despawn() — the script-builtins behind "minecraft:player"
 * entities with no client attached (the capture-proven presence path:
 * PlayerInfoUpdate 0x3a + AddPlayer 0x03 + the companion trio, the
 * MoveEntity relays, SetEquipment 0x55, and the leave pair 0x39 +
 * 0x3e); the api struct itself is unchanged, but a new slp_host field
 * is a new ABI. sizeof(slp_host) grows 304 -> 336. 14 = M37 (demo
 * recording): slp_host gains demo_record() / demo_stop() / demo_play() /
 * demo_delete() — the script-builtins behind named fake-player
 * choreography timelines (record captures the M36 fake-player ops in
 * order; play re-executes them over the same capture-proven M36 wire,
 * fake players resolved by name at play time); the api struct itself is
 * unchanged, but a new slp_host field is a new ABI. sizeof(slp_host)
 * grows 336 -> 368. 15 = M39 (XP orbs / roadmap #12 entity behavior):
 * slp_host gains spawn_orb() — the capture-proven 0x02
 * spawn_entity_experience_orb broadcast behind the spawn_orb builtin
 * (varint eid + 3xf64 x/y/z + i16 count), with server-side orb
 * registry, proximity collection (0x3e destroy + 0x56 experience), and
 * late-join re-send; the conn layout also gains xp_total (the engine
 * reads struct conn directly), so this rides the same bump. The api
 * struct itself is unchanged, but a new slp_host field is a new ABI.
 * sizeof(slp_host) grows 368 -> 376. 16 = M42 (demo commands):
 * slp_host gains demo_count() / demo_name_at() — the registry
 * accessors behind the demo_list builtin (the /lsdemo chat command
 * lists the demo registry; the same count + index pattern as
 * item_count/item_name_at, so the listed names can never drift from
 * what demo_play/demo_delete resolve); the api struct itself is
 * unchanged, but a new slp_host field is a new ABI. sizeof(slp_host)
 * grows 376 -> 392. 17 = M42 (real-player demo recording): slp_host
 * gains demo_record_player() — the recording source behind the /record
 * chat command: while a demo is being real-recorded, the server's
 * movement handlers capture each joined player's position + rotation
 * (sampled) into the demo as a per-player path. Playback of a real
 * recording spawns ghost fake players that re-walk the recorded paths
 * at the recorded cadence (tick-driven), riding the capture-proven M36
 * fake-player wire. demo_play() dispatches on the demo's kind, so the
 * same builtin plays a fake-op timeline (M37, synchronous) or a real
 * path (M42, timed ghosts). The api struct itself is unchanged, but a
 * new slp_host field is a new ABI. sizeof(slp_host) grows 392 -> 400.
 */
#define SLP_ABI_VERSION 17

/*
 * The type is `slp_api`; the exported SYMBOL is `slp_api_v1` (the
 * name dlsym looks for, and the one PLAN.md M9 pins) — a versioned
 * instance of the struct, so a future abi can coexist in one .so.
 */
typedef struct slp_api {
    uint32_t abi;         /* SLP_ABI_VERSION the engine was built with */
    uint32_t struct_size; /* sizeof(slp_api) — the drift detector */
    /*
     * sizeof(slp_host) as the engine saw it — the host-table drift
     * detector. The engine calls THROUGH the host table the server
     * hands it, so a slp_host that grows between the two builds (the
     * M8 table grew nine fields in one milestone) must be caught at
     * startup, not by convention. Same lesson as the 2026-12-16
     * struct-drift incident: mechanical checks, not discipline.
     */
    uint32_t host_size;

    bool (*init)(net_server *srv, const char *path, const slp_host *host);
    bool (*init_mem)(net_server *srv, const char *src, const char *what,
                     const slp_host *host);

    /* The nine event hooks — no-ops when no script is loaded. */
    void (*join)(conn *c);
    void (*leave)(conn *c);
    void (*chat)(conn *c, const char *msg);
    /* Claim semantics: a handler returning the boolean true claims the
     * command and the caller skips the built-in; nil/false/error fall
     * open. */
    bool (*command)(conn *c, const char *cmd);
    void (*place)(conn *c, int x, int y, int z, uint32_t state);
    void (*break_block)(conn *c, int x, int y, int z, uint32_t state);
    /*
     * M16: fired from stream_chunks_around for every chunk column that
     * goes out on the wire for this conn for the FIRST time, BEFORE
     * chunk_build — a handler's setblock edits ride the chunk to the
     * client. x/z are chunk-column coordinates (floor(block/16)), not
     * block coordinates. Already-streamed columns never re-fire it.
     */
    void (*chunk_load)(conn *c, int x, int z);
    /*
     * M32: fired from handle_status on every server-list status request
     * (STATUS 0x00), BEFORE the response is built. The first handler
     * returning a STRING claims the status response: the caller
     * validates it as JSON and sends it verbatim as the STATUS 0x00
     * payload; anything else (nil, a non-string, an error, no script)
     * falls open to the built-in default JSON. The returned pointer
     * addresses the engine's static claim buffer — valid until the
     * next status dispatch, consumed synchronously. Second (and last)
     * hook that returns anything, beside command.
     */
    const char *(*status)(void);
    void (*tick)(uint64_t now_ms);

    /*
     * M12: hot reload. Re-read the file the last successful FILE load
     * (slp_script_init) came from and re-parse it into fresh state.
     * On any failure (file gone, unreadable, parse error) the previous
     * script is restored — the engine keeps the last good source for
     * exactly this transaction — and false is returned. Never
     * mid-dispatch: the bridge calls this only at a tick boundary.
     */
    bool (*reload)(net_server *srv, const slp_host *host);
} slp_api;

#endif /* SLOPCRAFT_SLP_API_H */