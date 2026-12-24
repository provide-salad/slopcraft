// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * script.h — the embedded scripting layer (M7).
 *
 * A small event-driven language ("slp") for server logic: welcome
 * messages, chat bots, command responders, block watchers. The
 * interpreter (script.c) is pure — it knows nothing about packets or
 * the world; every server action goes through the slp_host callback
 * table that packets.c registers at startup. That split keeps the
 * language unit-testable with mock hosts (tests/test_script.c) and
 * keeps all wire knowledge in one place.
 *
 * Lifecycle:
 *   - main() calls slp_script_init() once, after the config and the
 *     net_server exist. The script file is loaded and parsed then; a
 *     load/parse error is fatal (a silently disabled script is worse
 *     than a loud failure — same philosophy as the config file).
 *   - packets.c/net.c call the slp_script_* hooks below at the
 *     interesting moments. With no script loaded (or init never run)
 *     every hook is a no-op, so servers without a `script` config key
 *     behave exactly as before.
 *   - M12: hot reload. Three triggers — SIGHUP, the /reload command,
 *     and the reload() builtin — all set a pending flag; the reload
 *     itself runs at the next tick boundary, never mid-dispatch. On
 *     success the script re-reads its file and globals start fresh;
 *     on failure (missing file, parse error) the previous script is
 *     restored and keeps running, with the reason logged. Startup
 *     stays fatal on failure — this softness is reload-only.
 *
 * Events a script can subscribe to (`on <event>(params) { ... }`):
 *   join(p)                  a player finished joining the world
 *   leave(p)                 a joined player is being torn down
 *   chat(p, message)         a player sent a chat message
 *   command(p, command)      a player ran a /command (no leading
 *                            slash) — fires BEFORE the built-in runs;
 *                            a handler returning true CLAIMS the
 *                            command and the built-in is skipped (see
 *                            slp_script_command)
 *   place(p, x, y, z, block) a block was placed (block = name string)
 *   break(p, x, y, z, block) a block was broken (block is always "air")
 *   chunk_load(p, x, z)      a chunk column is being streamed to the
 *                            player for the FIRST time — x/z are
 *                            CHUNK coordinates, and the event fires
 *                            before the chunk data goes out, so a
 *                            handler's setblock rides the chunk (M16)
 *   status()                 a server-list status request arrived
 *                            (STATUS 0x00) — a handler returning a
 *                            STRING claims the status JSON response
 *                            (M32); anything else falls open to the
 *                            built-in default (see slp_script_status)
 *   tick()                   once per second, server clock
 *
 * Memory model (documented because scripts can observe it):
 *   each event dispatch runs on a scratch arena that is reset after
 *   the dispatch — locals, string concatenations, and the `players`
 *   list die with it. Global variables (assigned without a local
 *   binding shadowing them) persist; strings stored into globals are
 *   copied into a separate, never-reset pool with a hard cap, so a
 *   runaway `g = g + "x"` loop errors out instead of eating the
 *   machine. Lists cannot be stored in globals (the only list in the
 *   language is `players`, which dies with the dispatch). State does
 *   NOT persist anywhere else.
 *
 * Safety nets: every dispatch is bounded by an operation counter
 * (default 1,000,000 loop/call steps — "operation limit exceeded")
 * and a 1000-deep call stack. A buggy script logs an error and the
 * dispatch aborts; the server itself keeps running. Errors inside a
 * handler never propagate into the packet layer.
 */
#ifndef SLOPCRAFT_SCRIPT_H
#define SLOPCRAFT_SCRIPT_H

#include <stdbool.h>
#include <stdint.h>

#include "net.h"

/*
 * The server actions a script can ask for. All implemented in
 * packets.c (slp_host_packets) — the language core never touches
 * sockets, the world overlay, or the command table directly.
 *
 *   log        append a line to the server log (prefix added here)
 *   say        system chat (0x64) to every joined player
 *   msg        system chat (0x64) to one player
 *   command    run a server command as the player ("/give ..." etc.)
 *   teleport   move a player (0x3c sync + server-side position)
 *   setblock   world edit by block NAME ("stone", "air", ...); the
 *              name table lives with SLP_ITEMS in packets.c
 *   kick       graceful disconnect (0x1a) with a plain-text reason
 *   block_name state-id -> registry name, for place/break event args;
 *              false when the state has no known name
 *   get_block  M14: world query — the block-state id the world shows at
 *              (x, y, z): the overlay edit when there is one, the flat
 *              generator otherwise. Returns -1 when y is outside the
 *              world's vertical extent [WORLD_MIN_Y, WORLD_MAX_Y) — the
 *              same bounds world_overlay_set refuses, so reads and
 *              writes agree on where the world ends. The getBlock
 *              builtin turns this into a name (block_name, with the
 *              "block#<id>" fallback) or nil for -1.
 *   entity_find  M17: the entity registry — the joined conn with this
 *              entity_id (the AddPlayer id), NULL when no live joined
 *              player carries it. The registry IS the player list;
 *              entity(id) stays player-only in M17b v1 (spawned-mob
 *              tracking is the follow-up).
 *   teleport_face
 *              M17: 0x3c with explicit yaw/pitch (degrees) — the
 *              rotation-controllable teleport; server-side position
 *              AND facing update, target-only like vanilla /tp.
 *   spawn_entity
 *              M17b: broadcast 0x01 spawn_entity for a non-player
 *              entity at (x, y, z) of registry `type`; returns the
 *              allocated entity id or -1. Capture-proven wire;
 *              rotation/objectData/velocity zeroed in v1.
 *
 * M8 grows the table with the command port's machinery (the last
 * nine fields). The command port in scripts/commands.slp needs the
 * wire effects of /list /say /help /time /gamemode /give without
 * going through C's command table — parsing, error shapes, and the
 * success components live in the script; the bytes on the wire stay
 * in C, byte-identical to what run_command produces:
 *
 *   chat_raw     0x64 with a VERBATIM JSON component; dst == NULL
 *                broadcasts. The host validates the component as JSON
 *                first and drops + logs invalid input — the /give
 *                missing-brace kick (2026-12-16) is the precedent: a
 *                script string-concat bug must never reach a client.
 *   time_*       the world clock: reads (daytime, day, gametime) and
 *                set + the immediate world-wide 0x5e. /time's replies
 *                are the script's; the clock itself stays in C.
 *   gamemode_apply
 *                the captured vanilla wire of /gamemode (0x34 abilities
 *                + world-wide 0x3a + 0x1f game_state_change + a second
 *                0x34), minus the success chat (the script sends its own
 *                component)
 *   give_item    the give core: registry lookup + inv_add + SetSlot
 *                wire + held-slot resync + overflow log. Returns the
 *                number actually placed, -1 for an unknown name.
 *   item_count / item_name_at
 *                the registry the items() builtin lists (the give
 *                port validates item names against it)
 *   max_players  the config's cap, for /list's count component
 *   request_reload
 *                M12: the reload() builtin asks for a hot reload; the
 *                server defers it to the next tick boundary (never
 *                mid-dispatch) and re-reads the script file. The
 *                implementation lives in the bridge
 *                (script_engine.c: slp_request_reload), not in
 *                packets.c's table alone.
 *
 * say, setblock, chat_raw and time_set take the net_server because
 * they act on the whole world (audience / conn list) and arrive
 * without a conn; the rest carry one. script.c passes the server it
 * was init'd with.
 */
typedef struct {
    void (*log)(const char *text);
    void (*say)(net_server *srv, const char *text);
    void (*msg)(conn *c, const char *text);
    void (*command)(conn *c, const char *cmd);
    void (*teleport)(conn *c, double x, double y, double z);
    void (*setblock)(net_server *srv, int x, int y, int z,
                     const char *name);
    void (*kick)(conn *c, const char *reason);
    bool (*block_name)(uint32_t state, const char **name);
    /* --- M8: the command port (scripts/commands.slp) --- */
    bool (*chat_raw)(net_server *srv, conn *dst, const char *component);
    int64_t (*time_daytime)(void);
    int64_t (*time_day)(void);      /* daytime / 24000, truncated
                                       toward zero — Java's integer
                                       division, which C matches */
    int64_t (*time_gametime)(void); /* ticks since server start */
    bool (*time_set)(net_server *srv, int64_t ticks);
    bool (*gamemode_apply)(conn *c, int mode);
    int (*give_item)(conn *target, const char *name, int count);
    int (*item_count)(void);
    const char *(*item_name_at)(int i); /* NULL when out of range;
                                           static storage */
    int (*max_players)(void);
    /* --- M12: hot reload --- */
    void (*request_reload)(void);
    /* --- M14: world query (the getBlock builtin's read path) --- */
    int (*get_block)(int x, int y, int z);
    /* --- M15: persistent storage (the save/load builtins' path) ---
     * The store is the bridge's (packets.c) durable key->string table;
     * the script owns value serialization. store_ready() reports
     * whether a "store" path is configured — the builtins raise loudly
     * when it is not, so a script that expects persistence never
     * silently loses data. set_* return false on a failed write; the
     * get_* return NULL for a missing key (storage on) and are only
     * reached after store_ready() is true. */
    bool (*store_ready)(void);
    bool (*store_set)(const char *key, const char *value);
    const char *(*store_get)(const char *key);
    bool (*store_set_at)(const char *uuid, const char *key,
                         const char *value);
    const char *(*store_get_at)(const char *uuid, const char *key);
    /* --- M17: entity registry + player control ---
     * entity_find: the registry lookup behind the entity(id) builtin —
     * the live joined conn whose entity_id matches, or NULL. The
     * registry IS the joined-player list (players are entities; the
     * same eligibility filter `players` uses, so entity(id) and
     * players[i] can never disagree about who exists). Non-player
     * entities arrive with M17b spawning. teleport_face: the
     * rotation-controllable teleport — the 0x3c carrying EXPLICIT
     * yaw/pitch (degrees) instead of the player's current facing;
     * the one proven wire that re-orients a player's own client. */
    conn *(*entity_find)(net_server *srv, int32_t entity_id);
    void (*teleport_face)(conn *c, double x, double y, double z,
                          double yaw, double pitch);
    /* --- M17b: non-player entity spawning ---
     * spawn_entity: broadcast a spawn_entity (play 0x01) for a
     * non-player entity of registry `type` at (x, y, z) to every joined
     * player, and return the freshly allocated entity id — the id every
     * client tracks the entity by — or -1 when the packet build fails.
     * The wire is the capture-proven 1.20.1 spawn_entity shape
     * {entityId varint, objectUUID, type varint, x/y/z f64,
     * pitch/yaw/headPitch i8, objectData varint, velocityX/Y/Z i16};
     * rotation, objectData and velocity go out zeroed in v1 (the script
     * controls position + type only). The id comes from the same
     * process-wide counter players use, so it is unique across players
     * and mobs and never 0. entity(id) REMAINS the joined-player
     * registry. Since M23 every spawn is also recorded in the server's
     * mob registry (destroy_entity removes it); mob introspection and
     * late-join re-send are the documented Track B follow-ups. */
    int32_t (*spawn_entity)(net_server *srv, int32_t type, double x,
                            double y, double z);
    /* --- M18: command registration (declare_commands 0x10) ---
     * declare_command: register a named command in the server's command
     * tree. `name` is the literal the client autocompletes; `description`
     * is server-side metadata (the 763 wire format carries NO description
     * field, so it is stored for the script's own help/logging and never
     * goes on the wire). Returns false when the name is already declared
     * or the tree cannot grow — the builtin turns that into a loud
     * script error, so a duplicate declaration can never reach the client
     * (a duplicate literal would crash the client's own brigadier tree).
     * The registered tree is advertised to every joining player as a
     * declare_commands (play 0x10): a type-0 root plus one type-1 literal
     * per command, each literal flagged has_command (the literal is the
     * terminal executable node — vanilla puts the executor on the leaf,
     * and has_command is exactly "this node has its own executor").
     * cmd_tree_reset: drop the whole tree. The engine calls this at the
     * START of every load/reload (init_mem), because top-level code is
     * re-run on every load and declare_command APPENDS — without the
     * reset a reload would accumulate the old script's commands on top
     * of the new one. */
    bool (*declare_command)(const char *name, const char *description);
    void (*cmd_tree_reset)(void);
    /* --- M19: recipe registration (declare_recipes 0x6d) ---
     * declare_shapeless: register a minecraft:crafting_shapeless recipe.
     *   `recipeId` the wire id (e.g. "minecraft:sloop"); `category` the
     *   recipe-book category varint; `ingredients` a whitespace-separated
     *   list of item NAMES, one ingredient per name (v1: each ingredient
     *   is a single item — the multi-item "alternatives" form is the
     *   follow-up); `result` an item name; `result_count` 1..64. Every
     *   name must be in the server's item registry (SLP_ITEMS, the /give
     *   vocabulary) — an unknown name is refused loudly (returns false),
     *   so a recipe can never carry an item the clients can't resolve.
     * declare_shaped: register a minecraft:crafting_shaped recipe.
     *   `cells` is the grid as width*height whitespace-separated item
     *   names, ROW-MAJOR (row 0 first), each cell a single item; v1
     *   requires EVERY cell filled (the capture head has no empty cells,
     *   so an empty-cell encoding is not yet ground-truth — a follow-up).
     *   `width`/`height` 1..3; `show_notification` the wire bool (vanilla
     *   sets it true for every shaped recipe).
     * declare_smelting: register a furnace-family recipe — `kind` is one
     *   of "smelting" / "blasting" / "smoking" / "campfire_cooking" (the
     *   host prefixes "minecraft:"); all four share the same wire shape
     *   {group, category, ingredient, result, experience f32, cookTime}.
     *   Single ingredient + single result (all scalars).
     * declare_stonecutting: register a minecraft:stonecutting recipe —
     *   single ingredient + single result, no category/experience.
     * All names resolve through the item registry; the wire carries the
     * registry item id (varint), never the name. Returns false on an
     * unknown name, a duplicate recipeId, a bad range, or OOM — the
     * builtin turns that into a loud script error.
     * recipe_reset: drop the whole recipe registry. The engine calls it
     * at the START of every load/reload (init_mem), exactly like
     * cmd_tree_reset — top-level code re-runs per load and declare_*
     * APPENDS, so a reload must not stack the old script's recipes. */
    bool (*declare_shapeless)(const char *recipeId, int category,
                              const char *ingredients, const char *result,
                              int result_count);
    bool (*declare_shaped)(const char *recipeId, int category,
                           const char *cells, int width, int height,
                           const char *result, int result_count,
                           bool show_notification);
    bool (*declare_smelting)(const char *kind, const char *recipeId,
                             int category, const char *ingredient,
                             const char *result, int result_count,
                             float experience, int cook_time);
    bool (*declare_stonecutting)(const char *recipeId,
                                 const char *ingredient,
                                 const char *result, int result_count);
    void (*recipe_reset)(void);
    /* --- M23: spawned-mob tracking + destroy (Track B) ---
     * destroy_entity: remove a spawned mob. M17b's spawn recorded
     * nothing; since M23 every spawn is recorded in the server's mob
     * registry, and destroy_entity(entity_id) finds it there, broadcasts
     * RemoveEntities (0x3e: {varint count, varint ids[]}, one id per
     * packet — the capture-proven mob-despawn wire) to every joined
     * player, and forgets it. Returns true when the mob was found and
     * removed; false when no mob carries that id (a player id, an
     * already-destroyed id, or a never-spawned id). The packet is built
     * before the registry is touched, so a failed build leaves the mob
     * tracked and destroy retryable. entity(id) REMAINS the joined-
     * PLAYER registry; mob introspection (position, type) and late-join
     * re-send are the documented Track B follow-ups. */
    bool (*destroy_entity)(net_server *srv, int32_t entity_id);
    /* --- M33: loot-table registration (item drops) ---
     * declare_loot: register the loot table of a block. `block` is the
     * block NAME (the SLP_ITEMS vocabulary — the same names break
     * events carry); `table` is the vanilla loot-table id for
     * provenance (e.g. "minecraft:dirt") — stored for logging only,
     * never on the wire (protocol-763.json has NO loot packet: drops
     * ride the spawn_entity 0x01 + entity_metadata 0x52 pair, the
     * collect 0x67, the removal 0x3e). `drops` is a whitespace-
     * separated list of "item:min:max" tokens — each item name must be
     * in the item registry, min/max 1..64 with min<=max (the drop
     * count rolls uniformly in [min, max]). Unknown block or item
     * name, a bad range, a duplicate block, or OOM → false → the
     * builtin turns that into a loud script error, so a drop can never
     * carry an item the clients can't resolve.
     * loot_reset: drop the whole loot registry — the engine calls it
     * at the START of every load/reload (init_mem), exactly like
     * recipe_reset: top-level code re-runs per load and declare_loot
     * APPENDS, so a reload must not stack the old script's loot. */
    bool (*declare_loot)(const char *block, const char *table,
                         const char *drops);
    void (*loot_reset)(void);
    /* --- M36: fake players ("minecraft:player" entities, no client) ---
     * spawn_fake_player: announce a script-owned player to every joined
     *   client over the capture-proven PRESENCE path — NOT spawn_entity
     *   0x01 (the 2026-12-22 two-client capture against 25599 proved a
     *   joining player never rides 0x01; players arrive via the
     *   PlayerInfoUpdate 0x3a + AddPlayer 0x03 + companion trio the
     *   M4a presence broadcast uses). `name` is the fake player's
     *   username (1..16 chars — vanilla's cap; the offline UUID is
     *   minted from it, md5.c, so it is stable per name exactly like a
     *   real offline player's). (x, y, z) + (yaw, pitch degrees) place
     *   and face it; gamemode defaults to creative (1). Returns the
     *   freshly allocated entity id (same process-wide counter as
     *   players and mobs, so ids never collide) or -1 on a bad name /
     *   out-of-bounds position / packet-build failure. The fake player
     *   is recorded in the fake-player registry: late joiners re-send
     *   its presence + held item, and the three manipulation hooks
     *   below find it there. It is NOT a conn — entity() stays
     *   player-only and the `players` list never carries it (v1 cut).
     * fake_player_move: drive the fake player's position + rotation and
     *   relay the change to every joined client with the jar's exact
     *   quantization (MoveEntity Pos 0x2b when only position changed,
     *   PosRot 0x2c when position + rotation, Rot 0x2d when only
     *   rotation; a yaw change pairs an Entity Head Rotation 0x42 — the
     *   same pairing the player-move relays use). Returns false when no
     *   fake player carries the id or the position is out of bounds.
     * fake_player_set_hand: SetEquipment (0x55) the fake player's main
     *   hand to every joined client. `item` is an SLP_ITEMS vocabulary
     *   NAME (resolved to the registry id, like give); `count` 1..64 is
     *   the stack, count 0 clears the hand (present 0). Returns false on
     *   an unknown id/name or a bad count.
     * fake_player_despawn: remove the fake player — PlayerInfoRemove
     *   (0x39: {count 1, UUID}) + RemoveEntities (0x3e: {count 1, eid})
     *   to every joined client (the leave pair, capture-proven), then
     *   forget it. Returns false when no fake player carries the id. */
    int32_t (*spawn_fake_player)(net_server *srv, const char *name,
                                  double x, double y, double z,
                                  double yaw, double pitch);
    bool (*fake_player_move)(net_server *srv, int32_t entity_id,
                              double x, double y, double z,
                              double yaw, double pitch);
    bool (*fake_player_set_hand)(net_server *srv, int32_t entity_id,
                                  const char *item, int count);
    bool (*fake_player_despawn)(net_server *srv, int32_t entity_id);
    /*
     * M37: demo recording + playback. A demo is a named timeline of
     * fake-player ops: demo_record(name) starts capturing every
     * fake-player op the script performs (spawn / move / set_hand /
     * despawn) in order; demo_stop() ends the recording; demo_play(name)
     * re-executes the timeline through the SAME M36 host functions
     * (capture-proven wire, fake players resolved by NAME at play time);
     * demo_delete(name) forgets a demo and frees its timeline. One
     * recording at a time; playback is fail-fast (the first unplayable
     * op aborts the whole timeline). All four return plain bools. */
    bool (*demo_record)(net_server *srv, const char *name);
    /*
     * M42: demo_record_player(name) — start capturing REAL player
     * movement into a named demo. While a demo is being real-recorded,
     * the server's movement handlers (0x14/0x15/0x16/0x17) sample every
     * joined player's tracked position/rotation/ground state into the
     * demo as a per-player path. One recording at a time (fake-op OR
     * real). Playback of a real recording spawns ghost fake players that
     * re-walk the recorded paths at the recorded cadence (tick-driven),
     * each ghost carrying the recorded player's NAME but a ghost UUID
     * (md5 of name + "*") so ghost and original never share a uuid.
     * Returns true when recording started, false when the host refused
     * (empty/over-long name, an active recording, or a duplicate name).
     */
    bool (*demo_record_player)(net_server *srv, const char *name);
    bool (*demo_stop)(void);
    bool (*demo_play)(net_server *srv, const char *name);
    bool (*demo_delete)(net_server *srv, const char *name);
    /*
     * M42: demo_list — the registry accessors behind the demo_list
     * builtin (the /lsdemo chat command lists the demos). Same count
     * + index pattern as item_count/item_name_at: demo_count()
     * reports how many demos are recorded (the one being recorded
     * counts — it lives in the registry from demo_record on), and
     * demo_name_at(i) returns the i-th demo's name in CREATION order
     * (oldest first), NULL when out of range (static storage). The
     * host owns the registry, so the listed names can never drift
     * from what demo_play/demo_delete resolve.
     */
    int (*demo_count)(void);
    const char *(*demo_name_at)(int i);
    /*
     * M39 / roadmap #12: spawn_orb(x, y, z, amount) — broadcast the
     * capture-proven spawn_entity_experience_orb (play 0x02:
     * {entityId varint, x f64, y f64, z f64, count i16}) for an XP orb
     * to every joined player, and record it in the server's orb
     * registry. `amount` is the XP the orb carries (the wire count
     * field, i16 — the builtin validates 1..32767). Returns the freshly
     * allocated entity id (same process-wide counter as players/mobs)
     * or -1 on a bad amount / packet-build failure (the builtin
     * finite-checks the position and range-checks the amount, the same
     * split as spawn()). The orb persists until collected (no TTL — v1): a nearby
     * player picks it up on movement (0x3e destroy broadcast + the XP
     * grant rides the collector's 0x56), and late joiners re-send it.
     */
    int32_t (*spawn_orb)(net_server *srv, double x, double y, double z,
                         int amount);
} slp_host;

/* The implementation packets.c exports (declared in packets.h). */

/*
 * Load + parse + register `path`. Returns false on any failure (file
 * missing, parse error) — the failure is reported through
 * host->log; main() then exits, because running without the script
 * the operator asked for would be silent misbehavior.
 */
bool slp_script_init(net_server *srv, const char *path,
                     const slp_host *host);

/* Same, from memory — used by slp_script_init and by the C tests.
 * `what` names the source in error messages ("main.slp", "<test>"). */
bool slp_script_init_mem(net_server *srv, const char *src,
                         const char *what, const slp_host *host);

/*
 * M32: the status claim cap. A handler's returned string of
 * SLP_STATUS_CLAIM_CAP bytes or more is REFUSED — logged, no claim,
 * fail-open to the built-in default: the engine's claim buffer is
 * this size, and a truncated JSON must never reach the wire. Exposed
 * so the unit tests can pin the refusal path without guessing.
 */
#define SLP_STATUS_CLAIM_CAP 16384

/* --- event hooks. No-ops when no script is loaded. ---------------- */

void slp_script_join(conn *c);
void slp_script_leave(conn *c);
void slp_script_chat(conn *c, const char *msg);
/*
 * The command event, fired from the 0x04 handler BEFORE the built-in
 * run_command. Returns whether any handler CLAIMED the command: a
 * handler returning the boolean true claims (only boolean true — nil,
 * false, 0 and "" do not), and the caller then skips run_command.
 * Multiple handlers run in source order; any true claims. A handler
 * that errors claims nothing, and a script that is not loaded claims
 * nothing: the built-in always runs unless a script positively took
 * the command (fail-open — a buggy script can disable itself, never
 * the server's commands). The command text has no leading slash.
 */
bool slp_script_command(conn *c, const char *cmd);
void slp_script_place(conn *c, int x, int y, int z, uint32_t state);
void slp_script_break(conn *c, int x, int y, int z, uint32_t state);
/*
 * M16: the chunk_load event, fired from stream_chunks_around for every
 * chunk column that goes out on the wire for this conn for the first
 * time — BEFORE chunk_build, so a handler's setblock edits ride the
 * chunk the client is about to receive. x/z are CHUNK coordinates
 * (floor(block/16)); the handler gets (player, x, z). Columns already
 * streamed to this conn are skipped — the event marks a column's FIRST
 * stream, never a re-send. Fail-open like every event: a handler error
 * is logged and the burst continues.
 */
void slp_script_chunk_load(conn *c, int x, int z);
/*
 * M32: the status event, fired from handle_status on EVERY server-list
 * status request (STATUS 0x00) BEFORE the response is built. Claim
 * semantics mirror the command event: the first handler returning a
 * STRING claims the status response — the caller validates the string
 * as JSON and, when valid, sends it verbatim as the STATUS 0x00
 * response payload. Anything else claims nothing: nil, a non-string
 * return, a handler error, no script, no handler — the caller serves
 * the built-in default JSON, byte-for-byte what M1..M31 served.
 * Fail-open: a buggy script disables ITSELF, never the status
 * response. No player parameter — a status connection is not a player
 * (no name, no entity id, nothing to hand a script). The returned
 * pointer addresses the engine's static claim buffer: valid until the
 * NEXT status dispatch (the bridge consumes it synchronously). The
 * ping nonce echo (STATUS 0x01) stays in C — mechanical, byte-exact,
 * nothing for a script to own.
 */
const char *slp_script_status(void);
/* Called from packets_tick with the monotonic clock; fires subscribed
 * `tick` handlers at most once per 1000 ms. */
void slp_script_tick(uint64_t now_ms);

#endif /* SLOPCRAFT_SCRIPT_H */
