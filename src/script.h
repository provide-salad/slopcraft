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
 *   - There is no hot reload in v1: edit the script, restart.
 *
 * Events a script can subscribe to (`on <event>(params) { ... }`):
 *   join(p)                  a player finished joining the world
 *   leave(p)                 a joined player is being torn down
 *   chat(p, message)         a player sent a chat message
 *   command(p, command)      a player ran a /command (no leading slash)
 *   place(p, x, y, z, block) a block was placed (block = name string)
 *   break(p, x, y, z, block) a block was broken (block is always "air")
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
 *
 * say and setblock take the net_server because they act on the whole
 * world (audience / conn list) and arrive without a conn; the rest
 * carry one. script.c passes the server it was init'd with.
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

/* --- event hooks. No-ops when no script is loaded. ---------------- */

void slp_script_join(conn *c);
void slp_script_leave(conn *c);
void slp_script_chat(conn *c, const char *msg);
void slp_script_command(conn *c, const char *cmd);
void slp_script_place(conn *c, int x, int y, int z, uint32_t state);
void slp_script_break(conn *c, int x, int y, int z, uint32_t state);
/* Called from packets_tick with the monotonic clock; fires subscribed
 * `tick` handlers at most once per 1000 ms. */
void slp_script_tick(uint64_t now_ms);

#endif /* SLOPCRAFT_SCRIPT_H */
