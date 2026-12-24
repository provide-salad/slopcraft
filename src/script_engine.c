// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * script_engine.c — the plugin bridge (M9).
 *
 * The interpreter lives in libslp.so now; this file is what the server
 * binary links instead of src/script.c. It holds the dlopen(3)-loaded
 * engine's api struct (src/slp_api.h) and re-exports the slp_script_*
 * names packets.c/net.c/main.c call — so no call site changed when the
 * interpreter moved out of the binary, and a server with no engine
 * loaded behaves exactly as it did before scripting existed (every
 * hook a no-op).
 *
 * Loading is main()'s job, and it is FATAL on any failure (missing
 * file, missing symbol, or abi/struct/host-size mismatch): running without
 * the script engine the operator's `script` key implies would be
 * silent misbehavior — the same philosophy as the config file and the
 * script load itself. The dlopen handle is deliberately dropped on the
 * floor and never dlclose'd: the api struct's code and rodata live in
 * the mapping for the process lifetime. M12 hot reload re-reads the
 * SCRIPT FILE through the already-loaded engine (api->reload at a
 * tick boundary); the .so itself is never re-loaded or swapped.
 *
 * The ABI is checked, not trusted: abi, struct size, AND host-table
 * size must match the server's own headers. The engine reads struct conn/net_server fields
 * directly (script.c was written against them), so a net.h layout
 * change rides the same SLP_ABI_VERSION bump — a mismatched .so must
 * die at startup, not corrupt the heap. That is the 2026-12-16
 * struct-drift lesson (the Makefile's -include fix), extended to the
 * plugin boundary.
 */
#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h> /* free/strdup — M12 reload bookkeeping */
#include <string.h>

#include "net.h"
#include "script.h"
#include "script_engine.h"
#include "slp_api.h"

/* The engine's api struct. NULL until slp_engine_load succeeds; the
 * wrappers no-op without it. The dlopen handle is intentionally not
 * kept (see the file header). */
static slp_api const *g_api;

/*
 * M12: reload state. The bridge remembers what init was given (the
 * srv/host the engine runs with, and the script path for the log) and
 * a pending flag that three triggers set: SIGHUP (main loop), the
 * /reload command (run_command), and the reload() builtin (through
 * slp_host.request_reload). The flag is applied at the next tick
 * boundary — slp_script_tick runs the reload BEFORE dispatching tick
 * handlers, so the new script's handlers are the ones that fire, and
 * no dispatch is ever interrupted by a state reset.
 */
static bool g_reload_pending;
static net_server *g_srv;          /* set by the init wrappers */
static const slp_host *g_host;     /* set by the init wrappers */
static char *g_path;               /* the script path init got (log) */

bool slp_engine_load(const char *so_path)
{
    if (g_api) {
        /* Only one engine per process: M12 hot reload re-reads the
         * script FILE through this engine (api->reload), it never
         * re-dlopens or swaps the .so. */
        slp_log("[script] engine '%s' requested but an engine is "
                "already loaded — restart to swap engines",
                so_path);
        return false;
    }

    void *h = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        const char *e = dlerror();
        slp_log("[script] dlopen('%s') failed: %s", so_path,
                e ? e : "unknown dlopen error");
        return false;
    }

    dlerror(); /* clear any stale error before the probe */
    slp_api const *api = dlsym(h, "slp_api_v1");
    const char *err = dlerror();
    if (err || !api) {
        slp_log("[script] '%s' has no slp_api_v1 symbol (%s) — not an "
                "slp engine, or built without the api struct",
                so_path, err ? err : "dlsym returned NULL");
        dlclose(h);
        return false;
    }

    /* The three checks that make a stale .so a startup error instead
     * of heap corruption. All numbers are logged: an operator staring
     * at "engine says abi 2 / struct 96 / host 152 bytes; server built
     * for abi 3 / struct 96 / host 160" knows exactly which side to
     * rebuild. host_size catches a slp_host that grew between the two
     * builds even if nobody bumped SLP_ABI_VERSION — the M8 table grew
     * nine fields in one milestone, so this drift is not theoretical. */
    if (api->abi != SLP_ABI_VERSION ||
        api->struct_size != (uint32_t)sizeof(slp_api) ||
        api->host_size != (uint32_t)sizeof(slp_host)) {
        slp_log("[script] '%s': ABI mismatch — engine says abi %u / "
                "struct %u / host %u bytes, this server was built for "
                "abi %d / struct %zu / host %zu bytes. Rebuild the "
                "engine against this server's headers (or vice versa).",
                so_path, api->abi, api->struct_size, api->host_size,
                SLP_ABI_VERSION, sizeof(slp_api), sizeof(slp_host));
        dlclose(h);
        return false;
    }

    g_api = api;
    slp_log("[script] engine '%s' loaded (slp_api abi %u)",
            so_path, api->abi);
    return true;
}

/* ---- the slp_script_* surface, through the api struct -------------
 * Every wrapper no-ops (false for the two loaders) when no engine is
 * loaded — the pre-M7 behavior, byte for byte. The claim-returning
 * command hook keeps its signature: only strict boolean true claims. */

bool slp_script_init(net_server *srv, const char *path,
                     const slp_host *host)
{
    if (!g_api)
        return false;
    /* Remember what the engine runs with + the script path (M12: the
     * reload log names it). The engine itself tracks the file for the
     * reload transaction; this is the bridge's own copy. */
    g_srv = srv;
    g_host = host;
    free(g_path);
    g_path = strdup(path);
    return g_api->init(srv, path, host);
}

bool slp_script_init_mem(net_server *srv, const char *src,
                         const char *what, const slp_host *host)
{
    if (!g_api)
        return false;
    g_srv = srv;
    g_host = host;
    return g_api->init_mem(srv, src, what, host);
}

/*
 * M12: request a hot reload. Sets the pending flag only — the reload
 * itself happens at the next tick boundary (slp_script_tick below),
 * never mid-dispatch. Without a loaded engine this is a logged no-op:
 * a server that never asked for a script cannot reload one.
 */
void slp_request_reload(void)
{
    if (!g_api) {
        slp_log("[script] reload requested but no engine is loaded — "
                "ignored");
        return;
    }
    g_reload_pending = true;
}

void slp_script_join(conn *c)
{
    if (g_api)
        g_api->join(c);
}

void slp_script_leave(conn *c)
{
    if (g_api)
        g_api->leave(c);
}

void slp_script_chat(conn *c, const char *msg)
{
    if (g_api)
        g_api->chat(c, msg);
}

bool slp_script_command(conn *c, const char *cmd)
{
    return g_api && g_api->command(c, cmd);
}

void slp_script_place(conn *c, int x, int y, int z, uint32_t state)
{
    if (g_api)
        g_api->place(c, x, y, z, state);
}

void slp_script_break(conn *c, int x, int y, int z, uint32_t state)
{
    if (g_api)
        g_api->break_block(c, x, y, z, state);
}

/* M16: first-stream chunk hook — no-op without an engine, exactly like
 * the other event wrappers. */
void slp_script_chunk_load(conn *c, int x, int z)
{
    if (g_api)
        g_api->chunk_load(c, x, z);
}

/*
 * M32: status claim — NULL without an engine (no script, nothing to
 * claim), exactly like the other hooks. A claimed string points into
 * the engine's static claim buffer; the bridge consumes it
 * synchronously (validate as JSON, send verbatim, or fall open to the
 * built-in default). Second claim-returning hook beside command.
 */
const char *slp_script_status(void)
{
    return g_api ? g_api->status() : NULL;
}

void slp_script_tick(uint64_t now_ms)
{
    if (!g_api)
        return;

    /*
     * M12: apply a pending reload BEFORE the tick dispatch — the new
     * script's handlers are the ones this tick fires, and no dispatch
     * is mid-flight here (tick boundaries are between dispatches by
     * construction). Failure keeps the previous script running; the
     * engine logged the reason through host->log.
     */
    if (g_reload_pending) {
        g_reload_pending = false;
        if (g_api->reload(g_srv, g_host))
            slp_log("[script] reloaded %s", g_path ? g_path : "<script>");
        /* Failure: the engine already logged the parse error AND the
         * keep-previous outcome through host->log — no second line
         * here, or the log would double it. */
    }

    g_api->tick(now_ms);
}