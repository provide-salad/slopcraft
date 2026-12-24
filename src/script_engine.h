// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * script_engine.h — the server-side plugin loader (M9).
 *
 * Deliberately NOT part of script.h: script.h is the language surface
 * both sides of the .so boundary compile against; this header is what
 * the server binary alone uses to load the engine.
 */
#ifndef SLOPCRAFT_SCRIPT_ENGINE_H
#define SLOPCRAFT_SCRIPT_ENGINE_H

#include <stdbool.h>

/*
 * dlopen(3) `so_path`, dlsym slp_api_v1, and check abi, struct size,
 * AND host-table size against the server's own headers. Returns false
 * — with the reason logged — on any failure (missing file, missing
 * symbol, any mismatch); the caller treats that as fatal (the
 * no-silent-script contract). On success the engine's hooks are live
 * through the slp_script_* wrappers; the mapping stays for the
 * process lifetime (the handle is never dlclose'd). M12 hot reload
 * re-reads the SCRIPT FILE through the same engine — the .so itself
 * is never re-loaded.
 */
bool slp_engine_load(const char *so_path);

/*
 * M12: request a hot reload of the loaded script. Sets a pending flag
 * the bridge applies at the next tick boundary — NEVER mid-dispatch
 * (a reload resets the interpreter state a dispatch is walking). Safe
 * from a signal handler's follow-up code (it only touches the flag);
 * called from main()'s loop after SIGHUP, from run_command's /reload,
 * and from the reload() builtin through slp_host.request_reload.
 * Without a loaded engine this logs and does nothing (a server that
 * never asked for a script cannot reload one).
 */
void slp_request_reload(void);

#endif /* SLOPCRAFT_SCRIPT_ENGINE_H */