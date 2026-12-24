// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * store.h — M15 persistent storage: a durable key -> opaque-string store.
 *
 * The modding framework's state layer. Two namespaces share one file:
 *   - the SERVER-WIDE namespace (ns == ""), for server-global mod state;
 *   - one namespace PER PLAYER (ns == the dashed offline-UUID string),
 *     for per-player mod state (stats, flags, ...).
 *
 * The VALUES are opaque strings: the SCRIPT owns the serialization (it
 * packs its own data with concat/tonumber and unpacks on read). The
 * server owns only the container — a bounds-checked binary file written
 * atomically (tmp + rename, the M13 .slpbc discipline). Script GLOBALS
 * are volatile and never touch this store; persistence is explicit.
 *
 * Lifecycle (main.c):
 *   - after the config is read, if the "store" key names a path,
 *     store_open() loads it (missing file = empty store, no error;
 *     corrupt file = loud warning + empty store, server keeps running).
 *   - the bridge (packets.c) holds the store* and serves the slp_host
 *     store callbacks through it.
 *   - at shutdown, store_flush() + store_close() persist whatever is
 *     dirty (though every save() already flushes, so this is a safety
 *     net, not the primary write path).
 *
 * Single-threaded: the server is one epoll thread and the store is only
 * ever touched from it, so no locking.
 */
#ifndef SLOPCRAFT_STORE_H
#define SLOPCRAFT_STORE_H

#include <stdbool.h>
#include <stddef.h>

/* Bounds — a corrupt or hostile file must not be able to exhaust memory
 * or hang the loader. Lengths are uint32 on disk; these cap what we
 * accept on load (and what we write). */
#define SLP_STORE_KEY_MAX  4096        /* per key */
#define SLP_STORE_NS_MAX   64          /* per namespace (dashed uuid = 36) */
#define SLP_STORE_VAL_MAX  (1u << 20)  /* 1 MiB per value */
#define SLP_STORE_FILE_MAX (64u << 20) /* 64 MiB whole file on load */

typedef struct store store;

/*
 * Open (and load) the store at `path`. Returns a valid store* even when
 * the file is missing (empty store) — NULL only when the structure
 * itself could not be allocated. `*corrupt` (if non-NULL) is set true
 * when the file existed but failed to parse: the caller logs the loud
 * warning and the store starts empty. Never fatal.
 */
store *store_open(const char *path, bool *corrupt);

/*
 * Write the whole store atomically (tmp + rename). true on success;
 * false leaves the previous file intact (tmp cleaned up).
 */
bool store_flush(store *s);

/* Free the store. */
void store_close(store *s);

/*
 * Insert or update one entry. `ns` "" is the server-wide namespace; a
 * dashed-UUID string is that player's namespace. Returns false on
 * length overflow or allocation failure (the store is left unchanged).
 */
bool store_set(store *s, const char *ns, const char *key, const char *val);

/*
 * Look up one entry. Returns the stored value (pointer into the store —
 * caller must copy before mutating the store), or NULL when the key is
 * not present.
 */
const char *store_get(store *s, const char *ns, const char *key);

/* Number of entries currently held (tests / startup log). */
size_t store_count(store *s);

#endif /* SLOPCRAFT_STORE_H */