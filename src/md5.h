// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * md5.h — the RFC 1321 MD5, plus the offline-mode UUID recipe.
 *
 * Why MD5 in 2020-something? Because Minecraft's offline-mode server
 * still mints player UUIDs with it (java.util.UUID.nameUUIDFromBytes),
 * and a vanilla client in offline mode expects exactly those UUIDs.
 * No security anywhere near this usage; it's a name-to-bytes hash.
 */
#ifndef SLOPCRAFT_MD5_H
#define SLOPCRAFT_MD5_H

#include <stddef.h>
#include <stdint.h>

/* MD5 of `len` bytes at `data` -> 16 raw digest bytes in `out`. */
void md5(const void *data, size_t len, uint8_t out[16]);

/*
 * The offline-mode player UUID, Java-style:
 *   md5("OfflinePlayer:" + name), then patch the version/variant bits:
 *     out[6] = (out[6] & 0x0f) | 0x30   (version 3)
 *     out[8] = (out[8] & 0x3f) | 0x80   (variant IETF, RFC 4122)
 * `name` is case-sensitive, exactly like vanilla.
 */
void offline_uuid(const char *name, uint8_t out[16]);

/*
 * M42: the GHOST UUID — the same name-based recipe as offline_uuid, but
 * over `name + "*"` instead of "OfflinePlayer:" + name. A demo-replay
 * ghost carries the RECORDED player's name but a DIFFERENT UUID, so the
 * ghost and the original never share a uuid: two entities with one uuid
 * collapse on the client (one goes invisible), which is exactly what the
 * ghost UUID avoids. Same version-3 / variant-IETF patch as offline_uuid.
 * `name` is case-sensitive, exactly like offline_uuid.
 */
void ghost_uuid(const char *name, uint8_t out[16]);

#endif /* SLOPCRAFT_MD5_H */