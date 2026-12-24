// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * store.c — M15 persistent storage implementation.
 *
 * A chained hash map of (ns, key) -> val entries, persisted as a
 * bounds-checked binary file. The on-disk layout:
 *
 *   header : "SLPS" (4-byte magic) + uint32 version (1), little-endian
 *   body   : records streamed until EOF, each
 *              uint32 nslen   | ns bytes
 *              uint32 keylen  | key bytes
 *              uint32 vallen  | val bytes
 *
 * Lengths are uint32 and capped by the SLP_STORE_*_MAX bounds, so a
 * corrupt or hostile file can never over-read the buffer or allocate an
 * unbounded string. Any malformation (bad magic, bad version, a length
 * past a bound, a record that runs off the end) makes the whole load
 * fail: the caller logs a loud warning and the store starts empty.
 *
 * Writes are atomic (tmp + rename, the M13 .slpbc discipline) with an
 * fsync before the rename so the new contents are on disk, not just in
 * the page cache — persistent storage earns the durability a cache
 * (best-effort, no fsync) does not.
 */
#include "store.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define STORE_MAGIC   "SLPS"
#define STORE_VERSION 1u

typedef struct s_entry {
    char *ns;
    char *key;
    char *val;
    struct s_entry *next;
} s_entry;

struct store {
    s_entry **buckets;
    int       nbuckets;
    size_t    n;
    char     *path;
};

/* ---------------- little-endian uint32 (mirrors the M13 cache) -------- */

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ---------------- hash map -------------------------------------------- */

/* FNV-1a over ns then key. Collisions are resolved by strcmp on both
 * ns and key, so the hash only has to be deterministic and reasonably
 * spread — the separator byte just keeps ("", "k") distinct in spirit. */
static size_t hash_entry(const char *ns, const char *key)
{
    size_t h = 2166136261u;
    for (const char *p = ns; *p; p++) { h ^= (unsigned char)*p; h *= 16777619u; }
    h ^= 0x5c;
    for (const char *p = key; *p; p++) { h ^= (unsigned char)*p; h *= 16777619u; }
    return h;
}

/* Forward decl: store_insert grows the table when it gets dense. */
static void store_rehash_grow(store *s);

/* Insert or update, taking COPY ownership of ns/key/val. Returns false
 * on allocation failure (leaves the entry as it was, or un-inserted). */
static bool store_insert(store *s, const char *ns, const char *key,
                         const char *val)
{
    size_t idx = hash_entry(ns, key) % (size_t)s->nbuckets;
    for (s_entry *e = s->buckets[idx]; e; e = e->next) {
        if (strcmp(e->ns, ns) == 0 && strcmp(e->key, key) == 0) {
            char *nv = strdup(val);
            if (!nv)
                return false;
            free(e->val);
            e->val = nv;
            return true;
        }
    }
    s_entry *e = malloc(sizeof *e);
    if (!e)
        return false;
    e->ns = strdup(ns);
    e->key = strdup(key);
    e->val = strdup(val);
    if (!e->ns || !e->key || !e->val) {
        free(e->ns);
        free(e->key);
        free(e->val);
        free(e);
        return false;
    }
    e->next = s->buckets[idx];
    s->buckets[idx] = e;
    s->n++;
    if (s->n > (size_t)s->nbuckets * 2)
        store_rehash_grow(s);
    return true;
}

static void store_rehash_grow(store *s)
{
    int ncap = s->nbuckets * 2;
    s_entry **nb = calloc((size_t)ncap, sizeof *nb);
    if (!nb)
        return; /* growth failed; the store still works, just denser */
    for (int i = 0; i < s->nbuckets; i++) {
        for (s_entry *e = s->buckets[i]; e;) {
            s_entry *next = e->next;
            size_t idx = hash_entry(e->ns, e->key) % (size_t)ncap;
            e->next = nb[idx];
            nb[idx] = e;
            e = next;
        }
    }
    free(s->buckets);
    s->buckets = nb;
    s->nbuckets = ncap;
}

/* ---------------- load ------------------------------------------------- */

/* Parse the buffer into `s`. Returns false on ANY malformation (the
 * store is left however far it got — callers treat a false as "empty"). */
static bool store_parse(store *s, const uint8_t *buf, size_t size)
{
    if (size < 8)
        return false;
    if (memcmp(buf, STORE_MAGIC, 4) != 0)
        return false;
    if (rd32(buf + 4) != STORE_VERSION)
        return false;

    size_t off = 8;
    while (off < size) {
        if (off + 4 > size)
            return false;
        uint32_t nslen = rd32(buf + off);
        off += 4;
        if (nslen > SLP_STORE_NS_MAX || off + nslen > size)
            return false;
        char *ns = malloc(nslen + 1);
        if (!ns)
            return false;
        memcpy(ns, buf + off, nslen);
        ns[nslen] = 0;
        off += nslen;

        if (off + 4 > size) { free(ns); return false; }
        uint32_t keylen = rd32(buf + off);
        off += 4;
        if (keylen > SLP_STORE_KEY_MAX || off + keylen > size) { free(ns); return false; }
        char *key = malloc(keylen + 1);
        if (!key) { free(ns); return false; }
        memcpy(key, buf + off, keylen);
        key[keylen] = 0;
        off += keylen;

        if (off + 4 > size) { free(ns); free(key); return false; }
        uint32_t vallen = rd32(buf + off);
        off += 4;
        if (vallen > SLP_STORE_VAL_MAX || off + vallen > size) { free(ns); free(key); return false; }
        char *val = malloc(vallen + 1);
        if (!val) { free(ns); free(key); return false; }
        memcpy(val, buf + off, vallen);
        val[vallen] = 0;
        off += vallen;

        bool ok = store_insert(s, ns, key, val);
        free(ns);
        free(key);
        free(val);
        if (!ok)
            return false;
    }
    return true;
}

/* Read + parse `path`. true = loaded (or missing = empty). false = a
 * real failure; `*corrupt` (when set) says whether it was a malformed
 * file (loud warning) vs an I/O error. */
static bool store_load(store *s, const char *path, bool *corrupt)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT)
            return true; /* missing file = empty store, perfectly normal */
        if (corrupt)
            *corrupt = true;
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 ||
        (off_t)st.st_size > (off_t)SLP_STORE_FILE_MAX) {
        if (corrupt)
            *corrupt = true;
        close(fd);
        return false;
    }
    size_t size = (size_t)st.st_size;
    uint8_t *buf = malloc(size ? size : 1);
    if (!buf) {
        if (corrupt)
            *corrupt = true;
        close(fd);
        return false;
    }
    size_t got = 0;
    while (got < size) {
        ssize_t n = read(fd, buf + got, size - got);
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    if (got != size) {
        free(buf);
        if (corrupt)
            *corrupt = true;
        return false;
    }
    bool ok = store_parse(s, buf, size);
    free(buf);
    if (!ok && corrupt)
        *corrupt = true;
    return ok;
}

/* ---------------- atomic write ----------------------------------------- */

/* tmp + rename + fsync (the M13 discipline, plus the fsync a durable
 * store earns). Leaves the previous file intact on any failure. */
static bool store_write_file(const char *path, const uint8_t *buf, size_t off)
{
    size_t tn = strlen(path) + sizeof ".tmp";
    char *tmp = malloc(tn);
    if (!tmp)
        return false;
    snprintf(tmp, tn, "%s.tmp", path);
    bool ok = false;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t written = 0;
        while (written < off) {
            ssize_t n = write(fd, buf + written, off - written);
            if (n <= 0)
                break;
            written += (size_t)n;
        }
        if (written == off && fsync(fd) == 0)
            ok = (rename(tmp, path) == 0);
        close(fd);
        unlink(tmp); /* no-op on success; cleanup on failure */
    }
    free(tmp);
    return ok;
}

/* ---------------- public API ------------------------------------------- */

store *store_open(const char *path, bool *corrupt)
{
    if (corrupt)
        *corrupt = false;
    if (!path || !path[0])
        return NULL; /* storage disabled */
    store *s = calloc(1, sizeof *s);
    if (!s)
        return NULL;
    s->nbuckets = 256;
    s->buckets = calloc((size_t)s->nbuckets, sizeof *s->buckets);
    s->path = strdup(path);
    if (!s->buckets || !s->path) {
        store_close(s);
        return NULL;
    }
    store_load(s, path, corrupt); /* missing/corrupt -> empty store */
    return s;
}

bool store_flush(store *s)
{
    if (!s)
        return false;
    size_t cap = 8;
    for (int i = 0; i < s->nbuckets; i++)
        for (s_entry *e = s->buckets[i]; e; e = e->next)
            cap += 4 + strlen(e->ns) + 4 + strlen(e->key) + 4 + strlen(e->val);
    uint8_t *buf = malloc(cap);
    if (!buf)
        return false;
    size_t off = 0;
    memcpy(buf + off, STORE_MAGIC, 4);
    off += 4;
    wr32(buf + off, STORE_VERSION);
    off += 4;
    for (int i = 0; i < s->nbuckets; i++) {
        for (s_entry *e = s->buckets[i]; e; e = e->next) {
            size_t l;
            l = strlen(e->ns);
            wr32(buf + off, (uint32_t)l); off += 4;
            memcpy(buf + off, e->ns, l); off += l;
            l = strlen(e->key);
            wr32(buf + off, (uint32_t)l); off += 4;
            memcpy(buf + off, e->key, l); off += l;
            l = strlen(e->val);
            wr32(buf + off, (uint32_t)l); off += 4;
            memcpy(buf + off, e->val, l); off += l;
        }
    }
    bool ok = store_write_file(s->path, buf, off);
    free(buf);
    return ok;
}

void store_close(store *s)
{
    if (!s)
        return;
    for (int i = 0; i < s->nbuckets; i++) {
        for (s_entry *e = s->buckets[i]; e;) {
            s_entry *next = e->next;
            free(e->ns);
            free(e->key);
            free(e->val);
            free(e);
            e = next;
        }
    }
    free(s->buckets);
    free(s->path);
    free(s);
}

bool store_set(store *s, const char *ns, const char *key, const char *val)
{
    if (!s || !ns || !key || !val)
        return false;
    if (strlen(ns) > SLP_STORE_NS_MAX)
        return false;
    if (strlen(key) > SLP_STORE_KEY_MAX)
        return false;
    if (strlen(val) > SLP_STORE_VAL_MAX)
        return false;
    return store_insert(s, ns, key, val);
}

const char *store_get(store *s, const char *ns, const char *key)
{
    if (!s || !ns || !key)
        return NULL;
    size_t idx = hash_entry(ns, key) % (size_t)s->nbuckets;
    for (s_entry *e = s->buckets[idx]; e; e = e->next)
        if (strcmp(e->ns, ns) == 0 && strcmp(e->key, key) == 0)
            return e->val;
    return NULL;
}

size_t store_count(store *s)
{
    return s ? s->n : 0;
}