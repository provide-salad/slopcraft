// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * player_store.c — Track D2: per-player persistence. See player_store.h.
 *
 * One static array, linear scans (find / touch) — O(PLAYER_SAVE_MAX)
 * worst case, a few microseconds at the 4096 cap, and calls happen per
 * login and per state change (movement, give, gamemode), nowhere near
 * hot enough to matter. The file discipline is world_overlay.c's, line
 * for line: atomic tmp+rename+fsync saves, bounds-checked loads, loud
 * corruption, replace-not-append.
 */
#include "player_store.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static player_record records[PLAYER_SAVE_MAX];
static size_t n_records;
static bool g_dirty;    /* a touch landed since the last successful save */
static bool g_enabled;  /* load() ran with a non-empty path */

#define STORE_MAGIC   "SLPP"
#define STORE_VERSION 1u

/* Positions beyond this are malformation, not gameplay: no legal world
 * reaches 30 million blocks, and the bound also catches garbage that
 * happens to be finite. NaN/inf are caught by isfinite below. */
#define POS_LIMIT 3.0e7

/* ---------------- little-endian codecs (mirror world_overlay.c) -------- */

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

static void wr64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
}

static uint64_t rd64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static void wr_f64(uint8_t *p, double d)
{
    uint64_t bits;
    memcpy(&bits, &d, sizeof bits);
    wr64(p, bits);
}

static double rd_f64(const uint8_t *p)
{
    uint64_t bits = rd64(p);
    double d;
    memcpy(&d, &bits, sizeof d);
    return d;
}

/* ---------------- record encode / decode -------------------------------- */

static void rec_write(uint8_t *p, const player_record *r)
{
    memcpy(p, r->uuid, 16);
    wr_f64(p + 16, r->x);
    wr_f64(p + 24, r->y);
    wr_f64(p + 32, r->z);
    p[40] = r->gamemode;
    memset(p + 41, 0, 7); /* padding stays zero — version-1 layout */
    for (int i = 0; i < PLAYER_INV_SLOTS; i++)
        wr32(p + 48 + (size_t)i * 4, r->inv_item[i]);
    for (int i = 0; i < PLAYER_INV_SLOTS; i++)
        p[232 + (size_t)i] = r->inv_count[i];
}

/* Validates one record's fields; returns false on malformation. The
 * caller has already bounded the buffer, so no reads go past the end. */
static bool rec_valid(const uint8_t *p)
{
    uint8_t gm = p[40];
    if (gm > 3)
        return false; /* gamemode is 0..3 (survival..spectator) */
    double x = rd_f64(p + 16), y = rd_f64(p + 24), z = rd_f64(p + 32);
    if (!isfinite(x) || !isfinite(y) || !isfinite(z))
        return false;
    if (x > POS_LIMIT || x < -POS_LIMIT ||
        y > POS_LIMIT || y < -POS_LIMIT ||
        z > POS_LIMIT || z < -POS_LIMIT)
        return false;
    return true;
}

/* ---------------- public API -------------------------------------------- */

size_t player_store_count(void)
{
    return n_records;
}

bool player_store_is_dirty(void)
{
    return g_dirty;
}

bool player_store_find(const uint8_t uuid[16], player_record *out)
{
    if (!g_enabled || !uuid || !out)
        return false;
    for (size_t i = 0; i < n_records; i++) {
        if (memcmp(records[i].uuid, uuid, 16) == 0) {
            *out = records[i];
            return true;
        }
    }
    return false;
}

bool player_store_touch(const uint8_t uuid[16],
                        double x, double y, double z, int gamemode,
                        const uint32_t inv_item[PLAYER_INV_SLOTS],
                        const uint8_t inv_count[PLAYER_INV_SLOTS])
{
    if (!g_enabled || !uuid || !inv_item || !inv_count)
        return false;
    if (gamemode < 0 || gamemode > 3)
        return false; /* caller bug — never write a bogus mode */

    for (size_t i = 0; i < n_records; i++) {
        if (memcmp(records[i].uuid, uuid, 16) == 0) {
            records[i].x = x;
            records[i].y = y;
            records[i].z = z;
            records[i].gamemode = (uint8_t)gamemode;
            memcpy(records[i].inv_item, inv_item, sizeof records[i].inv_item);
            memcpy(records[i].inv_count, inv_count, sizeof records[i].inv_count);
            g_dirty = true;
            return true;
        }
    }
    if (n_records == PLAYER_SAVE_MAX)
        return false; /* full — caller logs; never drop silently */

    player_record *r = &records[n_records];
    memcpy(r->uuid, uuid, 16);
    r->x = x;
    r->y = y;
    r->z = z;
    r->gamemode = (uint8_t)gamemode;
    memcpy(r->inv_item, inv_item, sizeof r->inv_item);
    memcpy(r->inv_count, inv_count, sizeof r->inv_count);
    n_records++;
    g_dirty = true;
    return true;
}

/* ---------------- atomic write (the store.c discipline) ------------------ */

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

bool player_store_save(const char *path)
{
    if (!path || !path[0])
        return false;
    size_t cap = 12 + n_records * PLAYER_RECORD_SIZE;
    uint8_t *buf = malloc(cap);
    if (!buf)
        return false;
    size_t off = 0;
    memcpy(buf + off, STORE_MAGIC, 4);
    off += 4;
    wr32(buf + off, STORE_VERSION);
    off += 4;
    wr32(buf + off, (uint32_t)n_records);
    off += 4;
    for (size_t i = 0; i < n_records; i++) {
        rec_write(buf + off, &records[i]);
        off += PLAYER_RECORD_SIZE;
    }
    bool ok = store_write_file(path, buf, off);
    free(buf);
    if (ok)
        g_dirty = false; /* a failed save stays dirty — retry next tick */
    return ok;
}

/* ---------------- load ---------------------------------------------------- */

bool player_store_load(const char *path, bool *corrupt)
{
    if (corrupt)
        *corrupt = false;
    if (!path || !path[0])
        return false;

    g_enabled = true; /* the key is set: persistence is on, file or not */

    /* The table is REPLACED, never appended: a reload starts from zero
     * (and loaded state is not dirty — it matches the file). */
    n_records = 0;
    g_dirty = false;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT)
            return true; /* missing file = empty table, perfectly normal */
        if (corrupt)
            *corrupt = true;
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 12) {
        if (corrupt)
            *corrupt = true;
        close(fd);
        return false;
    }
    size_t size = (size_t)st.st_size;
    uint8_t *buf = malloc(size);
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

    if (memcmp(buf, STORE_MAGIC, 4) != 0 ||
        rd32(buf + 4) != STORE_VERSION) {
        free(buf);
        if (corrupt)
            *corrupt = true;
        return false;
    }
    uint32_t count = rd32(buf + 8);
    if (count > PLAYER_SAVE_MAX ||
        size != 12 + (size_t)count * PLAYER_RECORD_SIZE) {
        free(buf);
        if (corrupt)
            *corrupt = true;
        return false;
    }

    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *r = buf + 12 + (size_t)i * PLAYER_RECORD_SIZE;
        if (!rec_valid(r)) {
            free(buf);
            n_records = 0; /* a corrupt file never half-loads */
            if (corrupt)
                *corrupt = true;
            return false;
        }
        /* duplicate UUIDs are malformation: the file's key must be
         * unique, exactly like a keyed table on disk. */
        for (size_t j = 0; j < n_records; j++) {
            if (memcmp(records[j].uuid, r, 16) == 0) {
                free(buf);
                n_records = 0;
                if (corrupt)
                    *corrupt = true;
                return false;
            }
        }
        memcpy(records[n_records].uuid, r, 16);
        records[n_records].x = rd_f64(r + 16);
        records[n_records].y = rd_f64(r + 24);
        records[n_records].z = rd_f64(r + 32);
        records[n_records].gamemode = r[40];
        for (int k = 0; k < PLAYER_INV_SLOTS; k++)
            records[n_records].inv_item[k] = rd32(r + 48 + (size_t)k * 4);
        for (int k = 0; k < PLAYER_INV_SLOTS; k++)
            records[n_records].inv_count[k] = r[232 + (size_t)k];
        n_records++;
    }
    free(buf);
    return true;
}