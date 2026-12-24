// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * world_overlay.c — the sparse edit layer. See world_overlay.h.
 *
 * One static array, three linear scans (set / at / chunk gather). The
 * scans are O(WORLD_OVERLAY_MAX) worst case; at the 4096-entry cap that
 * is a few microseconds per call, and calls happen per edit and per
 * chunk build — nowhere near hot enough to matter.
 */
#include "world_overlay.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static world_edit edits[WORLD_OVERLAY_MAX];
static size_t n_edits;
static bool g_dirty; /* an edit landed since the last successful save */

#define OVERLAY_MAGIC   "SLPW"
#define OVERLAY_VERSION 1u

bool world_overlay_set(int x, int y, int z, uint32_t state)
{
    if (y < WORLD_MIN_Y || y >= WORLD_MAX_Y)
        return false; /* outside the world: nothing to edit */

    for (size_t i = 0; i < n_edits; i++) {
        if (edits[i].x == x && edits[i].y == y && edits[i].z == z) {
            edits[i].state = state; /* re-edit: replace in place */
            g_dirty = true;
            return true;
        }
    }
    if (n_edits == WORLD_OVERLAY_MAX)
        return false; /* full — caller logs; never drop silently */

    edits[n_edits].x = x;
    edits[n_edits].y = y;
    edits[n_edits].z = z;
    edits[n_edits].state = state;
    n_edits++;
    g_dirty = true;
    return true;
}

int world_overlay_at(int x, int y, int z)
{
    for (size_t i = 0; i < n_edits; i++)
        if (edits[i].x == x && edits[i].y == y && edits[i].z == z)
            return (int)edits[i].state;
    return -1;
}

size_t world_overlay_chunk_edits(int cx, int cz, world_edit *out, size_t max)
{
    /* Chunk columns extend into the negatives: [cx*16, cx*16+15]. The
     * bounds go through int64 so a near-INT32_MIN/MAX cx can't wrap. */
    int64_t min_x = (int64_t)cx * 16, min_z = (int64_t)cz * 16;
    size_t n = 0;
    for (size_t i = 0; i < n_edits && n < max; i++) {
        int64_t x = edits[i].x, z = edits[i].z;
        if (x >= min_x && x < min_x + 16 && z >= min_z && z < min_z + 16)
            out[n++] = edits[i];
    }
    return n;
}

int world_overlay_block_at(int x, int y, int z)
{
    int e = world_overlay_at(x, y, z);
    return e >= 0 ? e : world_block_at(x, y, z);
}

size_t world_overlay_count(void)
{
    return n_edits;
}

bool world_overlay_is_dirty(void)
{
    return g_dirty;
}

/* ---------------- little-endian uint32 (mirrors store.c) --------------- */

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

/* ---------------- atomic write (the store.c discipline) ----------------- */

static bool overlay_write_file(const char *path, const uint8_t *buf, size_t off)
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

bool world_overlay_save(const char *path)
{
    if (!path || !path[0])
        return false;
    size_t cap = 12 + n_edits * 16;
    uint8_t *buf = malloc(cap);
    if (!buf)
        return false;
    size_t off = 0;
    memcpy(buf + off, OVERLAY_MAGIC, 4);
    off += 4;
    wr32(buf + off, OVERLAY_VERSION);
    off += 4;
    wr32(buf + off, (uint32_t)n_edits);
    off += 4;
    for (size_t i = 0; i < n_edits; i++) {
        wr32(buf + off, (uint32_t)edits[i].x); off += 4;
        wr32(buf + off, (uint32_t)edits[i].y); off += 4;
        wr32(buf + off, (uint32_t)edits[i].z); off += 4;
        wr32(buf + off, edits[i].state);       off += 4;
    }
    bool ok = overlay_write_file(path, buf, off);
    free(buf);
    if (ok)
        g_dirty = false; /* a failed save stays dirty — retry next tick */
    return ok;
}

/* ---------------- load --------------------------------------------------- */

bool world_overlay_load(const char *path, bool *corrupt)
{
    if (corrupt)
        *corrupt = false;
    if (!path || !path[0])
        return false;

    /* The table is REPLACED, never appended: a reload starts from zero
     * (and loaded state is not dirty — it matches the file). */
    n_edits = 0;
    g_dirty = false;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT)
            return true; /* missing file = empty overlay, perfectly normal */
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

    if (memcmp(buf, OVERLAY_MAGIC, 4) != 0 ||
        rd32(buf + 4) != OVERLAY_VERSION) {
        free(buf);
        if (corrupt)
            *corrupt = true;
        return false;
    }
    uint32_t count = rd32(buf + 8);
    if (count > WORLD_OVERLAY_MAX || size != 12 + (size_t)count * 16) {
        free(buf);
        if (corrupt)
            *corrupt = true;
        return false;
    }

    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *r = buf + 12 + (size_t)i * 16;
        int32_t x = (int32_t)rd32(r);
        int32_t y = (int32_t)rd32(r + 4);
        int32_t z = (int32_t)rd32(r + 8);
        uint32_t state = rd32(r + 12);
        if (y < WORLD_MIN_Y || y >= WORLD_MAX_Y) {
            /* a y outside the world is malformation, not an edit */
            free(buf);
            n_edits = 0;
            if (corrupt)
                *corrupt = true;
            return false;
        }
        edits[n_edits].x = x;
        edits[n_edits].y = y;
        edits[n_edits].z = z;
        edits[n_edits].state = state;
        n_edits++;
    }
    free(buf);
    return true;
}
