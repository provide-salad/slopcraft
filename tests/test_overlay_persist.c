// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_overlay_persist.c — Track D: the world overlay's save/load pair.
 *
 * The overlay is a flat record table; these are the file-level
 * guarantees (world_overlay.c's contract, mirrored from store.c's
 * discipline):
 *
 *   1. round trip: set -> save -> load => the same edits come back
 *      (count, per-position state, chunk-column gather all match).
 *   2. replacement survives: re-editing a position saves the LAST word.
 *   3. empty overlay saves as a 12-byte header and loads empty.
 *   4. missing file = empty overlay, true, not corrupt (fresh server).
 *   5. malformation is loud: bad magic, bad version, a count past the
 *      cap, a short file, a y outside the world — each loads false with
 *      *corrupt set, and the table ends up EMPTY (a corrupt file never
 *      half-loads).
 *   6. the dirty flag: set marks dirty, save and load clear it.
 *
 * Build & run:  make test
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "world.h"
#include "world_overlay.h"

#define TMP_PATH "/tmp/slp_test_overlay.bin"

static int failures;
static int checks;

static void check(bool ok, const char *what)
{
    checks++;
    if (ok) {
        printf("[PASS] %s\n", what);
    } else {
        printf("[FAIL] %s\n", what);
        failures++;
    }
}

static void write_bytes(const char *path, const void *data, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (f) {
        fwrite(data, 1, n, f);
        fclose(f);
    }
}

int main(void)
{
    unlink(TMP_PATH);

    /* ---- 1. round trip. ---- */
    check(world_overlay_set(8, 64, 8, BL_AIR), "edit 1: break grass at spawn");
    check(world_overlay_set(-30, 10, 45, BL_STONE), "edit 2: deep stone");
    check(world_overlay_set(0, -64, 0, BL_BEDROCK), "edit 3: bedrock floor");
    check(world_overlay_count() == 3, "three edits registered");
    check(world_overlay_is_dirty(), "an edit marks the overlay dirty");

    check(world_overlay_save(TMP_PATH), "save writes the file");
    check(!world_overlay_is_dirty(), "a successful save clears dirty");

    bool corrupt = true;
    check(world_overlay_load(TMP_PATH, &corrupt), "load of the saved file");
    check(!corrupt, "load reports no corruption");
    check(world_overlay_count() == 3, "round trip: three edits back");
    check(world_overlay_at(8, 64, 8) == BL_AIR, "round trip: spawn break");
    check(world_overlay_at(-30, 10, 45) == BL_STONE, "round trip: deep stone");
    check(world_overlay_at(0, -64, 0) == BL_BEDROCK, "round trip: bedrock");
    check(world_overlay_at(50, 50, 50) == -1, "round trip: unedited position");
    check(!world_overlay_is_dirty(), "loaded state is not dirty");

    /* chunk-column gather still works after a load: chunk (0,0) holds
     * the spawn break and the bedrock-floor edit */
    world_edit gathered[WORLD_OVERLAY_MAX];
    size_t n = world_overlay_chunk_edits(0, 0, gathered, WORLD_OVERLAY_MAX);
    check(n == 2, "chunk (0,0) gathers its two edits after a load");

    /* ---- 2. replacement: the last word wins. ---- */
    check(world_overlay_set(8, 64, 8, BL_STONE), "re-edit spawn: air -> stone");
    check(world_overlay_count() == 3, "re-edit replaces in place (still 3)");
    check(world_overlay_save(TMP_PATH), "save after re-edit");
    check(world_overlay_load(TMP_PATH, &corrupt), "reload after re-edit");
    check(world_overlay_at(8, 64, 8) == BL_STONE,
          "round trip: the replacement survived");

    /* ---- 3. empty overlay: 12-byte header in, zero edits out. ---- */
    static const uint8_t empty_hdr[12] = {
        'S', 'L', 'P', 'W', 1, 0, 0, 0, 0, 0, 0, 0
    };
    write_bytes(TMP_PATH, empty_hdr, sizeof empty_hdr);
    check(world_overlay_load(TMP_PATH, &corrupt), "load of an empty save");
    check(!corrupt, "empty save is not corrupt");
    check(world_overlay_count() == 0, "empty save loads as zero edits");

    /* ---- 4. missing file = normal empty (fresh server). ---- */
    unlink(TMP_PATH);
    corrupt = false;
    check(world_overlay_load(TMP_PATH, &corrupt),
          "missing file loads as empty (true)");
    check(!corrupt, "missing file is not 'corrupt'");
    check(world_overlay_count() == 0, "missing file: zero edits");

    /* ---- 5. malformation is loud + the table ends empty. ----
     * Each case seeds a real edit first, so a failed load must ZERO
     * the table rather than keep (or half-keep) edits. */
    static const uint8_t hdr_bad_magic[12] = { 'X', 'L', 'P', 'W', 1, 0, 0, 0, 1, 0, 0, 0 };
    static const uint8_t hdr_bad_version[12] = { 'S', 'L', 'P', 'W', 2, 0, 0, 0, 1, 0, 0, 0 };
    static const uint8_t hdr_big_count[12] = {
        'S', 'L', 'P', 'W', 1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF }; /* 0xFFFFFFFF */
    static const uint8_t hdr_short[12] = {
        'S', 'L', 'P', 'W', 1, 0, 0, 0, 1, 0, 0, 0 }; /* count = 1, no record */
    static const uint8_t rec_bad_y[28] = {
        'S', 'L', 'P', 'W',                    /* magic */
        1, 0, 0, 0,                            /* version = 1 */
        1, 0, 0, 0,                            /* count = 1 */
        1, 0, 0, 0,                            /* x = 1 */
        0x40, 0x01, 0, 0,                      /* y = 320 >= WORLD_MAX_Y */
        0, 0, 0, 0,                            /* z = 0 */
        1, 0, 0, 0 };                          /* state = 1 */

    static const struct { const char *what; const uint8_t *data; size_t n; } bad[] = {
        { "bad magic", hdr_bad_magic, 12 },
        { "bad version", hdr_bad_version, 12 },
        { "count past the cap", hdr_big_count, 12 },
        { "count claims a record that is not there", hdr_short, 12 },
        { "y outside the world", rec_bad_y, 28 },
    };

    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        check(world_overlay_set(1, 2, 3, BL_STONE), "seed edit before corrupt case");
        write_bytes(TMP_PATH, bad[i].data, bad[i].n);
        corrupt = false;
        bool ok = world_overlay_load(TMP_PATH, &corrupt);
        check(!ok && corrupt && world_overlay_count() == 0,
              "malformation is loud + the table ends empty");
    }

    /* ---- 6. saving an empty table writes exactly the header. ---- */
    check(world_overlay_save(TMP_PATH), "save of an empty overlay");
    FILE *f = fopen(TMP_PATH, "rb");
    size_t sz = 0;
    if (f) {
        fseek(f, 0, SEEK_END);
        long t = ftell(f);
        if (t >= 0)
            sz = (size_t)t;
        fclose(f);
    }
    check(sz == 12, "empty overlay file is exactly the 12-byte header");

    unlink(TMP_PATH);
    printf("%d checks, %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}