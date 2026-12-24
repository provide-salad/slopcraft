// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_player_store.c — Track D2: the player table's save/load pair.
 *
 * The file-level guarantees (player_store.c's contract, mirrored from
 * world_overlay.c / store.c discipline):
 *
 *   1. round trip: touch -> save -> load => the same records come back
 *      (count, per-UUID fields: position bit-exact, gamemode, all 46
 *      inventory slots).
 *   2. replacement survives: re-touching a UUID saves the LAST state.
 *   3. empty table saves as a 12-byte header and loads empty.
 *   4. missing file = empty table, true, not corrupt (fresh server).
 *   5. malformation is loud: bad magic, bad version, a count past the
 *      cap, a count that doesn't match the file size, gamemode > 3, a
 *      NaN position, an absurd position, duplicate UUIDs — each loads
 *      false with *corrupt set, and the table ends EMPTY.
 *   6. disabled store: touch/find are no-ops until load() runs.
 *   7. the cap: the table holds PLAYER_SAVE_MAX records; one more
 *      touch is refused (false), never silently dropped.
 *   8. the dirty flag: touch marks dirty, save and load clear it.
 *
 * Build & run:  make test
 */
#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "player_store.h"

#define TMP_PATH "/tmp/slp_test_players.bin"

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

/* Two stable test UUIDs (arbitrary bytes — the store never interprets
 * them beyond identity). */
static const uint8_t UUID_A[16] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
};
static const uint8_t UUID_B[16] = {
    16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1
};

/* A record buffer laid out per player_store.h: uuid, x/y/z f64 (LE),
 * gamemode u8 + 7 pad, 46 x u32 items, 46 x u8 counts. */
static size_t make_record(uint8_t *buf, const uint8_t uuid[16],
                          double x, double y, double z, int gm,
                          const uint32_t *items, const uint8_t *counts)
{
    size_t off = 0;
    memcpy(buf + off, uuid, 16);
    off += 16;
    double vals[3] = { x, y, z };
    for (int i = 0; i < 3; i++) {
        uint64_t bits;
        memcpy(&bits, &vals[i], sizeof bits);
        for (int b = 0; b < 8; b++)
            buf[off + b] = (uint8_t)((bits >> (8 * b)) & 0xffu);
        off += 8;
    }
    buf[off++] = (uint8_t)gm;
    memset(buf + off, 0, 7);
    off += 7;
    for (int i = 0; i < PLAYER_INV_SLOTS; i++) {
        uint32_t v = items[i];
        buf[off++] = (uint8_t)(v & 0xffu);
        buf[off++] = (uint8_t)((v >> 8) & 0xffu);
        buf[off++] = (uint8_t)((v >> 16) & 0xffu);
        buf[off++] = (uint8_t)((v >> 24) & 0xffu);
    }
    for (int i = 0; i < PLAYER_INV_SLOTS; i++)
        buf[off++] = counts[i];
    return off;
}

/* A kit-like inventory for the round trip: stone x63 at hotbar wire
 * 36, cobble x1 at main 9, everything else empty. */
static void fill_inv(uint32_t *items, uint8_t *counts)
{
    memset(items, 0, sizeof items[0] * PLAYER_INV_SLOTS);
    memset(counts, 0, sizeof counts[0] * PLAYER_INV_SLOTS);
    items[36] = 1;
    counts[36] = 63;
    items[9] = 22;
    counts[9] = 1;
}

int main(void)
{
    unlink(TMP_PATH);

    uint32_t inv[PLAYER_INV_SLOTS];
    uint8_t cnt[PLAYER_INV_SLOTS];
    fill_inv(inv, cnt);
    bool corrupt = true;

    /* ---- 6. disabled store: no load yet -> touch/find are no-ops. ---- */
    check(!player_store_touch(UUID_A, 1.0, 2.0, 3.0, 1, inv, cnt),
          "touch before load is a no-op (store disabled)");
    check(player_store_count() == 0, "disabled store has zero records");
    check(!player_store_is_dirty(), "disabled store is not dirty");
    player_record probe;
    check(!player_store_find(UUID_A, &probe), "find before load misses");

    /* ---- 1. round trip. ----
     * The store must be ENABLED first: load() with a path turns it on
     * (a missing file = the normal fresh-server empty table). */
    corrupt = false;
    check(player_store_load(TMP_PATH, &corrupt),
          "enable: load of the (missing) save file");
    check(!corrupt && player_store_count() == 0,
          "enabled store starts empty");

    check(player_store_touch(UUID_A, 20.5, 65.0, -12.25, 2, inv, cnt),
          "touch record A");
    check(player_store_touch(UUID_B, 8.0, 65.0, 8.0, 0, inv, cnt),
          "touch record B");
    check(player_store_count() == 2, "two records registered");
    check(player_store_is_dirty(), "a touch marks the store dirty");

    check(player_store_save(TMP_PATH), "save writes the file");
    check(!player_store_is_dirty(), "a successful save clears dirty");

    check(player_store_load(TMP_PATH, &corrupt), "load of the saved file");
    check(!corrupt, "load reports no corruption");
    check(player_store_count() == 2, "round trip: two records back");

    player_record a, b;
    check(player_store_find(UUID_A, &a), "find A after load");
    check(a.x == 20.5 && a.y == 65.0 && a.z == -12.25,
          "round trip: position bit-exact");
    check(a.gamemode == 2, "round trip: gamemode A");
    check(a.inv_item[36] == 1 && a.inv_count[36] == 63,
          "round trip: stone x63 at wire 36");
    check(a.inv_item[9] == 22 && a.inv_count[9] == 1,
          "round trip: cobble x1 at wire 9");
    bool inv_clean = true;
    for (int i = 0; i < PLAYER_INV_SLOTS; i++)
        if (i != 36 && i != 9 && (a.inv_item[i] || a.inv_count[i]))
            inv_clean = false;
    check(inv_clean, "round trip: all other slots empty");

    check(player_store_find(UUID_B, &b), "find B after load");
    check(b.x == 8.0 && b.y == 65.0 && b.z == 8.0 && b.gamemode == 0,
          "round trip: B's fields");
    static const uint8_t UUID_UNKNOWN[16] = {0};
    check(!player_store_find(UUID_UNKNOWN, &probe),
          "an unknown UUID misses");
    check(!player_store_is_dirty(), "loaded state is not dirty");

    /* ---- 2. replacement: the last touch wins. ---- */
    uint32_t inv2[PLAYER_INV_SLOTS];
    uint8_t cnt2[PLAYER_INV_SLOTS];
    memset(inv2, 0, sizeof inv2);
    memset(cnt2, 0, sizeof cnt2);
    inv2[40] = 166; /* glass */
    cnt2[40] = 32;
    check(player_store_touch(UUID_A, 0.0, 70.5, 0.0, 3, inv2, cnt2),
          "re-touch A: new position, gamemode, inventory");
    check(player_store_count() == 2, "re-touch replaces in place (still 2)");
    check(player_store_save(TMP_PATH), "save after re-touch");
    check(player_store_load(TMP_PATH, &corrupt), "reload after re-touch");
    check(player_store_find(UUID_A, &a), "find A after reload");
    check(a.x == 0.0 && a.y == 70.5 && a.z == 0.0 && a.gamemode == 3,
          "round trip: the replacement position/gamemode survived");
    check(a.inv_item[40] == 166 && a.inv_count[40] == 32 &&
          a.inv_item[36] == 0 && a.inv_count[36] == 0,
          "round trip: the replacement inventory survived");

    /* ---- 3. empty table: 12-byte header in, zero records out. ---- */
    static const uint8_t empty_hdr[12] = {
        'S', 'L', 'P', 'P', 1, 0, 0, 0, 0, 0, 0, 0
    };
    write_bytes(TMP_PATH, empty_hdr, sizeof empty_hdr);
    check(player_store_load(TMP_PATH, &corrupt), "load of an empty save");
    check(!corrupt, "empty save is not corrupt");
    check(player_store_count() == 0, "empty save loads as zero records");

    /* ---- 4. missing file = normal empty (fresh server). ---- */
    unlink(TMP_PATH);
    corrupt = false;
    check(player_store_load(TMP_PATH, &corrupt),
          "missing file loads as empty (true)");
    check(!corrupt, "missing file is not 'corrupt'");
    check(player_store_count() == 0, "missing file: zero records");

    /* ---- 5. malformation is loud + the table ends empty. ----
     * Each case seeds a real record first, so a failed load must ZERO
     * the table rather than keep (or half-keep) records. */
    check(player_store_touch(UUID_A, 1.0, 1.0, 1.0, 1, inv, cnt),
          "seed record for corrupt tests");

    static const uint8_t hdr_bad_magic[12] =
        { 'X', 'L', 'P', 'P', 1, 0, 0, 0, 1, 0, 0, 0 };
    static const uint8_t hdr_bad_version[12] =
        { 'S', 'L', 'P', 'P', 2, 0, 0, 0, 1, 0, 0, 0 };
    static const uint8_t hdr_big_count[12] =
        { 'S', 'L', 'P', 'P', 1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF };
    static const uint8_t hdr_one[12] =
        { 'S', 'L', 'P', 'P', 1, 0, 0, 0, 1, 0, 0, 0 };
    static const uint8_t hdr_two[12] =
        { 'S', 'L', 'P', 'P', 1, 0, 0, 0, 2, 0, 0, 0 };

    /* poisoned records (each a full PLAYER_RECORD_SIZE buffer) */
    uint8_t rec_gm4[PLAYER_RECORD_SIZE];
    uint8_t rec_nan[PLAYER_RECORD_SIZE];
    uint8_t rec_huge[PLAYER_RECORD_SIZE];
    uint8_t rec_dup1[PLAYER_RECORD_SIZE];
    uint8_t rec_dup2[PLAYER_RECORD_SIZE];
    make_record(rec_gm4,  UUID_A, 1.0, 1.0, 1.0, 4, inv, cnt); /* gamemode 4 */
    make_record(rec_nan,  UUID_A, NAN, 1.0, 1.0, 1, inv, cnt);
    make_record(rec_huge, UUID_A, 1.0e9, 1.0, 1.0, 1, inv, cnt);
    make_record(rec_dup1, UUID_A, 1.0, 1.0, 1.0, 1, inv, cnt);
    make_record(rec_dup2, UUID_A, 2.0, 2.0, 2.0, 1, inv, cnt);

    /* complete corrupt files */
    uint8_t file_gm4[12 + PLAYER_RECORD_SIZE];
    uint8_t file_nan[12 + PLAYER_RECORD_SIZE];
    uint8_t file_huge[12 + PLAYER_RECORD_SIZE];
    uint8_t file_dup[12 + 2 * PLAYER_RECORD_SIZE];
    memcpy(file_gm4, hdr_one, 12);
    memcpy(file_gm4 + 12, rec_gm4, PLAYER_RECORD_SIZE);
    memcpy(file_nan, hdr_one, 12);
    memcpy(file_nan + 12, rec_nan, PLAYER_RECORD_SIZE);
    memcpy(file_huge, hdr_one, 12);
    memcpy(file_huge + 12, rec_huge, PLAYER_RECORD_SIZE);
    memcpy(file_dup, hdr_two, 12);
    memcpy(file_dup + 12, rec_dup1, PLAYER_RECORD_SIZE);
    memcpy(file_dup + 12 + PLAYER_RECORD_SIZE, rec_dup2, PLAYER_RECORD_SIZE);

    const struct {
        const char *what;
        const uint8_t *data;
        size_t n;
    } bad[] = {
        { "bad magic", hdr_bad_magic, 12 },
        { "bad version", hdr_bad_version, 12 },
        { "count past the cap", hdr_big_count, 12 },
        { "count claims a record that is not there", hdr_one, 12 },
        { "gamemode > 3", file_gm4, sizeof file_gm4 },
        { "NaN position", file_nan, sizeof file_nan },
        { "absurd position", file_huge, sizeof file_huge },
        { "duplicate UUIDs", file_dup, sizeof file_dup },
    };

    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        write_bytes(TMP_PATH, bad[i].data, bad[i].n);
        corrupt = false;
        bool ok = player_store_load(TMP_PATH, &corrupt);
        check(!ok && corrupt && player_store_count() == 0,
              "malformation is loud + the table ends empty");
    }

    /* ---- 7. the cap. ---- */
    write_bytes(TMP_PATH, empty_hdr, sizeof empty_hdr);
    check(player_store_load(TMP_PATH, &corrupt), "reset to empty");
    bool cap_ok = true;
    for (size_t i = 0; i < PLAYER_SAVE_MAX; i++) {
        uint8_t u[16];
        for (int k = 0; k < 16; k++)
            u[k] = (uint8_t)(i >> k);
        if (!player_store_touch(u, (double)i, 65.0, 0.0, 0, inv, cnt)) {
            cap_ok = false;
            break;
        }
    }
    check(cap_ok && player_store_count() == PLAYER_SAVE_MAX,
          "table holds PLAYER_SAVE_MAX records");
    uint8_t one_more[16];
    memset(one_more, 0xff, sizeof one_more);
    check(!player_store_touch(one_more, 0, 0, 0, 0, inv, cnt),
          "one record past the cap is refused (never dropped silently)");
    check(player_store_count() == PLAYER_SAVE_MAX,
          "cap refusal keeps the count");

    /* ---- 8. file sizes: one record = header + PLAYER_RECORD_SIZE. ---- */
    write_bytes(TMP_PATH, empty_hdr, sizeof empty_hdr);
    check(player_store_load(TMP_PATH, &corrupt), "reset to empty again");
    check(player_store_touch(UUID_A, 1.0, 2.0, 3.0, 1, inv, cnt),
          "one record");
    check(player_store_save(TMP_PATH), "save one record");
    FILE *f = fopen(TMP_PATH, "rb");
    size_t sz = 0;
    if (f) {
        fseek(f, 0, SEEK_END);
        long t = ftell(f);
        if (t >= 0)
            sz = (size_t)t;
        fclose(f);
    }
    check(sz == 12 + PLAYER_RECORD_SIZE,
          "one-record file is header + one record");

    unlink(TMP_PATH);
    printf("%d checks, %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}