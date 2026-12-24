// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_store.c — unit tests for src/store.c: the M15 persistent store.
 * No server needed. The suite pins the contract store.h promises:
 *
 *   1. round trip: set -> flush -> reload returns every entry;
 *   2. namespaces: the server-wide "" namespace is separate from
 *      per-player (dashed-UUID) namespaces;
 *   3. bounds: ns/key/val past the SLP_STORE_*_MAX caps are refused
 *      (the store is left unchanged) — a hostile script cannot
 *      exhaust memory through the store;
 *   4. corrupt file: loud `corrupt` flag, empty store, the store is
 *      still fully usable (set/flush/reload clean afterwards);
 *   5. missing file: empty store, NOT corrupt;
 *   6. truncated file: corrupt flag (a valid magic with a record that
 *      runs off the end);
 *   7. the on-disk format: magic "SLPS" + uint32 version 1, then
 *      length-prefixed records — read back independently of the
 *      module's own loader;
 *   8. empty-store flush: header only, reloads empty.
 *
 * Build & run:  make test   (or cc -Isrc -o /tmp/t tests/test_store.c src/store.c)
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "store.h"

static int failures = 0;

static void check(bool cond, const char *what)
{
    if (!cond) {
        printf("[FAIL] %s\n", what);
        failures++;
    } else {
        printf("[PASS] %s\n", what);
    }
}

/* One scratch store file for the whole suite (single-threaded, /tmp). */
#define TMP_PATH "/tmp/slp_test_store.bin"

/* Two dashed-UUID namespaces (the shape the bridge builds from
 * conn->player_uuid). */
#define NS_A "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
#define NS_B "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

static void wipe(void)
{
    unlink(TMP_PATH);
}

/* ---- 1. round trip ---- */
static void test_round_trip(void)
{
    wipe();
    bool corrupt = false;
    store *s = store_open(TMP_PATH, &corrupt);
    check(s != NULL && !corrupt, "round trip: missing file opens empty, not corrupt");
    check(store_count(s) == 0, "round trip: empty store");

    check(store_set(s, "", "greeting", "hello"), "round trip: set server-wide");
    check(store_set(s, "", "count", "42"), "round trip: set number-as-string");
    check(store_set(s, NS_A, "kills", "7"), "round trip: set player A");
    check(store_set(s, NS_B, "kills", "3"), "round trip: set player B");
    check(store_set(s, "", "count", "43"), "round trip: update overwrites");
    check(store_count(s) == 4, "round trip: count is 4 (the update overwrote, not added)");

    const char *g = store_get(s, "", "greeting");
    check(g != NULL && strcmp(g, "hello") == 0, "round trip: greeting reads back");
    const char *c = store_get(s, "", "count");
    check(c != NULL && strcmp(c, "43") == 0, "round trip: updated count reads back");
    check(store_get(s, "", "nope") == NULL, "round trip: missing key reads NULL");

    check(store_flush(s), "round trip: flush succeeds");
    store_close(s);

    corrupt = false;
    s = store_open(TMP_PATH, &corrupt);
    check(s != NULL && !corrupt, "round trip: reload is clean");
    check(store_count(s) == 4, "round trip: reload has all 4 entries");
    g = store_get(s, "", "greeting");
    check(g != NULL && strcmp(g, "hello") == 0, "round trip: greeting survives reload");
    c = store_get(s, "", "count");
    check(c != NULL && strcmp(c, "43") == 0, "round trip: updated count survives reload");
    const char *ka = store_get(s, NS_A, "kills");
    check(ka != NULL && strcmp(ka, "7") == 0, "round trip: player A's kills survive reload");
    store_close(s);
    wipe();
}

/* ---- 2. namespace isolation ---- */
static void test_namespaces(void)
{
    wipe();
    bool corrupt = false;
    store *s = store_open(TMP_PATH, &corrupt);

    check(store_set(s, "", "kills", "server-level"), "namespaces: set server-wide kills");
    check(store_set(s, NS_A, "kills", "7"), "namespaces: set player A kills");
    check(strcmp(store_get(s, "", "kills"), "server-level") == 0,
          "namespaces: server-wide kills is its own entry");
    check(strcmp(store_get(s, NS_A, "kills"), "7") == 0,
          "namespaces: player A kills is untouched by the server-wide set");
    check(store_get(s, NS_B, "kills") == NULL,
          "namespaces: player B has no kills");

    store_close(s);
    wipe();
}

/* ---- 3. bounds ---- */
static void test_bounds(void)
{
    wipe();
    bool corrupt = false;
    store *s = store_open(TMP_PATH, &corrupt);

    char *big = malloc(SLP_STORE_NS_MAX + 2);
    char *huge_key = malloc(SLP_STORE_KEY_MAX + 2);
    char *huge_val = malloc(SLP_STORE_VAL_MAX + 2);
    for (size_t i = 0; i < SLP_STORE_NS_MAX + 1; i++) big[i] = 'n';
    big[SLP_STORE_NS_MAX + 1] = '\0';
    for (size_t i = 0; i < SLP_STORE_KEY_MAX + 1; i++) huge_key[i] = 'k';
    huge_key[SLP_STORE_KEY_MAX + 1] = '\0';
    for (size_t i = 0; i < SLP_STORE_VAL_MAX + 1; i++) huge_val[i] = 'v';
    huge_val[SLP_STORE_VAL_MAX + 1] = '\0';

    check(!store_set(s, big, "k", "v"), "bounds: ns over SLP_STORE_NS_MAX refused");
    check(!store_set(s, "", huge_key, "v"), "bounds: key over SLP_STORE_KEY_MAX refused");
    check(!store_set(s, "", "k", huge_val), "bounds: val over SLP_STORE_VAL_MAX refused");
    check(store_count(s) == 0, "bounds: refused sets left the store unchanged");

    /* the exact-max lengths are ACCEPTED (the cap is inclusive) */
    char *maxns = malloc(SLP_STORE_NS_MAX + 1);
    for (size_t i = 0; i < SLP_STORE_NS_MAX; i++) maxns[i] = 'n';
    maxns[SLP_STORE_NS_MAX] = '\0';
    check(store_set(s, maxns, "k", "v"), "bounds: ns at the max is accepted");
    check(!store_set(s, big, "k", "v"), "bounds: still refuses the over-max ns");

    free(big); free(huge_key); free(huge_val); free(maxns);
    store_close(s);
    wipe();
}

/* ---- 4. corrupt file ---- */
static void test_corrupt(void)
{
    wipe();
    /* corrupt bytes: the literal's TRUE length. The old fixed 24 read
     * past the 22-char literal (23 bytes with its NUL) — ASan
     * global-buffer-overflow. */
    static const char garbage[] = "NOT-NBT-not-even-close";
    FILE *f = fopen(TMP_PATH, "wb");
    fwrite(garbage, 1, sizeof garbage - 1, f);
    fclose(f);

    bool corrupt = false;
    store *s = store_open(TMP_PATH, &corrupt);
    check(s != NULL, "corrupt: a valid store still opens");
    check(corrupt, "corrupt: the corrupt flag is set (loud warning territory)");
    check(store_count(s) == 0, "corrupt: starts empty");

    /* the store is fully usable after a corrupt load */
    check(store_set(s, "", "greeting", "hello"), "corrupt: set works after a corrupt load");
    check(store_flush(s), "corrupt: flush rewrites the file valid");
    store_close(s);

    corrupt = false;
    s = store_open(TMP_PATH, &corrupt);
    check(s != NULL && !corrupt, "corrupt: the rewritten file reloads clean");
    const char *g = store_get(s, "", "greeting");
    check(g != NULL && strcmp(g, "hello") == 0, "corrupt: the new entry survived");
    store_close(s);
    wipe();
}

/* ---- 5. missing file is NOT corrupt ---- */
static void test_missing(void)
{
    wipe();
    bool corrupt = true; /* pre-set: a clean open must clear it */
    store *s = store_open(TMP_PATH, &corrupt);
    check(s != NULL && !corrupt, "missing: opens empty WITHOUT the corrupt flag");
    check(store_count(s) == 0, "missing: empty store");
    store_close(s);
}

/* ---- 6. truncated file ---- */
static void test_truncated(void)
{
    wipe();
    /* a valid header + one record whose val length runs off the end */
    FILE *f = fopen(TMP_PATH, "wb");
    fwrite("SLPS", 1, 4, f);
    uint32_t v = 1;
    fwrite(&v, 4, 1, f);
    uint32_t nslen = 0;      /* empty ns */
    fwrite(&nslen, 4, 1, f);
    uint32_t keylen = 3;
    fwrite(&keylen, 4, 1, f);
    fwrite("abc", 3, 1, f);
    uint32_t vallen = 100;   /* lies: only 2 bytes follow */
    fwrite(&vallen, 4, 1, f);
    fwrite("xy", 2, 1, f);
    fclose(f);

    bool corrupt = false;
    store *s = store_open(TMP_PATH, &corrupt);
    check(s != NULL, "truncated: a valid store still opens");
    check(corrupt, "truncated: the corrupt flag is set");
    check(store_count(s) == 0, "truncated: starts empty");
    store_close(s);
    wipe();
}

/* ---- 7. the on-disk format, read independently ---- */
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void test_format(void)
{
    wipe();
    bool corrupt = false;
    store *s = store_open(TMP_PATH, &corrupt);
    store_set(s, "", "greeting", "hello");
    store_set(s, NS_A, "kills", "7");
    store_flush(s);
    store_close(s);

    FILE *f = fopen(TMP_PATH, "rb");
    check(f != NULL, "format: the file exists after flush");
    uint8_t buf[4096];
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    check(n >= 8, "format: header present");
    check(memcmp(buf, "SLPS", 4) == 0, "format: magic is SLPS");
    check(rd32(buf + 4) == 1, "format: version is 1 (little-endian)");

    /* parse the records independently and check the pair set */
    size_t off = 8;
    int ns_empty = 0, ns_a = 0;
    bool greet_ok = false, kills_ok = false;
    while (off < n) {
        uint32_t nslen = rd32(buf + off); off += 4;
        const uint8_t *ns = buf + off; off += nslen;
        uint32_t keylen = rd32(buf + off); off += 4;
        const uint8_t *key = buf + off; off += keylen;
        uint32_t vallen = rd32(buf + off); off += 4;
        const uint8_t *val = buf + off; off += vallen;
        if (nslen == 0) {
            ns_empty++;
            if (keylen == 8 && memcmp(key, "greeting", 8) == 0 &&
                vallen == 5 && memcmp(val, "hello", 5) == 0)
                greet_ok = true;
        } else if (nslen == 36 && memcmp(ns, NS_A, 36) == 0) {
            ns_a++;
            if (keylen == 5 && memcmp(key, "kills", 5) == 0 &&
                vallen == 1 && val[0] == '7')
                kills_ok = true;
        }
    }
    check(ns_empty == 1, "format: exactly one server-wide record");
    check(ns_a == 1, "format: exactly one player-A record");
    check(greet_ok, "format: (\"\", greeting, hello) is on disk verbatim");
    check(kills_ok, "format: (NS_A, kills, 7) is on disk verbatim");
    wipe();
}

/* ---- 8. empty-store flush ---- */
static void test_empty_flush(void)
{
    wipe();
    bool corrupt = false;
    store *s = store_open(TMP_PATH, &corrupt);
    check(store_flush(s), "empty flush: flushing an empty store succeeds");
    store_close(s);

    FILE *f = fopen(TMP_PATH, "rb");
    uint8_t buf[16];
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    check(n == 8, "empty flush: the file is exactly the 8-byte header");

    corrupt = false;
    s = store_open(TMP_PATH, &corrupt);
    check(s != NULL && !corrupt, "empty flush: reloads clean and empty");
    check(store_count(s) == 0, "empty flush: still empty");
    store_close(s);
    wipe();
}

int main(void)
{
    test_round_trip();
    test_namespaces();
    test_bounds();
    test_corrupt();
    test_missing();
    test_truncated();
    test_format();
    test_empty_flush();

    if (failures) {
        printf("%d FAILURE(S)\n", failures);
        return 1;
    }
    printf("all store tests passed\n");
    return 0;
}