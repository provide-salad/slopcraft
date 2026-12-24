// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_nbt.c — byte-exact tests for the src/nbt.c encoder.
 *
 * Two oracles, because "looks right" is not a test:
 *   1. A synthetic blob exercising all 13 tag types and the awkward
 *      corners (empty lists/compounds/arrays, quote escaping, nested
 *      lists, a typeless empty list inside a list, compound lists with
 *      bare member streams) is built through the C encoder and memcmp'd
 *      against bytes produced by the INDEPENDENT Python writer in
 *      tools/nbt2snbt.py — see tools/make_nbt_vectors.py, which prints
 *      the synthetic_expected[] array below. Two writers, one byte
 *      stream: if they disagree, one of them is lying.
 *   2. The full dimension codec — generated structured C replayed
 *      through the encoder — is checked against the GOLDEN FINGERPRINT
 *      of the real vanilla 1.20.1 capture it was generated from: exact
 *      length + FNV-1a-64 digest (the capture's sha256 is recorded in
 *      the banner of src/dimension_codec_gen.c). Those are the exact
 *      bytes a client receives in Join Game, and the client
 *      deserializes them into the dimension registry, so this check is
 *      the difference between "joins" and "crash on join". The capture
 *      blob itself was deleted from the tree (commit c975d7f); the
 *      fingerprint keeps the byte-exactness guarantee without the
 *      file. c975d7f is a documented ghost (PLAN.md: the pre-squash
 *      objects are unrecoverable), so the blob cannot be restored from
 *      git; re-capture it with tools/capture_joingame.py if you ever
 *      need to re-derive it.
 *
 * Plus a few failure-model checks: the sticky bad flag, no-op writes
 * after failure, and the frame-stack depth limit.
 *
 * Build & run:  make test
 *   (or: gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wpedantic -Isrc
 *        -o /tmp/tn tests/test_nbt.c src/nbt.c src/protocol.c
 *        src/dimension_codec_gen.c && /tmp/tn
 *    --golden prints the current builder's fingerprint instead of
 *    checking it — for re-deriving the constants after a verified
 *    re-capture + regenerate.)
 */
#include <stdio.h>
#include <string.h>

#include "nbt.h"
#include "dimension_codec.h"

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

/* ---- oracle 1: synthetic blob, expected bytes from make_nbt_vectors.py
 *      (Python writer, independent implementation — keep build_synthetic()
 *      below and the MEMBERS list in that script in sync) ---- */

/* synthetic blob: 495 bytes, SNBT starts: {byte:-8b,short:300s,int:-70000,long:1099511627783L,float:0.1f,double:-2.5d,byteArray:[B;1b,-2b,... */
static const uint8_t synthetic_expected[] = {
    0x0a, 0x00, 0x00, 0x01, 0x00, 0x04, 0x62, 0x79, 0x74, 0x65, 0xf8, 0x02, 0x00, 0x05, 0x73, 0x68,
    0x6f, 0x72, 0x74, 0x01, 0x2c, 0x03, 0x00, 0x03, 0x69, 0x6e, 0x74, 0xff, 0xfe, 0xee, 0x90, 0x04,
    0x00, 0x04, 0x6c, 0x6f, 0x6e, 0x67, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 0x05, 0x00,
    0x05, 0x66, 0x6c, 0x6f, 0x61, 0x74, 0x3d, 0xcc, 0xcc, 0xcd, 0x06, 0x00, 0x06, 0x64, 0x6f, 0x75,
    0x62, 0x6c, 0x65, 0xc0, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09, 0x62, 0x79,
    0x74, 0x65, 0x41, 0x72, 0x72, 0x61, 0x79, 0x00, 0x00, 0x00, 0x03, 0x01, 0xfe, 0x03, 0x07, 0x00,
    0x0e, 0x65, 0x6d, 0x70, 0x74, 0x79, 0x42, 0x79, 0x74, 0x65, 0x41, 0x72, 0x72, 0x61, 0x79, 0x00,
    0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x00, 0x0b, 0x68, 0x65,
    0x6c, 0x6c, 0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x08, 0x00, 0x0b, 0x73, 0x74, 0x72, 0x69,
    0x6e, 0x67, 0x50, 0x6c, 0x61, 0x69, 0x6e, 0x00, 0x09, 0x6d, 0x69, 0x6e, 0x65, 0x63, 0x72, 0x61,
    0x66, 0x74, 0x08, 0x00, 0x0d, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x4e, 0x75, 0x6d, 0x65, 0x72,
    0x69, 0x63, 0x00, 0x03, 0x31, 0x32, 0x33, 0x08, 0x00, 0x0b, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
    0x43, 0x6f, 0x6c, 0x6f, 0x6e, 0x00, 0x13, 0x6d, 0x69, 0x6e, 0x65, 0x63, 0x72, 0x61, 0x66, 0x74,
    0x3a, 0x6f, 0x76, 0x65, 0x72, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x08, 0x00, 0x0b, 0x73, 0x74, 0x72,
    0x69, 0x6e, 0x67, 0x51, 0x75, 0x6f, 0x74, 0x65, 0x00, 0x05, 0x61, 0x22, 0x62, 0x5c, 0x63, 0x09,
    0x00, 0x0b, 0x6c, 0x69, 0x73, 0x74, 0x53, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x73, 0x08, 0x00, 0x00,
    0x00, 0x02, 0x00, 0x01, 0x61, 0x00, 0x03, 0x62, 0x20, 0x63, 0x09, 0x00, 0x0d, 0x6c, 0x69, 0x73,
    0x74, 0x43, 0x6f, 0x6d, 0x70, 0x6f, 0x75, 0x6e, 0x64, 0x73, 0x0a, 0x00, 0x00, 0x00, 0x02, 0x03,
    0x00, 0x01, 0x78, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x01, 0x79, 0x00, 0x01, 0x7a, 0x00, 0x03,
    0x00, 0x01, 0x78, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00, 0x01, 0x79, 0x00, 0x01, 0x77, 0x00, 0x09,
    0x00, 0x09, 0x6c, 0x69, 0x73, 0x74, 0x45, 0x6d, 0x70, 0x74, 0x79, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x09, 0x00, 0x0b, 0x6c, 0x69, 0x73, 0x74, 0x4f, 0x66, 0x4c, 0x69, 0x73, 0x74, 0x73, 0x09, 0x00,
    0x00, 0x00, 0x04, 0x03, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
    0x03, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x0a, 0x00, 0x08, 0x63, 0x6f, 0x6d, 0x70, 0x6f, 0x75, 0x6e, 0x64, 0x01, 0x00,
    0x05, 0x69, 0x6e, 0x6e, 0x65, 0x72, 0x01, 0x0a, 0x00, 0x06, 0x64, 0x65, 0x65, 0x70, 0x65, 0x72,
    0x00, 0x00, 0x0a, 0x00, 0x0d, 0x63, 0x6f, 0x6d, 0x70, 0x6f, 0x75, 0x6e, 0x64, 0x45, 0x6d, 0x70,
    0x74, 0x79, 0x00, 0x0b, 0x00, 0x08, 0x69, 0x6e, 0x74, 0x41, 0x72, 0x72, 0x61, 0x79, 0x00, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0xff, 0xff, 0xff, 0xfd, 0x0c, 0x00,
    0x09, 0x6c, 0x6f, 0x6e, 0x67, 0x41, 0x72, 0x72, 0x61, 0x79, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
    0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
};

static void build_synthetic(wbuf *w)
{
    nbt n;
    static const int8_t  ba[3] = { 1, -2, 3 };
    static const int32_t ia[3] = { 1, 2, -3 };
    static const int64_t la[2] = { (int64_t)1 << 33, -1 };

    nbt_init(&n, w);
    nbt_compound_begin(&n, "");                    /* root, empty name */

    nbt_byte  (&n, "byte", -8);
    nbt_short (&n, "short", 300);
    nbt_int   (&n, "int", -70000);
    nbt_long  (&n, "long", ((int64_t)1 << 40) + 7);
    nbt_float (&n, "float", 0.1f);
    nbt_double(&n, "double", -2.5);
    nbt_byte_array(&n, "byteArray", ba, 3);
    nbt_byte_array(&n, "emptyByteArray", NULL, 0);
    nbt_string(&n, "string", "hello world");
    nbt_string(&n, "stringPlain", "minecraft");
    nbt_string(&n, "stringNumeric", "123");
    nbt_string(&n, "stringColon", "minecraft:overworld");
    nbt_string(&n, "stringQuote", "a\"b\\c");

    nbt_list_begin(&n, "listStrings", NBT_STRING);
        nbt_pl_string(&n, "a");
        nbt_pl_string(&n, "b c");
    nbt_list_end(&n);

    nbt_list_begin(&n, "listCompounds", NBT_COMPOUND);
        nbt_compound_elem_begin(&n);               /* bare member stream */
            nbt_int   (&n, "x", 1);
            nbt_string(&n, "y", "z");
        nbt_compound_end(&n);
        nbt_compound_elem_begin(&n);
            nbt_int   (&n, "x", 2);
            nbt_string(&n, "y", "w");
        nbt_compound_end(&n);
    nbt_list_end(&n);

    nbt_empty_list(&n, "listEmpty");               /* typeless, count 0 */

    nbt_list_begin(&n, "listOfLists", NBT_LIST);   /* the count-stack case */
        nbt_list_begin_elem(&n, NBT_INT);
            nbt_pl_int(&n, 1);
            nbt_pl_int(&n, 2);
        nbt_list_end(&n);
        nbt_list_begin_elem(&n, NBT_INT);          /* typed empty inner list */
        nbt_list_end(&n);
        nbt_list_begin_elem(&n, NBT_INT);
            nbt_pl_int(&n, 3);
        nbt_list_end(&n);
        nbt_pl_empty_list(&n);                     /* typeless empty element */
    nbt_list_end(&n);

    nbt_compound_begin(&n, "compound");
        nbt_byte(&n, "inner", 1);
        nbt_compound_begin(&n, "deeper");          /* named empty compound */
        nbt_compound_end(&n);
    nbt_compound_end(&n);

    nbt_compound_begin(&n, "compoundEmpty");
    nbt_compound_end(&n);

    nbt_int_array (&n, "intArray", ia, 3);
    nbt_long_array(&n, "longArray", la, 2);

    nbt_compound_end(&n);                          /* root terminator */

    check(!n.bad && !w->oom, "synthetic: encoder reported no failure");
}

/* ---- oracle 2: the full codec vs the capture's golden fingerprint ----
 *
 * Fingerprint of the 39164-byte vanilla 1.20.1 capture (sha256
 * 962917ce614ecc4cd32bb477e2ce48c2766ba1f30c34f922073a102ff201ac98 —
 * also recorded in the banner of src/dimension_codec_gen.c):
 *
 *   length    39164
 *   fnv1a64   0x5019378da8fea1b3
 *
 * The blob itself was deleted from the tree in c975d7f; as far as the
 * tests are concerned these constants ARE the capture. If the encoder
 * or the generated builder drifts, the digest moves and this fails.
 * Keep in sync with tests/test_m2_login.py (same capture, sha256 side).
 * Only re-derive after a legitimate re-capture + regenerate, against
 * output verified by an independent reader (tools/nbt2snbt.py) —
 * `./tests/test_nbt --golden` prints the current values. */

#define CODEC_GOLDEN_LEN 39164u
#define CODEC_GOLDEN_FNV 0x5019378da8fea1b3ULL

static uint64_t fnv1a64(const uint8_t *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static void test_codec(void)
{
    wbuf w;
    wbuf_init(&w);
    nbt n;
    nbt_init(&n, &w);
    dimension_codec_build(&n);

    if (n.bad || w.oom) {
        check(false, "codec: encoder reported failure");
    } else if (w.len != CODEC_GOLDEN_LEN) {
        char msg[128];
        snprintf(msg, sizeof msg, "codec: length %zu != golden %u",
                 w.len, CODEC_GOLDEN_LEN);
        check(false, msg);
    } else {
        uint64_t h = fnv1a64(w.data, w.len);
        if (h != CODEC_GOLDEN_FNV) {
            char msg[160];
            snprintf(msg, sizeof msg,
                     "codec: fnv1a64 %016llx != golden %016llx "
                     "(encoder or generated builder drifted)",
                     (unsigned long long)h,
                     (unsigned long long)CODEC_GOLDEN_FNV);
            check(false, msg);
        } else {
            char msg[128];
            snprintf(msg, sizeof msg,
                     "codec: %u bytes, fingerprint matches the vanilla capture",
                     CODEC_GOLDEN_LEN);
            check(true, msg);
        }
    }
    wbuf_free(&w);
}

/* ---- failure model: sticky flag, no-op after failure, depth limit ---- */

static void test_failure_model(void)
{
    wbuf w;
    wbuf_init(&w);
    nbt n;
    nbt_init(&n, &w);

    nbt_int(&n, "ok", 42);
    size_t len = w.len;
    nbt_list_end(&n);                    /* unbalanced: nothing was opened */
    check(n.bad, "failure model: list_end without list sets bad");
    nbt_string(&n, "ignored", "x");      /* sticky: must write nothing */
    check(w.len == len, "failure model: writes after failure are no-ops");
    wbuf_free(&w);

    wbuf w2;
    wbuf_init(&w2);
    nbt n2;
    nbt_init(&n2, &w2);
    nbt_compound_end(&n2);               /* unbalanced the other way */
    check(n2.bad, "failure model: compound_end without compound sets bad");
    wbuf_free(&w2);

    /* NBT_MAX_DEPTH nested compounds fit; the next one must be refused
     * instead of smashing the frame stack. */
    wbuf w3;
    wbuf_init(&w3);
    nbt n3;
    nbt_init(&n3, &w3);
    for (int i = 0; i < NBT_MAX_DEPTH; i++)
        nbt_compound_begin(&n3, "");
    check(!n3.bad && !w3.oom, "failure model: NBT_MAX_DEPTH compounds fit");
    nbt_compound_begin(&n3, "");
    check(n3.bad, "failure model: compound past NBT_MAX_DEPTH is refused");
    wbuf_free(&w3);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--golden") == 0) {
        /* Print the fingerprint of the CURRENT builder output, in the
         * form the constants above take — for re-deriving them after a
         * verified re-capture + regenerate. Never "fix" a failure by
         * pasting new numbers in without checking the bytes against an
         * independent reader first. */
        wbuf w;
        wbuf_init(&w);
        nbt n;
        nbt_init(&n, &w);
        dimension_codec_build(&n);
        if (n.bad || w.oom) {
            fprintf(stderr, "test_nbt: builder reported failure\n");
            return 2;
        }
        printf("#define CODEC_GOLDEN_LEN %zuu\n", w.len);
        printf("#define CODEC_GOLDEN_FNV 0x%016llxULL\n",
               (unsigned long long)fnv1a64(w.data, w.len));
        wbuf_free(&w);
        return 0;
    }

    wbuf w;
    wbuf_init(&w);
    build_synthetic(&w);
    size_t want = sizeof synthetic_expected;
    if (w.len != want) {
        char msg[128];
        snprintf(msg, sizeof msg, "synthetic: length %zu != expected %zu",
                 w.len, want);
        check(false, msg);
    } else {
        size_t i = 0;
        while (i < want && w.data[i] == synthetic_expected[i])
            i++;
        if (i < want) {
            char msg[128];
            snprintf(msg, sizeof msg,
                     "synthetic: byte %zu differs (got %02x, want %02x)",
                     i, w.data[i], synthetic_expected[i]);
            check(false, msg);
        } else {
            char msg[128];
            snprintf(msg, sizeof msg, "synthetic: %zu bytes match the Python writer",
                     want);
            check(true, msg);
        }
    }
    wbuf_free(&w);

    test_codec();
    test_failure_model();

    if (failures) {
        printf("%d FAILURE(S) out of %d checks\n", failures, checks);
        return 1;
    }
    printf("all %d checks passed\n", checks);
    return 0;
}
