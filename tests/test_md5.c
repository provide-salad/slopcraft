// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_md5.c — unit vectors for src/md5.c.
 *
 * The RFC 1321 test suite (the famous ones, straight from the spec) plus
 * the four offline-mode UUID vectors that a vanilla client in offline
 * mode would compute for the same names. If any of these drift, the
 * server starts minting UUIDs that don't match what clients expect, and
 * nobody notices until skins and permissions act haunted.
 *
 * Build & run:  make test   (or gcc -Isrc -o /tmp/t tests/test_md5.c src/md5.c)
 */
#include <stdio.h>
#include <string.h>

#include "md5.h"

static void hex16(const uint8_t b[16], char out[33])
{
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) {
        out[i * 2]     = (char)(digits[b[i] >> 4]);
        out[i * 2 + 1] = (char)(digits[b[i] & 15]);
    }
    out[32] = '\0';
}

static void uuid_str(const uint8_t b[16], char out[37])
{
    sprintf(out,
            "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            b[0], b[1], b[2], b[3],  b[4], b[5],  b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

int main(void)
{
    int failures = 0;

    /* ---- RFC 1321, the canonical ones. Expected values generated from
     *      Python's hashlib, because writing them by hand is how bugs
     *      get invented (see: this project's git history). ---- */
    static const struct { const char *in; const char *want; } md5_vectors[] = {
        { "", "d41d8cd98f00b204e9800998ecf8427e" },
        { "a", "0cc175b9c0f1b6a831c399e269772661" },
        { "abc", "900150983cd24fb0d6963f7d28e17f72" },
        { "message digest", "f96b697d7cb7938d525a2f31aaf161d0" },
        { "abcdefghijklmnopqrstuvwxyz",
          "c3fcd3d76192e4007dfb496cca67e13b" },
        { "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
          "d174ab98d277d9f5a5611c2c9f419d9f" },
        { "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
          "57edf4a22be3c955ac49da2e2107b67a" },
        { "xyz", "d16fb36f0911f878998c136191af705e" },
    };

    for (size_t i = 0; i < sizeof md5_vectors / sizeof md5_vectors[0]; i++) {
        uint8_t digest[16];
        char got[33];
        md5(md5_vectors[i].in, strlen(md5_vectors[i].in), digest);
        hex16(digest, got);
        if (strcmp(got, md5_vectors[i].want) != 0) {
            printf("[FAIL] md5(%s): got %s want %s\n",
                   md5_vectors[i].in, got, md5_vectors[i].want);
            failures++;
        } else {
            printf("[PASS] md5(%s)\n", md5_vectors[i].in);
        }
    }

    /* ---- Offline-mode UUIDs, Java's java.util.UUID.nameUUIDFromBytes.
     *      These four are the ones every offline server and every wiki
     *      agrees on; Notch's is the classic sanity check. ---- */
    static const struct { const char *name; const char *want; } uuid_vectors[] = {
        { "Notch",      "b50ad385-829d-3141-a216-7e7d7539ba7f" },
        { "notch",      "42653081-a90e-3475-b3d6-3550cdb43f8e" },
        { "jeb_",       "a762f560-4fce-3236-812a-b80efff0b62b" },
        { "Dinnerbone", "4d258a81-2358-3084-8166-05b9faccad80" },
    };

    for (size_t i = 0; i < sizeof uuid_vectors / sizeof uuid_vectors[0]; i++) {
        uint8_t uuid[16];
        char got[37];
        offline_uuid(uuid_vectors[i].name, uuid);
        uuid_str(uuid, got);
        if (strcmp(got, uuid_vectors[i].want) != 0) {
            printf("[FAIL] offline_uuid(%s): got %s want %s\n",
                   uuid_vectors[i].name, got, uuid_vectors[i].want);
            failures++;
        } else {
            printf("[PASS] offline_uuid(%s) = %s\n",
                   uuid_vectors[i].name, got);
        }
    }

    /* Case-sensitivity is part of the recipe: Notch and notch differ. */
    uint8_t a[16], b[16];
    offline_uuid("Notch", a);
    offline_uuid("notch", b);
    if (memcmp(a, b, 16) == 0) {
        printf("[FAIL] offline_uuid is case-insensitive, that's wrong\n");
        failures++;
    } else {
        printf("[PASS] offline_uuid is case-sensitive\n");
    }

    if (failures) {
        printf("%d FAILURE(S)\n", failures);
        return 1;
    }
    printf("all md5/offline-uuid vectors passed\n");
    return 0;
}
