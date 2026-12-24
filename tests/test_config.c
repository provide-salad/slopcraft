// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_config.c — unit tests for src/config.c: the key=value parser,
 * the built-in defaults, and the JSON-escape helpers. No server needed.
 *
 * The defaults are pinned as literals on purpose: drift between the
 * defaults and the sample slopcraft.conf (or a careless edit to either)
 * should fail here loudly, not show up as a surprise MOTD in prod.
 *
 * Build & run:  make test   (or gcc -Isrc -o /tmp/t tests/test_config.c src/config.c)
 */
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "net.h" /* slp_log declaration */

/*
 * slp_log stub: config.c logs through it, but the config suite shouldn't
 * need the whole net stack linked in just to print warnings. The tests
 * assert on parsed values, not on log output, so the stub swallows.
 */
void slp_log(const char *fmt, ...)
{
    (void)fmt;
}

static int failures = 0;

static void check(bool cond, const char *what, const char *detail)
{
    if (!cond) {
        printf("[FAIL] %s%s%s\n", what,
               (detail && *detail) ? " — got: " : "", detail ? detail : "");
        failures++;
    } else {
        printf("[PASS] %s\n", what);
    }
}

/* One scratch config file for the whole suite (single-threaded, /tmp). */
#define TMP_PATH "/tmp/slp_test_config.tmp"

static bool write_file(const char *text)
{
    FILE *f = fopen(TMP_PATH, "w");
    if (!f)
        return false;
    fputs(text, f);
    fclose(f);
    return true;
}

int main(void)
{
    slp_config cfg;

    /* ---- 1. Built-in defaults: exactly what packets.c hardcoded
     *       before config files existed. ---- */
    config_init(&cfg);
    check(strcmp(cfg.motd,
                 "Slopcraft — a vibe-coded Minecraft server (M2: you're in!)") == 0,
          "default motd", cfg.motd);
    check(cfg.max_players == 20, "default max_players is 20", "");
    check(cfg.port == SLP_DEFAULT_PORT, "default port is 25565", "");
    check(cfg.gamemode == 1, "default gamemode is creative (1)", "");
    check(cfg.compression_threshold == -1,
          "default compression_threshold is -1 (off)", "");
    check(cfg.welcome_message[0] == '\0', "default welcome_message is off",
          cfg.welcome_message);
    check(strcmp(cfg.server_full_message, "The server is full!") == 0,
          "default server_full_message", cfg.server_full_message);
    check(cfg.script_path[0] == '\0', "default script is off",
          cfg.script_path);
    check(cfg.script_engine[0] == '\0',
          "default script_engine is empty (= the libslp.so default)",
          cfg.script_engine);
    check(cfg.world_seed == 0, "default world_seed is 0", "");
    check(!cfg.world_seeded, "default world_type is flat", "");
    check(cfg.world_save_path[0] == '\0',
          "default world_save is empty (= persistence off)", "");
    check(cfg.player_save_path[0] == '\0',
          "default player_save is empty (= persistence off)", "");
    check(!cfg.encryption, "default encryption is off (plaintext wire)", "");

    /* ---- 2. A realistic file: comments, blank lines, loose '=',
     *       quotes and backslashes in values, CRLF endings. ---- */
    config_init(&cfg);
    check(write_file(
              "# a comment\n"
              "\n"
              "   # an indented comment\r\n"
              "motd = Test MOTD \"quoted\" \\back\r\n"
              "max_players=42\r\n"
              "port = 25570\r\n"
              "gamemode = survival\r\n"
              "welcome_message =    Welcome!   \r\n"
              "server_full_message = Nope, full.\r\n"
              "script = scripts/example.slp\r\n"
              "script_engine = ./build/libslp.so\r\n"
              "world_type = seeded\r\n"
              "world_seed = -9223372036854775808\r\n"
              "world_save = ./world-overlay.bin\r\n"
              "player_save = ./player-records.bin\r\n"
              "encryption = on\r\n"),
          "test config file written", "");
    check(config_load_file(&cfg, TMP_PATH), "realistic config loads", "");
    check(strcmp(cfg.motd, "Test MOTD \"quoted\" \\back") == 0,
          "motd keeps quotes/backslashes verbatim", cfg.motd);
    check(cfg.max_players == 42, "max_players=42 (no spaces around '=')", "");
    check(cfg.port == 25570, "port = 25570 (spaced '=')", "");
    check(cfg.gamemode == 0, "gamemode = survival -> 0", "expected 0");
    check(strcmp(cfg.welcome_message, "Welcome!") == 0,
          "values are trimmed", cfg.welcome_message);
    check(strcmp(cfg.server_full_message, "Nope, full.") == 0,
          "server_full_message parsed", cfg.server_full_message);
    check(strcmp(cfg.script_path, "scripts/example.slp") == 0,
          "script parsed", cfg.script_path);
    check(strcmp(cfg.script_engine, "./build/libslp.so") == 0,
          "script_engine parsed (slashes kept)", cfg.script_engine);
    check(cfg.world_seeded, "world_type = seeded parsed", "");
    check(cfg.world_seed == INT64_MIN,
          "world_seed = INT64_MIN parsed (any int64 is legal)", "");
    check(strcmp(cfg.world_save_path, "./world-overlay.bin") == 0,
          "world_save parsed (slashes kept)", cfg.world_save_path);
    check(strcmp(cfg.player_save_path, "./player-records.bin") == 0,
          "player_save parsed (slashes kept)", cfg.player_save_path);
    check(cfg.encryption, "encryption = on parsed", "");

    /* ---- 3. Garbage tolerance: unknown keys and broken lines are
     *       skipped, the good keys around them still land. ---- */
    config_init(&cfg);
    check(write_file(
              "bogus_key = whatever\n"
              "this line has no equals sign\n"
              "= orphan value\n"
              "motd = Survived the garbage\n"),
          "garbage config written", "");
    check(config_load_file(&cfg, TMP_PATH), "garbage config loads (non-fatally)", "");
    check(strcmp(cfg.motd, "Survived the garbage") == 0,
          "good key after garbage still applies", cfg.motd);
    check(cfg.max_players == 20, "untouched keys keep defaults", "");

    /* ---- 4. max_players / port validation (same 1-65535 rule). ---- */
    static const struct { const char *val; long want; } ints[] = {
        { "abc",      -1 },   /* -1 marks "must keep the default" */
        { "",         -1 },
        { "0",        -1 },
        { "-5",       -1 },
        { "7.5",      -1 },
        { "99999",    -1 },   /* above the 65535 ceiling */
        { "1",         1 },
        { "65535", 65535 },
    };
    for (size_t i = 0; i < sizeof ints / sizeof ints[0]; i++) {
        char line[64];
        snprintf(line, sizeof line, "max_players = %s\n", ints[i].val);
        config_init(&cfg);
        write_file(line);
        config_load_file(&cfg, TMP_PATH);
        bool ok = (ints[i].want < 0) ? (cfg.max_players == 20)
                                     : (cfg.max_players == ints[i].want);
        char detail[48];
        snprintf(detail, sizeof detail, "input '%s' -> %d", ints[i].val,
                 cfg.max_players);
        check(ok, "max_players validation", detail);
    }
    for (size_t i = 0; i < sizeof ints / sizeof ints[0]; i++) {
        char line[64];
        snprintf(line, sizeof line, "port = %s\n", ints[i].val);
        config_init(&cfg);
        write_file(line);
        config_load_file(&cfg, TMP_PATH);
        bool ok = (ints[i].want < 0) ? (cfg.port == SLP_DEFAULT_PORT)
                                     : (cfg.port == ints[i].want);
        char detail[48];
        snprintf(detail, sizeof detail, "input '%s' -> %d", ints[i].val,
                 cfg.port);
        check(ok, "port validation", detail);
    }

    /* ---- 4b. gamemode validation (M6): the four vanilla gamemodes,
     *       case-insensitive; garbage keeps the previous value (the usual
     *       tolerance). ---- */
    static const struct { const char *val; int want; } gms[] = {
        { "survival",   0 },
        { "SURVIVAL",   0 },
        { "creative",   1 },
        { "Creative",   1 },
        { "adventure",  2 },
        { "Adventure",  2 },
        { "spectator",  3 },
        { "SPECTATOR",  3 },
        { "banana",    -1 },   /* -1 marks "must keep the default" */
        { "",          -1 },
        { "0",         -1 },
    };
    for (size_t i = 0; i < sizeof gms / sizeof gms[0]; i++) {
        char line[64];
        snprintf(line, sizeof line, "gamemode = %s\n", gms[i].val);
        config_init(&cfg);
        write_file(line);
        config_load_file(&cfg, TMP_PATH);
        int want = (gms[i].want < 0) ? 1 : gms[i].want;
        char detail[48];
        snprintf(detail, sizeof detail, "input '%s' -> %d", gms[i].val,
                 cfg.gamemode);
        check(cfg.gamemode == want, "gamemode validation", detail);
    }

    /* ---- 4c. compression_threshold validation (M11): ANY integer is
     *       legal — < 0 disables compression, >= 0 enables it (vanilla
     *       semantics). Unlike max_players/port there is no range gate,
     *       and -1 is a legitimate value, so "keep the default" gets an
     *       explicit flag instead of a sentinel. ---- */
    static const struct { const char *val; int want; bool keep; } comps[] = {
        { "-1",          -1,           false },
        { "0",           0,            false },
        { "64",          64,           false },
        { "256",         256,          false },
        { "2147483647",  2147483647,   false }, /* INT_MAX */
        { "-2147483648", -2147483648,  false }, /* INT_MIN */
        { "abc",         -1,           true },
        { "",            -1,           true },
        { "7.5",         -1,           true },
        { "2147483648",  -1,           true },  /* past INT_MAX: ERANGE */
        { "-99999999999999999999", -1, true },  /* past INT_MIN: ERANGE */
    };
    for (size_t i = 0; i < sizeof comps / sizeof comps[0]; i++) {
        char line[64];
        snprintf(line, sizeof line, "compression_threshold = %s\n", comps[i].val);
        config_init(&cfg);
        write_file(line);
        config_load_file(&cfg, TMP_PATH);
        int want = comps[i].keep ? -1 : comps[i].want;
        char detail[64];
        snprintf(detail, sizeof detail, "input '%s' -> %d", comps[i].val,
                 cfg.compression_threshold);
        check(cfg.compression_threshold == want,
              "compression_threshold validation", detail);
    }

    /* ---- 4d. world_type / world_seed validation (Track A): two words
      *       (case-insensitive) for the type; ANY int64 for the seed
      *       (vanilla seeds are arbitrary 64-bit values, so there is no
      *       range gate — only garbage and ERANGE keep the default). ---- */
    static const struct { const char *val; bool want; bool keep; } wts[] = {
        { "flat",   false, false },
        { "FLAT",   false, false },
        { "seeded", true,  false },
        { "Seeded", true,  false },
        { "banana", false, true },   /* keep = flat default */
        { "",       false, true },
        { "0",      false, true },
    };
    for (size_t i = 0; i < sizeof wts / sizeof wts[0]; i++) {
        char line[64];
        snprintf(line, sizeof line, "world_type = %s\n", wts[i].val);
        config_init(&cfg);
        write_file(line);
        config_load_file(&cfg, TMP_PATH);
        bool want = wts[i].keep ? false : wts[i].want;
        char detail[48];
        snprintf(detail, sizeof detail, "input '%s' -> %s", wts[i].val,
                 cfg.world_seeded ? "seeded" : "flat");
        check(cfg.world_seeded == want, "world_type validation", detail);
    }
    static const struct { const char *val; long long want; bool keep; } ws[] = {
        { "0",                    0,           false },
        { "42",                   42,          false },
        { "-42",                  -42,         false },
        { "9223372036854775807",  INT64_MAX,   false },
        { "-9223372036854775808", INT64_MIN,   false },
        { "abc",                  0,           true },
        { "",                     0,           true },
        { "7.5",                  0,           true },
        { "9223372036854775808",  0,           true },  /* past INT64_MAX: ERANGE */
        { "-99999999999999999999", 0,          true },  /* past INT64_MIN: ERANGE */
    };
    for (size_t i = 0; i < sizeof ws / sizeof ws[0]; i++) {
        char line[64];
        snprintf(line, sizeof line, "world_seed = %s\n", ws[i].val);
        config_init(&cfg);
        write_file(line);
        config_load_file(&cfg, TMP_PATH);
        long long want = ws[i].keep ? 0 : ws[i].want;
        char detail[64];
        snprintf(detail, sizeof detail, "input '%s' -> %lld", ws[i].val,
                 (long long)cfg.world_seed);
        check(cfg.world_seed == want, "world_seed validation", detail);
    }

    /* ---- 5. Duplicate keys: last one wins. ---- */
    config_init(&cfg);
    write_file("motd = first\nmotd = second\n");
    config_load_file(&cfg, TMP_PATH);
    check(strcmp(cfg.motd, "second") == 0, "duplicate key: last wins", cfg.motd);

    /* ---- 6. Empty value is legal (e.g. turning the welcome off). ---- */
    config_init(&cfg);
    cfg.welcome_message[0] = 'x';
    write_file("welcome_message =\n");
    config_load_file(&cfg, TMP_PATH);
    check(cfg.welcome_message[0] == '\0', "empty value clears the string",
          cfg.welcome_message);

    /* ---- 7. Overlong values truncate instead of overflowing. ---- */
    {
        char big[SLP_MOTD_MAX + 100];
        memset(big, 'A', sizeof big - 1);
        big[sizeof big - 1] = '\0';
        char line[sizeof big + 32];
        snprintf(line, sizeof line, "motd = %s\n", big);
        config_init(&cfg);
        write_file(line);
        config_load_file(&cfg, TMP_PATH);
        check(strlen(cfg.motd) == SLP_MOTD_MAX - 1,
              "overlong motd truncates to the budget", "");
        check(cfg.motd[SLP_MOTD_MAX - 1] == '\0',
              "truncated motd stays NUL-terminated", "");
    }

    /* ---- 8. Missing file: false + ENOENT (main.c cares about this). ---- */
    config_init(&cfg);
    errno = 0;
    bool loaded = config_load_file(&cfg, "/tmp/slp_definitely_not_here_9x7z.conf");
    check(!loaded && errno == ENOENT, "missing file -> false + ENOENT", "");

    /* ---- 9. slp_json_escape. ---- */
    {
        char out[256];

        slp_json_escape("plain", out, sizeof out);
        check(strcmp(out, "plain") == 0, "escape: plain passes through", out);

        slp_json_escape("a\"b\\c", out, sizeof out);
        check(strcmp(out, "a\\\"b\\\\c") == 0, "escape: quotes and backslashes", out);

        slp_json_escape("a\nb\tc", out, sizeof out);
        check(strcmp(out, "a\\nb\\tc") == 0, "escape: \\n and \\t shorthands", out);

        slp_json_escape("x\x01y\x1fz", out, sizeof out);
        check(strcmp(out, "x\\u0001y\\u001fz") == 0,
              "escape: other control chars -> \\u00XX", out);

        slp_json_escape("— em dash", out, sizeof out);
        check(strcmp(out, "— em dash") == 0,
              "escape: UTF-8 passes through", out);

        bool ok = slp_json_escape("0123456789", out, 4);
        check(!ok && out[0] == '\0',
              "escape: overflow -> false + NUL", out);
    }

    /* ---- 10. slp_json_text: the full chat component. ---- */
    {
        char out[512];

        slp_json_text("hi \"there\"", out, sizeof out);
        check(strcmp(out, "{\"text\":\"hi \\\"there\\\"\"}") == 0,
              "json_text: component shape", out);

        bool ok = slp_json_text("0123456789", out, 8);
        check(!ok, "json_text: overflow -> false", "");
    }

    unlink(TMP_PATH);

    if (failures) {
        printf("%d FAILURE(S)\n", failures);
        return 1;
    }
    printf("all config parser/escape tests passed\n");
    return 0;
}