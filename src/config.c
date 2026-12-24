// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * config.c — a tiny "key = value" config reader. See config.h for the
 * file format and the key list.
 *
 * No dependencies beyond libc: slurp the file, split on newlines, trim,
 * match keys. Deliberately forgiving — a typo'd config should cost you a
 * warning line, not a dead server. Values are plain text; the JSON side
 * of things (status MOTD, chat components) is handled by the slp_json_*
 * helpers at the bottom, which is where quotes and backslashes get
 * dealt with.
 */
#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h> /* INT_MIN/INT_MAX — the compression_threshold bound */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h> /* strcasecmp — the gamemode key */

#include "net.h" /* slp_log */

/*
 * Built-in defaults: exactly what packets.c hardcoded before config
 * files existed. Keep in sync with the sample slopcraft.conf in the
 * repo root — tests/test_config.c pins these values, so drift is loud.
 */
#define DEF_MOTD \
    "Slopcraft — a vibe-coded Minecraft server (M2: you're in!)"
#define DEF_MAX_PLAYERS 20
#define DEF_SERVER_FULL "The server is full!"
#define DEF_GAME_MODE SLP_GAMEMODE_CREATIVE /* M6: was hardcoded creative */

/* Sanity ceiling: a config over 64 KB is a paste job, not a config. */
#define CONFIG_MAX_BYTES (64 * 1024)

slp_config slp_cfg;

void config_init(slp_config *cfg)
{
    snprintf(cfg->motd, sizeof cfg->motd, "%s", DEF_MOTD);
    cfg->max_players = DEF_MAX_PLAYERS;
    cfg->port = SLP_DEFAULT_PORT;
    cfg->gamemode = DEF_GAME_MODE;
    cfg->compression_threshold = -1; /* off until configured (M11) */
    cfg->welcome_message[0] = '\0'; /* off unless configured */
    cfg->script_path[0] = '\0';     /* off unless configured */
    cfg->script_engine[0] = '\0';   /* empty = the libslp.so default */
    cfg->store_path[0] = '\0';      /* M15: storage off unless configured */
    cfg->world_save_path[0] = '\0'; /* Track D: overlay persistence off
                                     * unless configured */
    cfg->player_save_path[0] = '\0'; /* Track D2: player persistence off
                                      * unless configured */
    cfg->world_seed = 0;            /* Track A: flat by default; the seed
                                     * only matters once seeded */
    cfg->world_seeded = false;      /* Track A: the byte-exact flat pins
                                     * require flat as the default */
    cfg->encryption = false;        /* M38: plaintext wire until configured */
    snprintf(cfg->server_full_message, sizeof cfg->server_full_message,
             "%s", DEF_SERVER_FULL);
}

/* Strip leading/trailing space+tab in place; returns the trimmed start. */
static char *trim(char *s)
{
    while (*s && isspace((unsigned char)*s))
        s++;
    if (*s == '\0')
        return s;
    char *e = s + strlen(s) - 1;
    while (e > s && isspace((unsigned char)*e))
        *e-- = '\0';
    return s;
}

/* Copy a config value into a fixed field, truncating (with a warning)
 * rather than failing: a long MOTD is a cosmetic problem, not a fatal one. */
static void set_string(char *dst, size_t dstsz, const char *val,
                       const char *key, int lineno)
{
    size_t n = strlen(val);
    if (n >= dstsz) {
        slp_log("config line %d: '%s' value too long (%zu bytes) — truncated",
                lineno, key, n);
        n = dstsz - 1;
    }
    memcpy(dst, val, n);
    dst[n] = '\0';
}

static void apply_int(slp_config *cfg, const char *key, const char *val,
                      int lineno)
{
    char *end = NULL;
    long v = strtol(val, &end, 10);
    if (!end || *end != '\0' || v < 1 || v > 65535) {
        slp_log("config line %d: %s '%s' not a number in 1-65535 — keeping %d",
                lineno, key, val, cfg->max_players);
        return;
    }
    cfg->max_players = (int)v;
}

/* Same shape as apply_int, for the listen port. A CLI positional argument
 * still wins over this key (main.c decides that, not the loader). */
static void apply_port(slp_config *cfg, const char *key, const char *val,
                       int lineno)
{
    char *end = NULL;
    long v = strtol(val, &end, 10);
    if (!end || *end != '\0' || v < 1 || v > 65535) {
        slp_log("config line %d: %s '%s' not a number in 1-65535 — keeping %d",
                lineno, key, val, cfg->port);
        return;
    }
    cfg->port = (int)v;
}

/* M11: the vanilla network-compression-threshold. Any integer is legal:
 * < 0 disables compression (Set Compression goes out as -1), >= 0 enables
 * it (payloads < threshold get the dataLen-0 raw marker, the rest are
 * zlib). Garbage warns and keeps the current value, like every other key. */
static void apply_compression_threshold(slp_config *cfg, const char *key,
                                        const char *val, int lineno)
{
    char *end = NULL;
    errno = 0;
    long v = strtol(val, &end, 10);
    if (!end || end == val || *end != '\0' || errno == ERANGE ||
        v < INT_MIN || v > INT_MAX) {
        slp_log("config line %d: %s '%s' not a whole number — keeping %d",
                lineno, key, val, cfg->compression_threshold);
        return;
    }
    cfg->compression_threshold = (int)v;
}

/* M6: the Join Game gameMode byte. The four vanilla gamemodes
 * (minecraft.wiki "Game mode"), case-insensitive; anything else warns and
 * keeps the current value — a typo'd gamemode should cost a log line, not
 * the server's boot. */
static void apply_gamemode(slp_config *cfg, const char *key, const char *val,
                           int lineno)
{
    if (strcasecmp(val, "survival") == 0) {
        cfg->gamemode = SLP_GAMEMODE_SURVIVAL;
    } else if (strcasecmp(val, "creative") == 0) {
        cfg->gamemode = SLP_GAMEMODE_CREATIVE;
    } else if (strcasecmp(val, "adventure") == 0) {
        cfg->gamemode = SLP_GAMEMODE_ADVENTURE;
    } else if (strcasecmp(val, "spectator") == 0) {
        cfg->gamemode = SLP_GAMEMODE_SPECTATOR;
    } else {
        slp_log("config line %d: %s '%s' not survival/creative/adventure/"
                "spectator — keeping %d", lineno, key, val, cfg->gamemode);
    }
}

/* Track A: the seeded-world PRNG seed. Any int64 is legal (vanilla seeds
 * are arbitrary 64-bit values, so there is no range gate — only garbage
 * warns and keeps the current value, like every other key). */
static void apply_world_seed(slp_config *cfg, const char *key, const char *val,
                             int lineno)
{
    char *end = NULL;
    errno = 0;
    long long v = strtoll(val, &end, 10);
    if (!end || end == val || *end != '\0' || errno == ERANGE) {
        slp_log("config line %d: %s '%s' not a whole number — keeping %lld",
                lineno, key, val, (long long)cfg->world_seed);
        return;
    }
    cfg->world_seed = (int64_t)v;
}

/* Track A: flat|seeded. Flat is the default and what the byte-exact flat
 * pins require; anything else warns and keeps the current value. */
static void apply_world_type(slp_config *cfg, const char *key, const char *val,
                             int lineno)
{
    if (strcasecmp(val, "flat") == 0) {
        cfg->world_seeded = false;
    } else if (strcasecmp(val, "seeded") == 0) {
        cfg->world_seeded = true;
    } else {
        slp_log("config line %d: %s '%s' not 'flat' or 'seeded' — keeping %s",
                lineno, key, val, cfg->world_seeded ? "seeded" : "flat");
    }
}

/* M38: the optional login-encryption switch. on|off (case-insensitive);
 * anything else warns and keeps the current value, like every other key. */
static void apply_encryption(slp_config *cfg, const char *key,
                             const char *val, int lineno)
{
    if (strcasecmp(val, "on") == 0 || strcasecmp(val, "true") == 0 ||
        strcmp(val, "1") == 0) {
        cfg->encryption = true;
    } else if (strcasecmp(val, "off") == 0 || strcasecmp(val, "false") == 0 ||
               strcmp(val, "0") == 0) {
        cfg->encryption = false;
    } else {
        slp_log("config line %d: %s '%s' not on/off — keeping %s",
                lineno, key, val, cfg->encryption ? "on" : "off");
    }
}

bool config_load_file(slp_config *cfg, const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return false; /* errno: ENOENT, EACCES, ... — caller's business */

    static char buf[CONFIG_MAX_BYTES + 1];
    size_t len = fread(buf, 1, CONFIG_MAX_BYTES, f);
    char probe;
    bool too_big = (len == CONFIG_MAX_BYTES && fread(&probe, 1, 1, f) == 1);
    int read_err = ferror(f);
    fclose(f);

    if (too_big) {
        slp_log("config %s: over %d bytes — ignoring the whole file",
                path, CONFIG_MAX_BYTES);
        errno = EFBIG;
        return false;
    }
    if (read_err) {
        slp_log("config %s: read error — ignoring the whole file", path);
        errno = EIO;
        return false;
    }
    buf[len] = '\0';

    /* A UTF-8 BOM (Notepad's favorite part) would glue itself onto the
     * first key and turn it into an "unknown key" warning. Skip it. */
    char *text = buf;
    if (len >= 3 && (unsigned char)buf[0] == 0xEF &&
        (unsigned char)buf[1] == 0xBB && (unsigned char)buf[2] == 0xBF)
        text += 3;

    int lineno = 0;
    char *line = text;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        lineno++;

        size_t ll = strlen(line);
        if (ll && line[ll - 1] == '\r') /* CRLF files: strip the CR */
            line[ll - 1] = '\0';

        char *s = trim(line);
        if (*s != '\0' && *s != '#') {
            char *eq = strchr(s, '=');
            if (!eq) {
                slp_log("config %s:%d: no '=' in '%s' — line ignored",
                        path, lineno, s);
            } else {
                *eq = '\0';
                char *key = trim(s);   /* re-trim: "motd = x" leaves "motd " */
                char *val = trim(eq + 1);
                if (*key == '\0') {
                    slp_log("config %s:%d: empty key — line ignored",
                            path, lineno);
                } else if (strcmp(key, "motd") == 0) {
                    set_string(cfg->motd, sizeof cfg->motd, val, key, lineno);
                } else if (strcmp(key, "max_players") == 0) {
                    apply_int(cfg, key, val, lineno);
                } else if (strcmp(key, "port") == 0) {
                    apply_port(cfg, key, val, lineno);
                } else if (strcmp(key, "gamemode") == 0) {
                    apply_gamemode(cfg, key, val, lineno);
                } else if (strcmp(key, "compression_threshold") == 0) {
                    apply_compression_threshold(cfg, key, val, lineno);
                } else if (strcmp(key, "welcome_message") == 0) {
                    set_string(cfg->welcome_message, sizeof cfg->welcome_message,
                               val, key, lineno);
                } else if (strcmp(key, "server_full_message") == 0) {
                    set_string(cfg->server_full_message,
                               sizeof cfg->server_full_message, val, key, lineno);
                } else if (strcmp(key, "script") == 0) {
                    set_string(cfg->script_path, sizeof cfg->script_path,
                               val, key, lineno);
                } else if (strcmp(key, "script_engine") == 0) {
                    set_string(cfg->script_engine, sizeof cfg->script_engine,
                               val, key, lineno);
                } else if (strcmp(key, "store") == 0) {
                    set_string(cfg->store_path, sizeof cfg->store_path,
                               val, key, lineno);
                } else if (strcmp(key, "world_save") == 0) {
                    set_string(cfg->world_save_path,
                               sizeof cfg->world_save_path,
                               val, key, lineno);
                } else if (strcmp(key, "player_save") == 0) {
                    set_string(cfg->player_save_path,
                               sizeof cfg->player_save_path,
                               val, key, lineno);
                } else if (strcmp(key, "world_seed") == 0) {
                    apply_world_seed(cfg, key, val, lineno);
                } else if (strcmp(key, "world_type") == 0) {
                    apply_world_type(cfg, key, val, lineno);
                } else if (strcmp(key, "encryption") == 0) {
                    apply_encryption(cfg, key, val, lineno);
                } else {
                    slp_log("config %s:%d: unknown key '%s' — ignored",
                            path, lineno, key);
                }
            }
        }

        line = nl ? nl + 1 : NULL;
    }
    return true;
}

/* ---------------- JSON escaping ---------------- */

bool slp_json_escape(const char *in, char *out, size_t outsz)
{
    if (outsz == 0)
        return false;

    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        const char *rep = NULL;
        char uni[8];
        switch (*p) {
        case '"':  rep = "\\\""; break;
        case '\\': rep = "\\\\"; break;
        case '\b': rep = "\\b";  break;
        case '\f': rep = "\\f";  break;
        case '\n': rep = "\\n";  break;
        case '\r': rep = "\\r";  break;
        case '\t': rep = "\\t";  break;
        default:
            if (*p < 0x20) {
                snprintf(uni, sizeof uni, "\\u%04x", *p);
                rep = uni;
            }
            break;
        }

        size_t rl = rep ? strlen(rep) : 1;
        if (o + rl >= outsz) { /* won't fit: leave a defined empty string */
            out[0] = '\0';
            return false;
        }
        if (rep) {
            memcpy(out + o, rep, rl);
            o += rl;
        } else {
            out[o++] = (char)*p; /* everything else, UTF-8 included, passes through */
        }
    }
    out[o] = '\0';
    return true;
}

bool slp_json_text(const char *in, char *out, size_t outsz)
{
    /* Escape into scratch first, so a too-small `out` never sees a
     * half-written component. SLP_JSON_SCRATCH is sized for the worst
     * case (6 bytes per input byte + the wrapper). */
    char esc[SLP_JSON_SCRATCH];
    if (!slp_json_escape(in, esc, sizeof esc))
        return false;

    int n = snprintf(out, outsz, "{\"text\":\"%s\"}", esc);
    return n >= 0 && (size_t)n < outsz;
}