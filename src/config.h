// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * config.h — the server config file: MOTD, player cap, listen port,
 * player-facing messages.
 *
 * The file is a flat "key = value" list ('#' comments and blank lines are
 * fine), read once at startup:
 *
 *     motd = Slopcraft — a vibe-coded Minecraft server
 *     max_players = 20
 *     port = 25565
 *     gamemode = creative
 *     welcome_message = Welcome to the server!
 *     server_full_message = The server is full!
 *     script = scripts/example.slp
 *
 * Every key is optional — anything missing keeps its built-in default (the
 * values packets.c hardcoded before config files existed). Unknown keys and
 * garbage lines get a warning and are skipped: a typo'd config shouldn't
 * keep the server from booting. The server reads ./slopcraft.conf from its
 * working directory at startup when one is there, or whatever -c/--config
 * points at — an unreadable explicit -c file *is* a startup error.
 *
 * Strings are plain text. MOTD and messages go through slp_json_escape /
 * slp_json_text on the way onto the wire, so quotes and backslashes in the
 * config are safe (they become JSON escapes, not broken packets).
 */
#ifndef SLOPCRAFT_CONFIG_H
#define SLOPCRAFT_CONFIG_H

#include <stdbool.h>
#include <stddef.h>

/* Default config path, relative to the working directory. */
#define SLP_CONFIG_PATH_DEFAULT "slopcraft.conf"

/* Built-in listen port; the "port" config key and the CLI positional
 * argument (which wins over the file) can override it. */
#define SLP_DEFAULT_PORT 25565

/* String budgets. Longer values are truncated, with a warning. */
#define SLP_MOTD_MAX 512 /* motd */
#define SLP_MSG_MAX 512  /* welcome_message, server_full_message */
#define SLP_SCRIPT_PATH_MAX 512 /* script (the .slp file to run) */

/* Scratch size that always fits an escaped config string or a full chat
 * component built from one: worst case is 6 bytes per input byte ("\u00XX")
 * plus the {"text":"..."} wrapper. */
#define SLP_JSON_SCRATCH \
    (((SLP_MOTD_MAX > SLP_MSG_MAX) ? SLP_MOTD_MAX : SLP_MSG_MAX) * 6 + 32)

typedef struct {
    char motd[SLP_MOTD_MAX];               /* server-list MOTD, plain text */
    int max_players;                       /* advertised + enforced player cap */
    int port;                              /* TCP listen port (CLI arg wins) */
    int gamemode;                          /* Join Game gameMode byte:
                                            * 0 = survival, 1 = creative */
    char welcome_message[SLP_MSG_MAX];     /* chat message on join; empty = off */
    char server_full_message[SLP_MSG_MAX]; /* kick text when the cap is hit */
    char script_path[SLP_SCRIPT_PATH_MAX]; /* .slp file to run; empty = off */
} slp_config;

/* Accepted "gamemode" key values -> the Join Game wire byte. Anything
 * else warns and keeps the previous value (the usual config tolerance). */
#define SLP_GAMEMODE_SURVIVAL 0
#define SLP_GAMEMODE_CREATIVE 1

/* The one config the server runs on. main() calls config_init() on it
 * before anything reads it; the loader overwrites what the file sets. */
extern slp_config slp_cfg;

/* Fill cfg with the built-in defaults. */
void config_init(slp_config *cfg);

/* Read cfg from the file at path, overwriting whatever cfg already holds.
 * Returns false only when the file couldn't be opened/read (errno says
 * which — EFBIG when it's absurdly large). Bad lines and unknown keys are
 * warned about and skipped, not fatal. */
bool config_load_file(slp_config *cfg, const char *path);

/* JSON string body: escape `in` into `out` (no surrounding quotes).
 * " and \ get backslashes, \b \f \n \r \t use their shorthands, other
 * control chars < 0x20 become \u00XX, UTF-8 passes through as-is.
 * Returns false if it didn't fit — out is still NUL-terminated. */
bool slp_json_escape(const char *in, char *out, size_t outsz);

/* A whole chat component: out receives {"text":"<escaped in>"}.
 * Same truncation rules as slp_json_escape. */
bool slp_json_text(const char *in, char *out, size_t outsz);

#endif /* SLOPCRAFT_CONFIG_H */