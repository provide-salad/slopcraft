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
 *     script_engine = libslp.so
 *     world_type = seeded
 *     world_seed = 12345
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
#include <stdint.h>

/* Default config path, relative to the working directory. */
#define SLP_CONFIG_PATH_DEFAULT "slopcraft.conf"

/* Built-in listen port; the "port" config key and the CLI positional
 * argument (which wins over the file) can override it. */
#define SLP_DEFAULT_PORT 25565

/* String budgets. Longer values are truncated, with a warning. */
#define SLP_MOTD_MAX 512 /* motd */
#define SLP_MSG_MAX 512  /* welcome_message, server_full_message */
#define SLP_SCRIPT_PATH_MAX 512 /* script (the .slp file to run) */
#define SLP_ENGINE_PATH_MAX 512 /* script_engine (the engine .so to dlopen) */
#define SLP_STORE_PATH_MAX  512 /* store (M15 persistent-storage file) */
#define SLP_WORLD_SAVE_PATH_MAX 512 /* world_save (Track D overlay file) */
#define SLP_PLAYER_SAVE_PATH_MAX 512 /* player_save (Track D2 record file) */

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
    int compression_threshold;             /* vanilla network-compression-threshold:
                                            * < 0 = compression OFF (Set Compression
                                            * goes out as -1 — the pre-M11 default);
                                            * >= 0 = ON: every packet after Set
                                            * Compression is framed per the 1.20.1
                                            * wire rule — payload < threshold gets
                                            * the dataLen-0 raw marker, payload >=
                                            * threshold gets VarInt len + zlib
                                            * (decompiled from the jar's compression
                                            * encoder + capture-proven on 25599) */
    char welcome_message[SLP_MSG_MAX];     /* chat message on join; empty = off */
    char server_full_message[SLP_MSG_MAX]; /* kick text when the cap is hit */
    char script_path[SLP_SCRIPT_PATH_MAX]; /* .slp file to run; empty = off */
    char script_engine[SLP_ENGINE_PATH_MAX]; /* engine .so for `script`;
                                              * empty = "libslp.so" (M9:
                                              * the interpreter is a dlopen
                                              * plugin, not linked in) */
    char store_path[SLP_STORE_PATH_MAX]; /* M15 persistent-storage file;
                                          * empty = storage OFF; the
                                          * save/load builtins raise loudly */
    char world_save_path[SLP_WORLD_SAVE_PATH_MAX]; /* Track D: the world
                                                    * overlay's save file;
                                                    * empty = world edits
                                                    * are in-memory only */
    char player_save_path[SLP_PLAYER_SAVE_PATH_MAX]; /* Track D2: the
                                                      * per-player record
                                                      * file; empty = player
                                                      * state is per-connection */
    int64_t world_seed;                  /* Track A: the PRNG seed of the
                                          * seeded generator (any int64;
                                          * ignored while world_type = flat) */
    bool    world_seeded;                /* Track A: false = the flat world
                                          * (default — the byte-exact flat
                                          * pins in test_chunk/test_m3_chunks
                                          * require it); true = seeded gen */
    bool    encryption;                  /* M38: OPTIONAL login encryption.
                                           * false (default) = the plaintext
                                           * wire the byte-exact pins assume;
                                           * true = the server generates a
                                           * 1024-bit RSA keypair at startup,
                                           * sends an Encryption Request on
                                           * login_start, and wraps every
                                           * packet after Login Success in one
                                           * continuous AES-128-CFB8 stream
                                           * (key = IV = the 16-byte shared
                                           * secret). Auth stays offline
                                           * either way (no Mojang). */
} slp_config;

/* Accepted "gamemode" key values -> the Join Game wire byte. The four
 * vanilla gamemodes (minecraft.wiki "Game mode"); anything else warns and
 * keeps the previous value (the usual config tolerance). */
#define SLP_GAMEMODE_SURVIVAL 0
#define SLP_GAMEMODE_CREATIVE 1
#define SLP_GAMEMODE_ADVENTURE 2
#define SLP_GAMEMODE_SPECTATOR 3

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