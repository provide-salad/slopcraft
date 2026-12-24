// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * main.c — argv, config, server init, the one true epoll loop, signal handling.
 *
 * Usage: ./slopcraft [-c configfile] [port]    (port defaults to 25565)
 *
 * Single-threaded on purpose: one epoll_wait loop, level-triggered,
 * everything else is callbacks into net.c / packets.c.
 */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <time.h>

#include "config.h"
#include "crypto.h" /* M38: RSA keypair for optional login encryption */
#include "net.h"
#include "packets.h"
#include "script.h"
#include "script_engine.h"
#include "store.h" /* M15: persistent storage */
#include "world.h" /* Track A: the generator switch */
#include "world_overlay.h" /* Track D: edit persistence */
#include "player_store.h" /* Track D2: per-player persistence */

#define DEFAULT_PORT SLP_DEFAULT_PORT /* config.h: the built-in default */
#define MAX_EVENTS 64

/*
 * epoll_wait timeout, in ms. The loop needs to wake up on its own schedule
 * too: packets_tick() drives keep-alives (15 s cadence, 15 s timeout) and
 * the M24 mob-wander relays (~150 ms cadence), and an idle server with -1
 * (block forever) would never notice a stalled client or move a single mob.
 * 150 ms keeps wander on the ~0.15 s cadence the capture showed vanilla
 * uses for entity movement relays. Keep-alives and the world clock are
 * deadline-based, so waking more often is harmless — just more responsive.
 */
#define epoll_wait_timeout_ms() 150

static volatile sig_atomic_t g_stop = 0;

/*
 * M12: SIGHUP does NOT stop the server — it requests a script hot
 * reload. The handler only sets a flag (async-signal-safe); the loop
 * top turns it into slp_request_reload(), and the bridge applies the
 * reload at the next tick boundary. SIGINT/SIGTERM keep the old
 * stop semantics.
 */
static volatile sig_atomic_t g_sighup = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1; /* interrupts epoll_wait with EINTR; the loop notices */
}

static void on_sighup(int sig)
{
    (void)sig;
    g_sighup = 1; /* same EINTR wake; the loop top checks this first */
}

/* The four vanilla gamemodes by wire byte (config.h constants) — the
 * startup log's name for the configured gamemode. Out-of-range bytes
 * (the store gates 0..3, so none reach here) fall back to the number. */
static const char *slp_gamemode_name(int gm)
{
    switch (gm) {
    case SLP_GAMEMODE_SURVIVAL:  return "survival";
    case SLP_GAMEMODE_CREATIVE:  return "creative";
    case SLP_GAMEMODE_ADVENTURE: return "adventure";
    case SLP_GAMEMODE_SPECTATOR: return "spectator";
    default:                     return "?";
    }
}

static void usage(const char *argv0)
{
    fprintf(stderr,
        "slopcraft — a vibe-coded Minecraft server\n"
        "\n"
        "usage: %s [-c configfile] [port]\n"
        "\n"
        "  port              TCP port to listen on (default %d; the config\n"
        "                    file's 'port' key sets it too, and this\n"
        "                    argument wins over the file)\n"
        "  -c, --config FILE read settings (MOTD, max players, messages)\n"
        "                    from FILE; without it, ./slopcraft.conf is\n"
        "                    used when present, built-in defaults otherwise\n",
        argv0, DEFAULT_PORT);
}

int main(int argc, char **argv)
{
    int port = DEFAULT_PORT;
    const char *cfg_path = NULL;
    bool port_set = false;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage(argv[0]);
            return 0;
        }
        if (strcmp(a, "-c") == 0 || strcmp(a, "--config") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "slopcraft: %s needs a file argument\n", a);
                return 1;
            }
            cfg_path = argv[i];
        } else if (!port_set && a[0] != '-') {
            char *end = NULL;
            long p = strtol(a, &end, 10);
            if (!end || *end != '\0' || p < 1 || p > 65535) {
                fprintf(stderr, "slopcraft: invalid port '%s'\n", a);
                return 1;
            }
            port = (int)p;
            port_set = true;
        } else {
            usage(argv[0]);
            return 1;
        }
    }

    /*
     * Config before anything else: an explicit -c file that can't be read
     * is a startup error (the user asked for *that* file, by name), while
     * the implicit ./slopcraft.conf is a convenience — missing or broken,
     * we shrug and run on built-in defaults.
     */
    config_init(&slp_cfg);
    if (cfg_path) {
        if (!config_load_file(&slp_cfg, cfg_path)) {
            fprintf(stderr, "slopcraft: cannot load config '%s': %s\n",
                    cfg_path, strerror(errno));
            return 1;
        }
        slp_log("config: %s", cfg_path);
    } else if (config_load_file(&slp_cfg, SLP_CONFIG_PATH_DEFAULT)) {
        slp_log("config: ./%s", SLP_CONFIG_PATH_DEFAULT);
    } else if (errno == ENOENT) {
        slp_log("config: no ./%s — built-in defaults", SLP_CONFIG_PATH_DEFAULT);
    } else {
        slp_log("config: cannot read ./%s (%s) — built-in defaults",
                SLP_CONFIG_PATH_DEFAULT, strerror(errno));
    }
    slp_log("config: motd='%s', max_players=%d, gamemode=%s, welcome_message=%s",
            slp_cfg.motd, slp_cfg.max_players,
            slp_gamemode_name(slp_cfg.gamemode),
            slp_cfg.welcome_message[0] ? slp_cfg.welcome_message : "(off)");

    /*
     * Track A: wire the world generator before anything reads the world.
     * Flat is the default — the byte-exact flat pins (test_chunk,
     * test_m3_chunks) only hold while it is; world_type = seeded flips
     * the generator over (hills, caves, ores, trees, water, beaches).
     */
    world_configure(slp_cfg.world_seeded, slp_cfg.world_seed);
    slp_log("world: %s (seed %lld)",
            slp_cfg.world_seeded ? "seeded" : "flat",
            (long long)slp_cfg.world_seed);

    /*
     * Track D: world-edit persistence. The "world_save" key names the
     * overlay's save file; absent = edits stay in-memory (zero behavior
     * change, the pre-Track-D default). A missing file is a normal
     * empty overlay; a corrupt one is a loud warning + empty overlay —
     * persistence degrades, the server keeps running (the M15 store
     * philosophy). Loaded BEFORE anything reads the world, so the first
     * chunk build already carries the restored edits.
     */
    if (slp_cfg.world_save_path[0]) {
        bool corrupt = false;
        if (world_overlay_load(slp_cfg.world_save_path, &corrupt)) {
            slp_log("world overlay: '%s' loaded (%zu edits)",
                    slp_cfg.world_save_path, world_overlay_count());
        } else if (corrupt) {
            slp_log("world overlay: WARNING '%s' is corrupt — starting with "
                    "an empty overlay", slp_cfg.world_save_path);
        } else {
            slp_log("world overlay: cannot open '%s' — world persistence "
                    "disabled", slp_cfg.world_save_path);
        }
    }

    /*
     * Track D2: per-player persistence. The "player_save" key names the
     * record file (position + gamemode + inventory per offline UUID);
     * absent = player state stays per-connection (zero behavior change,
     * the pre-Track-D default). Same discipline as the overlay: a
     * missing file is a normal empty table, a corrupt one is a loud
     * warning + empty table. Loaded BEFORE the server accepts anything,
     * so the first login of a returning player restores from it.
     */
    if (slp_cfg.player_save_path[0]) {
        bool corrupt = false;
        if (player_store_load(slp_cfg.player_save_path, &corrupt)) {
            slp_log("player data: '%s' loaded (%zu records)",
                    slp_cfg.player_save_path, player_store_count());
        } else if (corrupt) {
            slp_log("player data: WARNING '%s' is corrupt — starting with "
                    "an empty player table", slp_cfg.player_save_path);
        } else {
            slp_log("player data: cannot open '%s' — player persistence "
                    "disabled", slp_cfg.player_save_path);
        }
    }

    /*
     * M15: persistent storage. The "store" key names the durable
     * key->string file the save/load builtins use; absent = storage off
     * (the builtins raise loudly rather than silently dropping data). A
     * missing file is a normal empty store; a corrupt one is a loud
     * warning + empty store — storage degrades, the server keeps running.
     * The bridge holds the store* (slp_store_attach) and serves every
     * save/load builtin through it.
     */
    store *store_main = NULL;
    if (slp_cfg.store_path[0]) {
        bool corrupt = false;
        store_main = store_open(slp_cfg.store_path, &corrupt);
        if (!store_main) {
            slp_log("store: cannot open '%s' — persistent storage disabled",
                    slp_cfg.store_path);
        } else if (corrupt) {
            slp_log("store: WARNING '%s' is corrupt — starting with an empty store",
                    slp_cfg.store_path);
        } else {
            slp_log("store: '%s' loaded (%zu entries)",
                    slp_cfg.store_path, store_count(store_main));
        }
        slp_store_attach(store_main);
    }

    /*
     * M38: OPTIONAL login encryption. When the config asks for it, mint a
     * 1024-bit RSA keypair ONCE at startup — the server's identity for the
     * login handshake (the SPKI DER goes out in the Encryption Request).
     * Loud-failure discipline: if keygen fails (OS RNG refusal, or the
     * statistically-impossible 128-attempt give-up), the server REFUSES to
     * start — running with encryption "on" but no key would send garbage
     * Encryption Requests. Auth/offline UUIDs are unaffected either way.
     */
    if (slp_cfg.encryption) {
        if (!slp_rsa1024_generate(&slp_rsa_global)) {
            fprintf(stderr, "slopcraft: RSA-1024 keygen failed — cannot start "
                    "with encryption enabled\n");
            return 1;
        }
        slp_log("crypto: RSA-1024 keypair generated (%zu-byte SPKI DER) — "
                "encryption ON", slp_rsa_global.der_len);
    } else {
        slp_log("crypto: encryption OFF — plaintext wire");
    }

    /* The CLI positional port wins over the config file's "port" key;
     * with no argument, the file (or its built-in default) decides. */
    if (!port_set)
        port = slp_cfg.port;

    struct sigaction sa = {0};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* no SA_RESTART: we *want* EINTR to break epoll_wait */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = on_sighup; /* M12: reload, not stop */
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN); /* write() returns EPIPE instead of killing us */

    net_server *srv = net_server_new(port);
    if (!srv) {
        fprintf(stderr, "slopcraft: failed to start on port %d\n", port);
        return 1;
    }

    /*
     * Keep-alive challenge ids come from rand() — they're echoed straight
     * back by the client and guard nothing, so libc PRNG + wall clock is
     * the right amount of randomness here.
     */
    srand((unsigned)time(NULL));

    /*
     * M7/M9: the script, when the config asks for one. Two fatal
     * steps, in order: load the ENGINE (M9 — the interpreter is a
     * dlopen(3) plugin, libslp.so by default, overridable with the
     * script_engine key; a missing file, missing symbol, or abi/
     * struct-size mismatch is a startup error, never heap corruption)
     * and then load the script through it. Load/parse errors are
     * FATAL too: running without the script the operator named by
     * path would be silent misbehavior (same philosophy as an
     * unreadable explicit -c file). Errors from the loader were
     * already logged through slp_host_packets.log.
     */
    if (slp_cfg.script_path[0]) {
        const char *engine = slp_cfg.script_engine[0]
                                 ? slp_cfg.script_engine
                                 : "libslp.so";
        if (!slp_engine_load(engine)) {
            fprintf(stderr, "slopcraft: script engine '%s' failed to "
                    "load — see the log above\n", engine);
            net_server_free(srv);
            return 1;
        }
        if (!slp_script_init(srv, slp_cfg.script_path,
                             &slp_host_packets)) {
            fprintf(stderr, "slopcraft: script '%s' failed to load — "
                    "see the log above\n", slp_cfg.script_path);
            net_server_free(srv);
            return 1;
        }
        slp_log("script: %s loaded", slp_cfg.script_path);
    }

    slp_log("listening on 0.0.0.0:%d — Minecraft %s, protocol %d, offline mode",
            port, "1.20.1", 763);
    slp_log("M4a milestone: login + Join Game + keep-alive + chunk streaming "
            "(render-distance window, stream-on-move) + player presence & "
            "movement sync");

    struct epoll_event events[MAX_EVENTS];

    /*
     * Track D: periodic overlay save — a 30 s cadence while the overlay
     * is dirty, so a SIGKILL/crash loses at most ~30 s of edits (the
     * shutdown save below is the clean path). The timestamp is
     * CLOCK_MONOTONIC ms; the attempt timestamp advances even on
     * failure so a failing disk can't busy-loop the saves.
     */
    #define OVERLAY_SAVE_INTERVAL_MS 30000
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t last_overlay_save =
        (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;

    /* Track D2: the same 30 s cadence for the player table — a
     * separate timestamp so the two saves never gate each other. */
    uint64_t last_player_save =
        (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;

    while (!g_stop) {
        /*
         * M12: a SIGHUP wakes epoll_wait with EINTR and lands here on
         * the next loop top — request the reload (pending flag; the
         * bridge applies it at the packets_tick boundary below, never
         * mid-dispatch). Checked before epoll_wait so the request is
         * never delayed by a quiet socket.
         */
        if (g_sighup) {
            g_sighup = 0;
            slp_request_reload();
        }

        int n = epoll_wait(srv->epoll_fd, events, MAX_EVENTS,
                           epoll_wait_timeout_ms());
        if (n < 0) {
            if (errno == EINTR)
                continue; /* signal: loop top checks g_stop */
            slp_log("epoll_wait: %s", strerror(errno));
            break;
        }

        for (int i = 0; i < n; i++) {
            if (events[i].data.ptr == NULL) {
                /* listener is readable: accept until drained */
                for (;;) {
                    conn *c = net_accept(srv);
                    if (!c) {
                        if (errno != EAGAIN && errno != EWOULDBLOCK)
                            slp_log("accept: %s", strerror(errno));
                        break;
                    }
                    struct epoll_event ev = {0};
                    ev.events = EPOLLIN;
                    ev.data.ptr = c;
                    if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, c->fd, &ev) < 0) {
                        slp_log("epoll_ctl(add fd %d): %s", c->fd, strerror(errno));
                        net_conn_free(c);
                    }
                }
                continue;
            }

            conn *c = events[i].data.ptr;
            uint32_t ev = events[i].events;

            if (ev & (EPOLLIN | EPOLLHUP | EPOLLERR))
                net_conn_read(srv, c);
            if (!c->dead && (ev & EPOLLOUT))
                net_conn_flush(srv, c);
            if (c->dead)
                net_conn_free(c);
        }

        packets_tick(srv); /* keep-alive pump: sends + timeouts, every wake-up */

        /* Track D: periodic overlay save (30 s cadence while dirty). */
        if (slp_cfg.world_save_path[0] && world_overlay_is_dirty()) {
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t now =
                (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
            if (now - last_overlay_save >= OVERLAY_SAVE_INTERVAL_MS) {
                last_overlay_save = now;
                if (world_overlay_save(slp_cfg.world_save_path))
                    slp_log("world overlay: periodic save (%zu edits)",
                            world_overlay_count());
                else
                    slp_log("world overlay: WARNING periodic save failed — "
                            "edits stay dirty, retrying next interval");
            }
        }

        /* Track D2: periodic player-table save (30 s cadence while
         * dirty — movement, gives, and gamemode flips all mark it). */
        if (slp_cfg.player_save_path[0] && player_store_is_dirty()) {
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t now =
                (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
            if (now - last_player_save >= OVERLAY_SAVE_INTERVAL_MS) {
                last_player_save = now;
                if (player_store_save(slp_cfg.player_save_path))
                    slp_log("player data: periodic save (%zu records)",
                            player_store_count());
                else
                    slp_log("player data: WARNING periodic save failed — "
                            "records stay dirty, retrying next interval");
            }
        }
    }

    slp_log("shutting down");
    if (slp_cfg.world_save_path[0]) {
        if (world_overlay_save(slp_cfg.world_save_path))
            slp_log("world overlay: saved %zu edits to '%s'",
                    world_overlay_count(), slp_cfg.world_save_path);
        else
            slp_log("world overlay: WARNING failed to save '%s' — edits "
                    "since the last save are lost", slp_cfg.world_save_path);
    }
    if (slp_cfg.player_save_path[0]) {
        if (player_store_save(slp_cfg.player_save_path))
            slp_log("player data: saved %zu records to '%s'",
                    player_store_count(), slp_cfg.player_save_path);
        else
            slp_log("player data: WARNING failed to save '%s' — records "
                    "since the last save are lost", slp_cfg.player_save_path);
    }
    if (store_main) {
        store_flush(store_main); /* safety net: every save() already flushed */
        store_close(store_main);
    }
    net_server_free(srv);
    return 0;
}