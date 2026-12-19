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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <time.h>

#include "config.h"
#include "net.h"
#include "packets.h"
#include "script.h"

#define DEFAULT_PORT SLP_DEFAULT_PORT /* config.h: the built-in default */
#define MAX_EVENTS 64

/*
 * epoll_wait timeout, in ms. The loop needs to wake up on its own schedule
 * too: packets_tick() drives keep-alives (15 s cadence, 15 s timeout), and
 * an idle server with -1 (block forever) would never notice a stalled
 * client. One second of granularity is plenty.
 */
#define epoll_wait_timeout_ms() 1000

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1; /* interrupts epoll_wait with EINTR; the loop notices */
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
            slp_cfg.gamemode == SLP_GAMEMODE_SURVIVAL ? "survival" : "creative",
            slp_cfg.welcome_message[0] ? slp_cfg.welcome_message : "(off)");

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
     * M7: the script, when the config asks for one. Load/parse errors
     * are FATAL: running without the script the operator named by path
     * would be silent misbehavior (same philosophy as an unreadable
     * explicit -c file). Errors from the loader itself were already
     * logged through slp_host_packets.log.
     */
    if (slp_cfg.script_path[0]) {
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
    while (!g_stop) {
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
    }

    slp_log("shutting down");
    net_server_free(srv);
    return 0;
}