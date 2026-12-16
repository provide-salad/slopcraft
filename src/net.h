// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * net.h — non-blocking TCP + epoll plumbing.
 *
 * One listener, N connections. Each connection has:
 *   - a read buffer   (TCP is a stream: packets split and coalesce freely)
 *   - a queued write buffer, flushed on EPOLLOUT
 *   - a spot in the protocol state machine (HANDSHAKE -> STATUS/LOGIN -> PLAY)
 *
 * What packets *mean* is packets.c's problem; this file only deals in
 * bytes, frames, and file descriptors.
 */
#ifndef SLOPCRAFT_NET_H
#define SLOPCRAFT_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Vanilla-ish packet size ceiling; anything bigger is a dead connection. */
#define SLOPCRAFT_MAX_PACKET (2 * 1024 * 1024)

/* Where a connection is in the protocol state machine. */
typedef enum {
    CONN_HANDSHAKE, /* waiting for the handshake packet */
    CONN_STATUS,    /* handshake said "next state = status" (server-list ping) */
    CONN_LOGIN,     /* handshake said "next state = login" (M2+) */
    CONN_PLAY       /* in the world (M2+) */
} conn_state;

typedef struct net_server net_server;

typedef struct conn {
    net_server *srv;
    int         fd;
    conn_state  state;

    uint8_t *rbuf;
    size_t   rlen, rcap;                  /* unread inbound bytes */

    uint8_t *wbuf;
    size_t   wlen, woff, wcap;            /* outbound queue; [woff, wlen) pending */

    bool out_armed;  /* is EPOLLOUT currently registered? */
    bool closing;    /* flush the write buffer, then die */
    bool dead;       /* close fd, drop from epoll, free */

    /*
     * Keep-alive bookkeeping (PLAY state). Vanilla semantics, one pending
     * challenge at a time:
     *   - when no challenge is pending and 15s have passed since the last
     *     keep-alive activity, send one (ka_next_ms)
     *   - a pending challenge that goes unanswered for 15s is a "Timed out"
     *     kick (ka_deadline_ms)
     *   - an echo with the wrong id is an instant kick (vanilla-ish rude)
     * Times are slp_now_ms() (CLOCK_MONOTONIC), so wall-clock jumps don't
     * matter.
     */
    uint64_t ka_next_ms;    /* when to send the next challenge */
    uint64_t ka_deadline_ms; /* when an unanswered challenge becomes a kick */
    uint64_t ka_id;         /* the challenge we're waiting on */
    bool     ka_pending;    /* challenge in flight? */

    /* Join Game teleport: the id we put in the position packet, and whether
     * the client's teleport_confirm matched it. */
    uint32_t teleport_id;
    bool     teleport_confirmed;

    /*
     * Who this connection is in PLAY state, set once at login_start:
     * the validated username and the offline UUID we minted for it.
     * player_info needs both, and so will everything else that
     * refers to "the player" from M3 on.
     */
    char     player_name[17]; /* vanilla max username (16) + NUL */
    uint8_t  player_uuid[16];

    /*
     * M3 chunk streaming. The client always holds the chunk column
     * window [sent_c ± CHUNK_RADIUS]² around the player's chunk; when
     * the player's chunk leaves that square we re-center on them and
     * stream the columns that newly entered (columns already sent are
     * skipped — resending is legal but wasteful). chunks_streamed is
     * false until the initial burst at spawn has gone out.
     */
    int32_t  sent_cx, sent_cz;
    bool     chunks_streamed;

    struct conn *next;                    /* server's connection list */
} conn;

struct net_server {
    int  epoll_fd;
    int  listen_fd;
    int  nconns;          /* live connections — stands in for "players online" */
    conn *conns;          /* intrusive list of live connections */
};

net_server *net_server_new(int port);
void        net_server_free(net_server *s);

conn *net_accept(net_server *s);             /* one pending accept; NULL + errno on EAGAIN/error */
void  net_conn_read(net_server *s, conn *c); /* drain socket, frame packets, dispatch */
void  net_conn_flush(net_server *s, conn *c);/* write queued bytes out */
void  net_conn_send(conn *c, const void *data, size_t len); /* queue raw bytes (writes inline if it can) */
/* Frame a payload (packet-ID VarInt + body) with its VarInt length and
 * queue it — the send-side twin of net.c's inbound framing. */
void  net_conn_send_packet(conn *c, const void *payload, size_t len);
void  net_conn_kill(conn *c);                /* die now, drop queued data */
void  net_conn_close(conn *c);               /* die gracefully after flushing */
void  net_conn_free(conn *c);                /* close fd, unlink, free memory */

/* Tiny timestamped logger shared by the whole codebase. */
void slp_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Monotonic milliseconds since (some unspecified, preferably recent) epoch.
 * For timeouts and keep-alives — never for logging or anything the user sees. */
uint64_t slp_now_ms(void);

#endif /* SLOPCRAFT_NET_H */