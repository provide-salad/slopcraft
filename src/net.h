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

/*
 * Chunk-window radius (in chunk columns) for one connection's streamed
 * window. DEFAULT is what a connection uses before the client tells us
 * its render distance (the 5x5 island M3 shipped with, and what test
 * clients that never send Client Information still get). MIN/MAX clamp
 * what the Client Information packet (play 0x08) may ask for: MAX is
 * the view distance Join Game already advertises — a client asking for
 * more than the server says it sends gets the advertised amount.
 */
#define SLOPCRAFT_CHUNK_RADIUS_DEFAULT 2
#define SLOPCRAFT_CHUNK_RADIUS_MIN 1
#define SLOPCRAFT_CHUNK_RADIUS_MAX 10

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
     * M6: the player's gamemode — the Join Game gameMode byte (0
     * survival, 1 creative, 2 adventure, 3 spectator). Initialized
     * from the config's "gamemode" key at login; /gamemode changes it
     * at runtime (no persistence — a reconnect resets to the config).
     * Read by Join Game, the PlayerInfo packets, and the abilities
     * packet.
     */
    int      gamemode;

    /*
     * M6: survival mining — the block this connection is currently
     * breaking. A 0x1d START_DESTROY_BLOCK records the target and
     * the time; the matching STOP only destroys it if the block's
     * hand-break time (vanilla's hardness formula — slp_break_ticks_hand
     * in packets.c) has elapsed, with slack for network latency.
     * Creative skips the gate entirely. One record per connection —
     * vanilla tracks a single mining target too. The conn is calloc'd,
     * so mining_active starts false.
     */
    bool     mining_active;
    uint64_t mining_start_ms;
    int      mining_x, mining_y, mining_z;

    /*
     * M3 chunk streaming. The client always holds the chunk column
     * window [sent_c ± sent_radius]² around the streamed center; when
     * the player's chunk leaves that square we re-center on them and
     * stream the columns that newly entered (columns already sent are
     * skipped — resending is legal but wasteful). chunks_streamed is
     * false until the initial burst at spawn has gone out.
     *
     * M3.5: the radius is per-connection. view_radius is the radius in
     * effect — it starts at SLOPCRAFT_CHUNK_RADIUS_DEFAULT and follows
     * the client's render distance once its Client Information packet
     * (play 0x08) has been parsed (clamped to [MIN, MAX]). sent_radius
     * is the radius the LAST streamed window actually went out at; a
     * mismatch between the two means the window is stale and
     * stream_chunks_around re-evaluates it (grow: stream the new ring;
     * shrink: the new window is inside the old one, nothing to send).
     */
    int32_t  sent_cx, sent_cz;   /* center of the last streamed window */
    int32_t  sent_radius;        /* radius that window went out at */
    int32_t  view_radius;        /* radius in effect (client's render distance) */
    bool     chunks_streamed;

    /*
     * M4a presence + movement sync. entity_id is the id Join Game handed
     * this connection (the player themself — unique process-wide, never
     * 0). px/py/pz + yaw/pitch + on_ground are the latest the client
     * reported; sent_* is what the world last heard — the MoveEntity
     * delta base, with the jar's VecDeltaCodec semantics (quantize each
     * coordinate with Math.round(v * 4096), subtract, clamp to i16).
     * sent_yaw_q/sent_pitch_q are the rotation bytes last relayed
     * ((byte) floor(deg * 256/360), float math — see packets.c). joined
     * marks "in the world": eligible for the join/leave broadcast and
     * as a relay recipient.
     */
    bool     joined;
    int32_t  entity_id;
    /*
     * Spawn slot (packets.c: SPAWN_SLOT_DX/DZ): concurrent players never
     * stack at one spawn — vanilla gives every player a different,
     * deterministic position (two synthetic clients against 25599 on
     * 2026-12-17 always landed ~10 blocks apart, stable per name).
     * Stacking real clients puts each camera INSIDE the other's model:
     * the model backface-culls from the inside (invisible) while the
     * hitbox still collides and stays F3-targetable — the "invisible
     * but solid" report. -1 = no slot held (never joined, or freed at
     * teardown).
     */
    int      spawn_slot;
    double   px, py, pz;               /* latest reported position */
    float    yaw, pitch;               /* latest reported rotation (degrees) */
    uint8_t  on_ground;
    double   sent_px, sent_py, sent_pz;
    int8_t   sent_yaw_q, sent_pitch_q; /* rotation bytes last relayed */
    uint8_t  sent_on_ground;

    /*
     * M4b: the hotbar slot the client last reported holding
     * (SetCarriedItem, play 0x28 — the wire carries the slot NUMBER
     * only; since M5 the server also SENT the contents at join
     * (SetCarriedItem + ContainerSetContent), so this slot indexes a
     * real inventory the client can see). -1 = never reported.
     */
    int16_t  held_slot;

    /*
     * M6: the per-connection inventory — the 46 slots of the window-0
     * player container (wire layout: 0-8 armor/offhand/crafting,
     * 9-35 main, 36-44 hotbar, 45 crafting result). Seeded with the
     * join kit at login (inv_seed_kit), /give adds stacks at runtime;
     * nothing persists across reconnects (v1). inv_item holds ITEM
     * registry ids (0 = empty slot), inv_count the stack size
     * (0 = empty). inv_state is the container stateId: 1 after the
     * join sync, +1 per SetSlot (s2c 0x14) sent — the reference
     * server's per-packet increment (captured 2026-12-16).
     */
    uint32_t inv_item[46];
    uint8_t  inv_count[46];
    uint32_t inv_state;

    /*
     * M5: swing relay (play 0x2f -> s2c 0x04 Animate). swing_ready_ms
     * is the earliest instant the next swing from this connection gets
     * relayed: vanilla's arm-swing state machine drops swings while the
     * previous swing animation is still playing (measured against
     * 25599: two swings 150 ms apart -> one Animate, 250 ms apart ->
     * two). 0 = always ready.
     */
    uint64_t swing_ready_ms;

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