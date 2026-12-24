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

#include "protocol.h" /* wbuf — net_conn_append_packet's batch target */
#include "crypto.h"   /* cfb8_stream — M38 login-encryption state */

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

    /*
     * M11 packet compression — vanilla network-compression-threshold
     * semantics, decompiled from the 1.20.1 jar's compression encoder
     * (sc.class) and capture-proven against the 25599 reference:
     *   comp_threshold  — the config value, taken at accept; < 0 = off.
     *   compressed      — flips true once Set Compression (threshold >= 0)
     *                     has gone out. Every packet after that carries the
     *                     1.20.1 compressed framing: payload < threshold ->
     *                     VarInt 0 (the "uncompressed" dataLen marker) + raw
     *                     bytes; payload >= threshold -> VarInt payloadLen +
     *                     zlib stream. The outer VarInt covers the block.
     *   cbuf/ccap       — compression scratch (write side).
     *   dbuf/dcap       — decompression scratch (read side).
     * Both scratch buffers are grown on demand and freed at teardown; a
     * connection that never compresses never allocates them.
     */
    int      comp_threshold;
    bool     compressed;
    uint8_t *cbuf;
    size_t   ccap;
    uint8_t *dbuf;
    size_t   dcap;

    /*
     * M38: OPTIONAL login encryption (config "encryption", default off).
     * One continuous AES-128-CFB8 stream per direction, key = IV = the
     * 16-byte shared secret the client RSA-encrypts and sends back. The
     * whole framed packet [outer length][packet id][body] is the stream's
     * input, and compression (M11) happens INSIDE the encrypted region, so
     * the chokepoints are net_conn_send (encrypt queued bytes) and
     * conn_drain_socket (decrypt newly-read bytes) — both gated on
     * `encrypted`.
     *   encrypted    — flips true once the Encryption Response has been
     *                  verified and the secret installed (Login Success and
     *                  everything after are encrypted in both directions).
     *   enc_pending  — Encryption Request (login 0x01) has gone out and we
     *                  are waiting for the client's Encryption Response.
     *   enc_out/enc_in — the two CFB8 streams (server->client, client->
     *                  server); cfb8_init sets key = reg = the secret.
     *   enc_token    — the 4-byte verify token we sent in the Encryption
     *                  Request; the client must echo it back in its
     *                  Encryption Response (vanilla/minecraft-protocol
     *                  check the echo, and so do we).
     * A connection that never encrypts never touches these beyond the flags.
     */
    bool     encrypted;
    bool     enc_pending;
    cfb8_stream enc_out;
    cfb8_stream enc_in;
    uint8_t  enc_token[4];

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
     * M3 chunk streaming. The client holds the chunk column window
     * [sent_c ± sent_radius]² around the streamed center. Every chunk
     * CROSSING re-centers on the player and streams the columns that
     * newly entered the player's current window (columns already sent
     * are skipped — resending is legal but wasteful). The re-center
     * trigger is a chunk crossing, NOT "the player left the window":
     * the old "inside the window" early-return left up to R chunks of
     * void AHEAD of a walking player until their chunk finally left the
     * window (see stream_chunks_around). chunks_streamed is false until
     * the initial burst at spawn has gone out.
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
     * M-item-6: the crafting-table window (windowId 1) state. The
     * crafting window is a 46-slot container: slot 0 = the craft
     * result (computed from the grid, never stored), slots 1-9 = the
     * 3x3 grid (row-major, wire slot g = grid[g-1]), and slots 10-45
     * MIRROR the player inventory (window-1 slot s = window-0 slot
     * s-1, so the mirror reads inv_item/inv_count directly — no second
     * copy). The cursor (carried item) and the grid are this conn's
     * own state. craft_state is the window-1 stateId counter: vanilla
     * starts it at 1 on open (the first window_items rides stateId 1)
     * and it advances +1 per window-1 / cursor SetSlot and per
     * window_items — independent of window 0's inv_state (the two
     * counters never share, capture-pinned 2026-12-23). crafting_open
     * gates the window; the conn is calloc'd so it starts false.
     */
    bool     crafting_open;
    uint32_t craft_grid[9];         /* grid cells, row-major (item id, 0 = empty) */
    uint8_t  craft_grid_count[9];   /* grid cell stack sizes */
    uint32_t craft_cursor;          /* cursor item id (0 = empty) */
    uint8_t  craft_cursor_count;    /* cursor stack size */
    uint32_t craft_state;           /* window-1 stateId counter */

    /*
     * M28 / Track C: the player's survival state — the 0x57
     * update_health wire fields (health f32, food varint, food
     * saturation f32). Defaults are vanilla's capture-pinned join
     * values (health 20.0 / food 20 / saturation 5.0 — captured
     * twice on 25599, body 41a000001440a00000, all 9 bytes consumed
     * exactly; protocol/1.20.1-survival-wire.md). Nothing mutates
     * them yet: damage / food events are BLOCKED on real-client
     * ground truth (the synthetic harness cannot trigger damage), so
     * the join-time 0x57 is the only wire face — the fields exist so
     * future mutators (damage, food drain) and change-time emissions
     * ride on them. Not persisted across reconnects (v1 cut — health
     * cannot change yet, so the join default is the whole state).
     */
    float    health;
    int      food;
    float    food_saturation;

    /*
     * M29 / Track C: basic hunger ticks. food_exhaustion accumulates
     * from energy-intensive actions (wiki-pinned 1.20.1 rates:
     * sprinting 0.1/m, jumping 0.05/jump, sprint-jumping 0.2/jump —
     * walking adds none). Once it reaches 4.0 it resets to 0 and
     * subtracts 1 from saturation, or 1 from food when saturation is
     * 0. sprinting is the client's sprint state, tracked from
     * entity_action (play 0x1e) actionId 3 (start) / 4 (stop).
     * Creative players are exempt (vanilla hides the hunger bar and
     * never drains it). Not persisted across reconnects (v1 cut —
     * hunger resets to the join defaults like health does).
     */
    float    food_exhaustion;
    bool     sprinting;

    /*
     * M30 / Track C: fall-distance tracking. Accumulates the downward Y
     * movement while the player is airborne (on_ground false), plus the
     * final drop counted on the landing packet. Reset on landing and on
     * every teleport. Vanilla's landing rule (wiki "Damage" § Fall
     * damage, 1.20.1): a player's safe fall distance is 3 blocks with a
     * damage multiplier of 1, so a landing deals floor(fall_distance - 3)
     * damage points — one HP per block fallen past three, floored. A
     * fatal fall (health -> 0) fires the M31 death batch; see the
     * player_dead block below. Not persisted across reconnects (v1 cut,
     * like health).
     */
    double   fall_distance;

    /*
     * M31 / Track C: player death + respawn state. player_dead is the
     * IN-WORLD death flag — distinct from the lifecycle `dead` above
     * (which means the connection is dying/closed). While player_dead the
     * client is on the death screen: movement/damage/hunger/fall packets
     * are parsed but IGNORED (no relay, no tracking), and the only thing
     * the client may send is client_command (play 0x07) actionId 0
     * (perform_respawn), which fires the respawn batch. death_x/y/z are
     * the position the player died at, carried in the respawn packet's
     * (0x41) optional `death` location. Not persisted across reconnects
     * (v1 cut, like health): a reconnect is a fresh join, not a respawn.
     */
    bool     player_dead;
    double   death_x, death_y, death_z;

    /*
     * M5: swing relay (play 0x2f -> s2c 0x04 Animate). swing_ready_ms
     * is the earliest instant the next swing from this connection gets
     * relayed: vanilla's arm-swing state machine drops swings while the
     * previous swing animation is still playing (measured against
     * 25599: two swings 150 ms apart -> one Animate, 250 ms apart ->
     * two). 0 = always ready.
     */
    uint64_t swing_ready_ms;

    /*
     * M39 / roadmap #12: the player's total XP points. XP orbs
     * (spawn_orb) grant their `amount` to the collector on pickup; this
     * accumulates and drives the 0x56 experience wire {f32 bar, varint
     * level, varint total}. The level/bar are DERIVED from xp_total via
     * the capture-confirmed vanilla formula (xp_total_for_level etc. in
     * packets.c), never stored separately. Not persisted across
     * reconnects (v1 cut — a fresh join starts at 0, matching the
     * capture's zero-XP join sync); it DOES persist across respawn on
     * the same conn (vanilla keeps XP across deaths; the death XP-drop
     * is a v1 cut). Added to the conn layout => rides the ABI bump.
     */
    int64_t  xp_total;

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
 * queue it — the send-side twin of net.c's inbound framing. When the
 * connection is compressed (M11), the payload is wrapped per the wire
 * rule first (dataLen-0 raw marker or VarInt len + zlib). */
void  net_conn_send_packet(conn *c, const void *payload, size_t len);
/* The same framing, appended to a batch buffer instead of the write
 * queue — batch_append's compressed-aware twin. Each packet gets its own
 * outer length; OOM/compress failure sets out->oom (caller kills). */
void  net_conn_append_packet(conn *c, wbuf *out, const uint8_t *payload,
                             size_t len);
void  net_conn_kill(conn *c);                /* die now, drop queued data */
void  net_conn_close(conn *c);               /* die gracefully after flushing */
void  net_conn_free(conn *c);                /* close fd, unlink, free memory */

/* Tiny timestamped logger shared by the whole codebase. */
void slp_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Monotonic milliseconds since (some unspecified, preferably recent) epoch.
 * For timeouts and keep-alives — never for logging or anything the user sees. */
uint64_t slp_now_ms(void);

#endif /* SLOPCRAFT_NET_H */