// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * packets.c — the protocol talk. M1: handshake + server-list ping.
 * M2: login (offline), Join Game, keep-alive. M3: chunk streaming —
 * an initial burst around spawn sized to the client's render distance
 * (Client Information, play 0x08; default radius until it lands),
 * re-streamed when the player's movement takes them out of the
 * streamed window. M4a: player presence + movement sync — joins and
 * leaves broadcast to the world, movement packets relayed between
 * clients as MoveEntity deltas. M4b: block place/break — digging
 * (0x1d) and use-on (0x31) edit the world overlay and broadcast
 * ClientboundBlockUpdate (0x0a) to everyone, actor included. M4c:
 * chat — 0x05/0x04 parse (readUtf(256) caps, verified against the
 * reference server) and chat rebroadcasts as SystemChat 0x64. M5:
 * join inventory — SetCarriedItem (0x4d) + ContainerSetContent (0x12)
 * put the default hotbar on the wire at join, so real clients can
 * place blocks (1.20.1 has no SetInventory packet; layout captured
 * byte-for-byte from the reference server). M5: swing relay — c2s
 * 0x2f broadcasts ClientboundAnimate (0x04) to the world, minus the
 * actor, with vanilla's 250 ms state-machine window. M6: survival
 * gamemode config key; vanilla-shaped join/leave notices (translate
 * component with hover cards); SetEquipment (0x55) held-item relay;
 * commands on 0x04 (list/say/help/gamemode/time/give/unknown — reply
 * shapes captured from vanilla 1.20.1); the world clock (UpdateTime 0x5e).
 *
 * Everything is offline-mode only: no encryption, no auth, no keys. The
 * only crypto anywhere near this file is MD5, and that's just for the
 * vanilla-compatible offline UUIDs (md5.c).
 */
#include "packets.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "chunk.h"
#include "config.h"
#include "dimension_codec.h"
#include "favicon.h"
#include "md5.h"
#include "net.h"
#include "protocol.h"
#include "script.h"
#include "world_overlay.h"

#define PROTOCOL_VERSION 763
#define MINECRAFT_VERSION "1.20.1"

/*
 * Vanilla's own numbers, copied from a real 1.20.1 server's Join Game
 * capture (tools/capture_joingame.py). Deviating from these is how you
 * get a client that renders wrong; deviating from the *plan* is fine,
 * deviating from the capture is not.
 */
#define WORLD_TYPE "minecraft:overworld"
#define WORLD_NAME "minecraft:overworld"
#define VIEW_DISTANCE 10
#define SIM_DISTANCE 10
#define HASHED_SEED 0x692A3C0DE1LL /* fixed nonsense; terrain is flat (world.c) */

/*
 * M3 streams a (2R+1)^2 chunk-column window around the player. R is
 * per-connection (net.h: SLOPCRAFT_CHUNK_RADIUS_*): it starts at the
 * default (the 5x5 island M3 shipped with) and follows the client's
 * render distance once its Client Information packet (play 0x08) says
 * so, clamped to [MIN, MAX]. Outside the window the client renders
 * void.
 */

#define SPAWN_X 8.0
#define SPAWN_Y 65.0
#define SPAWN_Z 8.0
#define TELEPORT_ID 1 /* first teleport; the client echoes this in teleport_confirm */

/*
 * Spawn slots: concurrent players never stack at one spot. Vanilla
 * gives every player a different spawn — two synthetic clients against
 * 25599 (2026-12-17, spawnpair.py) always landed at different,
 * per-name-deterministic positions ~10 blocks apart, stable across
 * runs. Stacking real clients puts each camera INSIDE the other's
 * model: the model backface-culls from the inside (nothing renders)
 * while the hitbox still collides and stays F3-targetable — exactly
 * the "invisible but solid" report that the spawn-trio fix (d204a64)
 * did not cure. Slopcraft's world is flat (grass at y=64, world.c), so
 * every slot is walkable at SPAWN_Y; the ring stays inside the 5x5
 * chunk window every connection streams at join (blocks -32..47), so
 * the burst needs no per-slot centering. Slot 0 is the classic spawn —
 * the single-client tests pin it.
 */
#define SLP_SPAWN_SLOTS 17
static const int16_t SPAWN_SLOT_DX[SLP_SPAWN_SLOTS] = {
     0,   6,  -6,   0,   0,   6,  -6,   6,  -6,  12, -12,   0,   0,  12, -12,  12, -12,
};
static const int16_t SPAWN_SLOT_DZ[SLP_SPAWN_SLOTS] = {
     0,   0,   0,   6,  -6,   6,   6,  -6,   6,   0,   0,  12, -12,   6,   6,  -6,  -6,
};

/*
 * The lowest spawn slot no live connection holds. Single-threaded (one
 * epoll loop): send_join_sequence runs to completion per connection,
 * so no two allocations interleave. Dead/closing conns are skipped — a
 * client that closed is out of the world the moment the server notices
 * (world_audience_ok filters on the same flags), so its slot is
 * reusable without waiting for the reaper. -1 = every slot taken; the
 * caller degrades to slot 0 (a stacked spawn, logged) rather than
 * failing the join.
 */
static int spawn_slot_alloc(net_server *srv)
{
    bool used[SLP_SPAWN_SLOTS] = {false};
    for (const conn *o = srv->conns; o; o = o->next)
        if (o->spawn_slot >= 0 && o->spawn_slot < SLP_SPAWN_SLOTS &&
            !o->dead && !o->closing)
            used[o->spawn_slot] = true;
    for (int i = 0; i < SLP_SPAWN_SLOTS; i++)
        if (!used[i])
            return i;
    return -1;
}

#define KEEPALIVE_INTERVAL_MS 15000u
#define KEEPALIVE_TIMEOUT_MS 15000u

/*
 * M5 swing relay: vanilla's arm-swing state machine drops a swing sent
 * while the previous swing animation is still playing. Measured against
 * the reference 1.20.1 server: two swings 150 ms apart relay ONE
 * Animate, 250 ms apart relay TWO — so 250 ms is the boundary.
 */
#define SWING_RELAY_WINDOW_MS 250u

/* Vanilla usernames: 1..16 chars of [A-Za-z0-9_]. We enforce it, politely. */
#define MAX_NAME_LEN 16

/* ---------------- login-state Disconnect (shared) ---------------- */

/*
 * Login-state Disconnect: VarInt(0) + String reason (a JSON chat
 * component). Used for every login-time rejection so the player sees a
 * kick screen instead of a spinning "Logging in...".
 */
static void send_login_disconnect(conn *c, const char *reason_json)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x00);
    wbuf_string(&w, reason_json);
    if (w.oom)
        slp_log("fd %d: OOM building login disconnect", c->fd);
    else
        net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
    net_conn_close(c);
}

/* ---------------- handshake (HANDSHAKE state) ---------------- */

static void handle_handshake(conn *c, reader *r, uint32_t id)
{
    if (id != 0x00) {
        slp_log("fd %d: handshake state got packet 0x%02x — dropping", c->fd, id);
        net_conn_kill(c);
        return;
    }

    uint32_t proto = 0;
    uint16_t port = 0;
    uint32_t next = 0;
    if (!reader_varint(r, &proto) ||
        !reader_skip_string(r) /* server address: we don't care where they aimed */ ||
        !reader_u16(r, &port) ||
        !reader_varint(r, &next)) {
        slp_log("fd %d: truncated handshake — dropping", c->fd);
        net_conn_kill(c);
        return;
    }

    slp_log("fd %d: handshake proto=%u port=%u next=%u%s",
            c->fd, proto, (unsigned)port, next,
            proto == PROTOCOL_VERSION ? "" : "  [VERSION MISMATCH]");

    if (next == 1) {
        c->state = CONN_STATUS;
        slp_log("fd %d -> STATUS (server-list ping)", c->fd);
    } else if (next == 2) {
        c->state = CONN_LOGIN;
        slp_log("fd %d -> LOGIN (waiting for login_start)", c->fd);
    } else {
        slp_log("fd %d: bogus next-state %u — dropping", c->fd, next);
        net_conn_kill(c);
    }
}

/* ---------------- server-list ping (STATUS state) ---------------- */

static void send_status_response(conn *c)
{
    /*
     * 1.20.1 server-list JSON. "online" counts live TCP connections —
     * a placeholder until player entities are real (M3+). MOTD and the
     * player cap come from the config file (slp_cfg); the MOTD is plain
     * text there, so JSON-escape it before it goes anywhere near this
     * snprintf — a quote in the config would otherwise shred the JSON.
     */
    char motd_esc[SLP_JSON_SCRATCH];
    if (!slp_json_escape(slp_cfg.motd, motd_esc, sizeof motd_esc)) {
        slp_log("fd %d: MOTD doesn't fit its escape buffer (bug!)", c->fd);
        net_conn_kill(c);
        return;
    }

    char json[8192];
    int n = snprintf(json, sizeof json,
        "{\"version\":{\"name\":\"%s\",\"protocol\":%d},"
        "\"players\":{\"max\":%d,\"online\":%d},"
        "\"description\":{\"text\":\"%s\"},"
        "\"favicon\":\"data:image/png;base64,%s\"}",
        MINECRAFT_VERSION, PROTOCOL_VERSION,
        slp_cfg.max_players, c->srv->nconns,
        motd_esc,
        FAVICON_B64);
    if (n < 0 || (size_t)n >= sizeof json) {
        slp_log("fd %d: status JSON overflowed its buffer (bug!)", c->fd);
        net_conn_kill(c);
        return;
    }

    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x00); /* status response packet ID */
    wbuf_string(&w, json);
    if (w.oom) {
        slp_log("fd %d: OOM building status response", c->fd);
        net_conn_kill(c);
    } else {
        net_conn_send_packet(c, w.data, w.len);
        slp_log("fd %d <- status response (%d-byte JSON, %zu-byte payload)",
                c->fd, n, w.len);
    }
    wbuf_free(&w);
}

static void handle_status(conn *c, reader *r, uint32_t id)
{
    switch (id) {
    case 0x00: /* status request: empty body */
        send_status_response(c);
        break;

    case 0x01: /* ping: fixed 8-byte Long nonce, echoed back verbatim */
    {
        /*
         * Eight plain big-endian bytes. NOT a VarLong. The wiki has said
         * "Long" since 1.7, and a real 1.20.1 client's epoch-millis nonce
         * goes out as e.g. 00 00 01 9B ... — read that as a VarLong and you
         * get nonce=0 plus a one-byte pong; the client chokes on the short
         * read and the server list shows "no connection". We shipped that
         * exact bug once (the smoke test agreed with us, because the test
         * varlong-encoded the nonce too — symmetric blind spot). Do not
         * "simplify" this back to wbuf_varlong. Ever.
         */
        uint64_t nonce = 0;
        if (!reader_u64(r, &nonce)) {
            slp_log("fd %d: malformed ping — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        wbuf w;
        wbuf_init(&w);
        wbuf_varint(&w, 0x01); /* ping response packet ID */
        wbuf_u64(&w, nonce);
        if (w.oom)
            slp_log("fd %d: OOM building ping response", c->fd);
        else
            net_conn_send_packet(c, w.data, w.len);
        wbuf_free(&w);
        slp_log("fd %d <- pong (nonce=%llu)", c->fd, (unsigned long long)nonce);
        net_conn_close(c); /* clients hang up after the ping anyway */
        break;
    }

    default:
        /* Tolerate unknown packets rather than stalling the client. */
        slp_log("fd %d: STATUS state got unknown packet 0x%02x — ignored", c->fd, id);
        break;
    }
}

/* ---------------- login (LOGIN state) ---------------- */

static void send_join_sequence(conn *c); /* defined below, fires on login success */

/*
 * Login Start (763) = {username: string, playerUUID: option<UUID>}.
 * No signature field anymore — 1.20 deleted it. Offline mode: the
 * option is absent, and we mint the UUID ourselves (md5.c).
 */
static void handle_login_start(conn *c, reader *r)
{
    char name[80]; /* scratch: parse first, validate length after */
    size_t name_len = 0;
    if (!reader_string(r, name, sizeof name, &name_len)) {
        send_login_disconnect(c,
            "{\"text\":\"Malformed login packet.\"}");
        return;
    }

    uint8_t has_uuid = 0;
    if (!reader_u8(r, &has_uuid)) {
        send_login_disconnect(c,
            "{\"text\":\"Malformed login packet (truncated UUID option).\"}");
        return;
    }
    if (has_uuid && !reader_skip(r, 16)) {
        send_login_disconnect(c,
            "{\"text\":\"Malformed login packet (truncated UUID).\"}");
        return;
    }
    /*
     * Anything past that is noise. Vanilla clients send exactly the two
     * fields above; a truncated/extended packet just means confusion.
     */

    /* Username validation, vanilla-style: 1..16 of [A-Za-z0-9_]. */
    if (name_len < 1 || name_len > MAX_NAME_LEN) {
        slp_log("fd %d: login with silly-length name %zu — rejecting", c->fd, name_len);
        send_login_disconnect(c,
            "{\"text\":\"Username must be 1-16 characters.\"}");
        return;
    }
    for (size_t i = 0; i < name_len; i++) {
        unsigned char ch = (unsigned char)name[i];
        if (!isalnum(ch) && ch != '_') {
            slp_log("fd %d: login with illegal char in name — rejecting", c->fd);
            send_login_disconnect(c,
                "{\"text\":\"Username may only contain letters, numbers, and underscores.\"}");
            return;
        }
    }

    /*
     * Player cap (config: max_players). Count everyone already logging in
     * or in the world — this connection is among them (state LOGIN, on the
     * server's conn list), so "more than the cap" means the cap is hit.
     * Status pings don't count: they're not players. Vanilla kicks
     * full-server joiners at this same point, before anything else.
     */
    int players = 0;
    for (conn *p = c->srv->conns; p; p = p->next)
        if (p->state == CONN_LOGIN || p->state == CONN_PLAY)
            players++;
    if (players > slp_cfg.max_players) {
        char comp[SLP_JSON_SCRATCH];
        if (!slp_json_text(slp_cfg.server_full_message, comp, sizeof comp)) {
            slp_log("fd %d: full-server message doesn't fit (bug!)", c->fd);
            net_conn_kill(c);
            return;
        }
        slp_log("fd %d: login rejected — %d players, cap %d",
                c->fd, players, slp_cfg.max_players);
        send_login_disconnect(c, comp);
        return;
    }

    /*
     * Set Compression (login 0x03) with threshold -1 = "never compress".
     * MUST come before Login Success — the client flips its decompressor
     * state on this packet, and 763 has no Login Acknowledged to renegotiate
     * with. Vanilla skips sending it when the threshold is -1, but sending
     * it explicitly is harmless (client just stores threshold=-1 and never
     * inflates) and keeps the wire shape identical to an online-mode
     * handshake minus encryption. Fixed bytes: 03 ff ff ff ff 0f.
     */
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x03);          /* login Set Compression packet ID */
    wbuf_varint(&w, 0xFFFFFFFFu);   /* threshold -1: all 32 bits set, 5-byte VarInt */
    if (w.oom) {
        slp_log("fd %d: OOM building Set Compression", c->fd);
        wbuf_free(&w);
        net_conn_kill(c);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);

    /* Login Success (login 0x02) = {uuid: 16 raw bytes, username: string,
     * properties: array}. Empty properties array = varint 0. */
    offline_uuid(name, c->player_uuid);
    /* name_len is 1..16 (validated above), player_name is 17 bytes: exact fit. */
    memcpy(c->player_name, name, name_len);
    c->player_name[name_len] = '\0';
    c->gamemode = slp_cfg.gamemode; /* M6: /gamemode can change it later */

    wbuf_init(&w);
    wbuf_varint(&w, 0x02);
    wbuf_uuid(&w, c->player_uuid);
    wbuf_string(&w, name);
    wbuf_varint(&w, 0); /* zero properties */
    if (w.oom) {
        slp_log("fd %d: OOM building Login Success", c->fd);
        wbuf_free(&w);
        net_conn_kill(c);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);

    slp_log("fd %d -> login success as '%s' (uuid %02x%02x%02x%02x-...)",
            c->fd, name, c->player_uuid[0], c->player_uuid[1],
            c->player_uuid[2], c->player_uuid[3]);

    /*
     * State switch. 763 has NO login-acknowledged packet (that's 1.20.2+):
     * the client's first play packet is the teleport_confirm in reply to
     * our position packet. So: go straight to PLAY and fire the join
     * sequence.
     */
    c->state = CONN_PLAY;
    c->ka_next_ms = slp_now_ms() + KEEPALIVE_INTERVAL_MS;
    slp_log("fd %d -> PLAY (firing join sequence)", c->fd);
    send_join_sequence(c);
}

/* ---------------- play (PLAY state) ---------------- */

/*
 * Entity IDs. Vanilla hands the player their own entity id out of a
 * per-level counter that never issues 0 — 0 is the null/"no entity"
 * sentinel (the reference server was observed handing 181 to a player
 * who joined after its world had been running a while). We have no
 * entities beyond the players themselves, so a process-wide counter
 * starting at 1 is the honest minimum; M4a keeps the id on the conn —
 * AddPlayer, the MoveEntity relays and RemoveEntities all refer to it.
 */
static int next_entity_id = 1;

/*
 * Join Game (play 0x28). Field order is straight off the pinned 763
 * dataset; values are the vanilla capture's (worldType/worldName are
 * "minecraft:overworld" — NOT the "minecraft:normal"/"world" the old
 * plan guessed). dimensionCodec is the vanilla registry snapshot, built
 * at join time through the NBT encoder from generated structured C
 * (src/dimension_codec_gen.c) — byte-identical to the capture, which is
 * what matters: the client deserializes it into the dimension registry,
 * so malformed NBT = crash on join. tests/test_nbt.c proves the bytes.
 */
static void send_join_game(conn *c)
{
    wbuf w;
    wbuf_init(&w);
    c->entity_id = next_entity_id++; /* M4a: kept on the conn — AddPlayer
                                      * and the movement relays refer to it */
    int entity_id = c->entity_id;
    wbuf_varint(&w, 0x28);      /* login (Join Game) packet ID */
    wbuf_i32(&w, entity_id);    /* entityId: the player themself — an allocated
                                 * real id, never the null 0 */
    wbuf_bool(&w, false);       /* isHardcore */
    wbuf_u8(&w, (uint8_t)c->gamemode);
                                /* gameMode: the player's M6 gamemode —
                                 * the config's "gamemode" key at join,
                                 * /gamemode after. Creative gets flight
                                 * (the abilities packet below carries the
                                 * captured flags); survival gets the
                                 * health/hunger HUD (client-side, full
                                 * by default — no damage/hunger logic
                                 * yet). */
    wbuf_i8(&w, -1);            /* previousGameMode: -1 = first time here,
                                 * exactly what the capture showed */
    /* worldNames: all three dimensions, verbatim from the capture. These
     * are registry keys — "minecraft:the_nether", NOT "minecraft:nether". */
    wbuf_varint(&w, 3);
    wbuf_string(&w, "minecraft:overworld");
    wbuf_string(&w, "minecraft:the_nether");
    wbuf_string(&w, "minecraft:the_end");
    /* dimensionCodec: no more opaque captured hex blob — the NBT encoder
     * replays the generated structured form (dimension_codec_gen.c) into
     * the packet buffer. Same bytes, readable source, `make test` diffs
     * the generated file against regeneration. */
    nbt nb;
    nbt_init(&nb, &w);
    size_t codec_start = w.len;
    dimension_codec_build(&nb);
    wbuf_string(&w, WORLD_TYPE); /* worldType */
    wbuf_string(&w, WORLD_NAME); /* worldName */
    wbuf_u64(&w, (uint64_t)HASHED_SEED);
    wbuf_varint(&w, (uint32_t)slp_cfg.max_players);
    wbuf_varint(&w, VIEW_DISTANCE);
    wbuf_varint(&w, SIM_DISTANCE);
    wbuf_bool(&w, false);        /* reducedDebugInfo */
    wbuf_bool(&w, true);         /* enableRespawnScreen */
    wbuf_bool(&w, false);        /* isDebug */
    wbuf_bool(&w, false);        /* isFlat */
    wbuf_bool(&w, false);        /* death option: absent */
    wbuf_varint(&w, 0);          /* portalCooldown */
    if (w.oom || nb.bad) {
        slp_log("fd %d: OOM building Join Game (%zu bytes)", c->fd, w.len);
        wbuf_free(&w);
        net_conn_kill(c);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    slp_log("fd %d -> Join Game (entity id %d, %zu-byte payload, codec %zu bytes)",
            c->fd, entity_id, w.len, w.len - codec_start);
    wbuf_free(&w);
}

/*
 * Frame the packet just built at [start, w->len) onto the batch buffer.
 * Every packet in a batched TCP write needs its own VarInt length prefix —
 * that's the whole rule, don't get clever with it.
 */
static void batch_append(wbuf *batch, const wbuf *w, size_t start)
{
    wbuf_varint(batch, (uint32_t)(w->len - start));
    wbuf_bytes(batch, w->data + start, w->len - start);
}

/* ---------------- M3: chunk streaming ---------------- */

/*
 * Quantizer-safe coordinate: finite and inside (-2^31, 2^31). NaN
 * fails the comparison too, so one check covers both. chunk_of applies
 * it to x/z; the M4a movement relay applies it to y before feeding the
 * delta quantizer — a NaN or 1e300 y would make the (long) casts
 * undefined behavior.
 */
static bool coord_ok(double v)
{
    return v > -2147483648.0 && v < 2147483647.0;
}

/*
 * The chunk column containing absolute block coordinate v. Chunks are
 * 16 blocks wide and extend into the negatives, so this is floor(v/16),
 * not truncation: block -1 belongs to chunk -1.
 *
 * Client positions are untrusted input (see coord_ok): a value too
 * large to represent as an int would make the (int) cast below
 * undefined behavior (and a garbage chunk coordinate would stream
 * nonsense). Returns false — and leaves *out untouched — for anything
 * outside (-2^31, 2^31). Callers kill the connection on failure, same
 * policy as a truncated packet.
 */
static bool chunk_of(double v, int *out)
{
    if (!coord_ok(v))
        return false;
    int i = (int)(v / 16.0); /* truncation toward zero */
    if (v < 0 && (double)i * 16.0 > v)
        i--; /* ...which is not floor for negatives */
    *out = i;
    return true;
}

/*
 * Make sure the client holds the (2R+1)^2 chunk window of radius
 * R = c->view_radius around chunk (pcx, pcz). If no window has been
 * streamed yet, the last one went out at a different radius, or the
 * player's chunk has left the last one, re-center on them and stream
 * every column the previously streamed window didn't cover — columns
 * already sent are skipped (the client keeps them; resending is legal
 * but wasteful). The skip-set is the PREVIOUS window at the radius it
 * actually went out at (sent_radius), which is what makes a
 * render-distance change a pure delta: growing streams the new ring,
 * shrinking streams nothing (the new window is inside the old one).
 * The invariant after a re-center: everything within view_radius of
 * the new center has been sent at least once.
 *
 * The burst goes out as ONE TCP write: vanilla batches chunk sends
 * too, and a radius-10 burst is ~441 columns * ~11 KB — one queue
 * flush is kinder to the epoll loop than hundreds of separate ones.
 * Each packet still gets its own length prefix (batch_append) — the
 * same trap as the join batch: hand an unframed pile of packets to
 * net_conn_send and the client reads the first packet's id as a
 * length and desyncs forever.
 */
static void stream_chunks_around(conn *c, int pcx, int pcz)
{
    int R = c->view_radius;
    if (c->chunks_streamed &&
        c->sent_radius == R &&
        abs(pcx - c->sent_cx) <= R &&
        abs(pcz - c->sent_cz) <= R)
        return; /* player still inside the streamed window, at this radius */

    wbuf w;   /* the chunk payloads, concatenated */
    wbuf out; /* the same bytes, each packet length-prefixed */
    wbuf_init(&w);
    wbuf_init(&out);
    size_t n = 0;
    for (int dz = -R; dz <= R; dz++) {
        for (int dx = -R; dx <= R; dx++) {
            int x = pcx + dx;
            int z = pcz + dz;
            if (c->chunks_streamed &&
                abs(x - c->sent_cx) <= c->sent_radius &&
                abs(z - c->sent_cz) <= c->sent_radius)
                continue; /* already streamed (at the radius they went out at) */
            size_t start = w.len;
            chunk_build(&w, x, z);
            batch_append(&out, &w, start);
            n++;
        }
    }

    if (w.oom || out.oom) {
        slp_log("fd %d: OOM building chunk burst", c->fd);
        wbuf_free(&w);
        wbuf_free(&out);
        net_conn_kill(c);
        return;
    }
    if (n == 0) {
        /*
         * Everything in the new window was already streamed — a
         * render-distance SHRINK, essentially. Nothing to send, but
         * the bookkeeping still has to advance, or the next position
         * packet would re-evaluate against the stale window.
         */
        c->sent_cx = pcx;
        c->sent_cz = pcz;
        c->sent_radius = R;
        wbuf_free(&w);
        wbuf_free(&out);
        return;
    }
    net_conn_send(c, out.data, out.len);
    slp_log("fd %d -> %s chunk burst: %zu chunk(s) around (%d, %d), radius %d, %zu bytes",
            c->fd, c->chunks_streamed ? "delta" : "initial", n, pcx, pcz, R, out.len);
    wbuf_free(&w);
    wbuf_free(&out);
    c->sent_cx = pcx;
    c->sent_cz = pcz;
    c->sent_radius = R;
    c->chunks_streamed = true;
}

/* ---------------- M4a: presence + movement sync ---------------- */

/*
 * Math.round(d): floor(d + 0.5), ties toward +inf — the jar's delta
 * quantizer (VecDeltaCodec, class aaz) is built on it. libc floor()
 * would need -lm and the Makefile links no math library; truncate-
 * toward-zero plus one correction step is the same function in plain
 * C. |d| must stay well inside 2^52 for the (long) cast to be defined:
 * callers only feed it validated positions (|v| < 2^31 blocks, so
 * |v * 4096| < 2^43) and NaN never gets this far (coord_ok).
 */
static long slp_round(double d)
{
    double t = d + 0.5;
    double tr = (double)(long)t;
    return (long)(tr > t ? tr - 1.0 : t);
}

/*
 * One MoveEntity position delta, exactly the ServerEntity (aie) path:
 * VecDeltaCodec quantizes each coordinate INDEPENDENTLY with
 * Math.round(v * 4096.0), subtracts in long space, clamps to
 * [-32768, 32767] (lcmp against longs, not doubles), and the wire
 * carries the i16. Quantize-then-subtract (not subtract-then-
 * quantize) matters at sub-block steps — mirror the jar, not intuition.
 */
static int16_t move_delta_q(double last_sent, double cur)
{
    long q = slp_round(cur * 4096.0) - slp_round(last_sent * 4096.0);
    if (q > 32767)
        q = 32767;
    if (q < -32768)
        q = -32768;
    return (int16_t)q;
}

/*
 * Mth.floor (apa.d) with Java's saturating float->int cast: the (int)
 * cast of an out-of-range float is UB in C but saturates in Java, and
 * degrees arrive off the wire (f32, any value). Within range,
 * truncation plus the one-step correction is floor().
 */
static int floor_i(float f)
{
    if (f >= 2147483648.0f)
        return 2147483647;
    if (f < -2147483648.0f)
        return -2147483647 - 1;
    int i = (int)f;
    if ((float)i > f)
        i--;
    return i;
}

/*
 * Rotation degrees -> wire byte, both flavors the jar ships:
 *  - rot_quant_move: ServerEntity (aie) computes (byte) floor(deg *
 *    256.0F / 360.0F) — FLOAT multiply, FLOAT divide, floor, byte
 *    wrap. (Yaw 180 -> byte 0x80, which reads back as -128; vanilla
 *    lives with it, so do we.)
 *  - rot_quant_spawn: AddPlayer (uu) TRUNCATES instead — (byte)(int)
 *    of the same expression (f2i + i2b in the constructor). Mirror
 *    both faithfully; they differ only for negative fractional
 *    degrees. The (int8_t) cast of an out-of-range int is
 *    implementation-defined in C11; gcc wraps two's complement,
 *    exactly like Java's i2b.
 */
static int8_t rot_quant_move(float deg)
{
    return (int8_t)floor_i(deg * 256.0f / 360.0f);
}

static int8_t rot_quant_spawn(float deg)
{
    float q = deg * 256.0f / 360.0f;
    int i;
    if (q >= 2147483648.0f)
        i = 2147483647; /* Java's f2i saturates; C's would be UB */
    else if (q < -2147483648.0f)
        i = -2147483647 - 1;
    else
        i = (int)q; /* truncation toward zero */
    return (int8_t)i;
}

/*
 * Is o part of this connection's audience — a live, joined player that
 * isn't the sender itself? Join/leave broadcasts and MoveEntity relays
 * all filter on this. (A closing conn is mid-disconnect: pointless to
 * announce things to, and rude to keep it waiting.)
 */
static bool world_audience_ok(const conn *o, const conn *sender)
{
    return o != sender && o->state == CONN_PLAY && o->joined &&
           !o->dead && !o->closing;
}

/*
 * Relay one already-built packet body (everything after the packet id)
 * to the whole audience. Built once, queued to every recipient — the
 * O(nconn^2) worst case is fine under max_players.
 */
static void relay_to_world(conn *from, uint32_t pid, const wbuf *body)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, pid);
    wbuf_bytes(&w, body->data, body->len);
    if (w.oom) {
        slp_log("fd %d: OOM building relay packet 0x%02x", from->fd, pid);
    } else {
        for (conn *o = from->srv->conns; o; o = o->next)
            if (world_audience_ok(o, from))
                net_conn_send_packet(o, w.data, w.len);
    }
    wbuf_free(&w);
}

/* 16 raw UUID bytes -> "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
 * (lowercase, dashed — the shape vanilla puts in chat cards and
 * hover-card contents). */
static void uuid_dash(const uint8_t u[16], char out[37])
{
    snprintf(out, 37,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
             "%02x%02x%02x%02x%02x%02x",
             u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
             u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

/*
 * SystemChat (s2c 0x64) join/leave announcement — vanilla's exact
 * component, captured 2026-12-16 against 25599:
 *
 *   {"color":"yellow","translate":"multiplayer.player.joined","with":[
 *     {"insertion":"Holder",
 *      "clickEvent":{"action":"suggest_command","value":"/tell Holder "},
 *      "hoverEvent":{"action":"show_entity","contents":{
 *        "type":"minecraft:player","id":"<dashed uuid>",
 *        "name":{"text":"Holder"}}},
 *      "text":"Holder"}]}
 *
 * The client's language file carries the translate string (yellow,
 * "X joined the game"); the name is hoverable (player card) and
 * clickable (/tell). Everyone in the world hears it but the actor
 * (you know you joined; on leave the actor is mid-teardown).
 */
static void broadcast_notice(const net_server *s, const conn *who,
                             bool joined)
{
    char uuid_str[37];
    uuid_dash(who->player_uuid, uuid_str);

    /* Usernames are login-validated (<= 16, safe charset); the escape
     * is cheap insurance so a JSON-dangerous name can never break the
     * component. */
    char name_esc[6 * 17 + 8];
    if (!slp_json_escape(who->player_name, name_esc, sizeof name_esc))
        return; /* unreachable at these sizes; never send half a component */

    char comp[768]; /* worst case ~650: 4x escaped name + uuid + template */
    int n = snprintf(comp, sizeof comp,
             "{\"color\":\"yellow\","
             "\"translate\":\"multiplayer.player.%s\","
             "\"with\":[{\"insertion\":\"%s\","
             "\"clickEvent\":{\"action\":\"suggest_command\","
             "\"value\":\"/tell %s \"},"
             "\"hoverEvent\":{\"action\":\"show_entity\",\"contents\":"
             "{\"type\":\"minecraft:player\",\"id\":\"%s\","
             "\"name\":{\"text\":\"%s\"}}"
             "},\"text\":\"%s\"}]}",
             joined ? "joined" : "left",
             name_esc, name_esc, uuid_str, name_esc, name_esc);
    if (n < 0 || (size_t)n >= sizeof comp) {
        slp_log("fd %d: join/leave notice doesn't fit (bug!)", who->fd);
        return;
    }

    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x64);
    wbuf_string(&w, comp);
    wbuf_bool(&w, false); /* regular chat, not an action-bar toast */
    if (w.oom) {
        slp_log("fd %d: OOM building join/leave notice", who->fd);
        wbuf_free(&w);
        return;
    }
    for (conn *o = s->conns; o; o = o->next)
        if (world_audience_ok(o, who))
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);
}

static void send_equipment_to(conn *to, const conn *p);

/*
 * Announce player p to connection `to`: PlayerInfoUpdate (0x3a) +
 * AddPlayer (0x03) + the three companion packets (Entity Metadata
 * 0x52, Update Attributes 0x6a, initial MoveEntity 0x2b), in that
 * order (vanilla's pairing, capture-proven).
 *
 * The PlayerInfoUpdate is the join batch's own shape — capture-proven,
 * real-client-tested: action bitmask 63 ("every field follows"), one
 * entry: uuid, profile name, zero properties, no chat session,
 * gamemode (creative, matches Join Game), listed, latency 0, no
 * displayName. AddPlayer: {varint entityId, UUID, f64 x, y, z, i8
 * yawQ, i8 pitchQ} — the record is (I, UUID, D, D, D, B, B); the two
 * rotation bytes are the TRUNCATED flavor (uu's constructor).
 *
 * The companions are the 2026-12-17 capture diff (two synthetic
 * clients against 25599 vs. slopcraft): vanilla sends, for EVERY
 * player, right after the AddPlayer —
 *
 *   Entity Metadata (0x52): {varint eid, entries..., 0xff} —
 *     vanilla's entry for a fresh player is the same bytes every
 *     time: {varint index 9, byte type 3 (a 4-byte float), float
 *     20.0}. (Mob entries vary; the player one never did across the
 *     captures — sent as a constant.)
 *   Update Attributes (0x6a): {varint eid, varint count, [string
 *     name, double base, varint modCount, Modifier*]*} — exactly one
 *     entry: "minecraft:generic.movement_speed", base 0.1, zero
 *     modifiers.
 *   MoveEntity Pos (0x2b): {varint eid, i16×3 = 0, bool onGround} —
 *     the initial position sync (vanilla sends it a moment after the
 *     join; sent here so the entity has a ground state from the
 *     start — zero deltas, no position change).
 *
 * M4a sent only 0x3a + 0x03 — byte-exact against synthetic captures,
 * but two REAL clients could join and see nothing of each other
 * (2026-12-17 user report). These three are what vanilla had that we
 * didn't.
 */
static void send_player_present(conn *to, const conn *p)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x3a); /* PlayerInfoUpdate */
    wbuf_i8(&w, 63);       /* action bitmask: all fields */
    wbuf_varint(&w, 1);    /* one entry */
    wbuf_uuid(&w, p->player_uuid);
    wbuf_string(&w, p->player_name);
    wbuf_varint(&w, 0);    /* profile: zero properties */
    wbuf_bool(&w, false);  /* chat session: absent */
    wbuf_varint(&w, (uint32_t)p->gamemode); /* matches their Join Game (M6) */
    wbuf_bool(&w, true);   /* listed */
    wbuf_varint(&w, 0);    /* latency */
    wbuf_bool(&w, false);  /* displayName: absent */
    if (w.oom) {
        slp_log("fd %d: OOM building player_info for '%s'",
                to->fd, p->player_name);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(to, w.data, w.len);

    wbuf_init(&w);
    wbuf_varint(&w, 0x03); /* AddPlayer */
    wbuf_varint(&w, (uint32_t)p->entity_id);
    wbuf_uuid(&w, p->player_uuid);
    wbuf_f64(&w, p->px);
    wbuf_f64(&w, p->py);
    wbuf_f64(&w, p->pz);
    wbuf_i8(&w, rot_quant_spawn(p->yaw));
    wbuf_i8(&w, rot_quant_spawn(p->pitch));
    if (w.oom) {
        slp_log("fd %d: OOM building AddPlayer for '%s'",
                to->fd, p->player_name);
    } else {
        net_conn_send_packet(to, w.data, w.len);
    }
    wbuf_free(&w);

    /* Entity Metadata: the fresh-player entry, byte-for-byte what
     * vanilla sends (index 9, type 3 = 4-byte float, 20.0, then the
     * 0xff end-of-metadata). */
    wbuf_init(&w);
    wbuf_varint(&w, 0x52);
    wbuf_varint(&w, (uint32_t)p->entity_id);
    wbuf_varint(&w, 9);       /* metadata index */
    wbuf_u8(&w, 3);           /* type 3: a 4-byte float */
    wbuf_f32(&w, 20.0f);
    wbuf_u8(&w, 0xff);        /* end of metadata */
    if (w.oom) {
        slp_log("fd %d: OOM building metadata for '%s'",
                to->fd, p->player_name);
    } else {
        net_conn_send_packet(to, w.data, w.len);
    }
    wbuf_free(&w);

    /* Update Attributes: movement_speed 0.1, no modifiers. */
    wbuf_init(&w);
    wbuf_varint(&w, 0x6a);
    wbuf_varint(&w, (uint32_t)p->entity_id);
    wbuf_varint(&w, 1);       /* one attribute */
    wbuf_string(&w, "minecraft:generic.movement_speed");
    /* (double)(float)0.1, NOT the double 0.1: vanilla's attribute
     * base goes through a float, and the wire shows it — 0x3FB99999A0000000
     * (capture) vs 0x3FB999999999999A for the literal. */
    wbuf_f64(&w, (double)(float)0.1);
    wbuf_varint(&w, 0);       /* zero modifiers */
    if (w.oom) {
        slp_log("fd %d: OOM building attributes for '%s'",
                to->fd, p->player_name);
    } else {
        net_conn_send_packet(to, w.data, w.len);
    }
    wbuf_free(&w);

    /* The initial MoveEntity: zero deltas + onGround (the entity
     * isn't going anywhere; this is its ground state). */
    wbuf_init(&w);
    wbuf_varint(&w, 0x2b);
    wbuf_varint(&w, (uint32_t)p->entity_id);
    wbuf_i16(&w, 0);
    wbuf_i16(&w, 0);
    wbuf_i16(&w, 0);
    wbuf_bool(&w, true);
    if (w.oom) {
        slp_log("fd %d: OOM building initial move for '%s'",
                to->fd, p->player_name);
    } else {
        net_conn_send_packet(to, w.data, w.len);
    }
    wbuf_free(&w);
}

/*
 * c just finished the join sequence: announce c to everyone already in
 * the world, and everyone in the world to c. Presence lives OUTSIDE
 * the join batch (test_m2 reads that strictly) — it goes out after the
 * chunk burst, the last thing in the join flow. `joined` flips first:
 * if a send somehow kills c mid-broadcast, the leave protocol still
 * unwinds cleanly (the world hears goodbye for what it was told).
 */
static void broadcast_player_join(conn *c)
{
    c->joined = true;
    /* M6: the join announcement rides the 0x64 wire in vanilla's exact
     * component, and vanilla's capture shows it BEFORE the presence
     * packets. Everyone hears it but the joiner. Outside the strict
     * join batch: it rides the OTHER conns' streams. */
    broadcast_notice(c->srv, c, true);

    int others = 0;
    for (conn *o = c->srv->conns; o; o = o->next) {
        if (!world_audience_ok(o, c))
            continue;
        send_player_present(o, c);
        others++;
    }
    /* M6: the joiner's held item — the world sees it from the start
     * (vanilla syncs equipment on join; the capture sent it twice,
     * once here — the client is idempotent). */
    for (conn *o = c->srv->conns; o; o = o->next)
        if (world_audience_ok(o, c))
            send_equipment_to(o, c);

    for (conn *o = c->srv->conns; o; o = o->next)
        if (world_audience_ok(o, c))
            send_player_present(c, o);
    /* ...and the joiner sees everyone else's held item. */
    for (conn *o = c->srv->conns; o; o = o->next)
        if (world_audience_ok(o, c))
            send_equipment_to(c, o);

    slp_log("fd %d: '%s' joined the world (entity %d, %d other(s) present)",
            c->fd, c->player_name, c->entity_id, others);
}

/*
 * M4a leave broadcast — called from net_conn_free (net.c), the single
 * teardown point. Everyone else hears: PlayerInfoRemove (0x39: {varint
 * count, UUID[count]}) + RemoveEntities (0x3e: {varint count,
 * varint ids[count]}). Chunks already streamed stay — vanilla also
 * sends ForgetLevelChunk, but a re-login re-streams everything anyway;
 * M4a keeps it to the two removals.
 */
void packets_player_leave(conn *c)
{
    /* Free the spawn slot — net_conn_free runs this for EVERY freed
     * conn, including ones that died mid-join before `joined` was set.
     * (The allocator already skips dead/closing conns, so this is the
     * hygiene half: the reaper path clears the field too.) */
    c->spawn_slot = -1;

    if (!c->joined)
        return;

    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x39); /* PlayerInfoRemove */
    wbuf_varint(&w, 1);
    wbuf_uuid(&w, c->player_uuid);
    if (w.oom) {
        slp_log("fd %d: OOM building leave broadcast for '%s'",
                c->fd, c->player_name);
        wbuf_free(&w);
        return;
    }
    for (conn *o = c->srv->conns; o; o = o->next)
        if (world_audience_ok(o, c))
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);

    wbuf_init(&w);
    wbuf_varint(&w, 0x3e); /* RemoveEntities */
    wbuf_varint(&w, 1);
    wbuf_varint(&w, (uint32_t)c->entity_id);
    if (w.oom) {
        slp_log("fd %d: OOM building leave broadcast for '%s'",
                c->fd, c->player_name);
        wbuf_free(&w);
        return;
    }
    for (conn *o = c->srv->conns; o; o = o->next)
        if (world_audience_ok(o, c))
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);

    /* M6: vanilla's "X left the game" system message (same translate
     * component as the join notice). The audience predicate already
     * excludes c itself (mid-teardown). */
    broadcast_notice(c->srv, c, false);
    slp_log("fd %d: '%s' left the world (entity %d)",
            c->fd, c->player_name, c->entity_id);

    /*
     * M7: the script event. NOTE: this runs from net_conn_free BEFORE
     * the conn is unlinked, so c is still in srv->conns — a `players`
     * list built inside a leave handler still contains the leaver
     * unless it is already dead/closing (the reaper path sets dead
     * first; the shutdown path may not). Scripts that care should
     * filter by p.name.
     */
    slp_script_leave(c);
}

/* ---------------- M4b: block place/break ---------------- */

/*
 * ClientboundBlockUpdate (0x0a) = {packed-long BlockPos, VarInt
 * globalStateId} — the "the world changed at this spot" broadcast.
 * Goes to EVERY joined PLAY conn INCLUDING the actor: the client
 * already applied its own edit locally (prediction), and an echo of
 * the same state is idempotent — simpler than carving the sender out,
 * and it self-heals any client-side guess that was wrong.
 */
static void broadcast_block_update(conn *src, int x, int y, int z,
                                   uint32_t state)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x0a);
    wbuf_blockpos(&w, x, y, z);
    wbuf_varint(&w, state);
    if (w.oom) {
        slp_log("fd %d: OOM building block update (%d, %d, %d)",
                src->fd, x, y, z);
        wbuf_free(&w);
        return;
    }
    for (conn *o = src->srv->conns; o; o = o->next)
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);
}

/*
 * M6: send one block update to ONE connection — the resync a rejected
 * break gets. The client has already removed the block locally (it
 * thinks its dig finished); the 0x0a puts the current state back in
 * front of it instead of leaving a phantom hole.
 */
static void send_block_update(conn *dst, int x, int y, int z,
                              uint32_t state)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x0a);
    wbuf_blockpos(&w, x, y, z);
    wbuf_varint(&w, state);
    if (w.oom) {
        slp_log("fd %d: OOM building block update (%d, %d, %d)",
                dst->fd, x, y, z);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(dst, w.data, w.len);
    wbuf_free(&w);
}

/*
 * M6: how many ticks a player takes to break a block BY HAND, by
 * global block-state id. Vanilla 1.20.1's formula evaluated for an
 * empty hand (destroy speed 1.0):
 *
 *   ticks = hardness * (harvestable_by_hand ? 1.5 : 5.0) * 20
 *
 * "harvestable by hand" = the block drops itself when broken bare-
 * handed; tool-only blocks (stone-type) and no-drop blocks (glass)
 * take the 5x penalty. Hardness values from minecraft-data 1.20.1;
 * results cross-checked against vanilla's known hand-break times:
 * stone 7.5 s, cobblestone 10 s, planks/log 3 s, grass/gravel 0.9 s,
 * dirt/sand 0.75 s, glass 1.5 s. -1 = unbreakable (bedrock).
 * Unknown states fall back to hardness 1.0 harvestable (30 ticks):
 * the flat world generates none of them and placement only produces
 * ids from the held-block table, so the fallback is belt-and-braces.
 * (Oak leaves — 6 ticks — can't occur in this world either; no tree
 * generation, no leaves in the join kit.)
 */
static int slp_break_ticks_hand(uint32_t state)
{
    switch (state) {
    case BL_STONE:       return 150; /* stone: 1.5 * 5 * 20 */
    case BL_GRASS_BLOCK: return 18;  /* grass_block: 0.6 * 1.5 * 20 */
    case BL_DIRT:        return 15;  /* dirt: 0.5 * 1.5 * 20 */
    case 14:             return 200; /* cobblestone: 2.0 * 5 * 20 */
    case 15:             return 60;  /* oak_planks: 2.0 * 1.5 * 20 */
    case BL_BEDROCK:     return -1;  /* unbreakable */
    case 112:            return 15;  /* sand: 0.5 * 1.5 * 20 */
    case 118:            return 18;  /* gravel: 0.6 * 1.5 * 20 */
    case 130: case 131: case 132:
                         return 60;  /* oak_log (axis variants) */
    case 519:            return 30;  /* glass: 0.3 * 5 * 20 */
    default:             return 30;  /* unknown: hardness 1.0, harvestable */
    }
}

/*
 * M6: tolerance for the survival break-time gate, in ms. The client's
 * dig timer starts BEFORE the server ever sees the START packet, so
 * the server's elapsed time runs one-way-latency behind the client's;
 * a honest client's STOP therefore lands at elapsed ~= required - L.
 * 200 ms covers LAN + Docker-bridge latency with room to spare and
 * still rejects insta-breaks of everything slower than 200 ms (the
 * fastest block in this world is 750 ms; bedrock never breaks).
 */
#define BREAK_SLACK_MS 200

/*
 * The item table — M6's /give vocabulary and the placement mapping.
 * Each row: the vanilla item registry name, the ITEM registry id the
 * inventory wire format wants (empirically pinned against 25599 on
 * 2026-12-16 — the reference server put 1/15/22/23/166 on the wire
 * for stone/dirt/cobblestone/oak_planks/glass — cross-checked with
 * minecraft-data 1.20), and the block-state id the item PLACES (the
 * 1.20.1 default state, same source — oak_log's default is axis=y =
 * 131). Block-state id ≠ item id — two registries. The join kit
 * (SLP_KIT) seeds five of these into the hotbar.
 */
typedef struct {
    const char *name;
    uint32_t    item;  /* item registry id: inventory wire */
    uint32_t    state; /* block-state id: world edits */
} slp_item;

static const slp_item SLP_ITEMS[] = {
    { "stone",        1, BL_STONE },
    { "grass_block", 14, BL_GRASS_BLOCK },
    { "dirt",        15, BL_DIRT },
    { "cobblestone", 22, 14 },
    { "oak_planks",  23, 15 },
    { "sand",        44, 112 },
    { "gravel",      48, 118 },
    { "oak_log",    110, 131 },
    { "glass",      166, 519 },
};

#define HELD_SLOTS 46 /* the window-0 player container's slot count */

/*
 * The join kit: five 64-stacks in the hotbar (wire 36-40) — the
 * M5-pinned join inventory (stone/cobblestone/dirt/planks/glass),
 * now seeded into the per-conn state instead of written inline.
 */
static const struct {
    int      slot; /* wire slot */
    uint32_t item;
} SLP_KIT[] = {
    { 36,   1 }, /* stone */
    { 37,  22 }, /* cobblestone */
    { 38,  15 }, /* dirt */
    { 39,  23 }, /* oak_planks */
    { 40, 166 }, /* glass */
};

/* Seed a fresh connection's inventory with the kit. The conn is
 * calloc'd, so every other slot starts empty. inv_state = 1 mirrors
 * the join sync's ContainerSetContent stateId (the reference server
 * starts its counter there too — captured 2026-12-16). */
static void inv_seed_kit(conn *c)
{
    for (size_t i = 0; i < sizeof SLP_KIT / sizeof SLP_KIT[0]; i++) {
        c->inv_item[SLP_KIT[i].slot] = SLP_KIT[i].item;
        c->inv_count[SLP_KIT[i].slot] = 64;
    }
    c->inv_state = 1;
}

/* The wire slot of this connection's held hotbar stack, or -1 when
 * the reported slot is outside the hotbar (a real client only sends
 * 0..8; a synthetic one may send anything). */
static int held_wire_slot(const conn *c)
{
    int hb = c->held_slot;
    return (hb >= 0 && hb < 9) ? 36 + hb : -1;
}

/* The item registry id in a connection's given slot, or -1 when the
 * slot holds nothing (or is out of range). */
static int32_t inv_item_at(const conn *c, int slot)
{
    if (slot < 0 || slot >= HELD_SLOTS || c->inv_count[slot] == 0)
        return -1;
    return (int32_t)c->inv_item[slot];
}

/* The block-state id an item places, or 0 when unknown. Every
 * /give-reachable item is in SLP_ITEMS — this is the guard for
 * hand-crafted synthetic inventory states. */
static uint32_t slp_item_state(uint32_t item)
{
    for (size_t i = 0; i < sizeof SLP_ITEMS / sizeof SLP_ITEMS[0]; i++)
        if (SLP_ITEMS[i].item == item)
            return SLP_ITEMS[i].state;
    return 0;
}

/*
 * ClientboundSetSlot (s2c 0x14) — {u8 windowId, VarInt stateId,
 * Short slot (BE), ItemStack?}. One per changed slot; the stateId
 * increments PER PACKET (captured 2026-12-16: a seven-packet give
 * advanced 3..9 after the join sync's 1). An emptied slot goes out
 * present=0 with nothing after it.
 */
static void inv_send_slot(conn *c, int slot)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x14);
    wbuf_u8(&w, 0);                    /* window 0: the player container */
    wbuf_varint(&w, ++c->inv_state);   /* stateId */
    wbuf_i16(&w, (int16_t)slot);
    if (c->inv_count[slot] > 0) {
        wbuf_u8(&w, 1);                /* present */
        wbuf_varint(&w, c->inv_item[slot]);
        wbuf_u8(&w, c->inv_count[slot]);
        wbuf_varint(&w, 0);            /* no NBT */
    } else {
        wbuf_u8(&w, 0);                /* emptied slot */
    }
    if (w.oom) {
        slp_log("fd %d: OOM building set-slot for slot %d", c->fd, slot);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
}

/*
 * Add `count` of `item` to c's inventory, vanilla-style: first merge
 * into existing non-full stacks (scan 9..44), then fill empty slots
 * — hotbar 36..44 FIRST, then main 9..35 (the reference server's
 * observed order: a fresh /give fills the hotbar, and with the
 * hotbar full, new stacks went to main — captured 2026-12-16). Slots
 * 0..8 (equipment) and 45 (crafting result) are never touched. Each
 * changed slot gets its own SetSlot. Returns the number of items
 * actually placed; the remainder overflows — vanilla pops it as an
 * item entity, v1 leaves it to the caller to drop + log.
 */
static int inv_add(conn *c, uint32_t item, int count)
{
    int left = count;

    for (int s = 9; s < 45 && left > 0; s++) {
        if (c->inv_item[s] == item && c->inv_count[s] < 64) {
            int room = 64 - (int)c->inv_count[s];
            int put = room < left ? room : left;
            c->inv_count[s] = (uint8_t)(c->inv_count[s] + put);
            left -= put;
            inv_send_slot(c, s);
        }
    }
    for (int pass = 0; pass < 2 && left > 0; pass++) {
        int lo = pass ? 9 : 36, hi = pass ? 36 : 45;
        for (int s = lo; s < hi && left > 0; s++) {
            if (c->inv_count[s] == 0) {
                int put = 64 < left ? 64 : left;
                c->inv_item[s] = item;
                c->inv_count[s] = (uint8_t)put;
                left -= put;
                inv_send_slot(c, s);
            }
        }
    }
    return count - left;
}

/*
 * ClientboundSetEquipment (s2c 0x55) — {VarInt entityId, VarInt slot,
 * ItemStack?}. Empirically captured against 25599 (2026-12-16):
 *
 *   91 02 00 01 01 40 00 = entity 273, slot 0 (main hand), present,
 *                          item 1 (stone), count 64, no NBT
 *
 * Vanilla sends one per hotbar switch (c2s 0x28) to every other
 * player, plus an initial sync when a player joins (twice in the
 * capture — once here; the client is idempotent). An empty hand is
 * present=0 with nothing after it (the writeOptional shape); vanilla
 * skips empty->empty switches entirely — we only relay real 0x28s, so
 * every switch gets a packet, filled or not. Since M6 the count is
 * the held stack's real size (the per-conn inventory), not a fixed
 * 64 — and /give filling a target's held slot re-syncs it too
 * (captured 2026-12-16: giving deepslate into a fresh player's
 * hotbar slot 0 sent them a SetEquipment with the new stack).
 */
static void send_equipment_to(conn *to, const conn *p)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x55);
    wbuf_varint(&w, (uint32_t)p->entity_id);
    wbuf_varint(&w, 0);              /* slot 0: main hand */
    int ws = held_wire_slot(p);
    int32_t item = ws >= 0 ? inv_item_at(p, ws) : -1;
    if (item >= 0) {
        wbuf_u8(&w, 1);              /* present */
        wbuf_varint(&w, (uint32_t)item);
        wbuf_u8(&w, p->inv_count[ws]); /* the stack's real count */
        wbuf_varint(&w, 0);          /* no NBT */
    } else {
        wbuf_u8(&w, 0);              /* empty hand */
    }
    if (w.oom) {
        slp_log("fd %d: OOM building equipment for '%s'",
                to->fd, p->player_name);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(to, w.data, w.len);
    wbuf_free(&w);
}

/* The actor's current held item to everyone else in the world. */
static void broadcast_equipment(conn *src)
{
    for (conn *o = src->srv->conns; o; o = o->next)
        if (world_audience_ok(o, src))
            send_equipment_to(o, src);
}

/*
 * Face -> offset from the clicked block to the NEW block's position
 * (clicked pos + face step). The UseItemOn wire face is a Direction
 * ordinal: DOWN=0 UP=1 NORTH=2 SOUTH=3 WEST=4 EAST=5 (NORTH is -z,
 * EAST is +x — decoded from the jar's ha <clinit>). Ordinals outside
 * 0..5 wrap mod 6, mirroring Direction.a()'s byId (a real client's
 * readEnum would throw on those; we just wrap and keep playing).
 */
static const int8_t FACE_STEP[6][3] = {
    {  0, -1,  0 }, /* DOWN  */
    {  0,  1,  0 }, /* UP    */
    {  0,  0, -1 }, /* NORTH */
    {  0,  0,  1 }, /* SOUTH */
    { -1,  0,  0 }, /* WEST  */
    {  1,  0,  0 }, /* EAST  */
};

/* ---------------- M4c: chat ---------------- */

/*
 * "<name> message" is the SystemChat component's text. The message is
 * capped at 768 wire bytes by the readUtf(256) precheck below (256 chars
 * * 3 UTF-8 bytes/char worst case — vanilla's getMaxEncodedUtfLength);
 * the name is at most 16. SLP_CHAT_IN_MAX covers the assembled string
 * plus a NUL; the escape scratch mirrors config.c's 6-bytes-per-input-
 * byte worst case ("\u00xx").
 */
#define SLP_CHAT_IN_MAX (16 + 2 + 769)

/*
 * In-place trim, String.trim() semantics: strip every byte <= 0x20 from
 * both ends. Multi-byte UTF-8 is safe — every byte of a multi-byte
 * sequence is >= 0x80, and a control byte can never legally appear
 * inside one.
 */
static void chat_trim(char *s)
{
    char *start = s;
    while (*start && (unsigned char)*start <= 0x20)
        start++;
    if (start != s) {
        memmove(s, start, strlen(start) + 1);
    }
    size_t n = strlen(s);
    while (n > 0 && (unsigned char)s[n - 1] <= 0x20)
        s[--n] = '\0';
}

/*
 * UTF-16 code-unit count of a UTF-8 byte range — what Java's
 * new String(bytes, UTF_8).length() sees, which is what the vanilla
 * server caps at 256 (verified against the reference 1.20.1 server:
 * 256 ASCII chars broadcast, 300 chars -> "The received string length
 * is longer than maximum allowed (300 > 256)" + disconnect).
 *
 * Well-formed input counts exactly: 1 unit per BMP char, 2 per
 * supplementary char (a surrogate pair). Malformed bytes count one
 * unit each (U+FFFD-ish, mirroring Java's REPLACE action): the result
 * can only ever over-count, so the cap can never be bypassed with
 * junk — the worst case is kicking a malformed message marginally
 * earlier than vanilla would.
 */
static size_t slp_utf16_units(const uint8_t *d, size_t len)
{
    size_t units = 0;
    size_t i = 0;
    while (i < len) {
        uint8_t b = d[i];
        size_t need;
        uint32_t cp;
        if (b < 0x80) {                    /* ASCII */
            units += 1;
            i += 1;
            continue;
        } else if ((b & 0xE0) == 0xC0) {   /* 2-byte lead */
            need = 2;
            cp = b & 0x1Fu;
        } else if ((b & 0xF0) == 0xE0) {   /* 3-byte lead */
            need = 3;
            cp = b & 0x0Fu;
        } else if ((b & 0xF8) == 0xF0) {   /* 4-byte lead */
            need = 4;
            cp = b & 0x07u;
        } else {                           /* stray continuation / 0xF8+ */
            units += 1;
            i += 1;
            continue;
        }

        bool ok = true;
        size_t j = i + 1;
        while (j < i + need) {
            if (j >= len || (d[j] & 0xC0) != 0x80) {
                ok = false;
                break;
            }
            cp = (cp << 6) | (d[j] & 0x3Fu);
            j++;
        }
        if (ok) {
            if (need == 2 && cp < 0x80)
                ok = false;                /* overlong 2-byte (0xC0/0xC1) */
            else if (need == 3 &&
                     (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)))
                ok = false;                /* overlong or a surrogate half */
            else if (need == 4 && (cp < 0x10000 || cp > 0x10FFFF))
                ok = false;                /* overlong or out of range */
        }
        if (!ok) {
            units += 1;                    /* U+FFFD for the bad lead... */
            i += 1;                        /* ...and resync after it */
            continue;
        }
        units += (need == 4) ? 2 : 1;      /* surrogate pair = 2 units */
        i += need;
    }
    return units;
}

/*
 * SystemChat (s2c 0x64) broadcast: {"text":"<name> message"} to every
 * joined conn — the actor included (vanilla's broadcastSystemMessage
 * does the same; with 0x64 there is no client-side echo to suppress,
 * the client renders exactly what the server sends). Same audience
 * predicate as M4b's block updates.
 */
static void broadcast_chat(conn *src, const char *msg)
{
    char comp_in[SLP_CHAT_IN_MAX];
    snprintf(comp_in, sizeof comp_in, "<%s> %s", src->player_name, msg);

    char esc[6 * SLP_CHAT_IN_MAX + 32];
    if (!slp_json_escape(comp_in, esc, sizeof esc)) {
        /* unreachable at these sizes (the scratch is worst-case), but a
         * half-written component must never hit the wire. */
        slp_log("fd %d: chat component doesn't fit (bug!)", src->fd);
        net_conn_kill(src);
        return;
    }
    char comp[sizeof esc + 32]; /* the {"text":"..."} wrapper around esc */
    snprintf(comp, sizeof comp, "{\"text\":\"%s\"}", esc);

    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x64);
    wbuf_string(&w, comp);
    wbuf_bool(&w, false); /* regular chat, not an action-bar toast */
    if (w.oom) {
        slp_log("fd %d: OOM building chat broadcast", src->fd);
        wbuf_free(&w);
        return;
    }
    for (conn *o = src->srv->conns; o; o = o->next)
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);
}

/*
 * ---------------- M6: the world clock ----------------
 *
 * Vanilla runs TWO clocks that advance together at 20 ticks/s
 * (24000 ticks = one day = 20 real minutes):
 *
 *   age      — the game time: monotonic, never resets
 *              (/time query gametime reads it).
 *   dayTime  — the world's time-of-day clock, and vanilla keeps it
 *              UNBOUNDED too (captured 2026-12-16: the reference
 *              server's dayTime was ~1.65M ticks; the client takes
 *              % 24000 for the sky itself). /time set/add move it;
 *              /time query daytime/day/gametime read it. (An earlier
 *              version of this clock sent tod = age % 24000 — wrong:
 *              it made /time query day always 0 and diverged from
 *              vanilla's unbounded dayTime.)
 *
 * The join batch pins {0, 0} (test_m2 reads it byte-strict — and the
 * batch must stay deterministic, so it can't carry the real age); a
 * client that joins mid-day sees {0,0} for its first second, then the
 * periodic update snaps it to the true time; the jump is instant and
 * client-side-interpolated, so it's invisible in practice.
 */
static uint64_t world_age_ticks; /* game time: ticks since server start */
static int64_t world_day_time;   /* dayTime: unbounded, /time-settable */
static uint64_t world_last_ms;   /* when the clocks were last advanced */
static uint64_t time_next_bc_ms; /* next UpdateTime broadcast */

#define WORLD_TICK_MS 50        /* 20 ticks/s, like vanilla */
#define TIME_BROADCAST_MS 1000  /* 1 Hz is plenty (client interpolates) */

/* One ClientboundUpdate_time (s2c 0x5e {i64 age, i64 timeOfDay} — the
 * same fixed-long form as the join batch's own 0x5e) to every joined
 * connection. The 1 Hz pump rides the epoll loop's existing 1000 ms
 * wake-up (main.c) — no new timer; vanilla pushes every tick, but the
 * client interpolates between updates, so 1 Hz is plenty. /time also
 * calls this directly so a change lands immediately. */
static void broadcast_update_time(net_server *s)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x5e);
    wbuf_u64(&w, world_age_ticks);
    wbuf_u64(&w, (uint64_t)world_day_time); /* two's complement, like vanilla's long */
    if (w.oom) {
        slp_log("OOM building UpdateTime broadcast");
        wbuf_free(&w);
        return;
    }
    for (conn *o = s->conns; o; o = o->next)
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);
}

/*
 * ---------------- M6: commands (ChatCommand c2s 0x04) ----------------
 *
 * Reply shapes captured 2026-12-16 against 25599 (1.20.1):
 *
 *   /list -> one 0x64 to the asker:
 *     {"translate":"commands.list.players","with":["2","5",
 *       {"extra":[<name>, {"color":"gray","text":", "}, <name>],
 *        "text":""}]}
 *     NOTE: count and max are JSON STRINGS in vanilla's translate args,
 *     and each name entry is the same hoverable profile component the
 *     join notice uses. Players are listed in join order.
 *
 *   /say <msg> -> vanilla broadcasts via ClientboundPlayerChat (0x35,
 *     the signed-chat packet — decoded 2026-12-16: {UUID sender, index,
 *     MessageSignature (empty when unsigned), packed body = message +
 *     timestamp(long) + salt(long) + list, unsignedContent component,
 *     filterMask, chatType}; the exact component framing and the
 *     filterMask/chatType layouts are still open — PLAN.md M6 notes).
 *     Full fidelity needs the chat-signature machinery, deferred; v1
 *     rides the 0x64 SystemChat wire like every other slopcraft chat
 *     message, with vanilla's [name] decoration baked into the text.
 *     The sender sees their own /say, like vanilla.
 *
 *   /help -> one plain {"text":"/cmd ..."} 0x64 per line, no footer
 *     (capture: 1.20.1 /help is exactly the command lines).
 *
 *   unknown -> vanilla's two-message red pair:
 *     {"color":"red","extra":[{"translate":"command.unknown.command"}],
 *      "text":""}
 *     {"color":"red","extra":[{"color":"gray",
 *       "clickEvent":{"action":"suggest_command","value":"/<typed>"},
 *       "extra":[{"text":""},{"underlined":true,"color":"red",
 *        "text":"<typed>"},{"italic":true,"color":"red",
 *        "translate":"command.context.here"}],"text":""}],"text":""}
 *
 *   /gamemode <mode> -> captured 2026-12-16 (full pid stream, /gamemode
 *     round-trips on an op account):
 *       0x34 abilities to the actor: {i8 flags, f32 0.05, f32 0.1};
 *         flags per mode: creative 0x0d, spectator 0x07,
 *         survival/adventure 0x00 (vanilla sends it twice — the second
 *         is a mode-transition artifact; we send once).
 *       0x3a PlayerInfoUpdate to EVERYONE joined, the actor included
 *         (the capture was on the actor's own stream): {varint mask=4,
 *         varint count=1, uuid, varint mode} — a gamemode-only update
 *         (mask bit 0x04 = the gamemode field). This is what lets
 *         other clients see the change.
 *       0x64 to the actor: {"translate":"commands.gamemode.success.self",
 *         "with":[{"translate":"gameMode.<name>"}]}
 *     In that order.
 *
 *   /time -> captured 2026-12-16 (dayTime is vanilla's UNBOUNDED
 *     world clock — the reference server's was ~1.65M ticks; the
 *     client mods 24000 itself):
 *     set <day|noon|night|midnight|N> = 1000/6000/13000/18000/N, then
 *       {"translate":"commands.time.set","with":["<tod>"]} to the
 *       asker (value a JSON STRING) + 0x5e to everyone (vanilla on
 *       the next tick; ours immediate). add N: same reply, new
 *       absolute tod. query <daytime|day|gametime>:
 *       {"translate":"commands.time.query","with":["<v>"]} to the
 *       asker — daytime = dayTime, day = dayTime/24000, gametime = age.
 *
 *   error pairs — brigadier renders four shapes, all captured:
 *     unknown command (/foobar): command_unknown() below — the whole
 *       typed string underlined, leading empty in extra.
 *     incomplete (bare /say, /time, /time set, /gamemode — a known
 *       command stopped at a missing argument): first message is the
 *       same unknown.command; second = gray wrapper suggesting
 *       "/<typed>", extra = [{"text":"<parsed prefix>"}, {italic red
 *       context.here}] — prefix PLAIN, no underline, no leading empty.
 *     bad argument (/time frobnicate -> command.unknown.argument;
 *       /time set abc -> parsing.float.expected): first = red + that
 *       key; second = gray wrapper, extra = [{"text":"<prefix> "},
 *       {"underlined":red, bad}, {italic red context.here}].
 *     bad gamemode (/gamemode bogus) — vanilla's enum-argument shape,
 *       NO gray wrapper and NO click event (captured verbatim):
 *       first = red + {"translate":"argument.gamemode.invalid",
 *       "with":["<bad>"]}; second's extra = [{"text":"..."},
 *       {"text":"mode <bad>"}, {italic red context.here}].
 *
 * v1 cuts (documented): no permission levels (/say, /gamemode and
 * /give are open to everyone — vanilla gates them at op, slopcraft
 * has no op concept); /gamemode ignores the [<target>] selector (the
 * mode always changes for the actor) and does not persist (a
 * reconnect resets to the config's gamemode); /time takes integers
 * only (vanilla's float parsing is unverified — "1.5" gets the
 * bad-argument pair), negatives
 * ride the wire as two's complement like vanilla's long, and unknown
 * query subjects extrapolate the captured frobnicate shape; /list
 * ignores extra args; /help ignores args (per-command help deferred);
 * command names are case-sensitive, like vanilla.
 */

/* One 0x64 to a single connection — command replies are private. */
static void send_command_chat(conn *to, const char *component)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x64);
    wbuf_string(&w, component);
    wbuf_bool(&w, false); /* regular chat, not an action-bar toast */
    if (w.oom) {
        slp_log("fd %d: OOM building command reply", to->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(to, w.data, w.len);
    wbuf_free(&w);
}

#define SLP_LIST_MAX 1024 /* name-list cap; the count stays truthful */

static void command_list(conn *c)
{
    /* conns are prepended (newest first); vanilla lists in join order,
     * so collect and emit backwards. */
    conn *listed[SLP_LIST_MAX];
    int n = 0;
    for (conn *o = c->srv->conns; o; o = o->next)
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing) {
            if (n < SLP_LIST_MAX)
                listed[n++] = o;
            else
                slp_log("fd %d: /list name list capped at %d", c->fd,
                        SLP_LIST_MAX);
        }

    wbuf comp;
    wbuf_init(&comp);
    char head[128];
    snprintf(head, sizeof head,
             "{\"translate\":\"commands.list.players\",\"with\":[\"%d\","
             "\"%d\",{\"extra\":[", n, slp_cfg.max_players);
    wbuf_bytes(&comp, head, strlen(head));

    char esc[6 * 17 + 8]; /* one escaped name (<= 16 chars in) */
    char entry[700];      /* one hoverable profile component */
    char uuid_str[37];
    /* between names: the gray-separator component as its own array
     * element, comma-delimited on both sides (vanilla's exact shape) */
    static const char SEPC[] =
        ",{\"color\":\"gray\",\"text\":\", \"},";
    for (int i = n - 1; i >= 0; i--) { /* join order */
        if (i < n - 1)
            wbuf_bytes(&comp, SEPC, sizeof SEPC - 1);
        if (!slp_json_escape(listed[i]->player_name, esc, sizeof esc))
            break; /* unreachable at these sizes; never send half a list */
        uuid_dash(listed[i]->player_uuid, uuid_str);
        snprintf(entry, sizeof entry,
                 "{\"insertion\":\"%s\","
                 "\"clickEvent\":{\"action\":\"suggest_command\","
                 "\"value\":\"/tell %s \"},"
                 "\"hoverEvent\":{\"action\":\"show_entity\",\"contents\":"
                 "{\"type\":\"minecraft:player\",\"id\":\"%s\","
                 "\"name\":{\"text\":\"%s\"}}"
                 "},\"text\":\"%s\"}",
                 esc, esc, uuid_str, esc, esc);
        wbuf_bytes(&comp, entry, strlen(entry));
    }
    static const char TAIL[] = "],\"text\":\"\"}]}";
    wbuf_bytes(&comp, TAIL, sizeof TAIL - 1);

    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x64);
    wbuf_varint(&w, (uint32_t)comp.len);
    wbuf_bytes(&w, comp.data, comp.len);
    wbuf_bool(&w, false);
    if (w.oom || comp.oom) {
        slp_log("fd %d: OOM building /list reply", c->fd);
        wbuf_free(&w);
        wbuf_free(&comp);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
    wbuf_free(&comp);
}

static void command_say(conn *c, const char *msg)
{
    /* "[name] msg" — name <= 16, msg <= 763 (the 0x04 cap is 768 bytes
     * and "say " eats four). Escaped worst case fits 6*800+32. */
    char comp_in[800];
    snprintf(comp_in, sizeof comp_in, "[%s] %s", c->player_name, msg);
    char esc[6 * 800 + 32];
    if (!slp_json_escape(comp_in, esc, sizeof esc)) {
        slp_log("fd %d: /say component doesn't fit (bug!)", c->fd);
        return;
    }
    char comp[sizeof esc + 32];
    snprintf(comp, sizeof comp, "{\"text\":\"%s\"}", esc);

    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x64);
    wbuf_string(&w, comp);
    wbuf_bool(&w, false);
    if (w.oom) {
        slp_log("fd %d: OOM building /say broadcast", c->fd);
        wbuf_free(&w);
        return;
    }
    /* everyone joined, the sender included (vanilla echoes /say back) */
    for (conn *o = c->srv->conns; o; o = o->next)
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);
}

static void command_help(conn *c)
{
    /* slopcraft's own subset — vanilla's /help lists every registered
     * command (~50 lines on 1.20.1); ours lists what this server has,
     * in vanilla's plain {"text":"/cmd ..."} line shape. Wording is
     * terse on purpose: no [<target>] on /gamemode because targets
     * aren't implemented. */
    static const char *const lines[] = {
        "/gamemode <mode>",
        "/help",
        "/list",
        "/say <message>",
        "/time <set|add|query>",
    };
    for (size_t i = 0; i < sizeof lines / sizeof lines[0]; i++) {
        char comp[64];
        snprintf(comp, sizeof comp, "{\"text\":\"%s\"}", lines[i]);
        send_command_chat(c, comp);
    }
}

/*
 * The whole-input error pair: first message = red + `first_key` (no
 * with-args); second = the gray suggest-wrapper whose extra holds a
 * leading empty + the ENTIRE typed string underlined + context.here —
 * vanilla's shape when the failure position is the start of the input
 * (captured 2026-12-16: /foobar -> command.unknown.command;
 * /give @e -> argument.player.entities). Typed is <= 768 bytes (the
 * 0x04 cap), escaped <= 6*769.
 */
static void send_error_pair_whole(conn *c, const char *first_key,
                                  const char *typed)
{
    char first[128];
    snprintf(first, sizeof first,
             "{\"color\":\"red\",\"extra\":[{\"translate\":\"%s\"}],"
             "\"text\":\"\"}", first_key);
    send_command_chat(c, first);

    char esc[6 * 769 + 8];
    if (!slp_json_escape(typed, esc, sizeof esc))
        return;
    char comp[2 * (6 * 769 + 8) + 256];
    snprintf(comp, sizeof comp,
             "{\"color\":\"red\",\"extra\":[{"
             "\"color\":\"gray\","
             "\"clickEvent\":{\"action\":\"suggest_command\","
             "\"value\":\"/%s\"},"
             "\"extra\":[{\"text\":\"\"},"
             "{\"underlined\":true,\"color\":\"red\",\"text\":\"%s\"},"
             "{\"italic\":true,\"color\":\"red\","
             "\"translate\":\"command.context.here\"}],"
             "\"text\":\"\"}],\"text\":\"\"}",
             esc, esc);
    send_command_chat(c, comp);
}

static void command_unknown(conn *c, const char *typed)
{
    send_error_pair_whole(c, "command.unknown.command", typed);
}

/*
 * Error-pair variants — brigadier renders four distinct shapes, all
 * captured against 25599 on 2026-12-16 (see the section comment).
 * send_error_pair_whole() above is the whole-input one; these are
 * the rest. Typed/prefix/bad are all <= 768 bytes (the 0x04 cap), so
 * escaped copies are <= 6*769.
 */

/* Vanilla's exception display truncates a parsed prefix longer than
 * 10 characters into TWO components: "..." + the last 10 chars
 * (captured 2026-12-16: "give CapEmpty stone " renders as
 * {"text":"..."} + {"text":"pty stone "}, and /time query's
 * "time query " as "..." + "ime query "). <= 10 chars go whole.
 * Writes one or two components into buf; false when escaping fails
 * (unreachable at these sizes — the guard keeps the callers honest). */
static bool err_prefix_comp(const char *prefix, char *buf, size_t buflen)
{
    size_t n = strlen(prefix);
    char esc[6 * 769 + 8];
    if (n <= 10) {
        if (!slp_json_escape(prefix, esc, sizeof esc))
            return false;
        snprintf(buf, buflen, "{\"text\":\"%s\"}", esc);
        return true;
    }
    char tail[11];
    memcpy(tail, prefix + n - 10, 10);
    tail[10] = '\0';
    if (!slp_json_escape(tail, esc, sizeof esc))
        return false;
    snprintf(buf, buflen,
             "{\"text\":\"...\"},{\"text\":\"%s\"}", esc);
    return true;
}

/* Incomplete: a known command stopped at a missing argument (bare
 * /say, /time, /time set, /gamemode, /give, /give <target>). First
 * message = unknown.command (same as the unknown-command pair);
 * second = gray wrapper suggesting "/<typed>" whose extra holds the
 * parsed prefix PLAIN — no underline, no leading empty (the captured
 * bare-/time shape), truncated per err_prefix_comp. */
static void command_incomplete(conn *c, const char *typed, const char *prefix)
{
    static const char FIRST[] =
        "{\"color\":\"red\",\"extra\":"
        "[{\"translate\":\"command.unknown.command\"}],\"text\":\"\"}";
    send_command_chat(c, FIRST);

    char esc_t[6 * 769 + 8];
    if (!slp_json_escape(typed, esc_t, sizeof esc_t))
        return;
    char pcomp[2 * (6 * 769 + 8)];
    if (!err_prefix_comp(prefix, pcomp, sizeof pcomp))
        return;
    char comp[sizeof esc_t + sizeof pcomp + 256];
    snprintf(comp, sizeof comp,
             "{\"color\":\"red\",\"extra\":[{"
             "\"color\":\"gray\","
             "\"clickEvent\":{\"action\":\"suggest_command\","
             "\"value\":\"/%s\"},"
             "\"extra\":[%s,"
             "{\"italic\":true,\"color\":\"red\","
             "\"translate\":\"command.context.here\"}],"
             "\"text\":\"\"}],\"text\":\"\"}",
             esc_t, pcomp);
    send_command_chat(c, comp);
}

/* The bad-argument pair's second message: gray wrapper suggesting
 * "/<typed>", extra = [<prefix component(s)>, {underlined red, bad},
 * {italic red context.here}] — the captured /time frobnicate shape,
 * prefix truncated per err_prefix_comp. */
static void send_bad_pair_second(conn *c, const char *typed,
                                 const char *prefix, const char *bad)
{
    char esc_t[6 * 769 + 8];
    char esc_b[6 * 769 + 8];
    if (!slp_json_escape(typed, esc_t, sizeof esc_t) ||
        !slp_json_escape(bad, esc_b, sizeof esc_b))
        return;
    char pcomp[2 * (6 * 769 + 8)];
    if (!err_prefix_comp(prefix, pcomp, sizeof pcomp))
        return;
    char comp[sizeof esc_t + sizeof esc_b + sizeof pcomp + 320];
    snprintf(comp, sizeof comp,
             "{\"color\":\"red\",\"extra\":[{"
             "\"color\":\"gray\","
             "\"clickEvent\":{\"action\":\"suggest_command\","
             "\"value\":\"/%s\"},"
             "\"extra\":[%s,"
             "{\"underlined\":true,\"color\":\"red\",\"text\":\"%s\"},"
             "{\"italic\":true,\"color\":\"red\","
             "\"translate\":\"command.context.here\"}],"
             "\"text\":\"\"}],\"text\":\"\"}",
             esc_t, pcomp, esc_b);
    send_command_chat(c, comp);
}

/* Bad argument: the command parsed up to `prefix` but `bad` didn't fit
 * (first-message key: command.unknown.argument for a bad subcommand or
 * extra tokens, a parse key like parsing.float.expected for a bad
 * value). `prefix` is the typed text up to the bad token VERBATIM —
 * trailing space included when a space separated them (captured
 * 2026-12-16: "give CapEmpty stone 5 x" renders the prefix "give
 * CapEmpty stone ", truncating to "..." + "y stone 5 "; an earlier
 * version appended a space here and got the truncation wrong). */
static void command_bad_argument(conn *c, const char *typed,
                                 const char *prefix, const char *bad,
                                 const char *first_key)
{
    char first[128];
    snprintf(first, sizeof first,
             "{\"color\":\"red\",\"extra\":[{\"translate\":\"%s\"}],"
             "\"text\":\"\"}", first_key);
    send_command_chat(c, first);
    send_bad_pair_second(c, typed, prefix, bad);
}

/* Bad gamemode (/gamemode bogus): vanilla's enum-argument shape —
 * notably the second message carries NO gray wrapper and NO click
 * event (unlike the pair above); captured verbatim:
 * extra = [{"text":"..."}, {"text":"mode <bad>"}, {italic red
 * context.here}]. */
static void command_gamemode_invalid(conn *c, const char *bad)
{
    char esc_b[6 * 769 + 8];
    if (!slp_json_escape(bad, esc_b, sizeof esc_b))
        return;
    char first[sizeof esc_b + 96];
    snprintf(first, sizeof first,
             "{\"color\":\"red\",\"extra\":[{\"translate\":"
             "\"argument.gamemode.invalid\",\"with\":[\"%s\"]}],"
             "\"text\":\"\"}", esc_b);
    send_command_chat(c, first);

    char comp[sizeof esc_b + 224];
    snprintf(comp, sizeof comp,
             "{\"color\":\"red\",\"extra\":[{\"text\":\"...\"},"
             "{\"text\":\"mode %s\"},{"
             "\"italic\":true,\"color\":\"red\","
             "\"translate\":\"command.context.here\"}],"
             "\"text\":\"\"}", esc_b);
    send_command_chat(c, comp);
}

/* Ability flags per gamemode — vanilla 1.20.1, captured 2026-12-16
 * (25599, /gamemode round-trips; bit meanings: 0x01 invulnerable,
 * 0x02 flying, 0x04 allow-fly, 0x08 instabuild):
 *   creative 0x0d, spectator 0x07, survival/adventure 0x00.
 * Used by the join batch AND the /gamemode command. */
static uint8_t slp_ability_flags(int gamemode)
{
    switch (gamemode) {
    case 1: return 0x0d; /* creative */
    case 3: return 0x07; /* spectator */
    default: return 0x00; /* survival (0), adventure (2) */
    }
}

/* One whitespace-delimited token from *pp (advancing *pp past it).
 * Returns the token, NUL-terminated IN PLACE — *pp must point into a
 * mutable buffer. "" when the input is exhausted. */
static char *next_arg(char **pp)
{
    char *p = *pp;
    while (*p == ' ')
        p++;
    char *start = p;
    while (*p != '\0' && *p != ' ')
        p++;
    if (*p != '\0') {
        *p = '\0';
        *pp = p + 1;
    } else {
        *pp = p;
    }
    return start;
}

/* Parse a whole-token decimal integer. False when it isn't one or is
 * out of a sane range (|v| <= 2^32 ticks ~ ±248 days — generous;
 * packets.c has no errno.h, and strtoll's ERANGE is the only overflow
 * signal it would otherwise give). */
static bool parse_int_token(const char *tok, long long *out)
{
    char *endp;
    long long v = strtoll(tok, &endp, 10);
    if (endp == tok || *endp != '\0')
        return false;
    if (v > 4294967295LL || v < -4294967295LL)
        return false;
    *out = v;
    return true;
}

/*
 * /time — the world clock's control surface (captured 2026-12-16):
 *   set <day|noon|night|midnight|N>  -> 1000/6000/13000/18000/N, then
 *     {"translate":"commands.time.set","with":["<tod>"]} to the asker
 *     (the value is a JSON STRING) + an immediate 0x5e to everyone.
 *   add N -> same reply with the new absolute tod.
 *   query <daytime|day|gametime> -> {"translate":"commands.time.query",
 *     "with":["<v>"]} to the asker; no broadcast.
 * v1 cuts: integers only (vanilla's float parsing is unverified —
 * "1.5" gets the bad-argument pair); negatives are accepted and ride
 * the wire as two's complement like vanilla's long (the client
 * floor-mods); unknown query subjects extrapolate the captured
 * /time frobnicate shape.
 */
static void command_time(conn *c, const char *typed, const char *rest)
{
    char args[769]; /* the 0x04 string cap: 768 bytes + NUL */
    snprintf(args, sizeof args, "%s", rest);

    char *p = args;
    char *sub = next_arg(&p);
    if (*sub == '\0') {
        command_incomplete(c, typed, "time");
        return;
    }

    if (strcmp(sub, "set") == 0 || strcmp(sub, "add") == 0) {
        char *val = next_arg(&p);
        bool is_set = strcmp(sub, "set") == 0;
        char prefix[16]; /* literals only — gcc can prove these fit */
        snprintf(prefix, sizeof prefix, "time %s", is_set ? "set" : "add");
        if (*val == '\0') {
            command_incomplete(c, typed, prefix);
            return;
        }

        long long v;
        bool ok;
        if (is_set) {
            static const struct { const char *name; long long v; } named[] = {
                {"day", 1000}, {"noon", 6000},
                {"night", 13000}, {"midnight", 18000},
            };
            ok = false;
            for (size_t i = 0; i < sizeof named / sizeof named[0]; i++)
                if (strcmp(val, named[i].name) == 0) {
                    v = named[i].v;
                    ok = true;
                    break;
                }
            if (!ok)
                ok = parse_int_token(val, &v) && v >= 0;
        } else { /* add: signed, allowed to wrap the world backwards */
            ok = parse_int_token(val, &v);
        }
        if (!ok) {
            char pfx[20]; /* "time set " / "time add " — the typed
                           * prefix up to the bad value, trailing
                           * space included (captured) */
            snprintf(pfx, sizeof pfx, "time %s ", is_set ? "set" : "add");
            command_bad_argument(c, typed, pfx, val,
                                 "parsing.float.expected");
            return;
        }

        if (is_set)
            world_day_time = (int64_t)v;
        else
            world_day_time += (int64_t)v;

        /* asker's reply, then the new time to everyone (captured
         * order: 0x64 then 0x5e; vanilla's 0x5e lands on the next
         * tick, ours is immediate) */
        char comp[128];
        snprintf(comp, sizeof comp,
                 "{\"translate\":\"commands.time.set\",\"with\":[\"%lld\"]}",
                 (long long)world_day_time);
        send_command_chat(c, comp);
        broadcast_update_time(c->srv);
        return;
    }

    if (strcmp(sub, "query") == 0) {
        char *what = next_arg(&p);
        if (*what == '\0') {
            command_incomplete(c, typed, "time query");
            return;
        }
        long long v;
        if (strcmp(what, "daytime") == 0)
            v = (long long)world_day_time;
        else if (strcmp(what, "day") == 0)
            v = (long long)world_day_time / 24000; /* C truncates toward zero, like Java */
        else if (strcmp(what, "gametime") == 0)
            v = (long long)world_age_ticks;
        else {
            command_bad_argument(c, typed, "time query ", what,
                                 "command.unknown.argument");
            return;
        }
        char comp[128];
        snprintf(comp, sizeof comp,
                 "{\"translate\":\"commands.time.query\",\"with\":[\"%lld\"]}",
                 v);
        send_command_chat(c, comp);
        return;
    }

    command_bad_argument(c, typed, "time ", sub, "command.unknown.argument");
}

/*
 * /gamemode <mode> (captured 2026-12-16, full pid stream): 0x34
 * abilities to the actor (flags per mode, speeds 0.05/0.1 — vanilla
 * sends the 0x34 twice; the second is a mode-transition artifact, we
 * send once), then 0x3a PlayerInfoUpdate {mask 4 = gamemode-only,
 * count 1, uuid, mode} to EVERYONE joined (the capture was on the
 * actor's own stream — vanilla sends it there too; this is what lets
 * other clients see the change), then the 0x64 success to the asker.
 * v1 cuts: the [<target>] selector is ignored (the mode always changes
 * for the actor) and there's no persistence (a reconnect resets to the
 * config's gamemode).
 */
static void command_gamemode(conn *c, const char *typed, const char *rest)
{
    char args[769];
    snprintf(args, sizeof args, "%s", rest);

    char *p = args;
    char *mode = next_arg(&p);
    if (*mode == '\0') {
        command_incomplete(c, typed, "gamemode");
        return;
    }

    static const struct { const char *name; int id; } modes[] = {
        {"survival", 0}, {"creative", 1}, {"adventure", 2}, {"spectator", 3},
    };
    int gm = -1;
    for (size_t i = 0; i < sizeof modes / sizeof modes[0]; i++)
        if (strcmp(mode, modes[i].name) == 0)
            gm = modes[i].id;
    if (gm < 0 && mode[1] == '\0' && mode[0] >= '0' && mode[0] <= '3')
        gm = mode[0] - '0'; /* numeric ids — vanilla's bread and butter */
    if (gm < 0) {
        command_gamemode_invalid(c, mode);
        return;
    }

    c->gamemode = gm;

    /* 1/3: abilities to the actor (the captured per-mode bytes) */
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x34);
    wbuf_i8(&w, (int8_t)slp_ability_flags(gm));
    wbuf_f32(&w, 0.05f);
    wbuf_f32(&w, 0.1f);
    if (w.oom) {
        slp_log("fd %d: OOM building gamemode abilities", c->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);

    /* 2/3: gamemode-only PlayerInfoUpdate to everyone joined */
    wbuf_init(&w);
    wbuf_varint(&w, 0x3a);
    wbuf_i8(&w, 4);      /* action mask: the gamemode field only */
    wbuf_varint(&w, 1);  /* one entry */
    wbuf_uuid(&w, c->player_uuid);
    wbuf_varint(&w, (uint32_t)gm);
    if (w.oom) {
        slp_log("fd %d: OOM building gamemode PlayerInfo", c->fd);
        wbuf_free(&w);
        return;
    }
    for (conn *o = c->srv->conns; o; o = o->next)
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);

    /* 3/3: the success message (captured for all four modes) */
    char comp[128];
    snprintf(comp, sizeof comp,
             "{\"translate\":\"commands.gamemode.success.self\",\"with\":[{"
             "\"translate\":\"gameMode.%s\"}]}", modes[gm].name);
    send_command_chat(c, comp);
}

/* The success message's item component (captured shape):
 * {"color":"white","hoverEvent":{show_item {id, count?}},
 *  "translate":"chat.square_brackets","with":[{"extra":[
 *  {"translate":"block.minecraft.<name>"}],"text":""}]}
 * — the count key is OMITTED for 1 (captured); the hover's id is the
 * namespaced NAME string, not the numeric registry id. Every /give
 * item is a block item, hence the block.minecraft.* translation key. */
static void give_item_comp(char *buf, size_t buflen, const char *name,
                           int count)
{
    if (count > 1)
        snprintf(buf, buflen,
                 "{\"color\":\"white\",\"hoverEvent\":{\"action\":"
                 "\"show_item\",\"contents\":{\"id\":\"minecraft:%s\","
                 "\"count\":%d}},\"translate\":\"chat.square_brackets\","
                 "\"with\":[{\"extra\":[{\"translate\":"
                 "\"block.minecraft.%s\"}],\"text\":\"\"}]}",
                 name, count, name);
    else
        snprintf(buf, buflen,
                 "{\"color\":\"white\",\"hoverEvent\":{\"action\":"
                 "\"show_item\",\"contents\":{\"id\":\"minecraft:%s\"}},"
                 "\"translate\":\"chat.square_brackets\",\"with\":[{\"extra\":[{"
                 "\"translate\":\"block.minecraft.%s\"}],\"text\":\"\"}]}",
                 name, name);
}

/* The success message's target card. Shape pinned against the RAW
 * reference capture (2026-12-16): {"insertion", "clickEvent",
 * "hoverEvent":{action, contents:{type, id, name:{text}}}, "text"} —
 * the card-level "text" comes LAST (the /list card puts it first;
 * this one differs). Uses the RESOLVED name (a "@s" target renders
 * as the player's own name, captured). Escaping a <= 16-char
 * username can't fail; the guard keeps snprintf honest.
 *
 * GOTCHA (cost a real-client kick): a missing closing brace here
 * made the whole component invalid JSON and the 1.20.1 client
 * dropped the connection on receipt — test_m6_give.py now pins the
 * component byte-exactly, JSON-parsed. */
static void give_target_card(char *buf, size_t buflen, const conn *t)
{
    char esc[6 * 17 + 8];
    char uuid_str[37];
    if (!slp_json_escape(t->player_name, esc, sizeof esc)) {
        buf[0] = '\0'; /* unreachable at these sizes */
        return;
    }
    uuid_dash(t->player_uuid, uuid_str);
    snprintf(buf, buflen,
             "{\"insertion\":\"%s\",\"clickEvent\":{\"action\":"
             "\"suggest_command\",\"value\":\"/tell %s \"},"
             "\"hoverEvent\":{\"action\":\"show_entity\",\"contents\":"
             "{\"type\":\"minecraft:player\",\"id\":\"%s\","
             "\"name\":{\"text\":\"%s\"}}},\"text\":\"%s\"}",
             esc, esc, uuid_str, esc, esc);
}

/*
 * /give <target> <item> [count] — M6's survival workbench. Every wire
 * behavior below was captured against 25599 on 2026-12-16:
 *
 *   target:
 *     @s / @p   -> the actor (a player source sits at distance 0, so
 *                  vanilla's @p always resolves to the executor).
 *     @a        -> every joined player.
 *     @e        -> the argument.player.entities whole-input pair.
 *     @?        -> argument.entity.selector.unknown with ["@?"], the
 *                  prefix ending AFTER the '@' ("give @"), bad = the
 *                  char after it to end (captured: /give @z).
 *     name      -> CASE-SENSITIVE match against the actor (captured:
 *                  "capeempty" -> notfound). A well-formed name
 *                  (<= 16 chars — hyphens included, captured) that
 *                  isn't the actor's -> the SINGLE
 *                  argument.entity.notfound.player (vanilla's offline
 *                  mode parses any name-shaped token and fails at
 *                  execution); > 16 chars -> the argument.entity.invalid
 *                  pair (bad = token to end).
 *   item:       exact lowercase registry name, optionally
 *               "minecraft:"-prefixed (":stone" also parses — an empty
 *               namespace means minecraft, captured). The vocabulary
 *               is SLP_ITEMS. Unknown -> argument.item.id.invalid with
 *               ["<ns>:<longest valid prefix of the path>"] — an
 *               uppercase char ENDS the valid prefix ("SToNe" ->
 *               "minecraft:", "stOne" -> "minecraft:st", captured);
 *               the pair's underline spans the item token to end.
 *   count:      optional, default 1. Not numeric -> parsing.int.expected
 *               (no with); numeric-but-not-an-int ("1.5", overflow) ->
 *               parsing.int.invalid with [tok]; < 1 ->
 *               argument.integer.low with ["1", tok]; > 6400 -> the
 *               SINGLE commands.give.failed.toomanyitems with ["6400",
 *               item component] (vanilla's ceiling, captured).
 *   extras:     anything after count -> command.unknown.argument pair.
 *   success:    commands.give.success.single with [count, item
 *               component, target card] — to the ACTOR only (other
 *               targets get their 0x14 deltas but no message,
 *               captured). With multiple targets the third element is
 *               the target COUNT as a string and the key stays
 *               "single" (vanilla 1.20.1 quirk, captured: two players
 *               -> with [..., "2"]).
 *   deltas:     one s2c 0x14 SetSlot per changed slot, stateId +1 per
 *               packet. If a changed slot is a target's HELD slot,
 *               the target's SetEquipment (0x55) re-syncs to everyone
 *               else (captured: a give into a fresh player's hotbar
 *               slot 0 sent them a 0x55 with the new stack).
 *
 * v1 cuts (documented): no permission gate — vanilla requires op 2
 * and shows non-ops the unknown-command shape (captured); slopcraft
 * has no op concept, so /give is open like /say and /gamemode. No
 * item entities: a remainder past a full inventory is dropped +
 * logged. Selectors with arguments (@a[name=...]) unsupported — bare
 * @a/@p/@s only. No drops/pickups.
 */
static void command_give(conn *c, const char *typed, const char *rest)
{
    /* off_target: where the target token starts inside `typed`
     * (run_command points rest into typed, past the spaces). */
    size_t off_target = (size_t)(rest - typed);

    char args[769]; /* the 0x04 string cap: 768 bytes + NUL */
    snprintf(args, sizeof args, "%s", rest);

    /* Tokenize (up to 3: target, item, count), tracking each token's
     * start offset in `typed` for the error underlines. */
    char *toks[3];
    size_t offs[3];
    int ntok = 0;
    char *s = args;
    size_t cur = off_target;
    while (ntok < 3) {
        while (*s == ' ') { s++; cur++; }
        if (*s == '\0')
            break;
        toks[ntok] = s;
        offs[ntok] = cur;
        ntok++;
        while (*s != '\0' && *s != ' ') {
            s++;
            cur++; /* cur tracks the position in `typed` — the error
                    * underlines slice it, so every token char counts */
        }
        if (*s != '\0') {
            *s = '\0';
            s++;
            cur++;
        }
    }

    if (ntok < 1) {
        command_incomplete(c, typed, "give");
        return;
    }

    /* 1. the target */
    conn *targets[SLP_LIST_MAX];
    int ntargets = 0;
    bool name_target = false; /* a name-shaped token resolves at the
                               * EXECUTION stage (captured 2026-12-16:
                               * "give Nobody stone abc" -> the count
                               * parse error fires, not notfound; and
                               * "give Nobody" with no item at all ->
                               * the incomplete pair) */
    const char *tgt = toks[0];

    if (tgt[0] == '@') {
        char sc = tgt[1];
        if (sc == 's' || sc == 'p') {
            targets[ntargets++] = c; /* the actor (distance 0) */
        } else if (sc == 'a') {
            for (conn *o = c->srv->conns; o; o = o->next)
                if (o->state == CONN_PLAY && o->joined &&
                    !o->dead && !o->closing)
                    targets[ntargets++] = o;
        } else if (sc == 'e') {
            send_error_pair_whole(c, "argument.player.entities", typed);
            return;
        } else {
            /* unknown selector char: prefix up to and INCLUDING the
             * '@', bad = from the char after it to end */
            char first[112];
            snprintf(first, sizeof first,
                     "{\"color\":\"red\",\"extra\":[{\"translate\":"
                     "\"argument.entity.selector.unknown\",\"with\":[\"@%c\"]}],"
                     "\"text\":\"\"}", sc ? sc : '@');
            send_command_chat(c, first);
            char pfx[769];
            size_t pn = offs[0] + 1;
            if (pn > sizeof pfx - 1)
                pn = sizeof pfx - 1;
            memcpy(pfx, typed, pn);
            pfx[pn] = '\0';
            send_bad_pair_second(c, typed, pfx, typed + offs[0] + 1);
            return;
        }
    } else {
        if (strlen(tgt) > 16) {
            /* Too long to be a name: a PARSE-stage failure — captured
             * 2026-12-16 with no item at all ("give
             * abcdefghijklmnopqr" -> the invalid pair), so the length
             * check lives in the argument's parse, before the item. */
            char pfx[769];
            memcpy(pfx, typed, offs[0]);
            pfx[offs[0]] = '\0';
            command_bad_argument(c, typed, pfx, typed + offs[0],
                                 "argument.entity.invalid");
            return;
        }
        name_target = true; /* resolved in step 4 */
    }

    /* 2. the item: [namespace:]name — namespace "" or "minecraft" */
    if (ntok < 2) {
        /* known target, missing item — the captured INCOMPLETE shape
         * with the prefix up to the target token's end */
        char pfx[769];
        size_t pn = offs[0] + strlen(tgt);
        if (pn > sizeof pfx - 1)
            pn = sizeof pfx - 1;
        memcpy(pfx, typed, pn);
        pfx[pn] = '\0';
        command_incomplete(c, typed, pfx);
        return;
    }

    const char *itok = toks[1];
    size_t off_item = offs[1];
    const char *ns = "minecraft";
    size_t nsl = 0;               /* namespace length (0 = none given) */
    const char *path = itok;
    const char *colon = strchr(itok, ':');
    if (colon) {
        nsl = (size_t)(colon - itok);
        ns = itok;
        path = colon + 1;
    }

    const slp_item *found = NULL;
    if (nsl == 0 || (nsl == 9 && memcmp(ns, "minecraft", 9) == 0))
        for (size_t i = 0; i < sizeof SLP_ITEMS / sizeof SLP_ITEMS[0]; i++)
            if (strcmp(SLP_ITEMS[i].name, path) == 0) {
                found = &SLP_ITEMS[i];
                break;
            }
    if (!found) {
        /* argument.item.id.invalid: with = ["<ns>:<valid prefix>"],
         * the prefix stopping at the first char outside [a-z0-9_.-/]
         * (an uppercase char renders the rest EMPTY, captured) */
        char disp[810];
        char *d = disp;
        if (nsl == 0)
            d += snprintf(d, sizeof disp, "minecraft");
        else
            d += snprintf(d, sizeof disp, "%.*s", (int)nsl, ns);
        size_t room = (sizeof disp - 1 > (size_t)(d - disp))
                          ? sizeof disp - 1 - (size_t)(d - disp) : 0;
        *d++ = ':';
        room--;
        for (const char *p = path; *p != '\0' && room > 1; p++) {
            char ch = *p;
            if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                ch == '_' || ch == '.' || ch == '-' || ch == '/') {
                *d++ = ch;
                room--;
            } else {
                break; /* the valid prefix ends here */
            }
        }
        *d = '\0';
        char first[sizeof disp + 110];
        snprintf(first, sizeof first,
                 "{\"color\":\"red\",\"extra\":[{\"translate\":"
                 "\"argument.item.id.invalid\",\"with\":[\"%s\"]}],"
                 "\"text\":\"\"}", disp);
        send_command_chat(c, first);
        char pfx[769];
        memcpy(pfx, typed, off_item);
        pfx[off_item] = '\0';
        send_bad_pair_second(c, typed, pfx, typed + off_item);
        return;
    }

    /* 3. the count: optional, default 1 */
    int count = 1;
    if (ntok >= 3) {
        char *ctok = toks[2];
        size_t off_count = offs[2];
        bool looks_numeric = (*ctok >= '0' && *ctok <= '9') ||
                             *ctok == '+' || *ctok == '-';
        long long v = 0;
        if (looks_numeric && parse_int_token(ctok, &v)) {
            if (v < 1) {
                char first[192];
                snprintf(first, sizeof first,
                         "{\"color\":\"red\",\"extra\":[{\"translate\":"
                         "\"argument.integer.low\",\"with\":[\"1\",\"%s\"]}],"
                         "\"text\":\"\"}", ctok);
                send_command_chat(c, first);
                char pfx[769];
                memcpy(pfx, typed, off_count);
                pfx[off_count] = '\0';
                send_bad_pair_second(c, typed, pfx, typed + off_count);
                return;
            }
            if (v > 6400) {
                /* vanilla's ceiling — the single failure message */
                char icomp[512];
                give_item_comp(icomp, sizeof icomp, found->name, (int)v);
                char first[sizeof icomp + 112];
                snprintf(first, sizeof first,
                         "{\"color\":\"red\",\"extra\":[{\"translate\":"
                         "\"commands.give.failed.toomanyitems\",\"with\":[\"6400\","
                         "%s]}],\"text\":\"\"}", icomp);
                send_command_chat(c, first);
                return;
            }
            count = (int)v;
        } else if (looks_numeric) {
            /* numeric-looking but not an int: "1.5", overflow */
            char first[840];
            snprintf(first, sizeof first,
                     "{\"color\":\"red\",\"extra\":[{\"translate\":"
                     "\"parsing.int.invalid\",\"with\":[\"%s\"]}],"
                     "\"text\":\"\"}", ctok);
            send_command_chat(c, first);
            char pfx[769];
            memcpy(pfx, typed, off_count);
            pfx[off_count] = '\0';
            send_bad_pair_second(c, typed, pfx, typed + off_count);
            return;
        } else {
            /* not numeric at all */
            send_command_chat(c,
                "{\"color\":\"red\",\"extra\":[{\"translate\":"
                "\"parsing.int.expected\"}],\"text\":\"\"}");
            char pfx[769];
            memcpy(pfx, typed, off_count);
            pfx[off_count] = '\0';
            send_bad_pair_second(c, typed, pfx, typed + off_count);
            return;
        }

        /* anything after the count -> unknown.argument */
        while (*s == ' ')
            s++;
        if (*s != '\0') {
            size_t off_extra = (size_t)(s - args) + off_target;
            char pfx[769];
            memcpy(pfx, typed, off_extra);
            pfx[off_extra] = '\0';
            command_bad_argument(c, typed, pfx, typed + off_extra,
                                 "command.unknown.argument");
            return;
        }
    }

    /* 4. resolve a name-shaped target (execution stage — after every
     * parse-stage error above): exact case-sensitive match against
     * the actor, else notfound (single message, no pair — captured) */
    if (name_target) {
        if (strcmp(toks[0], c->player_name) != 0) {
            send_command_chat(c,
                "{\"color\":\"red\",\"extra\":[{\"translate\":"
                "\"argument.entity.notfound.player\"}],\"text\":\"\"}");
            return;
        }
        targets[ntargets++] = c;
    }

    /* 5. give it — every target, merge-first, hotbar-then-main */
    for (int i = 0; i < ntargets; i++) {
        conn *t = targets[i];
        int ws = held_wire_slot(t);
        uint32_t item_before = ws >= 0 ? t->inv_item[ws] : 0;
        uint8_t count_before = ws >= 0 ? t->inv_count[ws] : 0;
        int placed = inv_add(t, found->item, count);
        if (placed < count)
            slp_log("fd %d: /give to '%s': %d of %d %s placed — %d "
                    "dropped (inventory full; v1 has no item entities)",
                    c->fd, t->player_name, placed, count, found->name,
                    count - placed);
        /* a give into the target's HELD slot re-syncs their equipment
         * to everyone else (captured 2026-12-16) */
        if (ws >= 0 && (t->inv_item[ws] != item_before ||
                        t->inv_count[ws] != count_before))
            broadcast_equipment(t);
    }

    /* 6. the success message — to the ACTOR only (captured) */
    char icomp[512];
    give_item_comp(icomp, sizeof icomp, found->name, count);
    char comp[1280];
    if (ntargets == 1) {
        char card[704];
        give_target_card(card, sizeof card, targets[0]);
        snprintf(comp, sizeof comp,
                 "{\"translate\":\"commands.give.success.single\","
                 "\"with\":[\"%d\",%s,%s]}",
                 count, icomp, card);
    } else {
        /* multiple targets: the third element is the target count as
         * a string — and the key stays "single" (vanilla 1.20.1,
         * captured: two players -> with [..., "2"]) */
        snprintf(comp, sizeof comp,
                 "{\"translate\":\"commands.give.success.single\","
                 "\"with\":[\"%d\",%s,\"%d\"]}",
                 count, icomp, ntargets);
    }
    send_command_chat(c, comp);
    slp_log("fd %d: '%s' gave %d %s to %d target(s)",
            c->fd, c->player_name, count, found->name, ntargets);
}

/*
 * Dispatch. A real client sends the command WITHOUT the leading slash
 * (it strips the slash itself — PLAN gotchas: synthetic "/list" would
 * run "//list" on vanilla and error); we strip one anyway so
 * synthetic clients can type it either way.
 */
static void run_command(conn *c, const char *cmd)
{
    if (cmd[0] == '/')
        cmd++;

    char name[24];
    size_t nlen = 0;
    while (cmd[nlen] != '\0' && cmd[nlen] != ' ' &&
           nlen + 1 < sizeof name)
        nlen++;
    memcpy(name, cmd, nlen);
    name[nlen] = '\0';

    const char *rest = cmd + nlen;
    while (*rest == ' ')
        rest++;

    if (strcmp(name, "list") == 0) {
        command_list(c);
    } else if (strcmp(name, "say") == 0) {
        if (*rest == '\0') {
            /* bare /say = a known command stopped at a missing
             * argument — the captured INCOMPLETE shape (plain prefix,
             * no underline), not the unknown-command whole-underline */
            command_incomplete(c, cmd, "say");
        } else {
            command_say(c, rest);
        }
    } else if (strcmp(name, "help") == 0) {
        command_help(c);
    } else if (strcmp(name, "time") == 0) {
        command_time(c, cmd, rest);
    } else if (strcmp(name, "gamemode") == 0) {
        command_gamemode(c, cmd, rest);
    } else if (strcmp(name, "give") == 0) {
        command_give(c, cmd, rest);
    } else if (name[0] == '\0') {
        slp_log("fd %d: empty command — ignored", c->fd);
    } else {
        command_unknown(c, cmd);
    }
}

/*
 * The post-Join-Game sequence. Order/values mirror what a real 1.20.1
 * server sends (capture: tools/capture_joingame.py). Missing pieces the
 * client tolerates fine in 1.20.1: recipes, tags, commands, entity
 * status, spawn_position — later-milestone material.
 *
 * The five packets go out as ONE TCP write (vanilla batches too), so each
 * gets its own length prefix into `out` via batch_append(). Never hand
 * this blob to net_conn_send_packet — that would prefix the whole batch
 * as if it were a single packet, and the client would read five packets
 * as one giant Difficulty and never see the teleport. (We shipped that
 * bug once; it is now a comment, so it doesn't come back.)
 */
/*
 * M5: join-time inventory sync. 1.20.1 has NO SetInventory packet —
 * that's 1.21+ (s2c 0x37 here is PlayerCombatEnter). The player's
 * contents ride on ContainerSetContent (s2c 0x12) for window 0,
 * preceded by SetCarriedItem (s2c 0x4d) selecting hotbar slot 0.
 *
 * Wire form — decoded from the jar's vk/xr write methods AND captured
 * byte-for-byte from the reference 1.20.1 server (a /give + rejoin
 * capture pinned every byte, 2026-12-16):
 *
 *   SetCarriedItem 0x4d       {u8 selectedSlot}
 *   ContainerSetContent 0x12  {u8 windowId, varint stateId,
 *                              varint slotCount, Slot[slotCount],
 *                              ItemStack trailing}
 *     Slot          {bool present; if present: varint itemId,
 *                    u8 count, varint nbtLen (0 = no tag)}
 *     trailing      the packet's fourth field (an ItemStack) — always
 *                   null (a single 00) in the join sync.
 *
 * The 46-slot window-0 layout, empirically (the reference server's
 * /give filled wire slots 36..40 in hotbar order, and a 999-stack
 * started filling at wire 9 — so the equipment block comes FIRST):
 *   [0-3] armor   [4] offhand   [5-8] 2x2 crafting
 *   [9-35] main inventory   [36-44] hotbar   [45] crafting result
 * So hotbar slot k lives at wire index 36+k — the per-conn inventory
 * (net.h) seeds the kit there at join and /give modifies it at
 * runtime; everything else starts empty. windowId is a raw byte
 * (writeByte in vk.write, not a varint); the trailing 00 and the
 * stateId/count semantics mirror the reference server (stateId 1 at
 * join, +1 per SetSlot — captured 2026-12-16).
 */
static void send_inventory(conn *c)
{
    /* SetCarriedItem: hotbar slot 0 selected. */
    wbuf wc;
    wbuf_init(&wc);
    wbuf_varint(&wc, 0x4d);
    wbuf_u8(&wc, 0);
    if (wc.oom) {
        slp_log("fd %d: OOM building set-carried", c->fd);
        wbuf_free(&wc);
        net_conn_kill(c);
        return;
    }
    net_conn_send_packet(c, wc.data, wc.len);
    wbuf_free(&wc);

    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x12);
    wbuf_u8(&w, 0);              /* windowId: the player container */
    wbuf_varint(&w, c->inv_state); /* stateId — 1 at join, +1 per 0x14 */
    wbuf_varint(&w, HELD_SLOTS);

    /* All 46 slots from the per-conn inventory (net.h): the join kit
     * at login, /give-modified at runtime. Wire layout: 0-8
     * armor/offhand/crafting, 9-35 main, 36-44 hotbar, 45 result. */
    for (int slot = 0; slot < HELD_SLOTS; slot++) {
        if (c->inv_count[slot] == 0) {
            wbuf_u8(&w, 0);      /* empty slot */
            continue;
        }
        wbuf_u8(&w, 1);          /* present */
        wbuf_varint(&w, c->inv_item[slot]);
        wbuf_u8(&w, c->inv_count[slot]);
        wbuf_varint(&w, 0);      /* no NBT tag */
    }

    /* The trailing ItemStack field: null. */
    wbuf_u8(&w, 0);

    if (w.oom) {
        slp_log("fd %d: OOM building inventory", c->fd);
        wbuf_free(&w);
        net_conn_kill(c);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    slp_log("fd %d -> inventory (SetCarriedItem + ContainerSetContent, "
            "%zu bytes)", c->fd, w.len);
    wbuf_free(&w);
}

static void send_join_sequence(conn *c)
{
    /*
     * M4a: the player exists in the world at spawn until their movement
     * packets say otherwise. sent_* mirrors what the world last heard —
     * the MoveEntity delta base. on_ground starts true: the teleport
     * puts you on the surface, and the first movement packet corrects
     * it if not.
     *
     * Spawn slot: concurrent players never stack (vanilla separates
     * spawns per player — see SPAWN_SLOT_DX/DZ above). The offset lands
     * on px/pz BEFORE the join batch is built, so the 0x3c teleport and
     * every presence AddPlayer carry it. Slot 0 = the classic spawn.
     */
    c->spawn_slot = spawn_slot_alloc(c->srv);
    if (c->spawn_slot < 0) {
        slp_log("fd %d: spawn slots exhausted — stacking on slot 0",
                c->fd);
        c->spawn_slot = 0;
    }
    c->px = c->sent_px = SPAWN_X + SPAWN_SLOT_DX[c->spawn_slot];
    c->py = c->sent_py = SPAWN_Y;
    c->pz = c->sent_pz = SPAWN_Z + SPAWN_SLOT_DZ[c->spawn_slot];
    c->yaw = 0.0f;
    c->pitch = 0.0f;
    c->on_ground = 1;
    c->sent_on_ground = 1;
    c->sent_yaw_q = 0;
    c->sent_pitch_q = 0;
    /* M5: the join inventory selects hotbar slot 0 (SetCarriedItem 0x4d),
     * so the default selection is 0 — matching what the client was just
     * told. (M4b: -1 until 0x28 said otherwise; both mapped to the stone
     * fallback, so no behavior change for existing tests.) */
    c->held_slot = 0;

    send_join_game(c);
    if (c->dead)
        return;

    wbuf w;   /* the five packet payloads, concatenated */
    wbuf out; /* the same bytes, each packet length-prefixed */
    wbuf_init(&w);
    wbuf_init(&out);
    size_t start;

    /* Difficulty (0x0c): {u8 difficulty, bool locked}. Peaceful, unlocked. */
    start = w.len;
    wbuf_varint(&w, 0x0c);
    wbuf_u8(&w, 0);
    wbuf_bool(&w, false);
    batch_append(&out, &w, start);

    /* player_info (0x3a): action is a BITMASK in 763 (0x3f = "everything
     * follows"). Vanilla's own join packet: action 63, one entry = our
     * player: uuid + profile + no chat session + gamemode + listed +
     * latency. (Vanilla actually sends an empty action-63 packet first,
     * then this one; the empty one is pointless, we skip it.) */
    start = w.len;
    wbuf_varint(&w, 0x3a);
    wbuf_i8(&w, 63);            /* action bitmask: all fields */
    wbuf_varint(&w, 1);         /* one entry */
    wbuf_uuid(&w, c->player_uuid);      /* client knows it already; vanilla repeats it */
    wbuf_string(&w, c->player_name);    /* profile: name */
    wbuf_varint(&w, 0);                 /* profile: zero properties */
    wbuf_bool(&w, false);               /* chatSession option: absent */
    wbuf_varint(&w, (uint32_t)c->gamemode); /* matches their Join Game (M6) */
    wbuf_bool(&w, true);                /* listed */
    wbuf_varint(&w, 0);                 /* latency */
    wbuf_bool(&w, false);               /* displayName option: absent */
    batch_append(&out, &w, start);

    /* Position (0x3c): the teleport. {f64 x,y,z, f32 yaw, f32 pitch,
     * i8 flags, varint teleportId}. flags=0 — capture-proven, vanilla
     * sends 0 here too. Remember the teleport id so the client's
     * teleport_confirm can match it in handle_play(). The coordinates
     * are the player's SPAWN-SLOT position (px/pz), not the raw world
     * spawn — concurrent players never stack (see SPAWN_SLOT_DX/DZ). */
    start = w.len;
    c->teleport_id = TELEPORT_ID;
    wbuf_varint(&w, 0x3c);
    wbuf_f64(&w, c->px);
    wbuf_f64(&w, c->py);
    wbuf_f64(&w, c->pz);
    wbuf_f32(&w, 0.0f);         /* yaw */
    wbuf_f32(&w, 0.0f);         /* pitch */
    wbuf_i8(&w, 0);             /* flags: nothing to acknowledge */
    wbuf_varint(&w, TELEPORT_ID);
    batch_append(&out, &w, start);

    /* update_time (0x5e): {i64 age, i64 time_of_day}. Fresh world: 0/0...
     * vanilla sends the world's actual age/time; 0/0 is fine for M2. */
    start = w.len;
    wbuf_varint(&w, 0x5e);
    wbuf_u64(&w, 0);
    wbuf_u64(&w, 0);
    batch_append(&out, &w, start);

    /* Abilities (0x34): {i8 flags, f32 flyingSpeed, f32 walkingSpeed}.
     * Vanilla 1.20.1, captured 2026-12-16 (25599, /gamemode flip on an
     * op account — the join packet carries the same shape):
     *   creative: 0d 3d4ccccd 3dcccccd — flags 0x0d (invulnerable,
     *             ALLOW-FLY, instabuild), fly 0.05, walk 0.1
     *   survival: 00 3d4ccccd 3dcccccd — flags 0, same speeds
     * The allow-fly bit is what lets a creative player double-tap to
     * fly; the pre-M6 pin (flags 0, speeds 0.0/0.0) blocked creative
     * flight and starved the client's movement prediction. (The old
     * comment here claimed zero speeds were "what vanilla sends" —
     * the capture above disproves it.) */
    start = w.len;
    wbuf_varint(&w, 0x34);
    wbuf_i8(&w, (int8_t)slp_ability_flags(c->gamemode));
    wbuf_f32(&w, 0.05f);
    wbuf_f32(&w, 0.1f);
    batch_append(&out, &w, start);

    if (w.oom || out.oom) {
        slp_log("fd %d: OOM building join sequence", c->fd);
        wbuf_free(&w);
        wbuf_free(&out);
        net_conn_kill(c);
        return;
    }
    net_conn_send(c, out.data, out.len);
    slp_log("fd %d -> join sequence (%zu bytes: difficulty+player_info+position+time+abilities, teleport id %u, spawn slot %d at %.1f/%.1f/%.1f)",
            c->fd, out.len, c->teleport_id, c->spawn_slot,
            c->px, c->py, c->pz);
    wbuf_free(&w);
    wbuf_free(&out);

    /*
     * M7 bugfix: Set Default Spawn Position (0x50) — the packet a
     * 1.19.3–1.20.2 client needs to leave the "Loading terrain" screen.
     * Protocol FAQ (minecraft.wiki, Java_Edition_protocol/FAQ): in this
     * version range the client spawns on the default-spawn packet or,
     * failing that, after a 30-second fallback timer — which is exactly
     * the stall real clients hit before this packet existed here.
     *
     * Shape captured from vanilla 1.20.1 on 25599 (2026-12-16): 12
     * bytes = {long BE packed block position, float BE angle}. The long
     * packs x in bits 38..63, z in bits 12..37, y (12 bits, sign-
     * extending) in bits 0..11 — pinned empirically with /setworldspawn
     * 100 70 200 -> 00001900000c804600000000 (and the pre-existing
     * capture of the world's old spawn (16, 69, 0) -> 0000040000000045,
     * both decode exactly). Angle 0.0 in both captures. Vanilla sends
     * it once, right after the join burst and before the chunks; it
     * lives outside the strict batch so test_m2's byte-identical join
     * read still passes.
     */
    if (!c->dead) {
        int sx = (int)SPAWN_X;   /* positive constants: trunc == floor */
        int sy = (int)SPAWN_Y;
        int sz = (int)SPAWN_Z;
        uint64_t packed = ((uint64_t)(int64_t)sx << 38)
                        | ((uint64_t)(int64_t)sz << 12)
                        | ((uint64_t)sy & 0xffful);
        wbuf w50;
        wbuf_init(&w50);
        wbuf_varint(&w50, 0x50);
        wbuf_u64(&w50, packed);
        wbuf_f32(&w50, 0.0f);
        if (w50.oom) {
            slp_log("fd %d: OOM building spawn-position packet", c->fd);
            wbuf_free(&w50);
            net_conn_kill(c);
            return;
        }
        net_conn_send_packet(c, w50.data, w50.len);
        slp_log("fd %d -> default spawn position (0x50, spawn %d %d %d)",
                c->fd, sx, sy, sz);
        wbuf_free(&w50);
    }

    /*
     * M5: the inventory — SetCarriedItem + ContainerSetContent, after
     * the batch (same invariant as the welcome message below: the
     * batch's wire shape stays byte-identical for test_m2) and before
     * the chunk burst, so a real client has its hotbar filled before
     * the world renders. This is what makes PLACING work from a real
     * client: the hotbar is no longer empty.
     */
    if (!c->dead) {
        inv_seed_kit(c); /* M6: the kit lives in per-conn state now */
        send_inventory(c);
    }

    /*
     * Welcome message (config: welcome_message), if set: system chat
     * (play S->C 0x64) = {content: string (JSON chat component),
     * isActionBar: bool}. Deliberately NOT part of the batch above —
     * it's a courtesy on top of the join handshake, not part of it, and
     * keeping it separate leaves the batch's wire shape untouched.
     */
    if (slp_cfg.welcome_message[0] && !c->dead) {
        char comp[SLP_JSON_SCRATCH];
        if (!slp_json_text(slp_cfg.welcome_message, comp, sizeof comp)) {
            slp_log("fd %d: welcome message doesn't fit (bug!)", c->fd);
            net_conn_kill(c);
            return;
        }
        wbuf wv;
        wbuf_init(&wv);
        wbuf_varint(&wv, 0x64);
        wbuf_string(&wv, comp);
        wbuf_bool(&wv, false); /* regular chat, not an action-bar toast */
        if (wv.oom) {
            slp_log("fd %d: OOM building welcome message", c->fd);
            net_conn_kill(c);
        } else {
            net_conn_send_packet(c, wv.data, wv.len);
            slp_log("fd %d -> welcome message (%zu bytes)", c->fd, wv.len);
        }
        wbuf_free(&wv);
    }

    /*
     * M3: the initial chunk burst — the default-radius window around
     * the spawn chunk. Deliberately OUTSIDE the batch above:
     * test_m2_login.py reads that batch strictly packet by packet, and
     * the client accepts chunk packets arriving any time after Join
     * Game. The window resizes when the client's Client Information
     * packet lands (handle_play 0x08); this burst is the island every
     * connection gets regardless, before anyone's render distance is
     * known.
     */
    if (!c->dead) {
        int scx, scz;
        chunk_of(SPAWN_X, &scx); /* compile-time constants: cannot fail */
        chunk_of(SPAWN_Z, &scz);
        stream_chunks_around(c, scx, scz);
    }

    /*
     * M4a: presence — outside the join batch (test_m2 reads that
     * strictly), after the chunk burst: the last thing in the join
     * flow. Announces c to everyone already in the world and sends c
     * everyone else's (PlayerInfoUpdate + AddPlayer, both ways).
     */
    if (!c->dead)
        broadcast_player_join(c);

    /*
     * M7: the script event — the last thing in the join flow, once
     * the player is present to everyone. A handler that kicks or
     * teleports operates on a fully-joined conn; the players list it
     * sees includes this one.
     */
    if (!c->dead)
        slp_script_join(c);
}

/*
 * Play-state Disconnect (0x1a): {string reason (JSON chat component)}.
 * Send it, then close gracefully so the client sees the kick screen.
 */
static void send_play_disconnect(conn *c, const char *reason_json)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x1a);
    wbuf_string(&w, reason_json);
    if (w.oom) {
        slp_log("fd %d: OOM building play disconnect", c->fd);
        wbuf_free(&w);
        net_conn_kill(c);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
    net_conn_close(c);
}

/*
 * Keep-alive (S->C 0x23): {i64 challenge} — a fixed 8-byte big-endian
 * Long, NEVER a VarLong (M1 lesson, see handle_status). The client echoes
 * it back as C->S 0x12.
 */
static void send_keepalive(conn *c, uint64_t id)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x23);
    wbuf_u64(&w, id);
    if (w.oom) {
        slp_log("fd %d: OOM building keep-alive", c->fd);
        wbuf_free(&w);
        net_conn_kill(c);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
    slp_log("fd %d -> keep-alive challenge %llu", c->fd, (unsigned long long)id);
}

/*
 * PLAY C->S packets an idle 1.20.1 client actually sends. We interpret
 * teleport_confirm, keep_alive, client_information (0x08 — the render
 * distance it carries sizes this connection's chunk window), the
 * four movement packets (0x14/0x15/0x16/0x17 — M3 streams chunks off
 * the position they carry; M4a relays them to everyone else as
 * MoveEntity deltas), the M4b block-interaction trio (0x1d
 * player_action, 0x28 set_carried_item, 0x31 use_item_on), and the M4c
 * chat pair (0x04 chat_command, 0x05 chat_message); the rest get
 * length-framed (net.c already did that) and ignored. Field-level
 * parsing lands when the feature does.
 */
static void handle_play(conn *c, reader *r, uint32_t id)
{
    switch (id) {
    case 0x00: { /* teleport_confirm {varint id} */
        uint32_t tid = 0;
        if (!reader_varint(r, &tid)) {
            slp_log("fd %d: malformed teleport_confirm — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        if (tid == c->teleport_id) {
            c->teleport_confirmed = true;
            slp_log("fd %d: teleport confirmed (id %u) — client is in the world",
                    c->fd, tid);
        } else {
            slp_log("fd %d: teleport_confirm with unexpected id %u (we sent %u) — ignoring",
                    c->fd, tid, c->teleport_id);
        }
        break;
    }

    case 0x12: { /* keep_alive {i64 id} — must match, or kick */
        uint64_t echo = 0;
        if (!reader_u64(r, &echo)) {
            slp_log("fd %d: malformed keep-alive — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        if (!c->ka_pending) {
            /*
             * Echo with nothing pending. Vanilla treats a stale/unknown id
             * as a kick; we do too (drop the connection, no kick screen —
             * there's nothing legitimate to explain to). A real client
             * only ever echoes what we sent.
             */
            slp_log("fd %d: keep-alive echo %llu with nothing pending — dropping",
                    c->fd, (unsigned long long)echo);
            net_conn_kill(c);
            return;
        }
        if (echo != c->ka_id) {
            /*
             * WRONG ID = instant kick, vanilla-style. And note the order:
             * we do NOT clear ka_pending before checking — that's the
             * 15-second self-kick trap.
             */
            slp_log("fd %d: keep-alive echo %llu != expected %llu — kicking",
                    c->fd, (unsigned long long)echo, (unsigned long long)c->ka_id);
            send_play_disconnect(c,
                "{\"text\":\"Bad keep-alive id\"}");
            return;
        }
        c->ka_pending = false; /* id matched: THIS is when pending clears */
        slp_log("fd %d: keep-alive answered (%llu)", c->fd, (unsigned long long)echo);
        break;
    }

    case 0x0d: { /* custom_payload {channel: string, data: restBuffer}
                  *
                  * The vanilla client fires a minecraft:brand payload the
                  * instant it spawns (channel "minecraft:brand", data = the
                  * brand string). M2 has no use for plugin channels — but
                  * the channel name is free debugging info, so peek at it
                  * and move on. reader_string fails soft (restores the
                  * cursor), so a garbage channel just logs channel-less. */
        char channel[64];
        channel[0] = '\0';
        size_t chan_len = 0;
        if (reader_string(r, channel, sizeof channel, &chan_len))
            slp_log("fd %d: custom_payload channel '%s' — ignored (M2)", c->fd, channel);
        else
            slp_log("fd %d: custom_payload (channel unparseable) — ignored (M2)", c->fd);
        break;
    }

    case 0x08: { /* client_information {string language (readUtf(16):
                  *   VarInt length, max 16 chars), i8 viewDistance,
                  *   varint chatVisibility (enum ordinal), bool chatColors,
                  *   u8 modelCustomisation, varint mainHand (enum ordinal),
                  *   bool textFiltering, bool allowsListing}
                  *
                  * Layout decoded from the 1.20.1 jar's record constructor
                  * and pinned in protocol-763.json; the enums travel as
                  * VarInt ordinals (FriendlyByteBuf.readEnum is
                  * getEnumConstants()[readVarInt()]), and readUtf(16)'s cap
                  * maps exactly onto reader_string's. The client sends this
                  * right after spawning; viewDistance is the render distance
                  * the player's options are set to, so it sizes this
                  * connection's chunk window (clamped, net.h). Everything
                  * else is M4+ material (chat visibility/filtering) —
                  * parsed so a malformed packet dies here, then dropped.
                  * Trailing bytes are noise, same policy as login_start.
                  */
        char lang[17]; /* readUtf(16): 16 chars + NUL */
        uint8_t vd_u8 = 0, chat_colors = 0, model_custom = 0;
        uint8_t text_filter = 0, allow_listing = 0;
        uint32_t chat_vis = 0, main_hand = 0;
        size_t lang_len = 0;
        if (!reader_string(r, lang, sizeof lang, &lang_len) ||
            !reader_u8(r, &vd_u8) ||          /* i8 viewDistance, signed */
            !reader_varint(r, &chat_vis) ||
            !reader_u8(r, &chat_colors) ||
            !reader_u8(r, &model_custom) ||
            !reader_varint(r, &main_hand) ||
            !reader_u8(r, &text_filter) ||
            !reader_u8(r, &allow_listing)) {
            slp_log("fd %d: malformed client_information — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        int radius = (int)(int8_t)vd_u8;
        if (radius < SLOPCRAFT_CHUNK_RADIUS_MIN)
            radius = SLOPCRAFT_CHUNK_RADIUS_MIN;
        if (radius > SLOPCRAFT_CHUNK_RADIUS_MAX)
            radius = SLOPCRAFT_CHUNK_RADIUS_MAX;
        slp_log("fd %d: client_information: lang '%s', viewDistance %d -> "
                "window radius %d (chat vis %u, colors %u, model %u, hand %u,"
                " filter %u, listing %u)",
                c->fd, lang, (int)(int8_t)vd_u8, radius, chat_vis,
                chat_colors, model_custom, main_hand, text_filter,
                allow_listing);
        if (radius != c->view_radius) {
            c->view_radius = radius;
            /*
             * Re-evaluate the window at the current streamed center:
             * the radius mismatch alone defeats stream_chunks_around's
             * early return, so this streams exactly the delta (grow:
             * the new ring; shrink: nothing — the new window is inside
             * the old one). If the player moved between spawn and this
             * packet, the center may lag their chunk; the next position
             * packet re-centers on them anyway.
             */
            stream_chunks_around(c, c->sent_cx, c->sent_cz);
        }
        break;
    }

    case 0x14: { /* position {f64 x, f64 y, f64 z, bool on_ground} —
                  * M3: streams chunks; M4a: also drives the MoveEntity
                  * relay (Pos 0x2b: {varint id, i16 dx, i16 dy, i16 dz,
                  * bool onGround}). */
        double x, y, z;
        uint8_t on_ground;
        if (!reader_f64(r, &x) || !reader_f64(r, &y) ||
            !reader_f64(r, &z) || !reader_u8(r, &on_ground)) {
            slp_log("fd %d: malformed position — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        int pcx, pcz;
        if (!chunk_of(x, &pcx) || !chunk_of(z, &pcz) || !coord_ok(y)) {
            slp_log("fd %d: position out of bounds (x=%g y=%g z=%g) — killing",
                    c->fd, x, y, z);
            net_conn_kill(c);
            return;
        }
        stream_chunks_around(c, pcx, pcz);

        /*
         * M4a: adopt, then relay what changed. An onGround-only change
         * rides along too (zero deltas + the new flag) — vanilla's
         * ServerEntity does the same on its next send.
         */
        c->px = x;
        c->py = y;
        c->pz = z;
        c->on_ground = on_ground ? 1 : 0;
        int16_t dx = move_delta_q(c->sent_px, x);
        int16_t dy = move_delta_q(c->sent_py, y);
        int16_t dz = move_delta_q(c->sent_pz, z);
        if (dx || dy || dz || c->on_ground != c->sent_on_ground) {
            wbuf b;
            wbuf_init(&b);
            wbuf_varint(&b, (uint32_t)c->entity_id);
            wbuf_i16(&b, dx);
            wbuf_i16(&b, dy);
            wbuf_i16(&b, dz);
            wbuf_bool(&b, c->on_ground != 0);
            relay_to_world(c, 0x2b, &b); /* MoveEntity$Pos */
            wbuf_free(&b);
            c->sent_px = x;
            c->sent_py = y;
            c->sent_pz = z;
            c->sent_on_ground = c->on_ground;
        }
        break;
    }

    case 0x15: { /* position_look {f64 x, y, z, f32 yaw, f32 pitch,
                  * bool on_ground} — M4a: PosRot relay (0x2c: {varint
                  * id, i16 dx, i16 dy, i16 dz, i8 yawQ, i8 pitchQ, bool
                  * onGround}) when position moved; Rot relay (0x2d)
                  * when only rotation/onGround moved. */
        double x, y, z;
        float yaw, pitch;
        uint8_t on_ground;
        if (!reader_f64(r, &x) || !reader_f64(r, &y) ||
            !reader_f64(r, &z) || !reader_f32(r, &yaw) ||
            !reader_f32(r, &pitch) || !reader_u8(r, &on_ground)) {
            slp_log("fd %d: malformed position_look — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        int pcx, pcz;
        if (!chunk_of(x, &pcx) || !chunk_of(z, &pcz) || !coord_ok(y)) {
            slp_log("fd %d: position_look out of bounds (x=%g y=%g z=%g) — killing",
                    c->fd, x, y, z);
            net_conn_kill(c);
            return;
        }
        stream_chunks_around(c, pcx, pcz);

        c->px = x;
        c->py = y;
        c->pz = z;
        c->yaw = yaw;
        c->pitch = pitch;
        c->on_ground = on_ground ? 1 : 0;
        int16_t dx = move_delta_q(c->sent_px, x);
        int16_t dy = move_delta_q(c->sent_py, y);
        int16_t dz = move_delta_q(c->sent_pz, z);
        int8_t yq = rot_quant_move(yaw);
        int8_t pq = rot_quant_move(pitch);
        bool moved = (dx || dy || dz);
        bool turned = (yq != c->sent_yaw_q) || (pq != c->sent_pitch_q);
        bool landed = (c->on_ground != c->sent_on_ground);
        if (moved || turned || landed) {
            wbuf b;
            wbuf_init(&b);
            wbuf_varint(&b, (uint32_t)c->entity_id);
            if (moved) {
                wbuf_i16(&b, dx);
                wbuf_i16(&b, dy);
                wbuf_i16(&b, dz);
                wbuf_i8(&b, yq);
                wbuf_i8(&b, pq);
                wbuf_bool(&b, c->on_ground != 0);
                relay_to_world(c, 0x2c, &b); /* MoveEntity$PosRot */
            } else {
                wbuf_i8(&b, yq);
                wbuf_i8(&b, pq);
                wbuf_bool(&b, c->on_ground != 0);
                relay_to_world(c, 0x2d, &b); /* MoveEntity$Rot */
            }
            wbuf_free(&b);
            /*
             * The delta base re-anchors to the RAW position even on a
             * rotation-only send — vanilla re-encodes the codec there
             * too (aie), and the raw positions may have drifted
             * sub-quantum between sends.
             */
            c->sent_px = x;
            c->sent_py = y;
            c->sent_pz = z;
            c->sent_yaw_q = yq;
            c->sent_pitch_q = pq;
            c->sent_on_ground = c->on_ground;
        }
        break;
    }

    case 0x16: { /* rotation {f32 yaw, f32 pitch, bool on_ground} —
                  * M4a: Rot relay (0x2d: {varint id, i8 yawQ, i8
                  * pitchQ, bool onGround}) when rotation or onGround
                  * moved. No position in the packet, nothing to stream. */
        float yaw, pitch;
        uint8_t on_ground;
        if (!reader_f32(r, &yaw) || !reader_f32(r, &pitch) ||
            !reader_u8(r, &on_ground)) {
            slp_log("fd %d: malformed rotation — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        c->yaw = yaw;
        c->pitch = pitch;
        c->on_ground = on_ground ? 1 : 0;
        int8_t yq = rot_quant_move(yaw);
        int8_t pq = rot_quant_move(pitch);
        if (yq != c->sent_yaw_q || pq != c->sent_pitch_q ||
            c->on_ground != c->sent_on_ground) {
            wbuf b;
            wbuf_init(&b);
            wbuf_varint(&b, (uint32_t)c->entity_id);
            wbuf_i8(&b, yq);
            wbuf_i8(&b, pq);
            wbuf_bool(&b, c->on_ground != 0);
            relay_to_world(c, 0x2d, &b); /* MoveEntity$Rot */
            wbuf_free(&b);
            c->sent_yaw_q = yq;
            c->sent_pitch_q = pq;
            c->sent_on_ground = c->on_ground;
        }
        break;
    }

    case 0x17: { /* status_only {bool on_ground} — M4a: adopt the flag,
                  * relay nothing. A pure onGround change rides the next
                  * position/rotation packet (vanilla's ServerEntity
                  * would emit a standalone Rot; v1 defers). */
        uint8_t on_ground;
        if (!reader_u8(r, &on_ground)) {
            slp_log("fd %d: malformed status_only — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        c->on_ground = on_ground ? 1 : 0;
        break;
    }

    case 0x1d: { /* player_action {varint status, packed-long BlockPos,
                  * u8 face, varint sequence} — M4b digging, M6 survival
                  * break times.
                  *
                  * Status ordinals (the jar's aad$a <clinit>, in order):
                  * 0 START_DESTROY_BLOCK, 1 ABORT_DESTROY_BLOCK,
                  * 2 STOP_DESTROY_BLOCK, 3 DROP_ALL_ITEMS, 4 DROP_ITEM,
                  * 5 RELEASE_USE_ITEM, 6 SWAP_ITEM_WITH_OFFHAND.
                  *
                  * CREATIVE breaks instantly on START or STOP — the
                  * M4b behavior, unchanged (a real client sends
                  * START...STOP for the same block; the second one
                  * dedupes: already air -> no broadcast).
                  *
                  * SURVIVAL (and adventure/spectator) gates the break
                  * on time: START records the target + timestamp,
                  * ABORT cancels, and STOP destroys only if at least
                  * the block's hand-break time (slp_break_ticks_hand —
                  * vanilla's hardness formula) has passed, with
                  * BREAK_SLACK_MS of tolerance for network latency.
                  * Too fast = reject: no world edit, and the actor
                  * gets a 0x0a resync of the current state so their
                  * client stops believing the block is gone. The
                  * client enforces the same formula itself, so an
                  * honest client never trips the gate.
                  *
                  * v1 cuts (documented): no tools (everything breaks
                  * at hand speed — the kit's stone/cobble take the 5x
                  * penalty like bare hands would), no drops (blocks
                  * just vanish), no reach check (the client gates
                  * digging client-side; PLAN scopes the <= 6 gate to
                  * placement).
                  *
                  * The face byte is a Direction id (readUnsignedByte
                  * + byId wrap) and is irrelevant here — v1 breaks the
                  * TARGET block, not the clicked face. */
        uint32_t status = 0, seq = 0;
        int bx = 0, by = 0, bz = 0;
        uint8_t face = 0;
        if (!reader_varint(r, &status) ||
            !reader_blockpos(r, &bx, &by, &bz) ||
            !reader_u8(r, &face) ||
            !reader_varint(r, &seq)) {
            slp_log("fd %d: malformed player_action — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        if (status == 1) { /* ABORT_DESTROY_BLOCK — client gave up */
            c->mining_active = false;
            break;
        }
        if (status != 0 && status != 2)
            break; /* DROP/RELEASE/SWAP: nothing to do in v1 */

        if (c->gamemode == 1) { /* creative: instant, M4b semantics */
            if (world_overlay_block_at(bx, by, bz) == BL_AIR)
                break; /* already air: dedupe, say nothing */
            if (!world_overlay_set(bx, by, bz, BL_AIR)) {
                slp_log("fd %d: break of (%d, %d, %d) rejected (overlay full?)",
                        c->fd, bx, by, bz);
                break;
            }
            slp_log("fd %d: '%s' broke (%d, %d, %d) [creative]",
                    c->fd, c->player_name, bx, by, bz);
            broadcast_block_update(c, bx, by, bz, BL_AIR);
            slp_script_break(c, bx, by, bz, BL_AIR);
            break;
        }

        /* survival/adventure/spectator: the timing gate */
        if (status == 0) { /* START: record the target, break nothing */
            c->mining_active = true;
            c->mining_start_ms = slp_now_ms();
            c->mining_x = bx;
            c->mining_y = by;
            c->mining_z = bz;
            break;
        }
        /* STOP_DESTROY_BLOCK: validate the dig */
        if (!c->mining_active) {
            slp_log("fd %d: STOP without START for (%d, %d, %d) — ignored",
                    c->fd, bx, by, bz);
            break;
        }
        c->mining_active = false;
        if (bx != c->mining_x || by != c->mining_y || bz != c->mining_z) {
            slp_log("fd %d: STOP at (%d, %d, %d) != mining target "
                    "(%d, %d, %d) — ignored",
                    c->fd, bx, by, bz, c->mining_x, c->mining_y, c->mining_z);
            break;
        }
        uint32_t cur = (uint32_t)world_overlay_block_at(bx, by, bz);
        if (cur == BL_AIR)
            break; /* already air: dedupe, say nothing */
        int ticks = slp_break_ticks_hand(cur);
        uint64_t elapsed = slp_now_ms() - c->mining_start_ms;
        if (ticks < 0 || elapsed + BREAK_SLACK_MS < (uint64_t)ticks * 50) {
            slp_log("fd %d: '%s' break of (%d, %d, %d) rejected — %s "
                    "(%llu ms elapsed, need %d ticks)",
                    c->fd, c->player_name, bx, by, bz,
                    ticks < 0 ? "unbreakable" : "too fast",
                    (unsigned long long)elapsed, ticks);
            send_block_update(c, bx, by, bz, cur); /* resync the actor */
            break;
        }
        if (!world_overlay_set(bx, by, bz, BL_AIR)) {
            slp_log("fd %d: break of (%d, %d, %d) rejected (overlay full?)",
                    c->fd, bx, by, bz);
            break;
        }
        slp_log("fd %d: '%s' broke (%d, %d, %d) [survival, %llu ms]",
                c->fd, c->player_name, bx, by, bz,
                (unsigned long long)elapsed);
        broadcast_block_update(c, bx, by, bz, BL_AIR);
        slp_script_break(c, bx, by, bz, BL_AIR);
        break;
    }

    case 0x28: { /* set_carried_item {i16 slot} — big-endian Short
                  * (readShort). M4b: remember which hotbar slot the
                  * client holds; placement maps slot -> block via the
                  * hardcoded table above (the wire carries no item). */
        uint16_t slot = 0;
        if (!reader_u16(r, &slot)) {
            slp_log("fd %d: malformed set_carried_item — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        c->held_slot = (int16_t)slot;
        slp_log("fd %d: carried slot %d (item %d)",
                c->fd, (int)(int16_t)slot,
                inv_item_at(c, held_wire_slot(c)));
        /* M6: relay the new held item to the world — vanilla sends one
         * SetEquipment (0x55) per switch, capture-pinned 2026-12-16. */
        broadcast_equipment(c);
        break;
    }

    case 0x2f: { /* swing {varint hand} — M5: relay to the world as
                  * ClientboundAnimate (s2c 0x04 {VarInt entityId,
                  * u8 animation}).
                  *
                  * Vanilla's chain, decoded from the jar (aiy handleSwing
                  * -> aig/byo/bfz swing methods) AND captured against the
                  * reference server (2026-12-16):
                  *   - Animate goes to everyone EXCEPT the actor (their
                  *     own client animates the swing locally).
                  *   - Animation byte: main hand (0) -> 0, off hand (1)
                  *     -> 3. Both pinned in isolation against 25599.
                  *   - The arm-swing state machine DROPS a swing while
                  *     the previous one is still playing: measured two
                  *     swings 150 ms apart -> one Animate relayed, 250 ms
                  *     apart -> two. We use the 250 ms boundary.
                  *   - hand is read as an enum ordinal; out-of-range
                  *     makes vanilla's decoder throw (ArrayIndexOutOfBounds
                  *     -> the actor is kicked). A real client only sends
                  *     0/1, so this is the synthetic/malicious guard —
                  *     mirrored as a graceful 0x1a like the chat caps.
                  *
                  * v1 cut: vanilla's audience is the entity tracker (only
                  * players tracking the actor see the swing); we relay to
                  * the whole world like every other M4 broadcast — the
                  * test world is small and this stays consistent. */
        uint32_t hand = 0;
        if (!reader_varint(r, &hand)) {
            slp_log("fd %d: malformed swing — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        if (hand > 1) {
            slp_log("fd %d: swing hand %u out of range — kicking",
                    c->fd, hand);
            send_play_disconnect(c, "{\"text\":\"Invalid swing hand\"}");
            return;
        }
        uint64_t now = slp_now_ms();
        if (now < c->swing_ready_ms) {
            slp_log("fd %d: swing during the previous swing's animation"
                    " — ignored (vanilla state machine)", c->fd);
            break;
        }
        c->swing_ready_ms = now + SWING_RELAY_WINDOW_MS;
        wbuf b;
        wbuf_init(&b);
        wbuf_varint(&b, (uint32_t)c->entity_id);
        wbuf_u8(&b, hand == 0 ? 0 : 3);
        relay_to_world(c, 0x04, &b);
        wbuf_free(&b);
        break;
    }

    case 0x31: { /* use_item_on {varint hand, packed-long BlockPos,
                  * varint face (Direction ordinal), f32 click x, y, z,
                  * bool inside_block, varint sequence} — M4b placement.
                  *
                  * The target is a BlockHitResult; the jar reads it as
                  * {BlockPos, Direction, Vec3 click offsets, bool}
                  * (sf.x()/readBlockHitResult). The RECORD's location
                  * field (blockpos + click) is computed, not read —
                  * the wire carries the parts.
                  *
                  * Placement: new block = clicked pos + the face's
                  * offset (FACE_STEP). Reach: vanilla measures from the
                  * player to the hit LOCATION (clicked pos + click
                  * offsets) and refuses past 6 blocks (PLAN); the click
                  * floats are untrusted, so validate them before the
                  * arithmetic (NaN would slip past a bare > compare).
                  * Out of reach: ignore + log.
                  *
                  * No replaceability check (PLAN v1): the client only
                  * sends UseItemOn where placement is legal, and an
                  * overwrite is harmless here. */
        uint32_t hand = 0, face = 0, seq = 0;
        int bx = 0, by = 0, bz = 0;
        float click_x = 0.0f, click_y = 0.0f, click_z = 0.0f;
        uint8_t inside_block = 0;
        if (!reader_varint(r, &hand) ||
            !reader_blockpos(r, &bx, &by, &bz) ||
            !reader_varint(r, &face) ||
            !reader_f32(r, &click_x) || !reader_f32(r, &click_y) ||
            !reader_f32(r, &click_z) ||
            !reader_u8(r, &inside_block) ||
            !reader_varint(r, &seq)) {
            slp_log("fd %d: malformed use_item_on — dropping", c->fd);
            net_conn_kill(c);
            return;
        }

        double hx = bx + click_x, hy = by + click_y, hz = bz + click_z;
        if (!coord_ok(hx) || !coord_ok(hy) || !coord_ok(hz)) {
            slp_log("fd %d: use_item_on click out of bounds — killing",
                    c->fd);
            net_conn_kill(c);
            return;
        }
        double rx = hx - c->px, ry = hy - c->py, rz = hz - c->pz;
        if (rx * rx + ry * ry + rz * rz > 36.0) {
            slp_log("fd %d: use_item_on out of reach (hit %g %g %g, player "
                    "%g %g %g) — ignored",
                    c->fd, hx, hy, hz, c->px, c->py, c->pz);
            break;
        }

        int fi = (int)(face % 6); /* Direction.a byId wraps mod 6 */
        int nx = bx + FACE_STEP[fi][0];
        int ny = by + FACE_STEP[fi][1];
        int nz = bz + FACE_STEP[fi][2];

        /* M6: placement is item-driven — the stack in the held hotbar
         * slot decides the block (SLP_ITEMS maps item -> state). An
         * empty hand places NOTHING: M4b's "unknown slot -> stone"
         * fallback is gone now that the hotbar is real per-conn state. */
        int ws = held_wire_slot(c);
        int32_t item = ws >= 0 ? inv_item_at(c, ws) : -1;
        uint32_t state = item >= 0 ? slp_item_state((uint32_t)item) : 0;
        if (item < 0 || state == 0) {
            slp_log("fd %d: '%s' use_item_on with empty/unknown hand "
                    "(slot %d, item %d) — no placement",
                    c->fd, c->player_name, (int)c->held_slot, item);
            break;
        }
        if (!world_overlay_set(nx, ny, nz, state)) {
            slp_log("fd %d: placement at (%d, %d, %d) rejected "
                    "(y out of range or overlay full) — ignored",
                    c->fd, nx, ny, nz);
            break;
        }
        slp_log("fd %d: '%s' placed item %d (state %u) at (%d, %d, %d) "
                "(clicked %d %d %d face %u, hand %u, slot %d)",
                c->fd, c->player_name, item, state, nx, ny, nz,
                bx, by, bz, fi, hand, (int)c->held_slot);
        broadcast_block_update(c, nx, ny, nz, state);
        /* M7: the script event — fires once the block is in the world
         * and broadcast, before survival consumption (the stack state
         * a handler's own setblock would see is post-placement). */
        slp_script_place(c, nx, ny, nz, state);

        /* M6: survival consumption — a non-creative placement spends
         * one item from the stack. The client predicts its own
         * consumption, so no resync packet goes out (vanilla sends
         * none either); the state just tracks. An emptied slot goes
         * silent too — the client already shows it empty. */
        if (c->gamemode != 1 && --c->inv_count[ws] == 0)
            c->inv_item[ws] = 0;
        break;
    }

    case 0x05: { /* chat_message {string message (readUtf(256)), then
                  * signed-chat/session metadata this server neither
                  * verifies nor needs: the packet is length-framed, so
                  * read the string and drop the rest (PLAN M4c). The
                  * tail — timestamp (8-byte millis long), salt, signature
                  * (varint-length bytes), acknowledged bitset — was
                  * derived empirically against the reference 1.20.1
                  * server; it parsed a real-shaped chat and logged
                  * "[Not Secure] <name> message".
                  *
                  * readUtf(256) semantics, verified the same way:
                  *   - wire byte count > 768 (256 chars * 3 UTF-8
                  *     bytes/char — vanilla's getMaxEncodedUtfLength)
                  *     -> DecoderException -> disconnect
                  *   - decoded UTF-16 units > 256 -> "The received
                  *     string length is longer than maximum allowed
                  *     (300 > 256)" -> disconnect (256 chars broadcast,
                  *     300 kicked, both measured)
                  * We mirror both as graceful disconnects (0x1a + close)
                  * instead of vanilla's raw-exception EOF. A real client
                  * caps chat input at 256 chars, so only synthetic or
                  * malicious clients trip this — it is the DoS guard. */
        char msg[769]; /* the 768-byte cap + NUL */
        size_t mlen = 0;
        if (!reader_string(r, msg, sizeof msg, &mlen)) {
            slp_log("fd %d: chat message over the 768-byte cap or truncated"
                    " — kicking", c->fd);
            send_play_disconnect(c,
                "{\"text\":\"Chat message too long (max 256 characters)\"}");
            return;
        }
        if (slp_utf16_units((const uint8_t *)msg, mlen) > 256) {
            slp_log("fd %d: chat message over 256 characters — kicking",
                    c->fd);
            send_play_disconnect(c,
                "{\"text\":\"Chat message too long (max 256 characters)\"}");
            return;
        }
        chat_trim(msg); /* String.trim() semantics; drop empties (PLAN) */
        if (!msg[0]) {
            slp_log("fd %d: empty/whitespace chat from '%s' — dropped",
                    c->fd, c->player_name);
            break;
        }
        slp_log("fd %d: '%s' chatted: %s", c->fd, c->player_name, msg);
        broadcast_chat(c, msg);
        /* M7: the script event — the trimmed message (what everyone
         * saw), not the raw wire string. */
        slp_script_chat(c, msg);
        break;
    }

    case 0x04: { /* chat_command {string message (readUtf(256)), ...} —
                  * M6: parsed here, semantics in run_command() below
                  * (list/say/help/gamemode/time/give/unknown). Same
                  * cap as
                  * chat — a real client sends "/..." up to 256 chars;
                  * over-cap is the same DoS guard. */
        char cmd[769];
        size_t clen = 0;
        if (!reader_string(r, cmd, sizeof cmd, &clen)) {
            slp_log("fd %d: chat command over the 768-byte cap or truncated"
                    " — kicking", c->fd);
            send_play_disconnect(c,
                "{\"text\":\"Chat message too long (max 256 characters)\"}");
            return;
        }
        if (slp_utf16_units((const uint8_t *)cmd, clen) > 256) {
            slp_log("fd %d: chat command over 256 characters — kicking",
                    c->fd);
            send_play_disconnect(c,
                "{\"text\":\"Chat message too long (max 256 characters)\"}");
            return;
        }
        slp_log("fd %d: '%s' issued command: %s", c->fd, c->player_name, cmd);
        run_command(c, cmd);
        /* M7: the script event — the command WITHOUT the leading
         * slash (run_command strips it internally; scripts get the
         * bare form: "give ann stone 5"). Fires after the real
         * command ran, so a script responding to /give sees the
         * inventory the command just changed. */
        slp_script_command(c, cmd[0] == '/' ? cmd + 1 : cmd);
        break;
    }

    /*
     * The idle set: C->S packets a real 1.20.1 client CAN send in a
     * vanilla world that we don't implement — logged and dropped,
     * never kicked. Audited 2026-12-16 against the decoded full
     * c2s table (0x00-0x32): every packet the client can emit during
     * normal play must land here or in a real handler, or a player
     * tripping it gets the "unknown packet" kick mid-acceptance.
     * The bodies are never parsed, so idling is format-safe.
     *
     * Since the audit: 0x10 (interact) moved here after the real
     * client DID send it (9f0676a); 0x0e (edit_book) and 0x30
     * (teleport_to_entity) joined as insurance once M6's /gamemode
     * made creative book UI and spectator tab-list teleports
     * reachable — both are one-liners of "can't happen" no longer.
     *
     * Deliberately NOT idled (the client can't send them in our
     * world/session): 0x01/0x0f (block/entity tag queries — answers
     * to server queries we never make, and no block entities exist),
     * 0x02 (change difficulty — server-authoritative in
     * multiplayer), 0x11/0x27/0x29/0x2a/0x2c/0x2d/0x2e
     * (jigsaw/beacon/command-block/minecart/structure/sign — none
     * exist), 0x13 (lock difficulty — singleplayer pause-menu
     * only), 0x18/0x19 (vehicles — none), 0x23/0x24/0x26 (anvil/
     * resource-pack answer/villager — none).
     */
    case 0x03: /* chat_ack — a chat-session receipt; we never run signed
                * chat sessions, so a client that sends one (1.20.1 can,
                * around chat) gets it dropped, not kicked */
    case 0x06: /* chat_session_update (only after a server session ask) */
    case 0x07: /* client_command */
    case 0x09: /* command_suggestion — typing "/" in chat */
    case 0x0a: /* container_button_click */
    case 0x0b: /* container_click */
    case 0x0c: /* close_window */
    case 0x0e: /* edit_book — creative-inventory book UI (insurance) */
    case 0x10: /* use_entity (the real client sent it — 9f0676a) */
    case 0x1a: /* pick_item (middle-click in the inventory) */
    case 0x1b: /* place_recipe (recipe book / crafting) */
    case 0x1c: /* player_abilities (vanilla has a handler; trigger
                * opaque — cheap insurance) */
    case 0x1e: /* entity_action */
    case 0x1f: /* player_input (trigger opaque; cheap insurance) */
    case 0x20: /* pong (in-play ping) */
    case 0x21: /* recipe_book_change_settings */
    case 0x22: /* recipe_book_seen_recipe */
    case 0x25: /* seen_advancements */
    case 0x2b: /* set_creative_slot */
    case 0x30: /* teleport_to_entity — spectator tab-list teleport
                * (reachable since M6's /gamemode; insurance) */
    case 0x32: /* use_item */
        /* Not implemented yet */
        slp_log("fd %d: play packet 0x%02x ignored (idle set)", c->fd, id);
        break;

    default: {
        /*
         * Unknown C->S packet in PLAY. Per the M2 plan: log + graceful
	 * disconnect (send 0x1a, then close). A real client in 1.20.1
	 * shouldn't send anything we don't know about; if it does, better
	 * to explain than to hang.
         */
        slp_log("fd %d: unknown play packet 0x%02x - disconnecting", c->fd, id);
	send_play_disconnect(c, "{\"text\":\"Slopcraft doesn't understand that packet yet (M2).\"}");
	break;
    }
    }
}

/* ---------------- tick: keep-alive pump ---------------- */

/* The world clock's state and its broadcast live up with the commands
 * (they share it); this is the pump side. */
static void world_clock_tick(net_server *s, uint64_t now)
{
    if (world_last_ms == 0) { /* first wake: anchor the clock */
        world_last_ms = now;
        time_next_bc_ms = now + TIME_BROADCAST_MS;
        return;
    }

    uint64_t elapsed = now - world_last_ms;
    uint64_t ticks = elapsed / WORLD_TICK_MS;
    if (ticks) {
        world_age_ticks += ticks;
        world_day_time += (int64_t)ticks; /* both clocks advance together */
        world_last_ms += ticks * WORLD_TICK_MS; /* no drift */
    }

    if (now < time_next_bc_ms)
        return;
    time_next_bc_ms = now + TIME_BROADCAST_MS;
    broadcast_update_time(s);
}

void packets_tick(net_server *s)
{
    uint64_t now = slp_now_ms();

    world_clock_tick(s, now); /* M6: day/night cycle */
    slp_script_tick(now);     /* M7: once-per-second script clock */

    for (conn *c = s->conns; c; ) {
        conn *next = c->next; /* c may die in here; grab the successor first */

        if (c->state == CONN_PLAY && !c->dead && !c->closing) {
            if (c->ka_pending) {
                if (now >= c->ka_deadline_ms) {
                    /*
                     * Unanswered challenge: "Timed out" kick, vanilla text.
                     */
                    slp_log("fd %d: keep-alive unanswered since %llu — kicking",
                            c->fd, (unsigned long long)c->ka_id);
                    send_play_disconnect(c, "{\"text\":\"Timed out\"}");
                }
            } else if (now >= c->ka_next_ms) {
                /*
                 * Time for a fresh challenge. rand() is fine: the id is
                 * never secret (the client echoes it straight back) and
                 * never guessable in any way that matters here.
                 */
                uint64_t id = ((uint64_t)rand() << 33) ^ ((uint64_t)rand() << 1) ^ (uint64_t)rand();
                c->ka_id = id;
                c->ka_pending = true;
                c->ka_deadline_ms = now + KEEPALIVE_TIMEOUT_MS;
                c->ka_next_ms = now + KEEPALIVE_INTERVAL_MS;
                send_keepalive(c, id);
            }
        }

        c = next;
    }
}

/* ---------------- M7: scripting host ---------------- */

/*
 * slp_host_packets — the server side of the script bridge. Every
 * callback is a thin wrapper over the wire machinery in this file;
 * the language core (src/script.c) never touches packets directly.
 * main() registers it at startup when slopcraft.conf has a `script`
 * key; without the key, no script loads and every hook is a no-op.
 *
 * Text cap: script strings can grow without bound (concat chains);
 * the first SLP_SCRIPT_TEXT_MAX chars go on the wire. The client caps
 * chat display at 256 chars anyway, so truncation is cosmetic.
 */
#define SLP_SCRIPT_TEXT_MAX 4096

static void host_log(const char *text)
{
    slp_log("[script] %s", text);
}

/*
 * 0x64 system chat WITHOUT the "<name>" prefix broadcast_chat adds —
 * the say()/msg() shape. dst == NULL: every joined player (say);
 * otherwise one player (msg). Same wire shape as the welcome message
 * in send_join_sequence.
 */
static void send_system_chat(net_server *s, const conn *dst,
                             const char *text)
{
    char esc[6 * SLP_SCRIPT_TEXT_MAX + 32];
    if (!slp_json_escape(text, esc, sizeof esc)) {
        /* unreachable: callers cap at SLP_SCRIPT_TEXT_MAX */
        slp_log("[script] chat text doesn't fit (bug!)");
        return;
    }
    char comp[sizeof esc + 32]; /* the {"text":"..."} wrapper */
    snprintf(comp, sizeof comp, "{\"text\":\"%s\"}", esc);

    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x64);
    wbuf_string(&w, comp);
    wbuf_bool(&w, false); /* regular chat, not an action-bar toast */
    if (w.oom) {
        slp_log("[script] OOM building system chat");
        wbuf_free(&w);
        return;
    }
    if (dst) {
        if (dst->state == CONN_PLAY && !dst->dead && !dst->closing)
            net_conn_send_packet((conn *)dst, w.data, w.len);
    } else {
        for (conn *o = s->conns; o; o = o->next)
            if (o->state == CONN_PLAY && o->joined && !o->dead &&
                !o->closing)
                net_conn_send_packet(o, w.data, w.len);
    }
    wbuf_free(&w);
}

static void host_say(net_server *s, const char *text)
{
    char buf[SLP_SCRIPT_TEXT_MAX + 1];
    snprintf(buf, sizeof buf, "%s", text); /* truncate at the cap */
    send_system_chat(s, NULL, buf);
}

static void host_msg(conn *c, const char *text)
{
    char buf[SLP_SCRIPT_TEXT_MAX + 1];
    snprintf(buf, sizeof buf, "%s", text);
    send_system_chat(c->srv, c, buf);
}

static void host_command(conn *c, const char *cmd)
{
    /* run_command strips a leading '/' itself and applies the full
     * command semantics — /give and /gamemode error messages
     * included, so scripts and players see identical failures. */
    run_command(c, cmd);
}

static void host_teleport(conn *c, double x, double y, double z)
{
    /* 0x3c Position — the join teleport's shape: current rotation,
     * flags 0, a fresh teleport id (the client echoes whatever id we
     * sent in its confirm; handle_play 0x00 matches on it). */
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x3c);
    wbuf_f64(&w, x);
    wbuf_f64(&w, y);
    wbuf_f64(&w, z);
    wbuf_f32(&w, c->yaw);
    wbuf_f32(&w, c->pitch);
    wbuf_i8(&w, 0);
    c->teleport_id++;
    wbuf_varint(&w, c->teleport_id);
    if (w.oom) {
        slp_log("[script] OOM building teleport for '%s'",
                c->player_name);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
    /* Server-side position: BOTH the latest and the relay-delta base.
     * sent_* left stale would make the next MoveEntity relay interpolate
     * from the old spot (a huge quantized delta the client rejects). */
    c->px = c->sent_px = x;
    c->py = c->sent_py = y;
    c->pz = c->sent_pz = z;
    slp_log("[script] teleported '%s' to (%g, %g, %g)",
            c->player_name, x, y, z);
}

static void host_setblock(net_server *s, int x, int y, int z,
                          const char *name)
{
    /* name -> block state: "air" plus the SLP_ITEMS vocabulary (the
     * same table /give and placement use, so script names and placed
     * items can never drift apart). */
    uint32_t state;
    if (strcmp(name, "air") == 0) {
        state = BL_AIR;
    } else {
        state = 0;
        bool found = false;
        for (size_t i = 0; i < sizeof SLP_ITEMS / sizeof SLP_ITEMS[0];
             i++) {
            if (strcmp(SLP_ITEMS[i].name, name) == 0) {
                state = SLP_ITEMS[i].state;
                found = true;
                break;
            }
        }
        if (!found) {
            slp_log("[script] setblock (%d, %d, %d): unknown block "
                    "name '%s' — ignored", x, y, z, name);
            return;
        }
    }
    if (!world_overlay_set(x, y, z, state)) {
        slp_log("[script] setblock (%d, %d, %d) rejected (y out of "
                "range or overlay full)", x, y, z);
        return;
    }
    /* Own audience loop: broadcast_block_update takes a src conn for
     * its log/OOM path, and a script edit has no actor. */
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x0a);
    wbuf_blockpos(&w, x, y, z);
    wbuf_varint(&w, state);
    if (w.oom) {
        slp_log("[script] OOM building setblock update (%d, %d, %d)",
                x, y, z);
        wbuf_free(&w);
        return;
    }
    for (conn *o = s->conns; o; o = o->next)
        if (o->state == CONN_PLAY && o->joined && !o->dead &&
            !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);
    slp_log("[script] setblock (%d, %d, %d) -> %s (state %u)",
            x, y, z, name, state);
}

static void host_kick(conn *c, const char *reason)
{
    char buf[SLP_SCRIPT_TEXT_MAX + 1];
    snprintf(buf, sizeof buf, "%s", reason); /* truncate at the cap */
    char esc[6 * SLP_SCRIPT_TEXT_MAX + 32];
    if (!slp_json_escape(buf, esc, sizeof esc)) {
        slp_log("[script] kick reason doesn't fit (bug!)");
        esc[0] = '\0';
    }
    char comp[sizeof esc + 32];
    snprintf(comp, sizeof comp, "{\"text\":\"%s\"}", esc);
    slp_log("[script] kicking '%s': %s", c->player_name, buf);
    send_play_disconnect(c, comp);
}

static bool host_block_name(uint32_t state, const char **name)
{
    if (state == BL_AIR) {
        *name = "air";
        return true;
    }
    for (size_t i = 0; i < sizeof SLP_ITEMS / sizeof SLP_ITEMS[0]; i++)
        if (SLP_ITEMS[i].state == state) {
            *name = SLP_ITEMS[i].name;
            return true;
        }
    return false; /* script.c falls back to "block#<id>" */
}

const slp_host slp_host_packets = {
    .log = host_log,
    .say = host_say,
    .msg = host_msg,
    .command = host_command,
    .teleport = host_teleport,
    .setblock = host_setblock,
    .kick = host_kick,
    .block_name = host_block_name,
};

/* ---------------- dispatch ---------------- */

void packets_handle(conn *c, const uint8_t *payload, size_t len)
{
    reader r;
    reader_init(&r, payload, len);

    uint32_t id = 0;
    if (!reader_varint(&r, &id)) {
        slp_log("fd %d: packet with malformed ID VarInt — dropping", c->fd);
        net_conn_kill(c);
        return;
    }

    switch (c->state) {
    case CONN_HANDSHAKE:
        handle_handshake(c, &r, id);
        break;
    case CONN_STATUS:
        handle_status(c, &r, id);
        break;
    case CONN_LOGIN:
        switch (id) {
        case 0x00: /* login_start */
            handle_login_start(c, &r);
            break;
        case 0x01: /* encryption_begin: offline mode, we never asked for it */
            send_login_disconnect(c,
                "{\"text\":\"Slopcraft is offline-mode only; encryption was not requested.\"}");
            break;
        case 0x02: /* login_plugin_response: no plugins here */
            slp_log("fd %d: login_plugin_response in offline mode — ignored", c->fd);
            break;
        default:
            slp_log("fd %d: unknown LOGIN packet 0x%02x — dropping", c->fd, id);
            net_conn_kill(c);
            break;
        }
        break;
    case CONN_PLAY:
        handle_play(c, &r, id);
        break;
    }
}
