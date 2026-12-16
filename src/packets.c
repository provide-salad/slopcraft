// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * packets.c — the protocol talk. M1: handshake + server-list ping.
 * M2: login (offline), Join Game, keep-alive. M3: chunk streaming —
 * an initial 5x5 burst around spawn, re-streamed when the player's
 * movement takes them out of the streamed window.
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
 * M3 streams a (2*CHUNK_RADIUS+1)^2 chunk-column window around the
 * player: 2 => a 5x5 island, the milestone's scope. Vanilla's view
 * distance is 10; outside our window the client renders void.
 */
#define CHUNK_RADIUS 2

#define SPAWN_X 8.0
#define SPAWN_Y 65.0
#define SPAWN_Z 8.0
#define TELEPORT_ID 1 /* first teleport; the client echoes this in teleport_confirm */

#define KEEPALIVE_INTERVAL_MS 15000u
#define KEEPALIVE_TIMEOUT_MS 15000u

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
 * entities yet, so a process-wide counter starting at 1 is the honest
 * minimum; M3+ should hand real spawns out of here too.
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
    int entity_id = next_entity_id++;
    wbuf_varint(&w, 0x28);      /* login (Join Game) packet ID */
    wbuf_i32(&w, entity_id);    /* entityId: the player themself — an allocated
                                 * real id, never the null 0 */
    wbuf_bool(&w, false);       /* isHardcore */
    wbuf_u8(&w, 1);             /* gameMode: creative — no hunger/health HUD
                                 * for the server to feed data it can't
                                 * (yet). Abilities below disable flying,
                                 * so creative doesn't float away either. */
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
 * The chunk column containing absolute block coordinate v. Chunks are
 * 16 blocks wide and extend into the negatives, so this is floor(v/16),
 * not truncation: block -1 belongs to chunk -1.
 *
 * Client positions are untrusted input: NaN or a value too large to
 * represent as an int would make the (int) cast below undefined
 * behavior (and a garbage chunk coordinate would stream nonsense).
 * Returns false — and leaves *out untouched — for anything outside
 * (-2^31, 2^31); NaN fails the comparison too, so one check covers
 * both. Callers kill the connection on failure, same policy as a
 * truncated packet.
 */
static bool chunk_of(double v, int *out)
{
    if (!(v > -2147483648.0 && v < 2147483647.0))
        return false;
    int i = (int)(v / 16.0); /* truncation toward zero */
    if (v < 0 && (double)i * 16.0 > v)
        i--; /* ...which is not floor for negatives */
    *out = i;
    return true;
}

/*
 * Make sure the client holds the (2R+1)^2 chunk window around the
 * player's chunk (pcx, pcz). If no window has been streamed yet, or
 * the player's chunk has left the last one, re-center on them and
 * stream every column the old window didn't cover — columns already
 * sent are skipped (the client keeps them; resending is legal but
 * wasteful). The invariant after a re-center: everything within
 * CHUNK_RADIUS of the player's chunk has been sent at least once.
 *
 * The burst goes out as ONE TCP write: vanilla batches chunk sends
 * too, and a 5x5 burst is ~1.2 MB — one queue flush is kinder to the
 * epoll loop than 25 separate ones. Each packet still gets its own
 * length prefix (batch_append) — the same trap as the join batch:
 * hand an unframed pile of packets to net_conn_send and the client
 * reads the first packet's id as a length and desyncs forever.
 */
static void stream_chunks_around(conn *c, int pcx, int pcz)
{
    if (c->chunks_streamed &&
        abs(pcx - c->sent_cx) <= CHUNK_RADIUS &&
        abs(pcz - c->sent_cz) <= CHUNK_RADIUS)
        return; /* player still inside the streamed window */

    wbuf w;   /* the chunk payloads, concatenated */
    wbuf out; /* the same bytes, each packet length-prefixed */
    wbuf_init(&w);
    wbuf_init(&out);
    size_t n = 0;
    for (int dz = -CHUNK_RADIUS; dz <= CHUNK_RADIUS; dz++) {
        for (int dx = -CHUNK_RADIUS; dx <= CHUNK_RADIUS; dx++) {
            int x = pcx + dx;
            int z = pcz + dz;
            if (c->chunks_streamed &&
                abs(x - c->sent_cx) <= CHUNK_RADIUS &&
                abs(z - c->sent_cz) <= CHUNK_RADIUS)
                continue; /* already streamed */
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
    net_conn_send(c, out.data, out.len);
    slp_log("fd %d -> %s chunk burst: %zu chunk(s) around (%d, %d), %zu bytes",
            c->fd, c->chunks_streamed ? "delta" : "initial", n, pcx, pcz, out.len);
    wbuf_free(&w);
    wbuf_free(&out);
    c->sent_cx = pcx;
    c->sent_cz = pcz;
    c->chunks_streamed = true;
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
static void send_join_sequence(conn *c)
{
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
    wbuf_varint(&w, 1);                 /* gamemode: creative, matches Join Game */
    wbuf_bool(&w, true);                /* listed */
    wbuf_varint(&w, 0);                 /* latency */
    wbuf_bool(&w, false);               /* displayName option: absent */
    batch_append(&out, &w, start);

    /* Position (0x3c): the teleport. {f64 x,y,z, f32 yaw, f32 pitch,
     * i8 flags, varint teleportId}. flags=0 — capture-proven, vanilla
     * sends 0 here too. Remember the teleport id so the client's
     * teleport_confirm can match it in handle_play(). */
    start = w.len;
    c->teleport_id = TELEPORT_ID;
    wbuf_varint(&w, 0x3c);
    wbuf_f64(&w, SPAWN_X);
    wbuf_f64(&w, SPAWN_Y);
    wbuf_f64(&w, SPAWN_Z);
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
     * flags 0: not flying, flying not allowed, nothing invulnerable —
     * the client renders and (in creative) falls without dying; there
     * are no chunks to land on anyway until M3. Speeds 0.0/0.0 are what
     * vanilla sends; actual movement comes from attributes, not this. */
    start = w.len;
    wbuf_varint(&w, 0x34);
    wbuf_i8(&w, 0);
    wbuf_f32(&w, 0.0f);
    wbuf_f32(&w, 0.0f);
    batch_append(&out, &w, start);

    if (w.oom || out.oom) {
        slp_log("fd %d: OOM building join sequence", c->fd);
        wbuf_free(&w);
        wbuf_free(&out);
        net_conn_kill(c);
        return;
    }
    net_conn_send(c, out.data, out.len);
    slp_log("fd %d -> join sequence (%zu bytes: difficulty+player_info+position+time+abilities, teleport id %u)",
            c->fd, out.len, c->teleport_id);
    wbuf_free(&w);
    wbuf_free(&out);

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
     * M3: the initial chunk burst — the 5x5 window around the spawn
     * chunk. Deliberately OUTSIDE the batch above: test_m2_login.py
     * reads that batch strictly packet by packet, and the client
     * accepts chunk packets arriving any time after Join Game.
     */
    if (!c->dead) {
        int scx, scz;
        chunk_of(SPAWN_X, &scx); /* compile-time constants: cannot fail */
        chunk_of(SPAWN_Z, &scz);
        stream_chunks_around(c, scx, scz);
    }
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
 * teleport_confirm, keep_alive, and the movement packets (0x14/0x15 —
 * M3 streams chunks off the position they carry); the rest get
 * length-framed (net.c already did that) and ignored. Field-level
 * parsing lands when the feature does (M4+: chat, settings, digging).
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

    case 0x14: { /* position {f64 x, f64 y, f64 z, bool on_ground} */
        double x, y, z;
        uint8_t on_ground;
        if (!reader_f64(r, &x) || !reader_f64(r, &y) ||
            !reader_f64(r, &z) || !reader_u8(r, &on_ground)) {
            slp_log("fd %d: malformed position — dropping", c->fd);
            net_conn_kill(c);
            return;
        }
        (void)y;
        (void)on_ground; /* M3 only cares WHERE the player is */
        int pcx, pcz;
        if (!chunk_of(x, &pcx) || !chunk_of(z, &pcz)) {
            slp_log("fd %d: position out of bounds (x=%g z=%g) — killing",
                    c->fd, x, z);
            net_conn_kill(c);
            return;
        }
        stream_chunks_around(c, pcx, pcz);
        break;
    }

    case 0x15: { /* position_look {f64 x, y, z, f32 yaw, f32 pitch, bool on_ground} */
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
        (void)y;
        (void)yaw;
        (void)pitch;
        (void)on_ground; /* M3 only cares WHERE the player is */
        int pcx, pcz;
        if (!chunk_of(x, &pcx) || !chunk_of(z, &pcz)) {
            slp_log("fd %d: position_look out of bounds (x=%g z=%g) — killing",
                    c->fd, x, z);
            net_conn_kill(c);
            return;
        }
        stream_chunks_around(c, pcx, pcz);
        break;
    }

    case 0x04: /* chat_command */
    case 0x05: /* chat_message */
    case 0x06: /* chat_session_update */
    case 0x07: /* client_command */
    case 0x08: /* settings */
    case 0x0c: /* close_window */
    case 0x16: /* look — no position, nothing to stream */
    case 0x17: /* flying */
    case 0x1d: /* block_dig */
    case 0x1e: /* entity_action */
    case 0x20: /* pong (in-play ping) */
    case 0x28: /* held_item_slot */
    case 0x2b: /* set_creative_slot */
    case 0x2f: /* arm_animation */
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
        slp_log("fd %d: unknown play packed 0x%02x - disconnecting", c->fd, id);
	send_play_disconnect(c, "{\"text\":\"Slopcraft doesn't understand that packet yet (M2).\"}");
	break;
    }
    }
}

/* ---------------- tick: keep-alive pump ---------------- */

void packets_tick(net_server *s)
{
    uint64_t now = slp_now_ms();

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
