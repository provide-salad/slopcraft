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
 * Everything is offline-mode only: no auth, no keys, no Mojang session.
 * M38 adds OPTIONAL login encryption (config "encryption", default off):
 * when on, the server mints a 1024-bit RSA keypair at startup, sends an
 * Encryption Request on login_start, and wraps everything after Login
 * Success in one continuous AES-128-CFB8 stream (key = IV = the 16-byte
 * shared secret). The crypto itself lives in crypto.c; the only other
 * crypto near this file is MD5 for the vanilla-compatible offline UUIDs
 * (md5.c) — offline UUIDs are minted whether encryption is on or off.
 */
#include "packets.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "chunk.h"
#include "config.h"
#include "crypto.h" /* M38: RSA keypair, PKCS#1 decrypt, CFB8 streams */
#include "dimension_codec.h"
#include "favicon.h"
#include "md5.h"
#include "net.h"
#include "protocol.h"
#include "script.h"
#include "script_engine.h" /* M12: slp_request_reload (/reload) */
#include "store.h"         /* M15: persistent storage */
#include "world_overlay.h"
#include "player_store.h"  /* Track D2: per-player persistence */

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
 * the single-client tests pin it. (Track A: seeded worlds replace the
 * flat-slot walkability with a terrain-aware search — see
 * seeded_spawn_find — and center the join burst on the player's own
 * spawn chunk.)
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

/*
 * Track A spawn search (seeded worlds only): the first dry, tree-free
 * column in expanding squares around (bx, bz), radius 0..24. "Dry" means
 * the terrain surface is at or above sea level (h == sea level is the
 * beach band — standable sand at the water's edge). The player lands one
 * block above the surface (feet on the block top — the same convention
 * as SPAWN_Y = 65 over grass at 64). Trunk columns are skipped so nobody
 * spawns inside an oak. Returns false when no land is found within the
 * radius — the caller then drops the player at sea level + 1 (a swim)
 * and logs it. Flat worlds never call this.
 */
static bool seeded_spawn_find(int bx, int bz, int *ox, int *oy, int *oz)
{
    for (int r = 0; r <= 24; r++) {
        for (int dz = -r; dz <= r; dz++) {
            for (int dx = -r; dx <= r; dx++) {
                int x = bx + dx, z = bz + dz;
                int h = world_terrain_height(x, z);
                if (h < WORLD_SEA_LEVEL)
                    continue; /* water */
                if (world_column_has_tree(x, z))
                    continue; /* don't spawn inside a trunk */
                *ox = x;
                *oy = h + 1;
                *oz = z;
                return true;
            }
        }
    }
    return false;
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

static bool json_valid(const char *s); /* defined below (the chat_raw gate) */

/*
 * The STATUS 0x00 response payload sender — one wire shape for both
 * the built-in default and a script-claimed JSON (M32): varint 0x00
 * + the JSON string, verbatim. A claimed JSON is validated by the
 * caller before it gets here (a script string bug must never reach a
 * client — the chat_raw precedent); this function only frames bytes.
 */
static void send_status_payload(conn *c, const char *json, size_t jsonlen)
{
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
                c->fd, (int)jsonlen, w.len);
    }
    wbuf_free(&w);
}

/*
 * The built-in default response: the config MOTD + the fixed favicon.
 * BYTE-EXACT — this is what M1..M31 served on the wire, and M32's
 * script claim must not move these bytes when nothing claims.
 *
 * 1.20.1 server-list JSON. "online" counts live TCP connections —
 * a placeholder until player entities are real (M3+). MOTD and the
 * player cap come from the config file (slp_cfg); the MOTD is plain
 * text there, so JSON-escape it before it goes anywhere near this
 * snprintf — a quote in the config would otherwise shred the JSON.
 */
static void send_status_response(conn *c)
{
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

    send_status_payload(c, json, (size_t)n);
}

static void handle_status(conn *c, reader *r, uint32_t id)
{
    switch (id) {
    case 0x00: { /* status request: empty body */
        /*
         * M32: the script gets first shot at the response — the status
         * event fires here, and the first handler returning a string
         * claims the JSON. The claim is validated before it goes
         * anywhere near the wire; invalid or absent claims fall open
         * to the built-in default, byte-for-byte what M1..M31 served.
         * The ping (0x01 below) stays mechanical: the nonce echo is
         * byte-exact C, nothing a script can own.
         */
        const char *claimed = slp_script_status();
        if (claimed != NULL && json_valid(claimed)) {
            send_status_payload(c, claimed, strlen(claimed));
        } else {
            if (claimed != NULL)
                slp_log("fd %d: script claimed invalid status JSON — "
                        "serving the built-in default", c->fd);
            send_status_response(c);
        }
        break;
    }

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
static void finish_login(conn *c);       /* M38: Set Compression + Login Success + join */
static void send_encryption_request(conn *c); /* M38: login 0x01 Encryption Request */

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
     * Save the player identity EARLY: the M38 encryption handshake
     * (Encryption Request -> Encryption Response) runs BEFORE Login
     * Success, and finish_login + the join sequence need the name/uuid/
     * gamemode regardless of which path runs.
     */
    offline_uuid(name, c->player_uuid);
    /* name_len is 1..16 (validated above), player_name is 17 bytes: exact fit. */
    memcpy(c->player_name, name, name_len);
    c->player_name[name_len] = '\0';
    c->gamemode = slp_cfg.gamemode; /* M6: /gamemode can change it later */

    if (slp_cfg.encryption) {
        /*
         * M38: send the Encryption Request (login 0x01) and wait for the
         * client's Encryption Response. Set Compression + Login Success
         * fire from finish_login once the shared secret is installed. The
         * request goes out in PLAINTEXT (c->encrypted is still false).
         */
        send_encryption_request(c);
        return;
    }
    finish_login(c);
}

/*
 * M38: Encryption Request (login 0x01, S->C — "encryption_begin" in the
 * minecraft-data naming) = {serverId: string, publicKey: buffer,
 * verifyToken: buffer}. serverId is "" since 1.7.x (capture-proven).
 * publicKey is the 162-byte SPKI DER; verifyToken is 4 random bytes the
 * client must echo back in its Encryption Response. Goes out in PLAINTEXT
 * (c->encrypted is still false at this point).
 */
static void send_encryption_request(conn *c)
{
    if (!slp_rand_bytes(c->enc_token, sizeof c->enc_token)) {
        slp_log("fd %d: RNG failure building Encryption Request — dropping", c->fd);
        net_conn_kill(c);
        return;
    }
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x01);                              /* login Encryption Request packet ID */
    wbuf_string(&w, "");                                /* serverId = "" */
    wbuf_varint(&w, (uint32_t)slp_rsa_global.der_len);  /* publicKey buffer length */
    wbuf_bytes(&w, slp_rsa_global.der, slp_rsa_global.der_len);
    wbuf_varint(&w, (uint32_t)sizeof c->enc_token);     /* verifyToken buffer length */
    wbuf_bytes(&w, c->enc_token, sizeof c->enc_token);
    if (w.oom) {
        slp_log("fd %d: OOM building Encryption Request", c->fd);
        wbuf_free(&w);
        net_conn_kill(c);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
    c->enc_pending = true;
    slp_log("fd %d -> sent Encryption Request (awaiting Encryption Response)", c->fd);
}

/*
 * M38: the second half of login — Set Compression (if enabled) + Login
 * Success + PLAY + join. Runs once per connection: either immediately
 * (plaintext path, encryption off) or after the shared secret is installed
 * (encryption path). With encryption on, everything here goes out through
 * net_conn_send's CFB8 encryptor; with it off, plaintext as before.
 */
static void finish_login(conn *c)
{
    /*
     * Set Compression (login 0x03): VANILLA's exact behavior — the packet
     * is sent ONLY when compression is enabled (threshold >= 0). At -1
     * ("never compress") vanilla sends NO packet at all, and neither do
     * we (aligned 2026-12-19: the pre-alignment build always sent the
     * 5-byte VarInt ff ff ff ff 0f — client-harmless, but a byte-level
     * divergence from vanilla at the default config; see QUESTIONS.md).
     * The packet itself always goes out uncompressed (c->compressed is
     * still false here); every packet after the flip carries the 1.20.1
     * compressed framing (net.c's packet_block). GOTCHA kept for the
     * >= 0 path: the threshold is a FULL 32-bit VarInt — writing fewer
     * bits misparses on real clients (the old 28-bit 0x0FFFFFFF typo).
     */
    if (slp_cfg.compression_threshold >= 0) {
        wbuf w;
        wbuf_init(&w);
        wbuf_varint(&w, 0x03);                      /* login Set Compression packet ID */
        wbuf_varint(&w, (uint32_t)slp_cfg.compression_threshold);
        if (w.oom) {
            slp_log("fd %d: OOM building Set Compression", c->fd);
            wbuf_free(&w);
            net_conn_kill(c);
            return;
        }
        net_conn_send_packet(c, w.data, w.len);
        wbuf_free(&w);
        c->compressed = true;   /* M11: everything from here on is framed */
    }

    /* Login Success (login 0x02) = {uuid: 16 raw bytes, username: string,
     * properties: array}. Empty properties array = varint 0. */
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x02);
    wbuf_uuid(&w, c->player_uuid);
    wbuf_string(&w, c->player_name);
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
            c->fd, c->player_name, c->player_uuid[0], c->player_uuid[1],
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

/*
 * M38: the client's Encryption Response (login 0x01, C->S, "encryption_begin")
 * = {sharedSecret: buffer, verifyToken: buffer}. The client RSA-encrypts
 * the 16-byte shared secret and the 4-byte verify token SEPARATELY (two
 * PKCS#1 v1.5 public-key ops — minecraft-protocol/src/client/encrypt.js),
 * so each buffer is a 128-byte ciphertext (the RSA-1024 key size). We
 * decrypt both, check the token echo against what we sent, install the
 * secret as the AES key = IV for both CFB8 streams, flip `encrypted`, and
 * finish login. Any violation is a kick, exactly like vanilla.
 */
static void handle_encryption_response(conn *c, reader *r)
{
    if (!c->enc_pending) {
        slp_log("fd %d: Encryption Response without an Encryption Request — dropping",
                c->fd);
        send_login_disconnect(c, "{\"text\":\"Internal server error.\"}");
        return;
    }

    /*
     * Each buffer is read with reader_string (VarInt len + raw bytes): the
     * copy is a plain memcpy so embedded NULs in the binary ciphertext
     * survive; the trailing NUL reader_string appends sits past the 128
     * bytes we hand to the RSA decryptor. The ciphertext must be exactly
     * the key size (128) — anything else is a protocol violation.
     */
    char secret_cipher[129], token_cipher[129];
    size_t slen = 0, tlen = 0;
    if (!reader_string(r, secret_cipher, sizeof secret_cipher, &slen) || slen != 128 ||
        !reader_string(r, token_cipher, sizeof token_cipher, &tlen) || tlen != 128) {
        slp_log("fd %d: malformed Encryption Response — dropping", c->fd);
        send_login_disconnect(c, "{\"text\":\"Internal server error.\"}");
        return;
    }

    uint8_t secret[16], token[4];
    size_t secret_len = 0, token_len = 0;
    /* msg_cap is the destination buffer size; *mlen comes back as the
     * decrypted message length (the capacity is a SEPARATE parameter —
     * folding it into *mlen was the footgun that made this path reject
     * every valid secret: *mlen started at 0, so 16 > 0 failed). */
    if (!slp_rsa1024_pkcs1_decrypt(&slp_rsa_global, (const uint8_t *)secret_cipher,
                                   128, secret, sizeof secret, &secret_len) || secret_len != 16) {
        slp_log("fd %d: Encryption Response shared secret failed to decrypt — dropping",
                c->fd);
        send_login_disconnect(c, "{\"text\":\"Internal server error.\"}");
        return;
    }
    if (!slp_rsa1024_pkcs1_decrypt(&slp_rsa_global, (const uint8_t *)token_cipher,
                                   128, token, sizeof token, &token_len) || token_len != 4) {
        slp_log("fd %d: Encryption Response verify token failed to decrypt — dropping",
                c->fd);
        send_login_disconnect(c, "{\"text\":\"Internal server error.\"}");
        return;
    }
    if (memcmp(token, c->enc_token, sizeof c->enc_token) != 0) {
        slp_log("fd %d: Encryption Response verify token echo mismatch — dropping",
                c->fd);
        send_login_disconnect(c, "{\"text\":\"Internal server error.\"}");
        return;
    }

    /* Install the shared secret: AES key = IV = secret, both CFB8 streams. */
    cfb8_init(&c->enc_out, secret);
    cfb8_init(&c->enc_in, secret);
    c->encrypted = true;
    c->enc_pending = false;
    slp_log("fd %d -> encryption enabled (shared secret installed)", c->fd);

    finish_login(c);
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
 * M23 (Track B): the spawned-mob registry. M17b's spawn broadcast a
 * spawn_entity (0x01) but tracked nothing — a spawned mob lived only in
 * the clients' heads until the server restarted, and there was no way
 * to remove it. Track B v1 records every spawn here so destroy can
 * remove it (RemoveEntities 0x3e — the same wire the player-leave
 * broadcast uses, and the shape the 2026-12-21 capture proved vanilla
 * sends for spawned-mob removal) and so later Track B units (wander
 * movement, late-join re-send) can read a mob's id/type/position.
 *
 * Toy scale: an intrusive linked list, one node per live mob, ids from
 * the same process-wide counter players use (next_entity_id), so a mob
 * id and a player id can never collide. v1 mobs do not persist — a
 * restart starts with an empty registry (the Track D persistence units
 * cover blocks + player data, not mobs). The list head is a static
 * global; nodes are malloc'd at spawn and free'd at destroy, so the
 * only memory that outlives a mob is the handful of nodes still live at
 * shutdown (reachable through g_mobs — LeakSanitizer does not flag
 * still-reachable memory).
 */
typedef struct mob {
    int32_t entity_id;   /* the id every client tracks the mob by */
    int32_t type;        /* entity-registry id (the 0x01 type varint) */
    /*
     * M24: x/y/z are the RUNNING position — they start at the spawn
     * position (the 0x01 xyz f64s) and advance one wander step at a time.
     * They double as the move-relay delta base: move_delta_q(last_sent,
     * cur) reads them as "last sent", and each step re-anchors them to the
     * new spot. y never moves (a toy mob walks the ground plane).
     */
    double  x, y, z;
    int     heading;     /* M24: axis-aligned wander heading, 0..3 (see
                          * mob_wander_tick for the axis + yaw mapping) */
    int     turn_count;  /* M24: steps taken since the last 90° turn */
    /*
     * M40: the quantized head-yaw byte last emitted for this mob via a
     * 0x42 relay (spawn-initialized to 0 = the spawn yaw, which the
     * 0x01 carries zeroed). Wander turns keep M24's unconditional
     * emission and record their byte here; the chase 0x42 rides only
     * when the compass byte differs from this, so a chase that begins
     * after a wander turn still snaps the head to the new facing.
     */
    int8_t  last_head_q;
    struct mob *next;
} mob;

static mob *g_mobs;      /* server-wide mob registry; newest at the head */

/*
 * M36: the fake-player registry — "minecraft:player" entities with no
 * client attached. A fake player is NOT a conn: it has no socket, no
 * inventory, no chunk window, and it never fires the join/leave script
 * events. It is a script-owned player-shaped entity that rides the
 * capture-proven PRESENCE path (the same 0x3a + 0x03 + 0x52 + 0x6a +
 * 0x2b sequence send_player_present builds for real players — the
 * 2026-12-22 two-client capture against 25599 proved players never ride
 * spawn_entity 0x01), so every client renders it as a player.
 *
 * Toy scale: an intrusive linked list, one node per live fake player,
 * ids from the same process-wide counter players and mobs use
 * (next_entity_id), so a fake-player id can never collide with a player
 * or mob id. The offline UUID is minted from the name (offline_uuid,
 * md5.c) — stable per name, exactly like a real offline player's — so
 * the client's uuid->entity mapping is consistent. v1 fake players do
 * not persist (a restart starts empty, like mobs). Nodes are malloc'd
 * at spawn and free'd at despawn; the handful still live at shutdown
 * are reachable through g_fake_players (LeakSanitizer does not flag
 * still-reachable memory).
 *
 * sent_* is the move-relay delta base (VecDeltaCodec semantics, the
 * same fields a conn carries for its own MoveEntity relays); on_ground
 * starts true (a fake player stands on the ground plane in v1).
 */
typedef struct fake_player {
    int32_t  entity_id;          /* the id every client tracks it by */
    uint8_t  uuid[16];           /* offline UUID minted from the name */
    char     name[17];           /* username, <= 16 chars + NUL */
    double   px, py, pz;         /* current position */
    float    yaw, pitch;         /* current rotation (degrees) */
    double   sent_px, sent_py, sent_pz;   /* move-relay delta base */
    int8_t   sent_yaw_q, sent_pitch_q;    /* rotation bytes last relayed */
    uint8_t  on_ground;          /* current ground flag (v1: always 1) */
    uint8_t  sent_on_ground;     /* ground flag last relayed */
    int      gamemode;           /* player_info gamemode byte (v1: 1) */
    int32_t  held_item;          /* registry item id; -1 = empty hand */
    int      held_count;         /* held stack size (0 when empty) */
    struct fake_player *next;
} fake_player;

static fake_player *g_fake_players; /* server-wide; newest at the head */

/*
 * M37: the demo registry — named timelines of fake-player operations that
 * can be recorded and played back. A demo is a script-owned "recording":
 * while a demo is being recorded (demo_record), every fake-player
 * operation the script performs (spawn / move / set_hand / despawn) is
 * captured into the demo in order; demo_play(name) later re-executes that
 * timeline, so a choreography recorded once can be replayed (to any
 * audience, at any time) without re-running the script.
 *
 * Toy scale, same model as the mob / fake-player registries: intrusive
 * linked lists, in-memory only (a restart starts empty — persistence is a
 * documented follow-up, like mobs/fake players). Playback rides the
 * capture-proven M36 fake-player wire verbatim (presence 0x3a+0x03+...,
 * move 0x2b/0x2c/0x2d+0x42, hand 0x55, despawn 0x39+0x3e), so a replayed
 * demo is byte-identical to the live operations it recorded. Ops carry the
 * fake player's NAME (not its entity id) — playback resolves name -> the
 * live fake player in g_fake_players, which sidesteps entity-id churn
 * between record and play. Node memory is malloc'd at record and free'd at
 * delete; the handful still live at shutdown are reachable through g_demos.
 */
#define DEMO_NAME_MAX 32

typedef struct demo_op {
    int    type;                    /* 0 spawn, 1 move, 2 hand, 3 despawn */
    char   name[17];                /* fake-player username (<= 16 + NUL) */
    double x, y, z, yaw, pitch;     /* spawn / move placement + look */
    char   item[17];                /* hand: SLP_ITEMS vocabulary name */
    int    count;                   /* hand: stack size (0 = empty hand) */
    struct demo_op *next;
} demo_op;

/*
 * M42: a REAL recording's per-player movement path. One sample per real
 * movement packet (0x14 position / 0x15 position_look / 0x16 rotation /
 * 0x17 status), timestamped relative to recording start; consecutive
 * IDENTICAL states are dropped (a standing player records nothing). t_ms
 * is the sample's offset from the demo's start_ms, so playback replays
 * the motion at the recorded cadence without the recording's absolute
 * offset. on_ground is carried for faithfulness (the ghost adopts it).
 */
typedef struct demo_sample {
    double x, y, z;
    float  yaw, pitch;
    uint8_t on_ground;
    uint32_t t_ms;                  /* ms since the demo's start_ms */
    struct demo_sample *next;
} demo_sample;

/*
 * M43: a recorded real-player EVENT — a non-movement action the player
 * performed while a real demo (kind 1) was recording: a chat message, an
 * arm swing, a held-item switch, or a block-op swing. t_ms is the offset
 * from the demo's start_ms, like demo_sample. Unlike movement samples,
 * events are NEVER dropped (a chat or swing always matters). They ride the
 * ghost's playback: the ghost chats / swings / switches hand at the
 * recorded cadence, over the capture-proven chat (0x64) / Animate (0x04) /
 * SetEquipment (0x55) wire.
 */
typedef struct demo_event {
    int       type;                 /* 0 chat, 1 swing, 2 hand, 3 block_swing */
    uint32_t  t_ms;
    char      text[257];            /* chat: trimmed message (<= 256 chars) */
    uint8_t   hand;                 /* swing: 0 main / 1 off */
    char      item[17];             /* hand: SLP_ITEMS name ("" = empty hand) */
    int       count;                /* hand: stack size (0 = empty hand) */
    struct demo_event *next;
} demo_event;

typedef struct demo_player_path {
    char   name[17];                /* the recorded player's username */
    demo_sample *head;              /* oldest sample at the head */
    demo_sample *tail;              /* newest sample (append is O(1)) */
    demo_event  *ev_head;           /* M43: event timeline, oldest first */
    demo_event  *ev_tail;           /* newest event (append is O(1)) */
    /* M43: position anchor — the player's state at the moment their path
     * was opened (first movement sample OR first event). Event-only paths
     * have no movement samples, so playback spawns the ghost HERE; paths
     * with samples anchor on their first sample instead (same moment). */
    double   ax, ay, az;
    float    ayaw, apitch;
    struct demo_player_path *next;
} demo_player_path;

typedef struct demo {
    char   name[DEMO_NAME_MAX + 1]; /* demo name */
    int    kind;                    /* 0 = fake-op timeline (M37),
                                     * 1 = real-player paths (M42) */
    demo_op *ops;                   /* kind 0: op timeline, oldest first */
    demo_player_path *paths;        /* kind 1: per-player paths */
    uint64_t start_ms;              /* kind 1: recording start (slp_now_ms) */
    struct demo *next;
} demo;

static demo *g_demos;      /* server-wide; newest at the head */
static demo *g_recording;  /* demo currently being recorded; NULL = off */

/*
 * M42: ghost playback state. One node per ghost fake player walked by a
 * real recording's playback. `t0` anchors the sample times to the FIRST
 * sample (so the ghost starts at the recorded player's first position and
 * walks the recorded gaps from there); `next_ms` is when `cur->next` is
 * due. ghost_playback_tick (packets_tick) advances each ghost to every
 * sample whose time has come, then despawns it when the path ends.
 */
typedef struct ghost_play {
    demo       *demo;               /* the demo being played (same-demo guard) */
    fake_player *ghost;             /* the spawned ghost (in g_fake_players) */
    demo_sample *cur;               /* the sample the ghost is standing at */
    uint64_t   start_ms;            /* playback start (slp_now_ms) */
    uint64_t   t0;                  /* anchor = first sample's t_ms */
    uint64_t   next_ms;             /* when cur->next is due */
    int        done;                /* the ghost reached the last sample */
    demo_event *ev;                 /* M43: the next event to replay */
    int        ev_done;             /* M43: every recorded event replayed */
    struct ghost_play *next;
} ghost_play;

static ghost_play *g_ghost_plays;   /* server-wide; active ghost walkings */

/* M42: ghost_playback_tick is defined down with the ghost-playback
 * machinery but is called from packets_tick (earlier in the file) —
 * forward-declare so packets_tick can ride it on the ~150 ms wake-up. */
static void ghost_playback_tick(net_server *s, uint64_t now);

/*
 * M37 helpers: demo lookup + op recording. The recording hook (M37) is a
 * no-op when no demo is being recorded (g_recording == NULL), so the M36
 * fake-player host functions behave IDENTICALLY outside a recording —
 * backward-compatible by construction (the M36 wire tests never record,
 * so their bytes never change).
 */

/* The newest live fake player with this name (registry head-first). Playback
 * resolves an op's fake-player name to the live entity this way, which
 * sidesteps entity-id churn between record and play. */
static fake_player *fake_player_by_name(const char *name)
{
    for (fake_player *fp = g_fake_players; fp; fp = fp->next)
        if (strcmp(fp->name, name) == 0)
            return fp;
    return NULL;
}

static demo *find_demo(const char *name)
{
    for (demo *d = g_demos; d; d = d->next)
        if (strcmp(d->name, name) == 0)
            return d;
    return NULL;
}

static void demo_op_free_all(demo *d)
{
    demo_op *op = d->ops;
    while (op) {
        demo_op *next = op->next;
        free(op);
        op = next;
    }
    d->ops = NULL;
}

/* Append an op at the TAIL so record order == playback order. Best-effort:
 * an OOM drops the op (logged), the demo keeps its prior ops — recording
 * never aborts the operation it is capturing. */
static void demo_op_append(demo *d, const demo_op *op)
{
    demo_op *node = malloc(sizeof *node);
    if (!node) {
        slp_log("[script] OOM recording demo op for '%s'", d->name);
        return;
    }
    *node = *op;
    node->next = NULL;
    if (!d->ops) {
        d->ops = node;
        return;
    }
    demo_op *t = d->ops;
    while (t->next)
        t = t->next;
    t->next = node;
}

/* Capture one fake-player operation into the active demo. No-op when not
 * recording, and no-op unless the active recording is a FAKE-OP demo
 * (kind 0) — a real recording (kind 1) stores per-player paths, not ops,
 * so a fake-player op fired during real playback/recording must never
 * leak into it. type: 0 spawn, 1 move, 2 hand, 3 despawn. `item`/`count`
 * are only meaningful for type 2 (the SLP_ITEMS NAME is stored, not the
 * resolved id — playback re-resolves it through the same registry). */
static void demo_record_op(int type, const char *name,
                           double x, double y, double z,
                           double yaw, double pitch,
                           const char *item, int count)
{
    if (!g_recording || g_recording->kind != 0)
        return;
    demo_op op;
    op.type = type;
    snprintf(op.name, sizeof op.name, "%s", name);
    op.x = x;
    op.y = y;
    op.z = z;
    op.yaw = yaw;
    op.pitch = pitch;
    snprintf(op.item, sizeof op.item, "%s", item ? item : "");
    op.count = count;
    op.next = NULL;
    demo_op_append(g_recording, &op);
}

/* Free a real recording's per-player paths (samples + events + path
 * nodes). */
static void demo_paths_free_all(demo *d)
{
    demo_player_path *p = d->paths;
    while (p) {
        demo_player_path *pn = p->next;
        demo_sample *s = p->head;
        while (s) {
            demo_sample *sn = s->next;
            free(s);
            s = sn;
        }
        /* M43: the event timeline rides the same path node. */
        demo_event *e = p->ev_head;
        while (e) {
            demo_event *en = e->next;
            free(e);
            e = en;
        }
        free(p);
        p = pn;
    }
    d->paths = NULL;
}

/* The recorded player's path in a demo, or NULL. O(n) list walk (toy
 * scale, same model as the rest of the registries). */
static demo_player_path *demo_find_path(demo *d, const char *name)
{
    for (demo_player_path *p = d->paths; p; p = p->next)
        if (strcmp(p->name, name) == 0)
            return p;
    return NULL;
}

/*
 * Append one real-movement sample at the path's TAIL (O(1) via the tail
 * pointer) so record order == playback order. Consecutive IDENTICAL
 * states are dropped — a standing/looking player records nothing, which
 * keeps the path bounded by actual motion. Best-effort: an OOM drops the
 * sample (logged), the demo keeps its prior samples — recording never
 * aborts the player's movement.
 */
static void demo_sample_append(demo_player_path *p, const demo_sample *s)
{
    if (p->tail &&
        p->tail->x == s->x && p->tail->y == s->y && p->tail->z == s->z &&
        p->tail->yaw == s->yaw && p->tail->pitch == s->pitch &&
        p->tail->on_ground == s->on_ground)
        return; /* identical to the last sample: standing still */
    demo_sample *node = malloc(sizeof *node);
    if (!node) {
        slp_log("[demo] OOM recording sample for '%s'", p->name);
        return;
    }
    *node = *s;
    node->next = NULL;
    if (!p->head) {
        p->head = p->tail = node;
        return;
    }
    p->tail->next = node;
    p->tail = node;
}

/*
 * M43: append one recorded EVENT at the path's TAIL (O(1) via the tail
 * pointer) so record order == playback order. Unlike movement samples,
 * events are NEVER dropped. Best-effort: an OOM drops the event (logged),
 * the demo keeps its prior events — recording never aborts a player's
 * action.
 */
static void demo_event_append(demo_player_path *p, const demo_event *e)
{
    demo_event *node = malloc(sizeof *node);
    if (!node) {
        slp_log("[demo] OOM recording event for '%s'", p->name);
        return;
    }
    *node = *e;
    node->next = NULL;
    if (!p->ev_head) {
        p->ev_head = p->ev_tail = node;
        return;
    }
    p->ev_tail->next = node;
    p->ev_tail = node;
}

/*
 * M43: the recorded player's path in the active real recording, created
 * on first sight (movement OR event) so a player who only chats/swings
 * still gets a path. Returns NULL when no real recording (kind 1) is
 * active or the player is ineligible (not joined / dead / closing /
 * unnamed). Shared by demo_record_player_sample and the event hooks.
 */
static demo_player_path *demo_real_path(conn *c)
{
    if (!g_recording || g_recording->kind != 1)
        return NULL;
    if (c->state != CONN_PLAY || !c->joined || c->dead || c->closing)
        return NULL;
    if (!c->player_name[0])
        return NULL;
    demo_player_path *p = demo_find_path(g_recording, c->player_name);
    if (!p) {
        p = malloc(sizeof *p);
        if (!p) {
            slp_log("[demo] OOM opening a path for '%s'", c->player_name);
            return NULL;
        }
        snprintf(p->name, sizeof p->name, "%s", c->player_name);
        p->head = p->tail = NULL;
        p->ev_head = p->ev_tail = NULL;
        /* M43: anchor the path on the player's state at first sight —
         * event-only playback spawns the ghost here. */
        p->ax = c->px;
        p->ay = c->py;
        p->az = c->pz;
        p->ayaw = c->yaw;
        p->apitch = c->pitch;
        p->next = g_recording->paths;
        g_recording->paths = p;
    }
    return p;
}

/*
 * M42: capture one REAL player's movement state into the active real
 * recording. Called from the movement handlers (0x14/0x15/0x16/0x17)
 * after the conn's tracked state is updated. No-op unless the active
 * recording is a real demo (kind 1). The sample carries the conn's
 * current position/rotation/ground state, timestamped relative to the
 * demo's start_ms. Only joined, live, non-closing players are captured.
 */
static void demo_record_player_sample(conn *c)
{
    demo_player_path *p = demo_real_path(c);
    if (!p)
        return;
    demo_sample s;
    s.x = c->px;
    s.y = c->py;
    s.z = c->pz;
    s.yaw = c->yaw;
    s.pitch = c->pitch;
    s.on_ground = c->on_ground;
    uint64_t now = slp_now_ms();
    s.t_ms = (uint32_t)(now >= g_recording->start_ms
                            ? now - g_recording->start_ms : 0);
    demo_sample_append(p, &s);
}

/*
 * M43: record one real-player EVENT (chat / swing / held-item / block-op
 * swing) into the active real recording, timestamped relative to the
 * demo's start_ms like a movement sample. No-op unless a real recording
 * (kind 1) is active and the player is eligible. `text` is the chat
 * message (type 0); `hand` the swing hand (types 1/3); `item`/`count` the
 * held stack (type 2, "" / 0 = empty hand).
 */
static void demo_record_player_event(conn *c, int type, const char *text,
                                   uint8_t hand, const char *item, int count)
{
    demo_player_path *p = demo_real_path(c);
    if (!p)
        return;
    demo_event e;
    e.type = type;
    uint64_t now = slp_now_ms();
    e.t_ms = (uint32_t)(now >= g_recording->start_ms
                            ? now - g_recording->start_ms : 0);
    snprintf(e.text, sizeof e.text, "%s", text ? text : "");
    e.hand = hand;
    snprintf(e.item, sizeof e.item, "%s", item ? item : "");
    e.count = count;
    demo_event_append(p, &e);
}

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
 * Every packet in a batched TCP write needs its own VarInt length prefix
 * — that's the whole rule, don't get clever with it. M11: when the
 * connection is compressed, net_conn_append_packet wraps each packet per
 * the wire rule (dataLen-0 raw marker or VarInt len + zlib) before the
 * outer prefix, so the batch stays a concatenation of independently
 * framed packets — exactly what the client's stream decoder expects.
 */
static void batch_append(conn *c, wbuf *batch, const wbuf *w, size_t start)
{
    net_conn_append_packet(c, batch, w->data + start, w->len - start);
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
 * R = c->view_radius around chunk (pcx, pcz). Stream every column the
 * player's CURRENT window needs that the previously streamed window
 * didn't cover — columns already sent are skipped (the client keeps
 * them; resending is legal but wasteful). The skip-set is the PREVIOUS
 * window at the radius it actually went out at (sent_radius), which is
 * what makes a render-distance change a pure delta: growing streams the
 * new ring, shrinking streams nothing (the new window is inside the old
 * one). The invariant after a stream: everything within view_radius of
 * the player's chunk has been sent at least once.
 *
 * The re-center trigger is a CHUNK CROSSING, not "the player left the
 * window". The previous implementation returned early whenever the
 * player's chunk was anywhere INSIDE the last streamed window
 * (|pcx - sent_cx| <= R) — that was the chunk-streaming bug: walking
 * toward the window's edge, the columns AHEAD of the player (inside the
 * player's current window but outside the last one) were never streamed,
 * so the client saw up to R chunks of void ahead until the player's
 * chunk finally left the window and a full strip was dumped at once.
 * Streaming the delta on every chunk crossing — instead of waiting for
 * the window edge — keeps coverage tracking the player (vanilla
 * behavior: no void ahead when walking). A crossing of n chunks streams
 * exactly the n newly-entered columns; wiggling inside one chunk streams
 * nothing (the fast path below).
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
    /*
     * Fast path: the player has not crossed a chunk boundary and the
     * window radius is unchanged, so the player's window is identical
     * to the last one streamed — nothing new to send. (Position packets
     * arrive every tick; this keeps the common case O(1) instead of
     * re-scanning the (2R+1)^2 window each time.)
     */
    if (c->chunks_streamed &&
        c->sent_radius == R &&
        pcx == c->sent_cx &&
        pcz == c->sent_cz)
        return; /* same chunk, same radius: window unchanged */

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
            /*
             * M16: chunk_load fires for every NEWLY-streamed column,
             * BEFORE chunk_build — a handler's setblock mutates the
             * world here, so the chunk built below carries the edit to
             * the client (the handler's own 0x0a broadcast rides ahead
             * of the burst on the wire). Columns skipped above are NOT
             * re-fired: the event marks a column's first stream.
             * Fail-open: a handler error is logged by dispatch and the
             * burst continues.
             */
            slp_script_chunk_load(c, x, z);
            size_t start = w.len;
            chunk_build(&w, x, z);
            batch_append(c, &out, &w, start);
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

/*
 * Entity Head Rotation relay (0x42: {varint id, i8 headYaw}). The real
 * client renders a player's HEAD from this packet's yaw; the MoveEntity
 * relays (0x2b/0x2c/0x2d) only turn the BODY. Vanilla pairs every yaw
 * change with one of these (capture-proven against the 25599 reference:
 * a rotation-only input draws a 0x2d/0x68 move relay plus a 0x42 whose
 * byte equals the same quantized yaw). Omit it and the head stays pinned
 * at its spawn yaw forever while the body turns — the 2026-12 real-client
 * report. Value is the SAME rot_quant_move byte the move relays carry.
 */
static void relay_head_rotation(conn *from, uint32_t entity_id,
                                int8_t head_yaw)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, entity_id);
    wbuf_i8(&w, head_yaw);
    relay_to_world(from, 0x42, &w);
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
/*
 * M36: the fields send_player_present_desc reads — the player-shaped
 * description the presence broadcast needs. Real players fill it from a
 * conn; fake players fill it from their registry node. One wire builder,
 * two sources: the presence bytes can never drift between a real and a
 * fake player (the single-source-of-truth the give/gamemode cores use).
 */
typedef struct {
    const uint8_t *uuid;      /* 16 bytes (offline UUID) */
    const char    *name;      /* username, NUL-terminated */
    int32_t        entity_id;
    double         px, py, pz;
    float          yaw, pitch; /* degrees */
    int            gamemode;
} player_present_desc;

static void send_player_present_desc(conn *to, const player_present_desc *d)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x3a); /* PlayerInfoUpdate */
    wbuf_i8(&w, 63);       /* action bitmask: all fields */
    wbuf_varint(&w, 1);    /* one entry */
    wbuf_uuid(&w, d->uuid);
    wbuf_string(&w, d->name);
    wbuf_varint(&w, 0);    /* profile: zero properties */
    wbuf_bool(&w, false);  /* chat session: absent */
    wbuf_varint(&w, (uint32_t)d->gamemode); /* matches their Join Game (M6) */
    wbuf_bool(&w, true);   /* listed */
    wbuf_varint(&w, 0);    /* latency */
    wbuf_bool(&w, false);  /* displayName: absent */
    if (w.oom) {
        slp_log("fd %d: OOM building player_info for '%s'",
                to->fd, d->name);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(to, w.data, w.len);
    wbuf_free(&w); /* this w's buffer must go before the next wbuf_init:
                    * wbuf_init only resets the struct, so reusing w here
                    * would orphan the packet just sent (ASan: 128 B per
                    * presence call). Every later transition frees first;
                    * this one used to not. */

    wbuf_init(&w);
    wbuf_varint(&w, 0x03); /* AddPlayer */
    wbuf_varint(&w, (uint32_t)d->entity_id);
    wbuf_uuid(&w, d->uuid);
    wbuf_f64(&w, d->px);
    wbuf_f64(&w, d->py);
    wbuf_f64(&w, d->pz);
    wbuf_i8(&w, rot_quant_spawn(d->yaw));
    wbuf_i8(&w, rot_quant_spawn(d->pitch));
    if (w.oom) {
        slp_log("fd %d: OOM building AddPlayer for '%s'",
                to->fd, d->name);
    } else {
        net_conn_send_packet(to, w.data, w.len);
    }
    wbuf_free(&w);

    /* Entity Metadata: the fresh-player entry, byte-for-byte what
     * vanilla sends (index 9, type 3 = 4-byte float, 20.0, then the
     * 0xff end-of-metadata). */
    wbuf_init(&w);
    wbuf_varint(&w, 0x52);
    wbuf_varint(&w, (uint32_t)d->entity_id);
    wbuf_varint(&w, 9);       /* metadata index */
    wbuf_u8(&w, 3);           /* type 3: a 4-byte float */
    wbuf_f32(&w, 20.0f);
    wbuf_u8(&w, 0xff);        /* end of metadata */
    if (w.oom) {
        slp_log("fd %d: OOM building metadata for '%s'",
                to->fd, d->name);
    } else {
        net_conn_send_packet(to, w.data, w.len);
    }
    wbuf_free(&w);

    /* Update Attributes: movement_speed 0.1, no modifiers. */
    wbuf_init(&w);
    wbuf_varint(&w, 0x6a);
    wbuf_varint(&w, (uint32_t)d->entity_id);
    wbuf_varint(&w, 1);       /* one attribute */
    wbuf_string(&w, "minecraft:generic.movement_speed");
    /* (double)(float)0.1, NOT the double 0.1: vanilla's attribute
     * base goes through a float, and the wire shows it — 0x3FB99999A0000000
     * (capture) vs 0x3FB999999999999A for the literal. */
    wbuf_f64(&w, (double)(float)0.1);
    wbuf_varint(&w, 0);       /* zero modifiers */
    if (w.oom) {
        slp_log("fd %d: OOM building attributes for '%s'",
                to->fd, d->name);
    } else {
        net_conn_send_packet(to, w.data, w.len);
    }
    wbuf_free(&w);

    /* The initial MoveEntity: zero deltas + onGround (the entity
     * isn't going anywhere; this is its ground state). */
    wbuf_init(&w);
    wbuf_varint(&w, 0x2b);
    wbuf_varint(&w, (uint32_t)d->entity_id);
    wbuf_i16(&w, 0);
    wbuf_i16(&w, 0);
    wbuf_i16(&w, 0);
    wbuf_bool(&w, true);
    if (w.oom) {
        slp_log("fd %d: OOM building initial move for '%s'",
                to->fd, d->name);
    } else {
        net_conn_send_packet(to, w.data, w.len);
    }
    wbuf_free(&w);
}


/*
 * The real-player entry point: fill a descriptor from the conn and ride
 * the shared wire builder. The two broadcast_player_join call sites keep
 * this signature, so the M4a presence wire is untouched.
 */
static void send_player_present(conn *to, const conn *p)
{
    player_present_desc d;
    d.uuid = p->player_uuid;
    d.name = p->player_name;
    d.entity_id = p->entity_id;
    d.px = p->px;
    d.py = p->py;
    d.pz = p->pz;
    d.yaw = p->yaw;
    d.pitch = p->pitch;
    d.gamemode = p->gamemode;
    send_player_present_desc(to, &d);
}

/*
 * M25: build one spawn_entity (0x01) packet — id + body — for
 * (entity_id, type, x, y, z). The capture-proven 1.20.1 wire shape
 * {entityId varint, objectUUID 16B, type varint, x/y/z f64,
 * pitch/yaw/headPitch i8, objectData varint, velocityX/Y/Z i16},
 * decoded byte-for-byte from a vanilla 25599 mob spawn (M17b). v1
 * zeroes pitch/yaw/headPitch/objectData/velocity — the script controls
 * position + type only (host_spawn_entity's documented v1 cut). Fresh
 * random UUID per build (rand(), seeded in main): clients track the
 * entity by its id, the UUID only needs to differ per spawn — the
 * late-join re-send follows the same convention.
 *
 * The wbuf is initialized HERE: callers must pass an unused one
 * (wbuf_init only resets the struct, so a live buffer would be
 * orphaned — the same trap send_player_present documents). On OOM the
 * wbuf carries .oom and false is returned; the caller logs + skips.
 */
static bool build_spawn_packet(wbuf *w, uint32_t entity_id, int32_t type,
                               double x, double y, double z)
{
    uint8_t uuid[16];
    for (int i = 0; i < 16; i++)
        uuid[i] = (uint8_t)(rand() & 0xff);

    wbuf_init(w);
    wbuf_varint(w, 0x01);                 /* spawn_entity packet id */
    wbuf_varint(w, entity_id);            /* entityId */
    wbuf_bytes(w, uuid, 16);              /* objectUUID */
    wbuf_varint(w, (uint32_t)type);       /* type: entity registry id */
    wbuf_f64(w, x);
    wbuf_f64(w, y);
    wbuf_f64(w, z);
    wbuf_i8(w, 0);                        /* pitch */
    wbuf_i8(w, 0);                        /* yaw */
    wbuf_i8(w, 0);                        /* headPitch */
    wbuf_varint(w, 0);                    /* objectData */
    wbuf_i16(w, 0);                       /* velocityX */
    wbuf_i16(w, 0);                       /* velocityY */
    wbuf_i16(w, 0);                       /* velocityZ */
    return !w->oom;
}

/*
 * M26: spawn companion block — the 0x52 entity-metadata + 0x6a
 * update-attributes companions vanilla bundles with every mob spawn
 * (protocol/1.20.1-entities.md, "Spawn companion block": the capture's
 * block is 0x00 -> 0x01 -> 0x52 -> [0x6a] -> 0x00). The per-type table
 * below is capture-proven from the 2026-12-21 25599 capture (291
 * spawns): health is the spawn-time full-health float (metadata key 9,
 * value type 3) and the movement speed is the single
 * "minecraft:generic.movement_speed" attribute base (f64, modCount 0).
 * Each value is the capture's modal spawn-time reading, which matches
 * vanilla health (the doc cross-checks creeper/skeleton/zombie 20, cow
 * 10, spider 16, bat 6, chicken 4, cod 3). Speeds are stored as float
 * and emitted as (double)float — the capture's bases are (double)(float)
 * round-trips (0.7 -> 0.699999988079071, 0.23 -> 0.23000000417232513,
 * 0.2 -> 0.20000000298023224, 0.3 -> 0.30000001192092896).
 *
 * Types NOT in the table ride a bare 0x01 (no companions): horse (49)
 * carries four variable attributes and tropical fish (105) a random
 * variant key, so neither is byte-pinnable deterministically; falling
 * block / item / chest_minecart ride 0x54 velocity instead (out of
 * scope). Unknown types are bare. v1 emits the companions bare — the
 * capture's 0x00 bundle delimiters are a framing detail slopcraft's
 * wire has not adopted (the join-time player companions ride bare too).
 */
typedef struct {
    int32_t type;
    float   health;      /* spawn-time full health, capture-proven */
    float   move_speed;  /* capture-proven; emitted as (double)float */
} mob_companion;

static const mob_companion MOB_COMPANIONS[] = {
    {   5,  6.0f,  0.70f }, /* bat                        */
    {  15,  4.0f,  0.25f }, /* chicken                    */
    {  16,  3.0f,  0.70f }, /* cod                        */
    {  18, 10.0f,  0.20f }, /* cow                        */
    {  19, 20.0f,  0.25f }, /* creeper                    */
    {  23, 20.0f,  0.23f }, /* drowned                    */
    {  29, 39.0f,  0.30f }, /* enderman (n=1 capture)     */
    {  44, 10.0f,  0.70f }, /* glow squid                 */
    {  72, 10.0f,  0.25f }, /* pig                        */
    {  78,  3.0f,  0.70f }, /* pufferfish                 */
    {  82,  8.0f,  0.23f }, /* sheep                      */
    {  86, 20.0f,  0.25f }, /* skeleton                   */
    {  95, 16.0f,  0.30f }, /* spider                     */
    {  96, 10.0f,  0.70f }, /* squid                      */
    { 112, 26.0f,  0.25f }, /* witch                      */
    { 118, 20.0f,  0.23f }, /* zombie                     */
};

static const mob_companion *find_companion(int32_t type)
{
    size_t n = sizeof(MOB_COMPANIONS) / sizeof(MOB_COMPANIONS[0]);
    for (size_t i = 0; i < n; i++)
        if (MOB_COMPANIONS[i].type == type)
            return &MOB_COMPANIONS[i];
    return NULL;
}

/*
 * M26: Entity Metadata (0x52) companion — {eid varint, key 9 (u8),
 * value type 3 (varint), f32 health, 0xff endVal}. The capture-proven
 * spawn shape for a fresh mob is a single health entry (the variant
 * keys some captures show are a minority update, not the spawn shape).
 */
static bool build_metadata_packet(wbuf *w, uint32_t entity_id, float health)
{
    wbuf_init(w);
    wbuf_varint(w, 0x52);          /* entity_metadata packet id */
    wbuf_varint(w, entity_id);     /* entityId */
    wbuf_u8(w, 9);                 /* metadata key: health */
    wbuf_varint(w, 3);             /* value type: float */
    wbuf_f32(w, health);
    wbuf_u8(w, 0xff);              /* endVal */
    return !w->oom;
}

/*
 * M26: Update Attributes (0x6a) companion — {eid varint, count 1,
 * pstring "minecraft:generic.movement_speed", f64 base, modCount 0}.
 * The capture-proven single-attribute shape every tabled mob carries.
 */
static bool build_attributes_packet(wbuf *w, uint32_t entity_id, double base)
{
    wbuf_init(w);
    wbuf_varint(w, 0x6A);                      /* update_attributes id */
    wbuf_varint(w, entity_id);                 /* entityId */
    wbuf_varint(w, 1);                         /* attribute count */
    wbuf_string(w, "minecraft:generic.movement_speed");
    wbuf_f64(w, base);
    wbuf_varint(w, 0);                         /* modifier count */
    return !w->oom;
}

/*
 * M39 / roadmap #12: the XP-orb registry. An orb is a world entity like
 * a mob or item drop: it has an entity id (the same process-wide
 * next_entity_id counter, so ids never collide), a position, and the XP
 * `amount` it carries (the 0x02 wire count field). It persists until a
 * player collects it (no TTL — v1) and is re-sent to late joiners. The
 * intrusive list is newest-at-head, exactly like g_item_ents / g_mobs.
 */
typedef struct orb_ent {
    int32_t entity_id;   /* the id every client tracks the orb by */
    int     amount;      /* XP this orb carries (the 0x02 i16 count) */
    double  x, y, z;     /* the orb's position */
    struct orb_ent *next;
} orb_ent;

static orb_ent *g_orbs;   /* server-wide; newest at the head */

/*
 * M39: the spawn_entity_experience_orb (play 0x02) builder —
 * {entityId varint, x f64, y f64, z f64, count i16}, the capture-proven
 * 1.20.1 shape (protocol-763.json packet_spawn_entity_experience_orb;
 * byte-exact against the 25613 capture: eid 182 rode varint b601 +
 * 3xf64 + i16 0001 = 28 bytes, all consumed). The count is the XP the
 * orb carries. The wbuf is initialized HERE — callers pass an unused
 * one (the build_spawn_packet trap).
 */
static bool build_orb_spawn_packet(wbuf *w, uint32_t entity_id,
                                   double x, double y, double z,
                                   int amount)
{
    wbuf_init(w);
    wbuf_varint(w, 0x02);              /* spawn_entity_experience_orb id */
    wbuf_varint(w, entity_id);         /* entityId */
    wbuf_f64(w, x);                    /* x */
    wbuf_f64(w, y);                    /* y */
    wbuf_f64(w, z);                    /* z */
    wbuf_i16(w, (int16_t)amount);      /* count (the XP amount) */
    return !w->oom;
}

/*
 * M25: late-join re-send — send connection `c` every mob that already
 * exists in the registry. Vanilla re-sends existing world entities on
 * join: the 2026-12-21 capture landed 166 of its 291 mob spawns in the
 * joiner's first second (protocol/1.20.1-entities.md, "Join-burst
 * re-send"). Without this, a player who joins after a spawn never sees
 * that mob — and the wander relays (0x2b/0x42) would then reference an
 * entity id the client was never told about.
 *
 * One 0x01 per mob — the same builder the spawn builtin uses —
 * carrying the mob's CURRENT running position (the capture's re-sends
 * show live coordinates, not spawn-time ones), fresh UUID per re-send
 * (clients track by id). M27: a tabled mob's re-send 0x01 is followed
 * by the same 0x52 health + 0x6a attributes companions a live spawn
 * carries — the capture's join-burst re-sends are bundle-bracketed and
 * the tabled types' companion values match the live spawns exactly
 * (protocol/1.20.1-entities.md, "Join-burst re-send"). Registry walk
 * order: newest first (the intrusive list's natural order — vanilla's
 * own re-send order is internal; the capture pins no sequence). OOM on
 * one build logs and skips that packet; the rest still ride.
 */
static void mobs_resend_to(conn *c)
{
    for (mob *m = g_mobs; m; m = m->next) {
        wbuf w;
        if (!build_spawn_packet(&w, (uint32_t)m->entity_id, m->type,
                                m->x, m->y, m->z)) {
            slp_log("fd %d: OOM re-sending mob %d on join", c->fd,
                    m->entity_id);
            wbuf_free(&w);
            continue;
        }
        net_conn_send_packet(c, w.data, w.len);
        wbuf_free(&w);

        /*
         * M27: late-join re-send companions — vanilla's join-burst
         * re-sends carry the SAME 0x52 health + 0x6a attributes
         * companions as a live spawn (the 2026-12-21 capture: all 166
         * re-sends are bundle-bracketed, 121 ride the full
         * 0x01 -> 0x52 -> 0x6a pair, and the tabled types' per-type
         * values match the live spawns exactly). For a tabled type,
         * follow the re-send 0x01 with the companions to the joiner,
         * in the capture's bundle order (0x01 -> 0x52 -> 0x6a), built
         * up front and sent only if both build — the same OOM contract
         * as the live spawn (a partial companion pair is never
         * emitted; the re-send 0x01 has already gone out). Health is
         * the table's spawn-time full health: mobs take no damage yet
         * (Track C), so full health IS the current health. Types
         * outside the table (horse, tropical fish, unknown) ride a
         * bare re-send 0x01 — the same exclusion as the live spawn.
         * Keep this in sync with host_spawn_entity's companion block.
         */
        const mob_companion *cmp = find_companion(m->type);
        if (cmp) {
            wbuf meta, attrs;
            bool meta_ok = build_metadata_packet(&meta,
                                                 (uint32_t)m->entity_id,
                                                 cmp->health);
            bool attrs_ok = build_attributes_packet(&attrs,
                                                    (uint32_t)m->entity_id,
                                                    (double)cmp->move_speed);
            if (meta_ok && attrs_ok) {
                net_conn_send_packet(c, meta.data, meta.len);
                net_conn_send_packet(c, attrs.data, attrs.len);
            } else {
                slp_log("fd %d: OOM building re-send companions for mob %d "
                        "(type %d) — the re-send (0x01) still went out",
                        c->fd, m->entity_id, m->type);
            }
            wbuf_free(&meta);
            wbuf_free(&attrs);
        }
    }
}

/*
 * M36: late-join re-send for fake players — a player who joins after a
 * fake player was spawned must see it. Vanilla re-sends existing world
 * entities on join (capture-proven; the same principle mobs_resend_to
 * uses). For each fake player: the full presence sequence (the same
 * send_player_present_desc the spawn broadcast uses — one wire source) +
 * the held item (SetEquipment 0x55) when the hand is not empty, so the
 * joiner sees the fake player exactly as the live world does. The
 * registry walk order is internal; the capture pins no sequence. OOM on
 * one packet is logged and that packet skipped — the rest still ride.
 */
static void fake_players_resend_to(conn *c)
{
    for (fake_player *fp = g_fake_players; fp; fp = fp->next) {
        player_present_desc d;
        d.uuid = fp->uuid;
        d.name = fp->name;
        d.entity_id = fp->entity_id;
        d.px = fp->px;
        d.py = fp->py;
        d.pz = fp->pz;
        d.yaw = fp->yaw;
        d.pitch = fp->pitch;
        d.gamemode = fp->gamemode;
        send_player_present_desc(c, &d);
        if (fp->held_item >= 0) {
            wbuf w;
            wbuf_init(&w);
            wbuf_varint(&w, 0x55);
            wbuf_varint(&w, (uint32_t)fp->entity_id);
            wbuf_varint(&w, 0);              /* slot 0: main hand */
            wbuf_u8(&w, 1);                  /* present */
            wbuf_varint(&w, (uint32_t)fp->held_item);
            wbuf_u8(&w, (uint8_t)fp->held_count);
            wbuf_varint(&w, 0);              /* no NBT */
            if (!w.oom)
                net_conn_send_packet(c, w.data, w.len);
            else
                slp_log("fd %d: OOM re-sending equipment for fake player %d",
                        c->fd, fp->entity_id);
            wbuf_free(&w);
        }
    }
}

/*
 * M39: late-join re-send for XP orbs — a player who joins after an orb
 * was spawned must see it. Vanilla re-sends existing world entities on
 * join (the same principle mobs_resend_to uses; the 25613 orb capture's
 * join-burst carried the leftover orbs as 0x02 frames). One 0x02 per orb
 * via build_orb_spawn_packet — the same builder the spawn broadcast uses.
 * Registry walk order: newest first (the intrusive list's natural order —
 * the capture pins no re-send sequence). OOM on one build logs and skips
 * that packet; the rest still ride.
 */
static void orbs_resend_to(conn *c)
{
    for (orb_ent *o = g_orbs; o; o = o->next) {
        wbuf w;
        if (!build_orb_spawn_packet(&w, (uint32_t)o->entity_id,
                                    o->x, o->y, o->z, o->amount)) {
            slp_log("fd %d: OOM re-sending orb %d on join", c->fd,
                    o->entity_id);
            wbuf_free(&w);
            continue;
        }
        net_conn_send_packet(c, w.data, w.len);
        wbuf_free(&w);
    }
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

    /* M36: the joiner also sees every fake player already in the world
     * (presence + held item) — the same late-join re-send principle as
     * mobs, placed before the mob re-send so mobs stay last in the flow. */
    fake_players_resend_to(c);

    /* M25: late-join re-send — the joiner sees every mob that already
     * exists (capture-proven: vanilla re-sends world entities on
     * join). The last thing in the join flow, after presence; the
     * script join event fires after this, so the joiner's own spawn
     * rides behind the re-send. */
    mobs_resend_to(c);

    /* M39: late-join re-send — the joiner also sees every XP orb that
     * already exists (the 25613 capture's join-burst carried the
     * leftover orbs as 0x02 frames). World entities ride after the mob
     * re-send; the script join event still fires after this. */
    orbs_resend_to(c);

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
    /* M35 (roadmap item #8): the stone-family additions. All are stone-type
     * (pickaxe required to drop in vanilla — bare-handed drops nothing), so
     * they take the same 5x tool-only penalty as stone/cobblestone; hardness
     * from minecraft-data 1.20.1. States 2..7 are granite/diorite/andesite +
     * their polished variants (all hardness 1.5 -> 1.5 * 5 * 20 = 150);
     * stone_bricks (6538, hardness 1.5 -> 150); smooth_stone (11165,
     * hardness 2.0 -> 2.0 * 5 * 20 = 200). */
    case 2: case 3: case 4: case 5: case 6: case 7:
                         return 150; /* granite family (M35): 1.5 * 5 * 20 */
    case 6538:           return 150; /* stone_bricks (M35): 1.5 * 5 * 20 */
    case 11165:          return 200; /* smooth_stone (M35): 2.0 * 5 * 20 */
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
 *
 * M35 (roadmap item #8) grew the table with the eight stone-family
 * blocks. Both registries for the new rows are CAPTURE-PROVEN, not just
 * minecraft-data: on 2026-12-22 the item ids were pinned by RCON-giving
 * each to an observer on vanilla_gm (25613) and decoding the s2c 0x14
 * SetSlot ItemStack, and the block-state ids by RCON /setblock-ing each
 * near the observer and decoding the s2c 0x0a block_change `type`
 * varint — every captured id matched minecraft-data 1.20.1 exactly
 * (granite 2/2, polished_granite 3/3, diorite 4/4, polished_diorite 5/5,
 * andesite 6/6, polished_andesite 7/7, smooth_stone 262/11165,
 * stone_bricks 318/6538; item/state shown id/id). Rows stay sorted by
 * item id (the table's existing invariant). These blocks are place-only:
 * the flat and seeded generators never emit them, so they get no world.h
 * BL_* constant — their state ids live here and in the break-time table.
 */
typedef struct {
    const char *name;
    uint32_t    item;  /* item registry id: inventory wire */
    uint32_t    state; /* block-state id: world edits */
} slp_item;

static const slp_item SLP_ITEMS[] = {
    { "stone",             1, BL_STONE },
    { "granite",           2, 2 },
    { "polished_granite",  3, 3 },
    { "diorite",           4, 4 },
    { "polished_diorite",  5, 5 },
    { "andesite",          6, 6 },
    { "polished_andesite", 7, 7 },
    { "grass_block",      14, BL_GRASS_BLOCK },
    { "dirt",             15, BL_DIRT },
    { "cobblestone",      22, 14 },
    { "oak_planks",       23, 15 },
    { "sand",             44, 112 },
    { "gravel",           48, 118 },
    { "oak_log",          110, 131 },
    { "glass",            166, 519 },
    { "smooth_stone",     262, 11165 },
    /* M-item-6 crafting vocabulary: crafting_table is the interactable
     * block (state 4277 — the use_item_on detector compares against it);
     * oak_button / oak_pressure_plate are crafting RESULTS only (their
     * states exist so a crafted stack can also be placed). All three are
     * place-only like the rows above — no world.h BL_* constant. Item
     * ids and block states pinned from minecraft-data 1.20.1
     * (defaultState) + the craft capture (result ids 662/677/278). */
    { "crafting_table",   278, 4277 },
    { "stone_bricks",     318, 6538 },
    { "oak_button",       662, 8620 },
    { "oak_pressure_plate", 677, 5717 },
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
 * Track D2: fold this connection's live state into the player table
 * (upsert by UUID + mark dirty). A no-op when player_save is off —
 * player_store_touch checks the enabled flag internally. Called at
 * EVERY persistent-state change: movement (0x14/0x15), script
 * teleports, /give, survival placement consumption, /gamemode.
 */
static void player_touch(conn *c)
{
    player_store_touch(c->player_uuid, c->px, c->py, c->pz,
                       c->gamemode, c->inv_item, c->inv_count);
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
    player_touch(c); /* Track D2: the inventory changed */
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
 * the name is at most 16. SLP_CHAT_IN_MAX is the assembled string's
 * true worst case, term by term: "<" (1) + name (16) + "> " (2) +
 * message (768) + NUL (1) = 788. The exact worst case (16-char name +
 * 256 CJK = 768 wire bytes, both legal) is pinned by test_m4_chat's
 * cap matrix. The escape scratch mirrors config.c's 6-bytes-per-input-
 * byte worst case ("\u00xx").
 */
#define SLP_CHAT_IN_MAX (1 + 16 + 2 + 768 + 1)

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
 * M10: the C implementations of these commands are GONE — the six
 * commands live in scripts/commands.slp, which claims them before
 * run_command() ever sees them. This block is the CAPTURE RECORD that
 * spec'd them (and still spec's the script's byte-exact port); the
 * only C left in the path is command_unknown()'s whole-underline pair
 * and the empty-command no-op.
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
 *   /gamemode <mode> -> captured 2026-12-21 (two-bot capture, every
 *     mode; supersedes the 2026-12-16 single-bot round-trip):
 *       0x34 abilities to the actor: {i8 flags, f32 0.05, f32 0.1};
 *         flags per mode: creative 0x0d, spectator 0x07,
 *         survival/adventure 0x00.
 *       0x3a PlayerInfoUpdate to EVERYONE joined, the actor included:
 *         {varint mask=4, varint count=1, uuid, varint mode} — a
 *         gamemode-only update (mask bit 0x04 = the gamemode field).
 *       0x1f game_state_change to the actor: {i8 reason=3, f32 mode}
 *         (reason 3 = change_game_mode; the f32 is the mode id).
 *       0x34 abilities to the actor AGAIN — byte-identical to the
 *         first (vanilla's mode-transition sync; we send it twice).
 *       0x64 to the actor: {"translate":"commands.gamemode.success.self",
 *         "with":[{"translate":"gameMode.<name>"}]}
 *     In that order. A no-op (mode unchanged) sends NOTHING — vanilla is
 *     silent and gamemode_go guards it. (Full citation:
 *     host_gamemode_apply.)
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




/*
 * /gamemode <mode> — the captured vanilla 1.20.1 wire (2026-12-21,
 * two-bot capture on the reference server, every mode): the actor gets
 * 0x34 abilities {flags, 0.05, 0.1}, EVERYONE joined gets the 0x3a
 * PlayerInfoUpdate {mask 4, count 1, uuid, mode}, then the actor gets
 * 0x1f game_state_change {reason 3, f32 mode} AND the 0x34 abilities a
 * SECOND time (byte-identical — vanilla's mode-transition sync), then
 * the script's 0x64 success. A no-op (mode unchanged) sends NOTHING —
 * vanilla is silent and gamemode_go guards it. v1 cuts: the [<target>]
 * selector is ignored (the mode always changes for the actor) and
 * there's no persistence (a reconnect resets to the config's gamemode).
 *
 * The wire half lives in host_gamemode_apply (the M8/M7 host bridge) —
 * the script's /gamemode port rides the same code through the
 * apply_gamemode builtin, so the command and the script cannot drift
 * apart. Only the success chat stays in the script.
 */
static bool host_gamemode_apply(conn *c, int gm);
static int host_give_item(conn *t, const char *name, int count);
static void send_system_chat(net_server *s, const conn *dst,
                             const char *text);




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

    /*
     * M10: the dispatcher is empty. The six built-in commands
     * (/list /say /help /time /gamemode /give) were deleted — they
     * live in scripts/commands.slp now, claimed before this ever
     * runs (the 0x04 handler). What's left: the empty-command no-op,
     * M12's /reload (server lifecycle — deliberately in C so it
     * answers even when the script is broken or absent), and the
     * unknown-command reply, all byte-exact as the M6 suites pin
     * them. A scriptless server answers the old commands with the
     * unknown pair — that IS the contract now.
     */
    const char *p = cmd;
    while (*p == ' ')
        p++;
    if (*p == '\0') {
        slp_log("fd %d: empty command — ignored", c->fd);
        return;
    }
    if (strcmp(p, "reload") == 0) {
        /*
         * M12: the one command that stays in C even though
         * scripts/commands.slp owns the game commands — reload must
         * answer even when the script is broken (a script that errors
         * claims nothing, so this always runs) or absent (the bridge
         * logs that there is nothing to reload). The reload itself is
         * DEFERRED to the next tick boundary — never mid-dispatch:
         * this code runs inside the 0x04 handler, and a reload here
         * would reset interpreter state mid-walk.
         */
        slp_log("fd %d: '/reload' requested by '%s' — deferred to the "
                "next tick", c->fd, c->player_name);
        slp_request_reload();
        send_system_chat(c->srv, c, "Reload requested");
        return;
    }
    command_unknown(c, cmd);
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

/*
 * M18: the command tree. A script registers commands with the
 * declare_command builtin; this is the server-side tree the
 * declare_commands (play 0x10) packet is built from. The tree is
 * server-global (one per process — v1 has no per-player permission
 * filtering): a type-0 root plus one type-1 literal per command. The
 * engine wipes it at the START of every load/reload
 * (host_cmd_tree_reset), because top-level code is re-run on every
 * load and declare_command APPENDS — without the wipe a reload would
 * stack the old script's commands on top of the new one's.
 *
 * Strings are strdup'd: the script's own strings live in an arena the
 * engine resets per load, so the registry must own copies that outlive
 * it. A duplicate name is refused loudly (the builtin turns the false
 * into a script error): a duplicate literal would crash the client's
 * own brigadier tree rebuild, so it must never reach the wire.
 */
typedef struct {
    char *name;
    char *description; /* server-side metadata; NOT on the 763 wire */
} cmd_entry;

static cmd_entry *g_cmds = NULL;
static int g_ncmds = 0;
static int g_cmd_cap = 0;

static void host_cmd_tree_reset(void)
{
    for (int i = 0; i < g_ncmds; i++) {
        free(g_cmds[i].name);
        free(g_cmds[i].description);
    }
    free(g_cmds);
    g_cmds = NULL;
    g_ncmds = 0;
    g_cmd_cap = 0;
}

static bool host_declare_command(const char *name, const char *description)
{
    for (int i = 0; i < g_ncmds; i++)
        if (strcmp(g_cmds[i].name, name) == 0) {
            slp_log("[script] declare_command: '%s' is already declared",
                    name);
            return false;
        }
    if (g_ncmds == g_cmd_cap) {
        int cap = g_cmd_cap ? g_cmd_cap * 2 : 8;
        cmd_entry *nv = realloc(g_cmds, (size_t)cap * sizeof(cmd_entry));
        if (!nv) {
            slp_log("[script] declare_command: out of memory growing the "
                    "command tree");
            return false;
        }
        g_cmds = nv;
        g_cmd_cap = cap;
    }
    g_cmds[g_ncmds].name = strdup(name);
    g_cmds[g_ncmds].description = strdup(description);
    if (!g_cmds[g_ncmds].name || !g_cmds[g_ncmds].description) {
        slp_log("[script] declare_command: out of memory");
        free(g_cmds[g_ncmds].name);
        free(g_cmds[g_ncmds].description);
        g_cmds[g_ncmds].name = NULL;
        g_cmds[g_ncmds].description = NULL;
        return false;
    }
    g_ncmds++;
    return true;
}

/*
 * M18: the declare_commands (play 0x10) encoder. The wire is the
 * capture-proven + decompiled-vanilla shape (protocol-763.json
 * packet_declare_commands):
 *
 *   {nodes: [count varint, command_node...], rootIndex: varint}
 *
 * and each command_node is
 *
 *   {flags u8, children [count varint + varint indices],
 *    redirectNode varint (only when flags bit 3 is set), extraNodeData}
 *
 * flags is an MSB-first bitfield: bits 7-5 unused, bit 4
 * has_custom_suggestions, bit 3 has_redirect_node, bit 2 has_command,
 * bits 0-1 command_node_type. has_command means "this node has its own
 * executor" (decompiled ClientboundDeclareCommandsPacket: the bit is
 * set exactly when node.getCommand() != null).
 *
 * v1 emits the two capture-proven node shapes only:
 *   - the root (type 0): flags 0x00, children = every literal index,
 *     no redirect, no extra (type 0's extraNodeData is void);
 *   - one type-1 literal per command: flags 0x05 (type 1 | has_command)
 *     — a script command's literal IS the terminal executable node, so
 *     it carries has_command (the capture's help/list literals do;
 *     me/msg/teammsg carry the bit on their argument children instead) —
 *     no children, no redirect, extra = the name string.
 *
 * Descriptions are NOT on the wire: 763's command_node carries no
 * description field, so they stay server-side (the script's own
 * help/logging). rootIndex is the root's index in the node list — 0,
 * since the root is emitted first. rootIndex rides AFTER the nodes,
 * exactly as vanilla's writer does (and as the capture shows: the final
 * byte of pkt_0x10.bin is the rootIndex).
 */
static void send_declare_commands(conn *c)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x10);                    /* declare_commands packet id */
    wbuf_varint(&w, (uint32_t)(g_ncmds + 1)); /* nodes: root + literals */
    /* root: type 0, no command, no redirect, children = the literals */
    wbuf_u8(&w, 0x00);
    wbuf_varint(&w, (uint32_t)g_ncmds);
    for (int i = 1; i <= g_ncmds; i++)
        wbuf_varint(&w, (uint32_t)i);
    /* one type-1 literal per command */
    for (int i = 0; i < g_ncmds; i++) {
        wbuf_u8(&w, 0x05);                    /* type 1 | has_command */
        wbuf_varint(&w, 0);                   /* no children */
        wbuf_string(&w, g_cmds[i].name);      /* extra: the name */
    }
    wbuf_varint(&w, 0);                       /* rootIndex: root is node 0 */
    if (w.oom) {
        slp_log("fd %d: OOM building declare_commands", c->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    slp_log("fd %d -> declare_commands (0x10, %d command(s), %zu bytes)",
            c->fd, g_ncmds, w.len);
    wbuf_free(&w);
}

/*
 * M19: the recipe registry. A script registers recipes with the
 * declare_* builtins; this is the server-side set the declare_recipes
 * (play 0x6d) packet is built from. Like the command tree it is
 * server-global (one per process) and the engine wipes it at the START
 * of every load/reload (host_recipe_reset) — top-level code re-runs per
 * load and declare_* APPENDS, so a reload must not stack the old
 * script's recipes.
 *
 * v1 scope (documented cuts): the four capture-proven families —
 * crafting_shapeless, crafting_shaped, the smelting family
 * (smelting/blasting/smoking/campfire_cooking), stonecutting. Every
 * ingredient/cell is a SINGLE item (the wire's multi-slot "alternatives"
 * form is a follow-up); shaped cells must ALL be filled (the capture head
 * has no empty cells, so an empty-cell encoding is not yet ground-truth);
 * the recipe `group` is always "" (vanilla uses "" for many recipes; a
 * script-controllable group is a follow-up). Item names resolve through
 * SLP_ITEMS (the /give vocabulary) to the wire item registry id — an
 * unknown name is refused loudly, so a recipe can never carry an item the
 * clients can't resolve.
 *
 * Strings and item arrays are heap-owned: the script's strings live in an
 * arena the engine resets per load, so the registry must own copies that
 * outlive it. A duplicate recipeId is refused loudly (the builtin turns
 * the false into a script error).
 */
enum { RK_SHAPELESS, RK_SHAPED, RK_SMELTING, RK_STONECUTTING };

typedef struct {
    char       *type;        /* "minecraft:crafting_shapeless" etc. */
    char       *recipeId;
    int         kind;        /* RK_* */
    int         category;    /* recipe-book category varint */
    uint32_t   *items;       /* shapeless: n_items ingredient ids;
                                shaped: width*height cell ids (row-major);
                                smelting/stonecutting: items[0] */
    int         n_items;     /* shapeless: # ingredients;
                                shaped: width*height; smelting/stone: 1 */
    int         width, height;       /* shaped only */
    bool        show_notification;   /* shaped only */
    float       experience;          /* smelting only */
    int         cook_time;           /* smelting only */
    uint32_t    result_item;
    int         result_count;
} recipe_entry;

static recipe_entry *g_recipes = NULL;
static int g_nrecipes = 0;
static int g_rec_cap = 0;

/* The item registry id a name resolves to, or -1 when unknown. SLP_ITEMS
 * is the single source of truth (the same table items() lists and /give
 * rides), so script and wire can never drift. */
static int slp_item_registry_id(const char *name)
{
    for (size_t i = 0; i < sizeof SLP_ITEMS / sizeof SLP_ITEMS[0]; i++)
        if (strcmp(SLP_ITEMS[i].name, name) == 0)
            return (int)SLP_ITEMS[i].item;
    return -1;
}

/* The item NAME a registry id resolves to, or NULL when unknown — the
 * inverse of slp_item_registry_id, for diagnostics (the drop log names
 * the item that actually fell, not the block that broke). */
static const char *slp_item_name(uint32_t item)
{
    for (size_t i = 0; i < sizeof SLP_ITEMS / sizeof SLP_ITEMS[0]; i++)
        if (SLP_ITEMS[i].item == item)
            return SLP_ITEMS[i].name;
    return NULL;
}

/* Split `s` on whitespace and resolve each token to an item registry id.
 * Returns a heap uint32_t array (*out_n = count); NULL on an empty list,
 * an unknown name (*out_bad = the offending token, heap, caller frees) or
 * OOM. Script-load-time only — allocation churn is fine here. */
static uint32_t *parse_item_names(const char *s, int *out_n,
                                  char **out_bad)
{
    *out_n = 0;
    *out_bad = NULL;
    int ntok = 0;
    const char *p = s;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        ntok++;
        while (*p && *p != ' ' && *p != '\t') p++;
    }
    if (ntok == 0) {
        *out_bad = strdup("");
        return NULL;
    }
    uint32_t *ids = malloc((size_t)ntok * sizeof(uint32_t));
    if (!ids) return NULL;
    p = s;
    for (int i = 0; i < ntok; i++) {
        while (*p == ' ' || *p == '\t') p++;
        const char *w = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t wlen = (size_t)(p - w);
        char *tok = malloc(wlen + 1);
        if (!tok) { free(ids); return NULL; }
        memcpy(tok, w, wlen);
        tok[wlen] = '\0';
        int id = slp_item_registry_id(tok);
        if (id < 0) {
            *out_bad = tok;
            free(ids);
            return NULL;
        }
        ids[i] = (uint32_t)id;
        free(tok);
    }
    *out_n = ntok;
    return ids;
}

static void recipe_entry_free(recipe_entry *e)
{
    free(e->type);
    free(e->recipeId);
    free(e->items);
    e->type = NULL;
    e->recipeId = NULL;
    e->items = NULL;
}

/* Append `e` (which owns its strings/items) unless the recipeId already
 * exists. Returns false on a duplicate (caller frees e) or OOM. */
static bool recipe_store(recipe_entry *e)
{
    for (int i = 0; i < g_nrecipes; i++)
        if (strcmp(g_recipes[i].recipeId, e->recipeId) == 0) {
            slp_log("[script] declare: recipe '%s' is already declared",
                    e->recipeId);
            return false;
        }
    if (g_nrecipes == g_rec_cap) {
        int cap = g_rec_cap ? g_rec_cap * 2 : 8;
        recipe_entry *nv =
            realloc(g_recipes, (size_t)cap * sizeof(recipe_entry));
        if (!nv) {
            slp_log("[script] declare: out of memory growing the recipe "
                    "registry");
            return false;
        }
        g_recipes = nv;
        g_rec_cap = cap;
    }
    g_recipes[g_nrecipes] = *e;   /* shallow: pointers owned by registry */
    g_nrecipes++;
    return true;
}

static void host_recipe_reset(void)
{
    for (int i = 0; i < g_nrecipes; i++)
        recipe_entry_free(&g_recipes[i]);
    free(g_recipes);
    g_recipes = NULL;
    g_nrecipes = 0;
    g_rec_cap = 0;
}

/* Validate a result count: a recipe result is one ItemStack, so 1..64. */
static bool recipe_count_ok(int count)
{
    return count >= 1 && count <= 64;
}

static bool host_declare_shapeless(const char *recipeId, int category,
                                   const char *ingredients,
                                   const char *result, int result_count)
{
    if (!recipeId[0]) {
        slp_log("[script] declare_shapeless: recipeId must not be empty");
        return false;
    }
    if (category < 0) {
        slp_log("[script] declare_shapeless: category must be >= 0");
        return false;
    }
    if (!recipe_count_ok(result_count)) {
        slp_log("[script] declare_shapeless: result count %d outside 1..64",
                result_count);
        return false;
    }
    int n_ing = 0;
    char *bad = NULL;
    uint32_t *ing = parse_item_names(ingredients, &n_ing, &bad);
    if (!ing) {
        slp_log("[script] declare_shapeless: unknown/empty ingredient name "
                "'%s'", bad ? bad : "");
        free(bad);
        return false;
    }
    int rid = slp_item_registry_id(result);
    if (rid < 0) {
        slp_log("[script] declare_shapeless: unknown result name '%s'",
                result);
        free(ing);
        return false;
    }
    recipe_entry e = {
        .type = strdup("minecraft:crafting_shapeless"),
        .recipeId = strdup(recipeId),
        .kind = RK_SHAPELESS,
        .category = category,
        .items = ing,
        .n_items = n_ing,
        .result_item = (uint32_t)rid,
        .result_count = result_count,
    };
    if (!e.type || !e.recipeId) {
        slp_log("[script] declare_shapeless: out of memory");
        recipe_entry_free(&e);
        return false;
    }
    if (!recipe_store(&e)) {
        recipe_entry_free(&e);
        return false;
    }
    return true;
}

static bool host_declare_shaped(const char *recipeId, int category,
                                const char *cells, int width, int height,
                                const char *result, int result_count,
                                bool show_notification)
{
    if (!recipeId[0]) {
        slp_log("[script] declare_shaped: recipeId must not be empty");
        return false;
    }
    if (category < 0) {
        slp_log("[script] declare_shaped: category must be >= 0");
        return false;
    }
    if (width < 1 || width > 3 || height < 1 || height > 3) {
        slp_log("[script] declare_shaped: width/height must be 1..3 (got "
                "%d/%d)", width, height);
        return false;
    }
    if (!recipe_count_ok(result_count)) {
        slp_log("[script] declare_shaped: result count %d outside 1..64",
                result_count);
        return false;
    }
    int n_cells = 0;
    char *bad = NULL;
    uint32_t *grid = parse_item_names(cells, &n_cells, &bad);
    if (!grid) {
        slp_log("[script] declare_shaped: unknown/empty cell name '%s'",
                bad ? bad : "");
        free(bad);
        return false;
    }
    if (n_cells != width * height) {
        slp_log("[script] declare_shaped: %d cell(s) for a %dx%d grid "
                "(want %d)", n_cells, width, height, width * height);
        free(grid);
        return false;
    }
    int rid = slp_item_registry_id(result);
    if (rid < 0) {
        slp_log("[script] declare_shaped: unknown result name '%s'", result);
        free(grid);
        return false;
    }
    recipe_entry e = {
        .type = strdup("minecraft:crafting_shaped"),
        .recipeId = strdup(recipeId),
        .kind = RK_SHAPED,
        .category = category,
        .items = grid,
        .n_items = n_cells,
        .width = width,
        .height = height,
        .show_notification = show_notification,
        .result_item = (uint32_t)rid,
        .result_count = result_count,
    };
    if (!e.type || !e.recipeId) {
        slp_log("[script] declare_shaped: out of memory");
        recipe_entry_free(&e);
        return false;
    }
    if (!recipe_store(&e)) {
        recipe_entry_free(&e);
        return false;
    }
    return true;
}

static bool host_declare_smelting(const char *kind, const char *recipeId,
                                  int category, const char *ingredient,
                                  const char *result, int result_count,
                                  float experience, int cook_time)
{
    static const char *kinds[] = { "smelting", "blasting", "smoking",
                                   "campfire_cooking" };
    const char * prefixed = NULL;
    for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; i++)
        if (strcmp(kind, kinds[i]) == 0) { prefixed = kinds[i]; break; }
    if (!prefixed) {
        slp_log("[script] declare_smelting: kind must be one of smelting / "
                "blasting / smoking / campfire_cooking (got '%s')", kind);
        return false;
    }
    if (!recipeId[0]) {
        slp_log("[script] declare_smelting: recipeId must not be empty");
        return false;
    }
    if (category < 0) {
        slp_log("[script] declare_smelting: category must be >= 0");
        return false;
    }
    if (!recipe_count_ok(result_count)) {
        slp_log("[script] declare_smelting: result count %d outside 1..64",
                result_count);
        return false;
    }
    if (experience < 0.0f) {
        slp_log("[script] declare_smelting: experience must be >= 0");
        return false;
    }
    if (cook_time < 0) {
        slp_log("[script] declare_smelting: cook time must be >= 0");
        return false;
    }
    int ing = slp_item_registry_id(ingredient);
    if (ing < 0) {
        slp_log("[script] declare_smelting: unknown ingredient name '%s'",
                ingredient);
        return false;
    }
    int rid = slp_item_registry_id(result);
    if (rid < 0) {
        slp_log("[script] declare_smelting: unknown result name '%s'", result);
        return false;
    }
    char *type = malloc(strlen(prefixed) + strlen("minecraft:") + 1);
    if (!type) {
        slp_log("[script] declare_smelting: out of memory");
        return false;
    }
    sprintf(type, "minecraft:%s", prefixed);
    uint32_t *one = malloc(sizeof(uint32_t));
    if (!one) {
        slp_log("[script] declare_smelting: out of memory");
        free(type);
        return false;
    }
    one[0] = (uint32_t)ing;
    recipe_entry e = {
        .type = type,
        .recipeId = strdup(recipeId),
        .kind = RK_SMELTING,
        .category = category,
        .items = one,
        .n_items = 1,
        .experience = experience,
        .cook_time = cook_time,
        .result_item = (uint32_t)rid,
        .result_count = result_count,
    };
    if (!e.recipeId) {
        slp_log("[script] declare_smelting: out of memory");
        recipe_entry_free(&e);
        return false;
    }
    if (!recipe_store(&e)) {
        recipe_entry_free(&e);
        return false;
    }
    return true;
}

static bool host_declare_stonecutting(const char *recipeId,
                                      const char *ingredient,
                                      const char *result, int result_count)
{
    if (!recipeId[0]) {
        slp_log("[script] declare_stonecutting: recipeId must not be empty");
        return false;
    }
    if (!recipe_count_ok(result_count)) {
        slp_log("[script] declare_stonecutting: result count %d outside "
                "1..64", result_count);
        return false;
    }
    int ing = slp_item_registry_id(ingredient);
    if (ing < 0) {
        slp_log("[script] declare_stonecutting: unknown ingredient name "
                "'%s'", ingredient);
        return false;
    }
    int rid = slp_item_registry_id(result);
    if (rid < 0) {
        slp_log("[script] declare_stonecutting: unknown result name '%s'",
                result);
        return false;
    }
    uint32_t *one = malloc(sizeof(uint32_t));
    if (!one) {
        slp_log("[script] declare_stonecutting: out of memory");
        return false;
    }
    one[0] = (uint32_t)ing;
    recipe_entry e = {
        .type = strdup("minecraft:stonecutting"),
        .recipeId = strdup(recipeId),
        .kind = RK_STONECUTTING,
        .category = 0,
        .items = one,
        .n_items = 1,
        .result_item = (uint32_t)rid,
        .result_count = result_count,
    };
    if (!e.type || !e.recipeId) {
        slp_log("[script] declare_stonecutting: out of memory");
        recipe_entry_free(&e);
        return false;
    }
    if (!recipe_store(&e)) {
        recipe_entry_free(&e);
        return false;
    }
    return true;
}

/*
 * M19: the declare_recipes (play 0x6d) encoder. The wire is the
 * capture-proven shape (protocol-763.json packet_declare_recipes,
 * decoded byte-exact against pkt_0x6d_head.bin from vanilla 25599):
 *
 *   {recipes: [count varint, recipe...]}
 *   each recipe: {type string, recipeId string, data (switch on type)}
 *
 * and a slot is {present bool, itemId varint, itemCount i8,
 * optionalNbt}. The capture shows every no-NBT slot ending in a single
 * 0x00 optionalNbt marker, so v1 (no NBT) emits that byte.
 *
 * Per-family data layouts (capture-confirmed):
 *   shapeless:  {group, category, ingredients[count + ingredient...],
 *                result}            — v1 group "", one slot per ingredient
 *   shaped:     {width, height, group, category,
 *                ingredients[width columns][height rows], result,
 *                showNotification}  — column-major: outer index = column,
 *                inner index = row; v1 every cell filled, one slot per cell
 *   smelting:   {group, category, ingredient, result, experience f32,
 *                cookTime varint}   — all four furnace kinds share it
 *   stonecutting:{group, ingredient, result}
 */
static void write_slot(wbuf *w, uint32_t item, int count)
{
    wbuf_u8(w, 1);                 /* present */
    wbuf_varint(w, item);          /* itemId */
    wbuf_i8(w, (int8_t)count);     /* itemCount */
    wbuf_u8(w, 0);                 /* optionalNbt: absent (capture marker) */
}

static void send_declare_recipes(conn *c)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x6d);                    /* declare_recipes packet id */
    wbuf_varint(&w, (uint32_t)g_nrecipes);    /* recipe count */
    for (int i = 0; i < g_nrecipes; i++) {
        recipe_entry *r = &g_recipes[i];
        wbuf_string(&w, r->type);
        wbuf_string(&w, r->recipeId);
        switch (r->kind) {
        case RK_SHAPELESS:
            wbuf_string(&w, "");              /* group */
            wbuf_varint(&w, (uint32_t)r->category);
            wbuf_varint(&w, (uint32_t)r->n_items);
            for (int k = 0; k < r->n_items; k++) {
                wbuf_varint(&w, 1);           /* one slot per ingredient */
                write_slot(&w, r->items[k], 1);
            }
            write_slot(&w, r->result_item, r->result_count);
            break;
        case RK_SHAPED:
            wbuf_varint(&w, (uint32_t)r->width);
            wbuf_varint(&w, (uint32_t)r->height);
            wbuf_string(&w, "");              /* group */
            wbuf_varint(&w, (uint32_t)r->category);
            /* column-major: outer = width columns, inner = height rows.
             * The script's `cells` is ROW-major (row 0 = top, width cells
             * per row), so wire[column][row] = cells[row*width + column]. */
            for (int col = 0; col < r->width; col++) {
                for (int row = 0; row < r->height; row++) {
                    wbuf_varint(&w, 1);
                    write_slot(&w, r->items[row * r->width + col], 1);
                }
            }
            write_slot(&w, r->result_item, r->result_count);
            wbuf_bool(&w, r->show_notification);
            break;
        case RK_SMELTING:
            wbuf_string(&w, "");              /* group */
            wbuf_varint(&w, (uint32_t)r->category);
            wbuf_varint(&w, 1);               /* one slot per ingredient */
            write_slot(&w, r->items[0], 1);
            write_slot(&w, r->result_item, r->result_count);
            wbuf_f32(&w, r->experience);      /* big-endian f32 */
            wbuf_varint(&w, (uint32_t)r->cook_time);
            break;
        case RK_STONECUTTING:
            wbuf_string(&w, "");              /* group */
            wbuf_varint(&w, 1);
            write_slot(&w, r->items[0], 1);
            write_slot(&w, r->result_item, r->result_count);
            break;
        }
    }
    if (w.oom) {
        slp_log("fd %d: OOM building declare_recipes", c->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    slp_log("fd %d -> declare_recipes (0x6d, %d recipe(s), %zu bytes)",
            c->fd, g_nrecipes, w.len);
    wbuf_free(&w);
}

/*
 * M33: the loot registry — roadmap item #6. A script registers the loot
 * table of a block with declare_loot; when a SURVIVAL player breaks that
 * block, the server rolls the table's drops and spawns them as item
 * entities (play 0x01 spawn_entity, registry type 54) with the item
 * stack riding in entity_metadata (play 0x52, key 8, type 7 item_stack).
 *
 * Loot tables are SERVER-SIDE: protocol-763.json has NO loot packet —
 * the 763 wire carries a drop only as the spawn_entity +
 * entity_metadata pair (the collect that ends it rides 0x67, the
 * removal 0x3e). The ground truth is the controlled survival drop
 * capture on vanilla_gm (2026-12-22): digging dirt spawned
 *
 *   0x01 {entityId 460, UUID, type 54, x/y/z f64, pitch/yaw/headPitch
 *         i8, objectData varint, velocityX/Y/Z i16}
 *   0x52 {entityId 460, key 8, type 7 item_stack
 *         {present 1, itemId 15 (dirt), itemCount 1 i8, nbtData absent}}
 *
 * decoded byte-exact with tools/decode_packet.js (53/53 and 9/9 bytes,
 * both round-trips exact). Item entity type 54 is registry-confirmed
 * (protocol/1.20.1-entities.md); the collect that ends the drop's life
 * is 0x67 {collectedEntityId, collectorEntityId, pickupItemCount}
 * (capture body 67 cc03 c903 01 — eid 460 collected by entity 457,
 * count 1; the item id rides in the metadata, NOT here), followed by
 * 0x3e destroy. The slot shape is the same write_slot the recipe
 * encoder uses (capture-confirmed).
 *
 * Like the recipe registry it is server-global and the engine wipes it
 * at the START of every load/reload (host_loot_reset) — declare_loot
 * APPENDS, so a reload must not stack the old script's loot.
 *
 * v1 scope (documented cuts):
 *   - count ranges only: each drop is an "item:min:max" token, the
 *     count rolling uniformly in [min, max]; vanilla's chance/weight
 *     pools, enchantment conditions (silk touch / fortune) and special
 *     count functions are NOT representable — tools/load_vanilla_loot.py
 *     flattens what it can and skips the rest loudly. v1 held items
 *     carry no enchantment NBT, so those branches could never fire
 *     anyway.
 *   - velocity: the spawn goes out with all three velocity components
 *     zeroed — the i16 velocity scale is UNRESOLVED
 *     (protocol/1.20.1-entities.md: "do NOT build velocity-driven
 *     behavior on a guessed scale"), so items sit at the drop point
 *     instead of popping; vanilla's random spawn offset is likewise not
 *     reproduced (drops land exactly at the block center).
 *   - no despawn timer, no late-join re-send of item entities (the
 *     g_mobs re-send loop is mob-only), no partial-stack pickup (a
 *     stack is collected whole only when the collector's inventory has
 *     room for all of it; otherwise the item stays on the ground).
 *   - creative breaks drop nothing (vanilla parity).
 */

typedef struct {
    uint32_t item;         /* item registry id (SLP_ITEMS) */
    int      min_count;    /* 1..64 */
    int      max_count;    /* 1..64, >= min_count */
} loot_drop;

typedef struct {
    char      *block;      /* block NAME key (SLP_ITEMS vocabulary) */
    char      *table;      /* vanilla loot-table id — provenance/log only */
    loot_drop *drops;
    int        n_drops;
} loot_entry;

static loot_entry *g_loot = NULL;
static int g_nloot = 0;
static int g_loot_cap = 0;

static void loot_entry_free(loot_entry *e)
{
    free(e->block);
    free(e->table);
    free(e->drops);
    e->block = NULL;
    e->table = NULL;
    e->drops = NULL;
}

static loot_entry *loot_find(const char *block)
{
    for (int i = 0; i < g_nloot; i++)
        if (strcmp(g_loot[i].block, block) == 0)
            return &g_loot[i];
    return NULL;
}

/* Append `e` (which owns its strings/drops) unless the block already
 * has a table. Returns false on a duplicate (caller frees e) or OOM. */
static bool loot_store(loot_entry *e)
{
    if (loot_find(e->block)) {
        slp_log("[script] declare: loot for '%s' is already declared",
                e->block);
        return false;
    }
    if (g_nloot == g_loot_cap) {
        int cap = g_loot_cap ? g_loot_cap * 2 : 8;
        loot_entry *nv =
            realloc(g_loot, (size_t)cap * sizeof(loot_entry));
        if (!nv) {
            slp_log("[script] declare: out of memory growing the loot "
                    "registry");
            return false;
        }
        g_loot = nv;
        g_loot_cap = cap;
    }
    g_loot[g_nloot] = *e;   /* shallow: pointers owned by registry */
    g_nloot++;
    return true;
}

static void host_loot_reset(void)
{
    for (int i = 0; i < g_nloot; i++)
        loot_entry_free(&g_loot[i]);
    free(g_loot);
    g_loot = NULL;
    g_nloot = 0;
    g_loot_cap = 0;
}

/*
 * Split `s` on whitespace; each token is "item:min:max". Returns a heap
 * loot_drop array (*out_n = count); NULL on an empty list, a bad token
 * (*out_bad = the offending token, heap, caller frees) or OOM. Item
 * names resolve through SLP_ITEMS (the same vocabulary declare_loot
 * validates the block against), so a drop can never carry an item the
 * clients can't resolve. Script-load-time only — allocation churn is
 * fine here.
 */
static loot_drop *parse_loot_drops(const char *s, int *out_n,
                                   char **out_bad)
{
    *out_n = 0;
    *out_bad = NULL;
    int ntok = 0;
    const char *p = s;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        ntok++;
        while (*p && *p != ' ' && *p != '\t') p++;
    }
    if (ntok == 0) {
        *out_bad = strdup("");
        return NULL;
    }
    loot_drop *drops = malloc((size_t)ntok * sizeof(loot_drop));
    if (!drops) return NULL;
    p = s;
    for (int i = 0; i < ntok; i++) {
        while (*p == ' ' || *p == '\t') p++;
        const char *w = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t wlen = (size_t)(p - w);
        char *tok = malloc(wlen + 1);
        if (!tok) { free(drops); return NULL; }
        memcpy(tok, w, wlen);
        tok[wlen] = '\0';
        /* exactly two colons: item:min:max */
        char *c1 = strchr(tok, ':');
        char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
        if (!c1 || !c2 || strchr(c2 + 1, ':')) {
            *out_bad = tok;
            free(drops);
            return NULL;
        }
        *c1 = '\0';
        *c2 = '\0';
        char *end;
        long mn = strtol(c1 + 1, &end, 10);
        if (end == c1 + 1 || *end != '\0') {
            *out_bad = tok;
            free(drops);
            return NULL;
        }
        long mx = strtol(c2 + 1, &end, 10);
        if (end == c2 + 1 || *end != '\0' ||
            mn < 1 || mn > 64 || mx < 1 || mx > 64 || mn > mx) {
            *out_bad = tok;
            free(drops);
            return NULL;
        }
        int id = slp_item_registry_id(tok);
        if (id < 0) {
            *out_bad = tok;
            free(drops);
            return NULL;
        }
        drops[i].item = (uint32_t)id;
        drops[i].min_count = (int)mn;
        drops[i].max_count = (int)mx;
        free(tok);
    }
    *out_n = ntok;
    return drops;
}

static bool host_declare_loot(const char *block, const char *table,
                              const char *drops)
{
    if (!block[0]) {
        slp_log("[script] declare_loot: block must not be empty");
        return false;
    }
    if (!table[0]) {
        slp_log("[script] declare_loot: table id must not be empty");
        return false;
    }
    /* The block name must be in the world vocabulary — the same names
     * break events carry (host_block_name). A table for a block the
     * server can't name could never fire, and a typo'd name must not
     * slip through silently. */
    if (slp_item_registry_id(block) < 0) {
        slp_log("[script] declare_loot: unknown block name '%s'", block);
        return false;
    }
    int n = 0;
    char *bad = NULL;
    loot_drop *dd = parse_loot_drops(drops, &n, &bad);
    if (!dd) {
        if (bad)
            slp_log("[script] declare_loot: bad drop list for '%s' "
                    "(token '%s')", block, bad);
        else
            slp_log("[script] declare_loot: bad drop list for '%s' "
                    "(empty)", block);
        free(bad);
        return false;
    }
    loot_entry e = {
        .block = strdup(block),
        .table = strdup(table),
        .drops = dd,
        .n_drops = n,
    };
    if (!e.block || !e.table) {
        slp_log("[script] declare_loot: out of memory");
        loot_entry_free(&e);
        return false;
    }
    if (!loot_store(&e)) {
        loot_entry_free(&e);
        return false;
    }
    slp_log("[script] declare: loot for '%s' (%s, %d drop(s))",
            block, table, n);
    return true;
}

/*
 * M33: item entities — the drop lifecycle's server-side bookkeeping.
 * A spawned drop is recorded HERE (not in the mob registry): the mob
 * registry's late-join re-send and companions are mob-shaped, and an
 * item re-send would need its metadata too — item re-send is a
 * documented v1 cut. Pickup (item_pickup_check) and the break-time
 * spawn (loot_break_drops) work on this registry.
 */
typedef struct item_ent {
    int32_t entity_id;   /* the id every client tracks the item by */
    uint32_t item;       /* item registry id */
    int      count;      /* stack size on the ground */
    double   x, y, z;    /* the drop point (block center, or the player) */
    /*
     * M-item-4: pickup immunity. While slp_now_ms() is below this value
     * the item cannot be collected; 0 = no immunity (M33 loot drops,
     * which spawn at a block the player may legitimately walk onto).
     * A PLAYER drop spawns at the player's own feet, so without immunity
     * the next move would instantly re-collect it and "drop" would be a
     * no-op. Vanilla sidesteps this by THROWING the item out of pickup
     * range (the i16 velocity scale is UNRESOLVED —
     * protocol/1.20.1-entities.md — so slopcraft ships zeroed velocity);
     * the immunity window is the v1 stand-in for that throw.
     */
    uint64_t immune_until_ms;
    struct item_ent *next;
} item_ent;

static item_ent *g_item_ents;   /* server-wide; newest at the head */

/*
 * M33: the entity_metadata (play 0x52) carrying an item entity's stack.
 * Capture-proven (vanilla_gm drop, eid 460, body cc030807010f0100ff —
 * 9/9 bytes, byte-exact round-trip via tools/decode_packet.js):
 * {entityId varint, metadata loop: key 8 u8, type 7 varint (item_stack),
 *  slot {present 1, itemId varint, itemCount i8, nbtData absent},
 *  endVal 255}. The slot is write_slot (the recipe encoder's, same
 * capture-confirmed shape). The wbuf is initialized HERE — callers must
 * pass an unused one (the build_spawn_packet trap).
 */
static bool build_item_metadata(wbuf *w, uint32_t entity_id, uint32_t item,
                                int count)
{
    wbuf_init(w);
    wbuf_varint(w, 0x52);           /* entity_metadata packet id */
    wbuf_varint(w, entity_id);      /* entityId */
    wbuf_u8(w, 8);                  /* metadata key: the item stack */
    wbuf_varint(w, 7);              /* metadata type: item_stack */
    write_slot(w, item, count);     /* present, itemId, itemCount, no NBT */
    wbuf_u8(w, 255);                /* endVal */
    return !w->oom;
}

/*
 * M33: the collect (play 0x67) — {collectedEntityId varint,
 * collectorEntityId varint, pickupItemCount varint}. Capture-proven
 * (vanilla_gm: 67 cc03 c903 01). The item id rides in the metadata,
 * not here. The wbuf is initialized HERE — callers pass an unused one.
 */
static bool build_collect_packet(wbuf *w, uint32_t collected,
                                 uint32_t collector, uint32_t count)
{
    wbuf_init(w);
    wbuf_varint(w, 0x67);           /* collect packet id */
    wbuf_varint(w, collected);      /* collectedEntityId */
    wbuf_varint(w, collector);      /* collectorEntityId */
    wbuf_varint(w, count);          /* pickupItemCount */
    return !w->oom;
}

/*
 * M33: the RemoveEntities (play 0x3e) builder — {count varint, ids
 * varint...}, one id per packet (the same shape host_destroy_entity
 * builds inline for mobs, capture-proven). Used by item pickup's
 * destroy companion; the wbuf is initialized HERE.
 */
static bool build_destroy_ids_packet(wbuf *w, uint32_t entity_id)
{
    wbuf_init(w);
    wbuf_varint(w, 0x3e);           /* RemoveEntities packet id */
    wbuf_varint(w, 1);              /* count: one id per packet */
    wbuf_varint(w, entity_id);
    return !w->oom;
}

/*
 * M33: spawn an item entity — the 0x01 (type 54, capture-proven shape,
 * velocity/pitch/objectData zeroed per build_spawn_packet's v1 cut)
 * followed by the 0x52 item_stack metadata, in that bundle order (the
 * capture's drop: 0x01 at t=13.866, 0x52 right after). Both packets are
 * built UP FRONT: an item spawn without its metadata is a broken
 * entity (the client can't render an itemless item), so an OOM on
 * either refuses the spawn entirely — unlike the mob companion pair,
 * which still lets a bare 0x01 through. The broadcast reaches every
 * joined player (the world-event audience model host_spawn_entity
 * uses — nobody is "sending" a drop). The entity id comes from the same
 * process-wide counter (next_entity_id). The registry append happens
 * AFTER the broadcast — the wire is the contract.
 *
 * immune_until_ms (M-item-4): the pickup-immunity deadline recorded on
 * the registry entry — 0 for loot drops, now+PICKUP_IMMUNITY_MS for a
 * player drop (see item_ent). item_pickup_check skips immune items.
 */
static int32_t spawn_item_entity(net_server *srv, double x, double y,
                                 double z, uint32_t item, int count,
                                 uint64_t immune_until_ms)
{
    int32_t entity_id = next_entity_id++;

    wbuf sp, meta;
    if (!build_spawn_packet(&sp, (uint32_t)entity_id, 54, x, y, z) ||
        !build_item_metadata(&meta, (uint32_t)entity_id, item, count)) {
        slp_log("[script] OOM building item entity %d (item %d x%d) — "
                "the drop is refused", entity_id, item, count);
        wbuf_free(&sp);
        wbuf_free(&meta);
        return -1;
    }
    for (conn *o = srv->conns; o; o = o->next) {
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing) {
            net_conn_send_packet(o, sp.data, sp.len);
            net_conn_send_packet(o, meta.data, meta.len);
        }
    }
    wbuf_free(&sp);
    wbuf_free(&meta);

    item_ent *m = malloc(sizeof *m);
    if (!m) {
        slp_log("[script] OOM recording item entity %d — the drop went "
                "out but it is untracked (pickup won't find it)",
                entity_id);
        return entity_id;
    }
    m->entity_id = entity_id;
    m->item = item;
    m->count = count;
    m->x = x;
    m->y = y;
    m->z = z;
    m->immune_until_ms = immune_until_ms;
    m->next = g_item_ents;
    g_item_ents = m;
    return entity_id;
}

/*
 * M33: the inventory room a collector has for a whole stack of `item`
 * — the merge room in existing non-full same-item stacks (9..44) plus
 * 64 per empty slot. inv_add places the stack whole only when this is
 * >= count (v1: no partial-stack pickup — the item stays if it doesn't
 * fit).
 */
static int inv_room_for(const conn *c, uint32_t item, int count)
{
    int room = 0;
    for (int s = 9; s < 45; s++) {
        if (c->inv_count[s] == 0)
            room += 64;
        else if (c->inv_item[s] == item && c->inv_count[s] < 64)
            room += 64 - (int)c->inv_count[s];
    }
    return room >= count ? room : -1;
}

/*
 * M33: pickup — called after every player position update (0x14/0x15).
 * An item entity within 2.0 blocks (squared distance <= 4.0, the
 * vanilla pickup radius) of the player is collected: the 0x67 collect
 * {item eid, collector eid, count} + 0x3e destroy ride to every joined
 * player (the capture's collect is world-visible — the observer saw
 * the digger's pickup), then the stack goes into the collector's
 * inventory (inv_add sends its own SetSlot 0x14 per changed slot).
 * Both packets are built UP FRONT — an OOM refuses the pickup (the
 * item stays on the ground). Loot drops have no pick delay (a documented
 * M33 cut); a player drop's PICKUP_IMMUNITY_MS window (M-item-4) is
 * checked above, so a fresh drop is not instantly re-collected.
 */
static void item_pickup_check(conn *c)
{
    item_ent **pp = &g_item_ents;
    while (*pp) {
        item_ent *m = *pp;
        /* M-item-4: a freshly player-dropped item is immune for
         * PICKUP_IMMUNITY_MS — skip it until the window expires. Loot
         * drops carry immune_until_ms 0, so this never fires for them. */
        if (slp_now_ms() < m->immune_until_ms) {
            pp = &m->next;
            continue;
        }
        double dx = c->px - m->x, dy = c->py - m->y, dz = c->pz - m->z;
        if (dx * dx + dy * dy + dz * dz > 4.0) {
            pp = &m->next;
            continue;
        }
        if (inv_room_for(c, m->item, m->count) < 0) {
            pp = &m->next;   /* no room for the whole stack: it stays */
            continue;
        }
        wbuf col, des;
        if (!build_collect_packet(&col, (uint32_t)m->entity_id,
                                  (uint32_t)c->entity_id,
                                  (uint32_t)m->count) ||
            !build_destroy_ids_packet(&des, (uint32_t)m->entity_id)) {
            slp_log("fd %d: OOM building collect/destroy for item entity "
                    "%d — the pickup is refused", c->fd, m->entity_id);
            wbuf_free(&col);
            wbuf_free(&des);
            break;
        }
        for (conn *o = c->srv->conns; o; o = o->next) {
            if (o->state == CONN_PLAY && o->joined && !o->dead &&
                !o->closing) {
                net_conn_send_packet(o, col.data, col.len);
                net_conn_send_packet(o, des.data, des.len);
            }
        }
        wbuf_free(&col);
        wbuf_free(&des);
        inv_add(c, m->item, m->count);
        slp_log("fd %d: picked up item entity %d (%d x%d)",
                c->fd, m->entity_id, m->item, m->count);
        *pp = m->next;
        free(m);
        /* pp unchanged: the removed node's successor is now at *pp */
    }
}

/*
 * M33: the break-time drop resolution. Called from the survival
 * STOP_DESTROY_BLOCK path after the air broadcast. The broken block's
 * name (host_block_name) keys the loot registry; each drop's count
 * rolls uniformly in [min, max] (rand(), seeded in main); every drop
 * spawns at the block's center (the vanilla offset/velocity cuts above).
 * Creative breaks never reach here (vanilla parity: no drops).
 */
static bool host_block_name(uint32_t state, const char **name);

static void loot_break_drops(net_server *srv, int bx, int by, int bz,
                             uint32_t broken)
{
    const char *name = NULL;
    if (!host_block_name(broken, &name)) {
        slp_log("loot: broke (%d, %d, %d) state %u — no known name, "
                "no drops", bx, by, bz, broken);
        return;
    }
    loot_entry *e = loot_find(name);
    if (!e)
        return;   /* no table: parity with vanilla's no-drop blocks */
    for (int i = 0; i < e->n_drops; i++) {
        loot_drop *d = &e->drops[i];
        int count = d->min_count;
        if (d->max_count > d->min_count)
            count += rand() % (d->max_count - d->min_count + 1);
        const char *iname = slp_item_name(d->item);
        if (spawn_item_entity(srv, bx + 0.5, by + 0.5, bz + 0.5,
                              d->item, count, 0) < 0)
            slp_log("loot: refused to drop %s x%d at (%d, %d, %d)",
                    iname ? iname : "?", count, bx, by, bz);
        else
            slp_log("loot: '%s' dropped %s x%d at (%d, %d, %d)",
                    name, iname ? iname : "?", count, bx, by, bz);
    }
}

/*
 * M-item-4: player-drop tuning. DROP_SPAWN_Y_OFFSET is the capture-
 * proven height above the player's feet (vanilla_gm probe 7, 2026-12-23:
 * both dropClick buttons spawned the item at feet + 1.32, x/z exactly the
 * player's). PICKUP_IMMUNITY_MS is the v1 stand-in for vanilla's thrown-
 * item behaviour — see item_ent.immune_until_ms.
 */
#define DROP_SPAWN_Y_OFFSET 1.32
#define PICKUP_IMMUNITY_MS  1000

/*
 * M-item-4: the dropClick handler (window_click mode 4), capture-proven
 * on vanilla_gm (probe 7):
 *   button 0 (Q)      -> drop ONE:  spawn(type 54) + SetSlot(0x14) with
 *                        the decremented stack, stateId +1. Server slot
 *                        decremented (/give discriminator: x5 -> x4, then
 *                        give 1 -> x5).
 *   button 1 (Ctrl+Q) -> drop the WHOLE stack: spawn + server slot CLEARED
 *                        but NO SetSlot sent — the client predicts the empty
 *                        slot (/give discriminator: give 1 -> x1 proves the
 *                        clear). stateId unchanged (no packet => no bump).
 * mode 0 + slot -999 (dropSelectedItem) is a vanilla NO-OP. Other modes
 * (swap/quick_move/stack/craft…) are v1-unimplemented and ignored
 * (format-safe; crafting is item 6).
 *
 * The spawn rides at the player's feet + DROP_SPAWN_Y_OFFSET with
 * velocity/rotation zeroed (the i16 velocity scale is UNRESOLVED —
 * protocol/1.20.1-entities.md — the same v1 cut M33's loot drops ship)
 * and PICKUP_IMMUNITY_MS of immunity so the fresh drop is not instantly
 * re-collected on the player's next move.
 */
static void handle_drop_click(conn *c, int16_t slot, int8_t button)
{
    if (slot < 0 || slot > 45) {
        slp_log("fd %d: dropClick on out-of-range slot %d — ignored",
                c->fd, slot);
        return;
    }
    uint32_t item = c->inv_item[slot];
    int count = c->inv_count[slot];
    if (count <= 0)
        return;   /* empty slot: nothing to drop (vanilla no-op) */

    int dropped;
    if (button == 0) {
        dropped = 1;               /* Q: drop one */
    } else if (button == 1) {
        dropped = count;           /* Ctrl+Q: drop the whole stack */
    } else {
        return;   /* dropClick only uses button 0/1 */
    }

    /* Spawn FIRST: an OOM refuses the drop, and the inventory slot is
     * only touched once the item entity exists (vanilla clears the slot
     * only when the entity actually spawns). */
    int32_t eid = spawn_item_entity(c->srv, c->px,
                                    c->py + DROP_SPAWN_Y_OFFSET, c->pz,
                                    item, dropped,
                                    slp_now_ms() + PICKUP_IMMUNITY_MS);
    if (eid < 0) {
        slp_log("fd %d: dropClick refused — spawn failed (slot %d x%d)",
                c->fd, slot, count);
        return;
    }

    if (button == 0) {
        /* drop one: decrement the stack; SetSlot 0x14 rides the change
         * (capture-proven: vanilla sends it, stateId +1). An emptied
         * slot goes out present=0. */
        c->inv_count[slot] = count - 1;
        if (c->inv_count[slot] == 0)
            c->inv_item[slot] = 0;
        inv_send_slot(c, slot);
    } else {
        /* drop whole stack: clear the slot, NO SetSlot (the client
         * predicts the empty slot — capture-proven). inv_state is NOT
         * bumped: no packet was sent. */
        c->inv_count[slot] = 0;
        c->inv_item[slot] = 0;
    }
    player_touch(c);   /* Track D2: the inventory changed */
    const char *iname = slp_item_name(item);
    slp_log("fd %d: dropped %s x%d (slot %d, button %d, eid %d)",
            c->fd, iname ? iname : "?", dropped, slot, button, eid);
}

/*
 * M20: the feature_flags (play 0x6b) advertisement. Vanilla sends this
 * right after Join Game — capture-proven against 25599 (2026-12-20,
 * pkt sequence): the wire is {features: [count varint, feature string...]}
 * and the capture shows exactly ONE flag, "minecraft:vanilla"
 * (6b 01 11 "minecraft:vanilla" — a 20-byte packet: id + 19-byte
 * body). A vanilla server's
 * feature set IS the vanilla registry, so slopcraft sends the same single
 * flag — vanilla parity. Like declare_commands/declare_recipes it rides
 * OUTSIDE the strict join batch (test_m2/m5/m6 read that batch
 * byte-identical) and goes out right behind it, so the pinned batch stays
 * exactly as it was before M20. (Vanilla's own join order puts
 * feature_flags ahead of difficulty; the strict-batch reads pin
 * difficulty first, so it rides behind the batch — a client consumes
 * feature flags during join, before any chunk needs them, so the exact
 * slot is functionally equivalent.)
 */
static void send_feature_flags(conn *c)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x6b);                    /* feature_flags packet id */
    wbuf_varint(&w, 1);                       /* one feature flag */
    wbuf_string(&w, "minecraft:vanilla");     /* the vanilla registry */
    if (w.oom) {
        slp_log("fd %d: OOM building feature_flags", c->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    slp_log("fd %d -> feature_flags (0x6b, 1 flag, %zu bytes)",
            c->fd, w.len);
    wbuf_free(&w);
}

/*
 * M28 / Track C: update_health (0x57) — {f32 health, varint food,
 * f32 foodSaturation}. Vanilla sends it once per join with the
 * capture-pinned defaults (health 20.0 / food 20 / saturation 5.0 —
 * captured twice on 25599, body 41a000001440a00000, all 9 bytes
 * consumed exactly; protocol/1.20.1-survival-wire.md). The join-time
 * emission rides after the chunk burst: the capture interleaves 0x57
 * post-burst at idx 1263 of the 60 s capture (after ~1240 chunk/entity
 * packets) — a timing-dependent position that cannot be pinned
 * deterministically — so slopcraft uses a deterministic post-burst
 * slot instead. Future damage / food mutators will reuse this builder
 * for change-time emissions (blocked on real-client ground truth).
 */
static void send_update_health(conn *c)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x57);                /* update_health packet id */
    wbuf_f32(&w, c->health);              /* health */
    wbuf_varint(&w, c->food);             /* food */
    wbuf_f32(&w, c->food_saturation);     /* food saturation */
    if (w.oom) {
        slp_log("fd %d: OOM building update_health", c->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    slp_log("fd %d -> update_health (0x57, health %.1f food %d sat %.1f)",
            c->fd, c->health, c->food, c->food_saturation);
    wbuf_free(&w);
}

/*
 * ---------------- M30 / Track C: fall damage ----------------
 *
 * Vanilla's landing rule (minecraft.wiki "Damage" § Fall damage, 1.20.1):
 * fall damage = Max(0, Floor[(fall_distance - safe_fall_distance) ×
 * multiplier]). A player's safe fall distance is 3 blocks and the damage
 * multiplier is 1, so a landing deals floor(fall_distance - 3) damage
 * points — one HP per block fallen past three, floored. Gamemode gate
 * (vanilla): creative and spectator players are INVULNERABLE — the
 * abilities byte's invulnerable bit (creative 0x0d / spectator 0x07,
 * capture-pinned 2026-12-16) and minecraft.wiki "Spectator" ("Spectators
 * cannot take damage") — so this rule applies only in survival and
 * adventure (minecraft.wiki "Adventure": players "receive damage from
 * their environment"). Fall distance is
 * tracked from the client's own movement packets (the server does not
 * re-simulate physics — the capture-pass finding, survival-wire doc); the
 * accumulator lives in conn.fall_distance (net.h).
 *
 * Wire face: a fall landing is vanilla's damage broadcast, which pairs
 * damage_event (0x18) — the hit announcement — with update_health (0x57),
 * the health re-sync. damage_event's shape is the capture-pinned one
 * (protocol/1.20.1-entities.md): {entityId varint, sourceTypeId varint,
 * sourceCauseId varint, sourceDirectId varint, sourcePosition? vec3f64},
 * the trailing sourcePosition being a 1-byte OPTION presence flag. The
 * single damage_event captured on 25599 (body d10208000000: eid 337,
 * sourceTypeId 8, cause/direct 0, flag 0) pins sourceTypeId 8 = fall.
 * Fall damage has no source position, so the flag is 0 (absent) — the
 * builder reproduces the captured body shape exactly.
 *
 * Two documented v1 cuts: (1) the damage_event/update_health ORDER is a
 * reasoned choice (cause then effect) — no vanilla capture pins it, since
 * the synthetic harness cannot produce a player damage event (anti-cheat
 * rejects the bot's movement; survival-wire doc); (2) death/respawn is
 * the M31 follow-up — a fatal fall floors health at 0 rather than killing.
 */

#define SLP_DMG_FALL 8 /* 1.20.1 damage-registry id for fall (capture-pinned) */

/* join_extra_send (defined with the join-extras block below) — the M31
 * death/respawn batches reuse its frame+send+log helper, so it needs a
 * declaration this early. */
static void join_extra_send(conn *c, wbuf *w, const char *what);

/*
 * M31 / Track C: the death batch. When a damage instance floors health at
 * 0, vanilla emits the death sequence in a capture-pinned order
 * (/kill capture on 25599, death t≈5.1):
 *
 *   0x18 damage_event       {eid, sourceTypeId, cause 0, direct 0, pos absent}
 *   0x38 death_combat_event {playerId, message JSON}
 *   0x64 system_chat        {same JSON, isActionBar false}
 *   0x1c entity_status      {eid i32, status 3 (dead)}
 *   0x52 entity_metadata    {eid, key 9 (health) float 0.0, terminator 0xff}
 *   0x57 update_health      {health 0.0, food, saturation}
 *
 * Vanilla splits the batch across two server ticks (damage/combat/chat/
 * status at t, health meta/update at t+0.05); slopcraft sends all six in
 * one handler in the SAME order — the wire order is what the client reads,
 * and the tick split is not packet-visible. The 0x18 damage_event rides
 * from the caller (send_damage_event), so this batch is the five packets
 * AFTER the hit announcement.
 *
 * The death message is a translate component with the victim as its single
 * `with` arg — the same fancy-player component the join notice uses
 * (insertion + /tell click + show_entity hover + text). Fall deaths use
 * death.fell.accident.generic (wiki "Death messages": a fall over 5 blocks
 * is "fell from a high place"; slopcraft's fatal falls are floor(fall-3)
 * >= 20, i.e. fall >= 23, always > 5). v1 has exactly one damage source
 * (fall), so the key is fixed here; future sources pass their own.
 */

/* The victim's fancy-player component (hoverable /tell-able profile card),
 * byte-shape identical to the join notice's `with` entry minus the outer
 * color/translate. Returns false if it doesn't fit (unreachable at these
 * sizes — names are login-capped at 16). */
static bool slp_player_component(const conn *c, char *out, size_t outsz)
{
    char uuid_str[37];
    uuid_dash(c->player_uuid, uuid_str);
    char name_esc[6 * 17 + 8];
    if (!slp_json_escape(c->player_name, name_esc, sizeof name_esc))
        return false;
    int n = snprintf(out, outsz,
             "{\"insertion\":\"%s\","
             "\"clickEvent\":{\"action\":\"suggest_command\","
             "\"value\":\"/tell %s \"},"
             "\"hoverEvent\":{\"action\":\"show_entity\",\"contents\":"
             "{\"type\":\"minecraft:player\",\"id\":\"%s\","
             "\"name\":{\"text\":\"%s\"}}"
             "},\"text\":\"%s\"}",
             name_esc, name_esc, uuid_str, name_esc, name_esc);
    return (n >= 0 && (size_t)n < outsz);
}

/* damage_event's sourceTypeId parameter — generalized so future damage
 * sources (mob attacks, etc.) can pass their own registry id. Fall keeps
 * the capture-pinned 8. */
static void send_damage_event(conn *c, uint32_t source_type_id)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x18);                     /* damage_event packet id */
    wbuf_varint(&w, (uint32_t)c->entity_id);   /* entityId */
    wbuf_varint(&w, source_type_id);           /* sourceTypeId */
    wbuf_varint(&w, 0);                        /* sourceCauseId: none */
    wbuf_varint(&w, 0);                        /* sourceDirectId: none */
    wbuf_bool(&w, false);                      /* sourcePosition: absent */
    if (w.oom) {
        slp_log("fd %d: OOM building damage_event", c->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    slp_log("fd %d -> damage_event (0x18, eid %d, sourceTypeId %u)",
            c->fd, c->entity_id, source_type_id);
    wbuf_free(&w);
}

/*
 * The five-packet death batch that follows the 0x18 hit announcement.
 * Sets player_dead; the caller (apply_fall_damage) has ALREADY recorded
 * death_x/y/z — the position the damage landed at, which is what the
 * 0x41 respawn packet's `death` location carries. translate_key is the
 * death message's translate id.
 */
static void send_death_batch(conn *c, const char *translate_key)
{
    c->player_dead = true;

    char victim[768];
    if (!slp_player_component(c, victim, sizeof victim)) {
        slp_log("fd %d: death-message victim doesn't fit (bug!)", c->fd);
        return;
    }
    char msg[1200];
    int mn = snprintf(msg, sizeof msg,
                      "{\"translate\":\"%s\",\"with\":[%s]}",
                      translate_key, victim);
    if (mn < 0 || (size_t)mn >= sizeof msg) {
        slp_log("fd %d: death message doesn't fit (bug!)", c->fd);
        return;
    }

    /* 0x38 death_combat_event {varint playerId, string message} */
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x38);
    wbuf_varint(&w, (uint32_t)c->entity_id);
    wbuf_string(&w, msg);
    join_extra_send(c, &w, "death_combat_event (0x38)");

    /* 0x64 system_chat {string message, bool isActionBar false} — the
     * death message in chat (vanilla broadcasts it to the world; v1 sends
     * it to the dying player, the capture-faithful single-client case). */
    wbuf_init(&w);
    wbuf_varint(&w, 0x64);
    wbuf_string(&w, msg);
    wbuf_bool(&w, false);
    join_extra_send(c, &w, "system_chat death message (0x64)");

    /* 0x1c entity_status {i32 entityId, i8 status 3 = dead} */
    wbuf_init(&w);
    wbuf_varint(&w, 0x1c);
    wbuf_i32(&w, c->entity_id);
    wbuf_i8(&w, 3);
    join_extra_send(c, &w, "entity_status dead (0x1c)");

    /* 0x52 entity_metadata {eid, key 9 health, type 3 float, 0.0, 0xff} */
    wbuf_init(&w);
    wbuf_varint(&w, 0x52);
    wbuf_varint(&w, (uint32_t)c->entity_id);
    wbuf_varint(&w, 9);       /* metadata index: health */
    wbuf_u8(&w, 3);           /* type 3: a 4-byte float */
    wbuf_f32(&w, 0.0f);       /* health 0.0 */
    wbuf_u8(&w, 0xff);        /* end of metadata */
    join_extra_send(c, &w, "entity_metadata health 0 (0x52)");

    /* 0x57 update_health {0.0, food, saturation} — the final health sync */
    send_update_health(c);

    slp_log("fd %d: player '%s' died — death batch sent (%s)",
            c->fd, c->player_name, translate_key);
}

/* Lower health by dmg; on a hit that floors health at 0 the player dies
 * (M31): emit the 0x18 hit, then the death batch. A non-fatal hit emits
 * the 0x18 + a 0x57 re-sync (vanilla's health-change pair). x/y/z are
 * the position the damage landed at — vanilla applies fall damage at the
 * LANDING spot (the movement packet's new position), so the death batch
 * records THAT, not the pre-move position the conn still holds when the
 * landing handler runs fall_track_move. */
static void apply_fall_damage(conn *c, int dmg, double x, double y, double z)
{
    if (!c->joined || c->player_dead)
        return;
    float nh = c->health - (float)dmg;
    if (nh < 0.0f)
        nh = 0.0f;
    c->health = nh;
    c->death_x = x;
    c->death_y = y;
    c->death_z = z;
    send_damage_event(c, SLP_DMG_FALL);
    if (nh <= 0.0f) {
        send_death_batch(c, "death.fell.accident.generic");
    } else {
        send_update_health(c);
    }
    slp_log("fd %d: fall damage %d — health %.1f%s",
            c->fd, dmg, c->health, c->player_dead ? " (DEAD)" : "");
}

/*
 * ---------------- M29 / Track C: basic hunger ticks ----------------
 *
 * Vanilla's HungerManager at the wiki-pinned 1.20.1 rates
 * (minecraft.wiki "Hunger"): exhaustion accumulates from
 * energy-intensive actions and is consumed at a 4.0 threshold — each
 * 4.0 subtracts 1 from saturation, or 1 from food when saturation is
 * already 0. Walking adds no exhaustion; only sprinting does (0.1 per
 * meter). Jumping costs 0.05, sprint-jumping 0.2. Creative players are
 * exempt. The wire face is update_health (0x57): every threshold
 * consumption re-sends it, matching vanilla's change-time emission.
 */

/*
 * sqrt without libm — the Makefile links no math library (same reason
 * slp_round avoids floor()). Scale x into [0.25, 1) by powers of four
 * (exact in binary floating point), Newton-Raphson from 0.5 (a handful
 * of steps converge there), then rescale by the matching power of two.
 * Robust across every magnitude, including the sub-block jitters an
 * idle client emits.
 */
static double slp_sqrt(double x)
{
    if (!(x > 0.0))
        return 0.0;
    double scale = 1.0;
    while (x < 0.25) { x *= 4.0; scale *= 0.5; }
    while (x >= 1.0) { x /= 4.0; scale *= 2.0; }
    double r = 0.5;
    for (int i = 0; i < 16; i++)
        r = 0.5 * (r + x / r);
    return r * scale;
}

/* Consume exhaustion at the 4.0 threshold; re-send 0x57 on any change. */
static void hunger_consume_exhaustion(conn *c)
{
    bool changed = false;
    while (c->food_exhaustion >= 4.0f) {
        c->food_exhaustion -= 4.0f;
        if (c->food_saturation > 0.0f) {
            c->food_saturation -= 1.0f;
            if (c->food_saturation < 0.0f)
                c->food_saturation = 0.0f;
            changed = true;
        } else if (c->food > 0) {
            c->food -= 1;
            changed = true;
        }
    }
    /* saturation never exceeds food (wiki: max saturation == food). */
    if (c->food_saturation > (float)c->food) {
        c->food_saturation = (float)c->food;
        changed = true;
    }
    if (changed)
        send_update_health(c);
}

/*
 * Accumulate exhaustion from one movement packet. Called from the
 * 0x14/0x15 handlers BEFORE the conn's px/pz/on_ground fields are
 * updated, so it sees the previous position and the previous on_ground
 * flag. Jump = grounded last packet, airborne now; a fall off a ledge
 * rides the same transition (a basic-tick limitation — vanilla's exact
 * jump-vs-fall split isn't packet-visible).
 */
static void hunger_track_move(conn *c, double x, double z, int on_ground_new)
{
    if (!c->joined)
        return;
    if (c->gamemode == SLP_GAMEMODE_CREATIVE)
        return; /* vanilla: creative players don't hunger */

    double dx = x - c->px;
    double dz = z - c->pz;
    double dist = slp_sqrt(dx * dx + dz * dz);
    if (dist > 0.0 && c->sprinting)
        c->food_exhaustion += (float)dist * 0.1f; /* sprinting: 0.1/m */

    if (c->on_ground && !on_ground_new)
        c->food_exhaustion += c->sprinting ? 0.2f : 0.05f; /* jump / sprint-jump */

    hunger_consume_exhaustion(c);
}

/*
 * M30 / Track C: fall-distance tracking. Called from the movement
 * handlers BEFORE the conn's py/on_ground fields are updated, so it sees
 * the previous Y and the previous on_ground flag. While airborne it
 * accumulates the downward Y movement (ascending/hovering adds nothing);
 * on the landing transition (airborne -> grounded) it counts the final
 * drop, deals floor(fall_distance - 3) damage when positive, and resets.
 * A grounded packet that is not a landing (walking) keeps the accumulator
 * at zero. Gamemode gate (vanilla): creative and spectator are invulnerable
 * (abilities bit 0x01; wiki "Spectator": "cannot take damage"), so fall
 * damage applies only in survival and adventure (wiki "Adventure":
 * "receive damage from their environment"). The accumulator still runs and
 * resets in every gamemode — only the damage application is gated — so a
 * mid-fall gamemode switch lands with the destination mode's own rule. The
 * 0x16/0x17 handlers carry no position, so they pass the conn's current
 * x/y/z (descent 0) — they can still register a landing transition but
 * contribute no distance. x/y/z are the packet's NEW position: M31 needs
 * them because apply_fall_damage records the death position at the
 * landing spot (vanilla applies fall damage where the player lands), and
 * the conn's px/py/pz still hold the PRE-move position when this runs.
 */
static void fall_track_move(conn *c, double x, double y, double z,
                            int on_ground_new)
{
    if (!c->joined || c->player_dead)
        return;
    double descent = c->py - y;   /* >0 when the player is descending */
    if (on_ground_new) {
        if (!c->on_ground) {
            /* Landing: count the final drop, then damage + reset. */
            if (descent > 0.0)
                c->fall_distance += descent;
            /* Vanilla: creative + spectator are invulnerable, so no fall
             * damage (the accumulator still resets below). Survival and
             * adventure take floor(fall_distance - 3). */
            if (c->gamemode != SLP_GAMEMODE_CREATIVE &&
                c->gamemode != SLP_GAMEMODE_SPECTATOR) {
                int dmg = (int)(c->fall_distance - 3.0); /* floor; positive here */
                if (dmg > 0)
                    apply_fall_damage(c, dmg, x, y, z);
            }
            c->fall_distance = 0.0;
        } else {
            /* Grounded and not landing (walking): no fall. */
            c->fall_distance = 0.0;
        }
    } else {
        /* Airborne: accumulate the descent. */
        if (descent > 0.0)
            c->fall_distance += descent;
    }
}

/*
 * ---------------- Track E: vanilla join-flow extras ----------------
 *
 * Vanilla 1.20.1's join burst carries a handful of small "server state"
 * packets that slopcraft's v1 recorded as cosmetic gaps (protocol/
 * 1.20.1-join-flow.md, "Vanilla extras not implemented"). These six now
 * ride the join flow for parity. They are UNCONDITIONAL (vanilla always
 * sends them at join, script or not) and ride AFTER the join inventory —
 * test_m5 pins batch -> 0x6b -> 0x50 -> 0x4d -> 0x12 contiguous, so
 * nothing may interleave there — and BEFORE the welcome/chunks, in
 * vanilla's relative capture order (2026-12-21 world capture,
 * tools/capture_world.py on 25599):
 *
 *   0x17 custom_payload          brand
 *   0x1c entity_status           {entityId i32, entityStatus i8}
 *   0x3d unlock_recipes          action 0, nothing unlocked
 *   0x45 server_data             motd + icon + enforcesSecureChat
 *   0x22 initialize_world_border vanilla default border
 *   0x4e update_view_position    the teleport's chunk
 *
 * Every body is byte-for-byte the 25599 capture, decoded with
 * tools/decode_packet.js (schemas authoritative; ids never guessed).
 *
 * 0x6e tags (a 19 KB registry dump) is deliberately NOT sent: its
 * namespace order is not deterministic across captures — the 2026-12-20
 * m20-cap leads with minecraft:damage_type, the 2026-12-21 world capture
 * leads with minecraft:painting_variant — so no byte-exact parity target
 * exists. Documented scope cut (the join-flow doc).
 */

/* Frame + send one extras packet built into w. On OOM, log and skip
 * (best-effort: the handshake already completed). Frees w either way. */
static void join_extra_send(conn *c, wbuf *w, const char *what)
{
    if (w->oom) {
        slp_log("fd %d: OOM building %s (join extra) — skipping",
                c->fd, what);
        wbuf_free(w);
        return;
    }
    net_conn_send_packet(c, w->data, w->len);
    slp_log("fd %d -> %s (%zu bytes)", c->fd, what, w->len);
    wbuf_free(w);
}

static void send_vanilla_join_extras(conn *c)
{
    wbuf w;

    /* 0x17 custom_payload — the server brand. Capture: channel
     * "minecraft:brand", payload String "vanilla" (the brand channel's
     * payload is itself a String here, not nested NBT). ROADMAP ITEM
     * #5: slopcraft brands ITSELF — the payload is "slopcraft", NOT
     * vanilla's "vanilla" replayed verbatim. This is the ONE join
     * extra that intentionally diverges from the capture: the server
     * is not vanilla, and the brand is how the client knows it. (The
     * feature_flags "minecraft:vanilla" (M20) and the server_data MOTD
     * stay capture-parity — they are not the brand name.) */
    wbuf_init(&w);
    wbuf_varint(&w, 0x17);
    wbuf_string(&w, "minecraft:brand");
    wbuf_string(&w, "slopcraft");
    join_extra_send(c, &w, "brand (0x17)");

    /* 0x1c entity_status — vanilla flags the joining player's own entity
     * at join: {entityId i32 (the Join Game entityId), entityStatus i8}.
     * Both independent captures (m20-cap 2026-12-20, world 2026-12-21)
     * carry status 24 here; the semantic meaning of 24 is not grounded
     * (the jar is obfuscated, no API anchor), but the wire value is
     * capture-pinned, so parity replays it verbatim. */
    wbuf_init(&w);
    wbuf_varint(&w, 0x1c);
    wbuf_i32(&w, c->entity_id);
    wbuf_i8(&w, 24);
    join_extra_send(c, &w, "entity_status (0x1c)");

    /* 0x3d unlock_recipes — vanilla's first join instance is the empty
     * "nothing unlocked yet" announcement: action 0, the eight
     * book/filter bools false, both recipe lists empty. (The second
     * instance — action 1, minecraft:crafting_table — is ALSO a join
     * packet: vanilla grants it to every joiner at join, proven by
     * three 25599 captures including a fresh player (recapt,
     * 2026-12-21); it rides post-burst via send_recipe_unlock below.) */
    wbuf_init(&w);
    wbuf_varint(&w, 0x3d);
    wbuf_varint(&w, 0);              /* action: nothing unlocked */
    for (int i = 0; i < 8; i++)
        wbuf_bool(&w, false);        /* book/filter flags all false */
    wbuf_varint(&w, 0);              /* recipes1: empty */
    wbuf_varint(&w, 0);              /* recipes2: empty */
    join_extra_send(c, &w, "unlock_recipes (0x3d)");

    /* 0x45 server_data — the MOTD + secure-chat flag. Capture: motd
     * String {"text":"A Minecraft Server"} (vanilla's default), icon
     * option ABSENT, enforcesSecureChat false. slopcraft has no motd
     * config, so parity replays vanilla's default verbatim. */
    wbuf_init(&w);
    wbuf_varint(&w, 0x45);
    wbuf_string(&w, "{\"text\":\"A Minecraft Server\"}");
    wbuf_bool(&w, false);            /* iconBytes option: absent */
    wbuf_bool(&w, false);            /* enforcesSecureChat */
    join_extra_send(c, &w, "server_data (0x45)");

    /* 0x22 initialize_world_border — vanilla's default border: centered
     * on (0,0), diameter 59999968 (old == new, no lerp), speed 0,
     * portalTeleportBoundary = half the diameter, warningBlocks 5,
     * warningTime 15. Capture-pinned byte-exact. */
    wbuf_init(&w);
    wbuf_varint(&w, 0x22);
    wbuf_f64(&w, 0.0);               /* x */
    wbuf_f64(&w, 0.0);               /* z */
    wbuf_f64(&w, 59999968.0);        /* oldDiameter */
    wbuf_f64(&w, 59999968.0);        /* newDiameter */
    wbuf_varint(&w, 0);              /* speed */
    wbuf_varint(&w, 29999984);       /* portalTeleportBoundary */
    wbuf_varint(&w, 5);              /* warningBlocks */
    wbuf_varint(&w, 15);             /* warningTime */
    join_extra_send(c, &w, "world_border (0x22)");

    /* 0x4e update_view_position — the chunk containing the player's
     * teleport position (grounded empirically: the 2026-12-21 capture
     * bot spawned at 132.5/-3.5 and vanilla sent chunk 8/-1 =
     * floor(132.5/16)/floor(-3.5/16)). chunk_of gives Java floor
     * semantics; negative coords ride as Java VarInts (5 bytes). */
    {
        int cx, cz;
        if (chunk_of(c->px, &cx) && chunk_of(c->pz, &cz)) {
            wbuf_init(&w);
            wbuf_varint(&w, 0x4e);
            wbuf_varint(&w, (uint32_t)cx);
            wbuf_varint(&w, (uint32_t)cz);
            join_extra_send(c, &w, "update_view_position (0x4e)");
        } else {
            /* px/pz out of range at join is impossible (spawn slot /
             * restored record), but degrade silently rather than kill. */
            slp_log("fd %d: spawn position out of range — skipping "
                    "update_view_position", c->fd);
        }
    }
}

/*
 * Track E late-join parity: unlock_recipes (0x3d) action 1 — vanilla
 * unlocks the crafting_table recipe for EVERY joining player at join.
 * Ground truth: three 25599 captures (m20-cap 2026-12-20, world
 * 2026-12-21 00:16, recapt 2026-12-21 12:46 — a FRESH player who did
 * nothing) all carry the same 35-byte action-1 body right after the
 * chunk traffic: {varint action 1, eight book/filter bools false,
 * varint recipes1 count 1 + String "minecraft:crafting_table", NO
 * recipes2}. The schema's recipes2 field is a switch on action — it
 * rides ONLY for action 0 (the extras' empty instance), so action 1
 * carries no recipes2 at all. The companion advancements packet
 * (0x69) rides between unlock and health in vanilla, but its
 * progressMapping carries a per-join timestamp (capturer
 * 1797840901005 vs recapt 1797885936259 — the delta is exactly the
 * session gap), so no byte-exact parity target exists; it is deferred
 * (protocol/1.20.1-join-flow.md). Vanilla's relative order is
 * unlock -> (0x69 skipped) -> health -> XP, so this rides post-burst,
 * before send_update_health.
 */
static void send_recipe_unlock(conn *c)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x3d);                /* unlock_recipes packet id */
    wbuf_varint(&w, 1);                   /* action: unlock */
    for (int i = 0; i < 8; i++)
        wbuf_bool(&w, false);             /* book/filter flags all false */
    wbuf_varint(&w, 1);                   /* recipes1: one recipe */
    wbuf_string(&w, "minecraft:crafting_table");
    /* recipes2: the schema switch emits it ONLY for action 0 — none here */
    join_extra_send(c, &w, "recipe_unlock (0x3d action 1)");
}

/*
 * M39 / roadmap #12: the vanilla 1.20.1 XP formula (capture-confirmed;
 * the level-0 anchors bar=1/7 @ total=1 and bar=2/7 @ total=2 came off
 * the 25613 orb-collection capture, and the higher-level increments
 * match the published cumulative formula, continuous at the 16 and 31
 * boundaries). total(n) = total XP needed to REACH level n:
 *   n <= 16:        total(n) = n*n + 6n                 (total(16)=352)
 *   17 <= n <= 31:  total(n) = total(n-1) + (5*(n-1) - 38)
 *   n >= 32:        total(n) = total(n-1) + (9*(n-1) - 158)
 * Equivalently the increment level n -> n+1 is 5n-38 (n=16..30) and
 * 9n-158 (n>=31). The experienceBar is the fraction through the current
 * level: (total - total(level)) / (total(level+1) - total(level)).
 * Levels are bounded (~a few hundred even at extreme totals), so the
 * walk is cheap; no closed form needed.
 */
static int64_t xp_total_for_level(int n)
{
    if (n <= 16)
        return (int64_t)n * n + 6 * n;
    int64_t t = (int64_t)16 * 16 + 6 * 16;   /* total(16) = 352 */
    for (int k = 17; k <= n; k++)
        t += (k <= 31) ? ((int64_t)5 * (k - 1) - 38)
                       : ((int64_t)9 * (k - 1) - 158);
    return t;
}

/* The highest level whose total <= `total` XP (level 0 when total < 7). */
static int xp_level_for_total(int64_t total)
{
    int level = 0;
    while (xp_total_for_level(level + 1) <= total)
        level++;
    return level;
}

/* experienceBar: the fraction through the current level, 0.0..1.0. */
static float xp_bar_for_total(int64_t total)
{
    int level = xp_level_for_total(total);
    int64_t lo = xp_total_for_level(level);
    int64_t hi = xp_total_for_level(level + 1);
    if (hi <= lo)
        return 0.0f;
    return (float)((double)(total - lo) / (double)(hi - lo));
}

/*
 * M39: build the experience (0x56) payload from a conn's xp_total.
 * Capture-pinned field order {f32 experienceBar, varint level,
 * varint totalExperience} — NOTE protocol-763.json's packet_experience
 * lists {bar, total, level}, which is WRONG for the live 1.20.1 wire
 * (the 25613 capture decoded bar-then-level-then-total; the zero-XP
 * join body 000000000000 is symmetric so it cannot expose the order,
 * but the nonzero pickup frames 3e124925 00 01 / 3e924925 00 02 do).
 * One wire source for the join sync AND the pickup update. The wbuf is
 * initialized HERE — callers pass an unused one.
 */
static bool build_experience_packet(wbuf *w, conn *c)
{
    wbuf_init(w);
    wbuf_varint(w, 0x56);                          /* experience packet id */
    wbuf_f32(w, xp_bar_for_total(c->xp_total));    /* experienceBar */
    wbuf_varint(w, (uint32_t)xp_level_for_total(c->xp_total)); /* level */
    wbuf_varint(w, (uint32_t)c->xp_total);         /* totalExperience */
    return !w->oom;
}

/*
 * Track E late-join parity: experience (0x56) rides right after
 * send_update_health (vanilla's capture order is health -> XP). At join
 * xp_total is 0, so this is the capture's zero-XP sync (body
 * 000000000000, 6 bytes) — the flat pins are unchanged by M39. On a
 * respawn (same conn) xp_total persists, so the real XP rides here.
 */
static void send_experience(conn *c)
{
    wbuf w;
    if (!build_experience_packet(&w, c)) {
        slp_log("fd %d: OOM building experience (0x56) — skipping", c->fd);
        wbuf_free(&w);
        return;
    }
    join_extra_send(c, &w, "experience (0x56)");
}

/*
 * M39: XP orb pickup — called from the 0x14/0x15 movement handlers right
 * after item_pickup_check. A player within ORB_PICKUP_RADIUS of an orb
 * collects it. The wire is the capture-proven collection pair (25613
 * orb capture, idx 156->157 / 158->159): the orb's 0x3e RemoveEntities
 * FIRST, then the collector's 0x56 experience update — NO separate
 * collect packet for orbs (unlike item drops, which ride 0x67). The 0x3e
 * rides to EVERY joined player (entity removal is world-visible, the
 * same audience model item pickup uses); the 0x56 rides to the
 * COLLECTOR only. The XP is granted BEFORE the 0x56 is built so the bar
 * /level/total show the post-collection value (capture: 0->1 then 1->2).
 * Both packets are built UP FRONT — an OOM refuses the pickup (the XP is
 * reverted and the orb stays on the ground). No attraction physics and
 * no pick delay in v1 (documented cuts); the radius matches item
 * pickup's 2.0 blocks.
 */
#define ORB_PICKUP_RADIUS_SQ 4.0   /* 2.0-block radius, matches item pickup */

static void orb_pickup_check(conn *c)
{
    orb_ent **pp = &g_orbs;
    while (*pp) {
        orb_ent *o = *pp;
        double dx = c->px - o->x, dy = c->py - o->y, dz = c->pz - o->z;
        if (dx * dx + dy * dy + dz * dz > ORB_PICKUP_RADIUS_SQ) {
            pp = &o->next;
            continue;
        }
        /* grant the XP first so the 0x56 shows the post-collection total */
        c->xp_total += o->amount;
        wbuf des, exp;
        if (!build_destroy_ids_packet(&des, (uint32_t)o->entity_id) ||
            !build_experience_packet(&exp, c)) {
            c->xp_total -= o->amount;   /* refuse: revert the grant */
            slp_log("fd %d: OOM building destroy/experience for orb %d — "
                    "the pickup is refused", c->fd, o->entity_id);
            wbuf_free(&des);
            wbuf_free(&exp);
            break;
        }
        for (conn *aud = c->srv->conns; aud; aud = aud->next) {
            if (aud->state == CONN_PLAY && aud->joined && !aud->dead &&
                !aud->closing) {
                net_conn_send_packet(aud, des.data, des.len);
            }
        }
        net_conn_send_packet(c, exp.data, exp.len);   /* collector's 0x56 */
        wbuf_free(&des);
        wbuf_free(&exp);
        slp_log("fd %d: collected xp orb %d (+%d xp, total %lld)",
                c->fd, o->entity_id, o->amount, (long long)c->xp_total);
        *pp = o->next;
        free(o);
        /* pp unchanged: the removed node's successor is now at *pp */
    }
}

/*
 * ---------------- M31 / Track C: death + respawn ----------------
 *
 * The respawn batch, capture-pinned order (/kill capture on 25599,
 * respawn t≈15.1). Vanilla's respawn re-syncs the player after the death
 * screen, in this order:
 *
 *   0x34 abilities            {flags, 0.05, 0.1}
 *   0x41 respawn              {dimension, worldName, hashedSeed, gamemode,
 *                              previousGamemode 255, isDebug, isFlat,
 *                              copyMetadata, death{dimName, location}, portal}
 *   0x3c position             {x,y,z, yaw 0, pitch 0, flags 0, teleportId++}
 *   0x50 spawn_position       (world spawn — vanilla sends it TWICE)
 *   0x0c difficulty           {1 easy, false locked}
 *   0x56 experience           (zero XP)
 *   0x22 world_border         (vanilla default)
 *   0x5e update_time          {age, time}
 *   0x50 spawn_position       (again)
 *   0x1c entity_status        {eid i32, 24}
 *   0x10 declare_commands     (script-gated, like join — skipped when no
 *                              script registered commands)
 *   0x4e update_view_position {chunkX, chunkZ}
 *   0x24 chunk frames         (FULL re-stream — chunks_streamed reset)
 *   0x12 window_items         {windowId 0, stateId 1, 46 empty slots,
 *                              carriedItem null} — NO 0x4d SetCarriedItem
 *   0x52 entity_metadata      {eid, key 9 health, float 20.0, terminator}
 *   0x57 update_health        {20.0, 20, 5.0}
 *   0x56 experience           (again)
 *
 * The capture interleaves mob/entity companions (0x00/0x01/0x52/0x6a/
 * 0x54) through the chunk re-stream — slopcraft has no mobs, so those are
 * skipped. NO join_game / player_info / feature_flags on respawn (the
 * capture confirms). The respawn lands the player at their spawn-slot
 * position with a fresh teleport id; survival stats reset to the join
 * defaults; the inventory is CLEARED (v1 has no item entities, so death
 * drops items into the void — only the empty 0x12 goes out).
 */

/* The respawn position = the player's spawn-slot position, mirroring
 * send_join_sequence's spawn computation so a respawn lands where the
 * player originally spawned (slot 0 = the classic spawn). A restored
 * player (spawn_slot -1) respawns at the classic spawn column. */
static void respawn_spawn_position(conn *c, double *x, double *y, double *z)
{
    int slot = (c->spawn_slot >= 0) ? c->spawn_slot : 0;
    if (world_is_seeded()) {
        int sx, sy, sz;
        if (!seeded_spawn_find((int)SPAWN_X + SPAWN_SLOT_DX[slot],
                               (int)SPAWN_Z + SPAWN_SLOT_DZ[slot],
                               &sx, &sy, &sz)) {
            sx = (int)SPAWN_X + SPAWN_SLOT_DX[slot];
            sy = WORLD_SEA_LEVEL + 1;
            sz = (int)SPAWN_Z + SPAWN_SLOT_DZ[slot];
        }
        *x = sx; *y = sy; *z = sz;
    } else {
        *x = SPAWN_X + SPAWN_SLOT_DX[slot];
        *y = SPAWN_Y;
        *z = SPAWN_Z + SPAWN_SLOT_DZ[slot];
    }
}

/* Set Default Spawn Position (0x50) — the WORLD spawn point, the same
 * computation the join burst uses (terrain-aware on seeded worlds, the
 * compile-time spawn on flat). Vanilla sends it twice in the respawn
 * batch; this builder is called for both rides. */
static void send_spawn_position(conn *c)
{
    int sx, sy, sz;
    if (world_is_seeded()) {
        if (!seeded_spawn_find((int)SPAWN_X, (int)SPAWN_Z, &sx, &sy, &sz)) {
            sx = (int)SPAWN_X;
            sy = WORLD_SEA_LEVEL + 1;
            sz = (int)SPAWN_Z;
        }
    } else {
        sx = (int)SPAWN_X; /* positive constants: trunc == floor */
        sy = (int)SPAWN_Y;
        sz = (int)SPAWN_Z;
    }
    uint64_t packed = ((uint64_t)(int64_t)sx << 38)
                    | ((uint64_t)(int64_t)sz << 12)
                    | ((uint64_t)sy & 0xffful);
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x50);
    wbuf_u64(&w, packed);
    wbuf_f32(&w, 0.0f);
    join_extra_send(c, &w, "spawn_position (0x50)");
}

/* Fire the respawn batch. Called from client_command (play 0x07)
 * actionId 0 (perform_respawn) ONLY while player_dead. Resets the player
 * to a fresh spawn and emits the capture-pinned batch. */
static void do_respawn(conn *c)
{
    /* --- reset survival state to the join defaults --- */
    c->health = 20.0f;
    c->food = 20;
    c->food_saturation = 5.0f;
    c->food_exhaustion = 0.0f;
    c->sprinting = false;
    c->fall_distance = 0.0;
    c->player_dead = false;

    /* --- respawn position = spawn-slot position; rotation reset --- */
    double rx, ry, rz;
    respawn_spawn_position(c, &rx, &ry, &rz);
    c->px = c->sent_px = rx;
    c->py = c->sent_py = ry;
    c->pz = c->sent_pz = rz;
    c->yaw = 0.0f;
    c->pitch = 0.0f;
    c->on_ground = 1;
    c->sent_on_ground = 1;
    c->sent_yaw_q = 0;
    c->sent_pitch_q = 0;
    c->held_slot = 0;

    /* --- inventory CLEARED (death drops items in v1) --- */
    memset(c->inv_item, 0, sizeof c->inv_item);
    memset(c->inv_count, 0, sizeof c->inv_count);
    c->inv_state = 1;

    /* --- full chunk re-stream on respawn --- */
    c->chunks_streamed = false;

    /* --- the respawn batch, capture-pinned order --- */
    wbuf w;

    /* 0x34 abilities {flags, 0.05 fly, 0.1 walk} — capture-pinned */
    wbuf_init(&w);
    wbuf_varint(&w, 0x34);
    wbuf_i8(&w, (int8_t)slp_ability_flags(c->gamemode));
    wbuf_f32(&w, 0.05f);
    wbuf_f32(&w, 0.1f);
    join_extra_send(c, &w, "abilities (0x34)");

    /* 0x41 respawn */
    wbuf_init(&w);
    wbuf_varint(&w, 0x41);
    wbuf_string(&w, "minecraft:overworld");    /* dimension */
    wbuf_string(&w, "minecraft:overworld");    /* worldName */
    wbuf_u64(&w, (uint64_t)HASHED_SEED);       /* hashedSeed (slopcraft's own) */
    wbuf_i8(&w, (int8_t)c->gamemode);          /* gamemode */
    wbuf_u8(&w, 255);                          /* previousGamemode (capture-pinned) */
    wbuf_bool(&w, false);                      /* isDebug */
    wbuf_bool(&w, !world_is_seeded());         /* isFlat */
    wbuf_bool(&w, false);                      /* copyMetadata */
    wbuf_bool(&w, true);                       /* death option: present */
    wbuf_string(&w, "minecraft:overworld");    /* death dimensionName */
    {   /* death location: packed BlockPos of the death position */
        int dx = (int)c->death_x, dy = (int)c->death_y, dz = (int)c->death_z;
        uint64_t packed = ((uint64_t)(int64_t)dx << 38)
                        | ((uint64_t)(int64_t)dz << 12)
                        | ((uint64_t)dy & 0xffful);
        wbuf_u64(&w, packed);
    }
    wbuf_varint(&w, 0);                        /* portalCooldown */
    join_extra_send(c, &w, "respawn (0x41)");

    /* 0x3c position — teleport to the respawn spot, fresh teleport id */
    wbuf_init(&w);
    wbuf_varint(&w, 0x3c);
    wbuf_f64(&w, rx);
    wbuf_f64(&w, ry);
    wbuf_f64(&w, rz);
    wbuf_f32(&w, 0.0f);                        /* yaw reset */
    wbuf_f32(&w, 0.0f);                        /* pitch reset */
    wbuf_i8(&w, 0);                            /* flags */
    c->teleport_id++;
    wbuf_varint(&w, c->teleport_id);
    join_extra_send(c, &w, "position (0x3c)");

    /* 0x50 spawn_position (first ride) */
    send_spawn_position(c);

    /* 0x0c difficulty {1 easy, false locked} — matches the join. Easy
     * because the server really does drain food (M29); telling the client
     * peaceful would desync the hunger bar from reality. */
    wbuf_init(&w);
    wbuf_varint(&w, 0x0c);
    wbuf_u8(&w, 1);
    wbuf_bool(&w, false);
    join_extra_send(c, &w, "difficulty (0x0c)");

    /* 0x56 experience (first ride) */
    send_experience(c);

    /* 0x22 world_border — vanilla default, capture-pinned */
    wbuf_init(&w);
    wbuf_varint(&w, 0x22);
    wbuf_f64(&w, 0.0);
    wbuf_f64(&w, 0.0);
    wbuf_f64(&w, 59999968.0);
    wbuf_f64(&w, 59999968.0);
    wbuf_varint(&w, 0);
    wbuf_varint(&w, 29999984);
    wbuf_varint(&w, 5);
    wbuf_varint(&w, 15);
    join_extra_send(c, &w, "world_border (0x22)");

    /* 0x5e update_time {age, time} — the world's current clock */
    wbuf_init(&w);
    wbuf_varint(&w, 0x5e);
    wbuf_u64(&w, world_age_ticks);
    wbuf_u64(&w, (uint64_t)world_day_time);
    join_extra_send(c, &w, "update_time (0x5e)");

    /* 0x50 spawn_position (second ride — vanilla sends it twice) */
    send_spawn_position(c);

    /* 0x1c entity_status {eid i32, 24} — the respawn status */
    wbuf_init(&w);
    wbuf_varint(&w, 0x1c);
    wbuf_i32(&w, c->entity_id);
    wbuf_i8(&w, 24);
    join_extra_send(c, &w, "entity_status (0x1c)");

    /* 0x10 declare_commands — script-gated, exactly like the join */
    if (g_ncmds > 0)
        send_declare_commands(c);

    /* 0x4e update_view_position — the chunk of the respawn position */
    {
        int cx, cz;
        if (chunk_of(rx, &cx) && chunk_of(rz, &cz)) {
            wbuf_init(&w);
            wbuf_varint(&w, 0x4e);
            wbuf_varint(&w, (uint32_t)cx);
            wbuf_varint(&w, (uint32_t)cz);
            join_extra_send(c, &w, "update_view_position (0x4e)");
        }
    }

    /* FULL chunk re-stream around the respawn position */
    {
        int pcx, pcz;
        if (chunk_of(rx, &pcx) && chunk_of(rz, &pcz))
            stream_chunks_around(c, pcx, pcz);
    }

    /* 0x12 window_items — the cleared inventory. NO SetCarriedItem (0x4d)
     * on respawn (capture-pinned): 46 empty slots + a null carriedItem. */
    wbuf_init(&w);
    wbuf_varint(&w, 0x12);
    wbuf_u8(&w, 0);                 /* windowId: the player container */
    wbuf_varint(&w, c->inv_state);  /* stateId 1 */
    wbuf_varint(&w, HELD_SLOTS);    /* 46 slots */
    for (int slot = 0; slot < HELD_SLOTS; slot++)
        wbuf_u8(&w, 0);             /* all empty */
    wbuf_u8(&w, 0);                 /* carriedItem: null */
    join_extra_send(c, &w, "window_items (0x12) — cleared on respawn");

    /* 0x52 entity_metadata {eid, key 9 health, float 20.0, terminator} */
    wbuf_init(&w);
    wbuf_varint(&w, 0x52);
    wbuf_varint(&w, (uint32_t)c->entity_id);
    wbuf_varint(&w, 9);             /* metadata index: health */
    wbuf_u8(&w, 3);                 /* type 3: a 4-byte float */
    wbuf_f32(&w, 20.0f);            /* health 20.0 */
    wbuf_u8(&w, 0xff);              /* end of metadata */
    join_extra_send(c, &w, "entity_metadata health 20 (0x52)");

    /* 0x57 update_health {20.0, 20, 5.0} */
    send_update_health(c);

    /* 0x56 experience (second ride) */
    send_experience(c);

    /* M31 follow-up (respawn-invisible bug): the capture-pinned respawn
     * batch above is the SINGLE-CLIENT wire — the /kill capture had one
     * client, so it only pins the batch to the respawned player. The WORLD
     * must learn the player is back, exactly like join does. Vanilla's
     * entity tracking removes the old body on the death->respawn transition
     * and re-adds the new one to every viewer; mirror that: drop any stale
     * view of the entity (0x3e RemoveEntities), then re-add with the M4a
     * pairing (send_player_present: 0x3a + 0x03 + 0x52 + 0x6a + 0x2b — it
     * reads the just-reset px/py/pz, so AddPlayer lands at the spawn slot)
     * plus the cleared equipment (send_equipment_to: viewers see an empty
     * hand). NOT broadcast_player_join — that would send a bogus "joined
     * the game" notice and re-send everyone else's presence to the
     * respawned player (they still hold it from join; nothing removed it).
     * world_audience_ok excludes self + non-play conns, like every other
     * broadcast. */
    for (conn *o = c->srv->conns; o; o = o->next) {
        if (!world_audience_ok(o, c))
            continue;
        wbuf rw;                                    /* 0x3e RemoveEntities */
        if (build_destroy_ids_packet(&rw, (uint32_t)c->entity_id))
            net_conn_send_packet(o, rw.data, rw.len);
        wbuf_free(&rw);
        send_player_present(o, c);                  /* re-add at spawn slot */
        send_equipment_to(o, c);                    /* cleared inventory */
    }

    slp_log("fd %d: '%s' respawned at (%g, %g, %g) — respawn batch sent "
            "(teleport id %u)", c->fd, c->player_name, rx, ry, rz,
            c->teleport_id);
}

static void send_join_sequence(conn *c)
{
    /*
     * Track D2: a RETURNING player — the player table has their UUID.
     * The saved position replaces the spawn-slot position (no slot is
     * allocated: vanilla teleports returning players straight to where
     * they were), the saved gamemode replaces the config's, and the
     * saved inventory replaces the join kit below. A fresh player (or
     * persistence off) falls through to the M4a spawn path untouched.
     */
    player_record rec;
    bool restored = player_store_find(c->player_uuid, &rec);
    if (restored) {
        c->spawn_slot = -1;
        c->gamemode = (int)rec.gamemode;
        c->px = c->sent_px = rec.x;
        c->py = c->sent_py = rec.y;
        c->pz = c->sent_pz = rec.z;
        slp_log("fd %d: '%s' — player data restored (%.1f/%.1f/%.1f, "
                "gamemode %d)",
                c->fd, c->player_name, rec.x, rec.y, rec.z,
                (int)rec.gamemode);
    } else {
        /*
         * M4a: the player exists in the world at spawn until their
         * movement packets say otherwise. sent_* mirrors what the world
         * last heard — the MoveEntity delta base. on_ground starts
         * true: the teleport puts you on the surface, and the first
         * movement packet corrects it if not.
         *
         * Spawn slot: concurrent players never stack (vanilla separates
         * spawns per player — see SPAWN_SLOT_DX/DZ above). The offset
         * lands on px/pz BEFORE the join batch is built, so the 0x3c
         * teleport and every presence AddPlayer carry it. Slot 0 = the
         * classic spawn.
         */
        c->spawn_slot = spawn_slot_alloc(c->srv);
        if (c->spawn_slot < 0) {
            slp_log("fd %d: spawn slots exhausted — stacking on slot 0",
                    c->fd);
            c->spawn_slot = 0;
        }
        if (world_is_seeded()) {
            /* Track A: terrain-aware spawn. The slot's column is searched
             * outward for dry, tree-free land; the player stands one block
             * above its surface. No land nearby -> a logged swim at sea
             * level + 1. The flat path below is untouched (the byte pins
             * ride on it). */
            int sx, sy, sz;
            if (!seeded_spawn_find((int)SPAWN_X + SPAWN_SLOT_DX[c->spawn_slot],
                                   (int)SPAWN_Z + SPAWN_SLOT_DZ[c->spawn_slot],
                                   &sx, &sy, &sz)) {
                slp_log("fd %d: no land near spawn slot %d — spawning at sea "
                        "level (swim)", c->fd, c->spawn_slot);
                sx = (int)SPAWN_X + SPAWN_SLOT_DX[c->spawn_slot];
                sy = WORLD_SEA_LEVEL + 1;
                sz = (int)SPAWN_Z + SPAWN_SLOT_DZ[c->spawn_slot];
            }
            c->px = c->sent_px = sx;
            c->py = c->sent_py = sy;
            c->pz = c->sent_pz = sz;
        } else {
            c->px = c->sent_px = SPAWN_X + SPAWN_SLOT_DX[c->spawn_slot];
            c->py = c->sent_py = SPAWN_Y;
            c->pz = c->sent_pz = SPAWN_Z + SPAWN_SLOT_DZ[c->spawn_slot];
        }
    }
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

    /* M28 / Track C: survival-state defaults — vanilla's capture-pinned
     * join values (health 20.0 / food 20 / saturation 5.0; the 0x57 body
     * 41a000001440a00000, captured twice on 25599). No mutator exists
     * yet (damage / food are blocked on real-client ground truth), so
     * this is the whole state; the join emission below is its wire face. */
    c->health = 20.0f;
    c->food = 20;
    c->food_saturation = 5.0f;
    c->food_exhaustion = 0.0f; /* M29: hunger starts at zero exhaustion */
    c->sprinting = false;
    c->fall_distance = 0.0;    /* M30: no fall in progress at spawn */

    send_join_game(c);
    if (c->dead)
        return;

    wbuf w;   /* the five packet payloads, concatenated */
    wbuf out; /* the same bytes, each packet length-prefixed */
    wbuf_init(&w);
    wbuf_init(&out);
    size_t start;

    /* Difficulty (0x0c): {u8 difficulty, bool locked}. Easy, unlocked —
     * matches the M29 food drain the server actually performs (the vanilla
     * capture pinned difficulty 1 here; sending peaceful would leave the
     * client believing food never drops while the server drains it). */
    start = w.len;
    wbuf_varint(&w, 0x0c);
    wbuf_u8(&w, 1);
    wbuf_bool(&w, false);
    batch_append(c, &out, &w, start);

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
    batch_append(c, &out, &w, start);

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
    batch_append(c, &out, &w, start);

    /* update_time (0x5e): {i64 age, i64 time_of_day}. Fresh world: 0/0...
     * vanilla sends the world's actual age/time; 0/0 is fine for M2. */
    start = w.len;
    wbuf_varint(&w, 0x5e);
    wbuf_u64(&w, 0);
    wbuf_u64(&w, 0);
    batch_append(c, &out, &w, start);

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
    batch_append(c, &out, &w, start);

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
     * M20: the feature_flags advertisement (0x6b). Vanilla sends it right
     * after Join Game; like declare_commands/declare_recipes we keep it
     * OUTSIDE the strict batch (test_m2/m5/m6 read that batch
     * byte-identical) and send it right behind the batch. UNCONDITIONAL —
     * a vanilla server always announces its feature flags, script or not
     * (unlike the gated 0x10/0x6d, which ride only when scripts declare
     * something). Feature flags describe the registry the world uses; for
     * parity slopcraft sends the vanilla one.
     */
    if (!c->dead)
        send_feature_flags(c);

    /*
     * M18: the command tree advertisement. Vanilla sends declare_commands
     * (0x10) right after the join burst and before the chunks; we keep it
     * OUTSIDE the strict batch (test_m2 reads that byte-identical) and
     * send it here, just behind the batch. Only when a script has
     * registered at least one command — a server with no script, or a
     * script that declares nothing, sends no 0x10, so the wire stays
     * exactly as it was before M18.
     */
    if (!c->dead && g_ncmds > 0)
        send_declare_commands(c);

    /*
     * M19: the recipe advertisement. Like declare_commands, this rides
     * OUTSIDE the strict join batch (test_m2 reads that byte-identical)
     * and is sent right behind it. Only when a script has registered at
     * least one recipe — a server with no script, or one that declares
     * nothing, sends no 0x6d, so the wire stays exactly as it was before
     * M19. (Vanilla sends its full vanilla recipe set here; slopcraft
     * sends only what scripts declared.)
     */
    if (!c->dead && g_nrecipes > 0)
        send_declare_recipes(c);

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
        int sx, sy, sz;
        if (world_is_seeded()) {
            /* Track A: the world spawn point is terrain-aware too — the
             * first dry, tree-free column near the classic spawn block.
             * Flat worlds keep the compile-time constants below (the
             * byte pins ride on them). */
            if (!seeded_spawn_find((int)SPAWN_X, (int)SPAWN_Z,
                                   &sx, &sy, &sz)) {
                slp_log("fd %d: no land near the world spawn — default "
                        "spawn at sea level", c->fd);
                sx = (int)SPAWN_X;
                sy = WORLD_SEA_LEVEL + 1;
                sz = (int)SPAWN_Z;
            }
        } else {
            sx = (int)SPAWN_X; /* positive constants: trunc == floor */
            sy = (int)SPAWN_Y;
            sz = (int)SPAWN_Z;
        }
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
        if (restored) {
            /* Track D2: the record's inventory replaces the join kit —
             * a returning player keeps what they had (stacks, counts),
             * and inv_state restarts at the join sync's 1. */
            memcpy(c->inv_item, rec.inv_item, sizeof c->inv_item);
            memcpy(c->inv_count, rec.inv_count, sizeof c->inv_count);
            c->inv_state = 1;
        } else {
            inv_seed_kit(c); /* M6: the kit lives in per-conn state now */
        }
        send_inventory(c);
    }

    /*
     * Track E: the vanilla join-flow extras (brand, entity_status,
     * unlock_recipes, server_data, world_border, update_view_position).
     * They ride AFTER the inventory — test_m5 pins the batch -> 0x6b ->
     * 0x50 -> 0x4d -> 0x12 run contiguous, so nothing may interleave
     * there — and BEFORE the welcome/chunks, in vanilla's capture order.
     * UNCONDITIONAL (vanilla always sends them). See send_vanilla_join_extras.
     */
    if (!c->dead)
        send_vanilla_join_extras(c);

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
        bool ok = world_is_seeded()
                  && chunk_of(c->px, &scx) && chunk_of(c->pz, &scz);
        if (!ok) {
            /* Flat (and the seeded fallback): the burst centers on the
             * classic spawn chunk. Track A centers on the player's own
             * spawn chunk — terrain-aware spawn can move it off the
             * classic chunk. */
            chunk_of(SPAWN_X, &scx); /* compile-time constants: cannot fail */
            chunk_of(SPAWN_Z, &scz);
        }
        stream_chunks_around(c, scx, scz);
    }

    /*
     * Track E late-join parity: vanilla's crafting_table recipe unlock
     * (0x3d action 1) rides post-burst, BEFORE health. Vanilla's
     * capture order is unlock -> advancements (0x69) -> health -> XP;
     * 0x69 is deferred (per-join timestamp — see send_recipe_unlock's
     * comment and protocol/1.20.1-join-flow.md), so the relative order
     * unlock < health < XP is preserved by the two slots around the
     * health sync. Three 25599 captures (incl. a fresh player) prove
     * vanilla grants the unlock to every joiner at join.
     */
    if (!c->dead)
        send_recipe_unlock(c);

    /*
     * M28 / Track C: the join-time health sync (0x57 update_health).
     * Vanilla sends it once per join (health 20.0 / food 20 /
     * saturation 5.0 — captured twice on 25599, byte-exact). The
     * capture interleaves it post-burst (idx 1263, after ~1240
     * chunk/entity packets) — a timing-dependent position that cannot
     * be pinned deterministically — so slopcraft sends it right after
     * its own chunk burst (the Track E recipe unlock above rides
     * between the burst and health, matching vanilla), before
     * presence. Outside the strict batch
     * (test_m2 reads that byte-identical; every post-batch reader —
     * the kick scenarios' keep-alive skipper, the mob/chunk suites'
     * open collectors, test_m20's batch->0x6b strict read — tolerates
     * it where it rides).
     */
    if (!c->dead)
        send_update_health(c);

    /*
     * Track E late-join parity: vanilla's zero-XP experience sync
     * (0x56) rides right AFTER health — vanilla's capture order is
     * health -> XP (three 25599 captures). Then presence.
     */
    if (!c->dead)
        send_experience(c);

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
 * ---------------- M-item-6: the crafting-table window ----------------
 *
 * The crafting table is slopcraft's first INTERACTIVE container:
 * right-clicking it (use_item_on 0x31 landing on a crafting_table
 * block) opens a 46-slot window (windowId 1, inventoryType 11) instead
 * of placing. The window MIRRORS the player inventory in slots 10-45
 * (window-1 slot s reads window-0 slot s-1 — the inventory is never
 * copied, so inv_item/inv_count stay the single source of truth), and
 * owns a 3x3 grid (slots 1-9), a computed result slot (slot 0) and a
 * cursor (the carried item). All of that is per-conn state (conn.craft_*).
 *
 * Wire faces, all capture-pinned against vanilla_gm 25613 on
 * 2026-12-23 (tools/craft_capture.py — raw-wire clicks with EMPTY
 * changedSlots, so vanilla sends the full slot updates rather than
 * suppressing the client's optimistic predictions):
 *
 *   open    0x30 open_window {windowId 1, inventoryType 11, title}
 *           then 0x12 window_items {full 46 slots, stateId 1}.
 *   pickup  left-click (button 0, mode 0) a slot, empty cursor:
 *           SetSlot(slot, empty) + SetSlot(cursor, stack).
 *   place   right-click (button 1, mode 0) a grid slot, cursor N:
 *           SetSlot(result, recalc) + SetSlot(gridSlot, item) +
 *           SetSlot(cursor, N-1) — the recalc rides FIRST (PLAN pin).
 *   craft   left-click the result slot (slot 0), empty cursor: the grid
 *           is consumed and the result rides on the cursor. Vanilla's
 *           capture shows SetSlot(0, empty) + a full window_items
 *           resync (carriedItem = result); the transient SetSlots
 *           vanilla interleaves there are prediction noise the final
 *           window_items supersedes, so they are NOT reproduced — the
 *           net client state is identical.
 *   close   c2s 0x0c close_window: leftover grid + cursor stacks go
 *           back into the player inventory (server-side, silent — the
 *           client is no longer viewing the container, and vanilla
 *           sends no packet here).
 *
 * Recipe matching runs against the M19 registry (g_recipes): shaped via
 * a trimmed-bounding-box match, shapeless via a multiset match. v1 cuts
 * (documented): grid-cell stack counts are not part of matching (cells
 * match by item id); the crafting_table recipe is registered with
 * oak_planks specifically (vanilla uses the planks TAG, which the v1
 * registry cannot express); when several recipes match, the first
 * registered one wins.
 */

#define CRAFT_WINDOW_ID      1    /* the crafting window's windowId */
#define CRAFT_INVENTORY_TYPE 11   /* inventoryType of the crafting table */
#define CRAFT_TABLE_STATE    4277 /* crafting_table block-state id (minecraft-data 1.20.1) */

/* A window-1 SetSlot (s2c 0x14): {windowId 1, stateId++, slot, item?}.
 * The crafting window's stateId counter (craft_state) is independent of
 * window 0's inv_state and advances +1 per packet sent here, per cursor
 * SetSlot and per window_items (capture-pinned 2026-12-23). */
static void craft_send_slot(conn *c, int slot, uint32_t item, int count)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x14);
    wbuf_i8(&w, CRAFT_WINDOW_ID);
    wbuf_varint(&w, ++c->craft_state);
    wbuf_i16(&w, (int16_t)slot);
    if (item == 0 || count == 0)
        wbuf_u8(&w, 0);              /* emptied slot */
    else
        write_slot(&w, item, count);
    if (w.oom) {
        slp_log("fd %d: OOM building craft set-slot for slot %d", c->fd, slot);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
}

/* The cursor rides as a SetSlot with windowId -1 (0xff) and slot -1 —
 * the shape vanilla uses (capture: 14 ff <state> ffff <slot>). It
 * shares the crafting window's stateId counter. */
static void craft_send_cursor(conn *c, uint32_t item, int count)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x14);
    wbuf_i8(&w, -1);
    wbuf_varint(&w, ++c->craft_state);
    wbuf_i16(&w, -1);
    if (item == 0 || count == 0)
        wbuf_u8(&w, 0);
    else
        write_slot(&w, item, count);
    if (w.oom) {
        slp_log("fd %d: OOM building craft cursor set-slot", c->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
}

/* open_window (s2c 0x30): {windowId varint, inventoryType varint,
 * windowTitle string}. Bytes pinned against the capture:
 * 30 01 0b 22 {"translate":"container.crafting"}. */
static void send_open_crafting_window(conn *c)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x30);
    wbuf_varint(&w, CRAFT_WINDOW_ID);
    wbuf_varint(&w, CRAFT_INVENTORY_TYPE);
    wbuf_string(&w, "{\"translate\":\"container.crafting\"}");
    if (w.oom) {
        slp_log("fd %d: OOM building open_window", c->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
}

/* Shaped match: the grid's non-empty cells form a bounding box; the
 * recipe matches when the box is exactly the recipe's width x height
 * and every cell's item id equals the recipe's (row-major) cell. */
static bool craft_match_shaped(const recipe_entry *r, const uint32_t *grid)
{
    if (r->kind != RK_SHAPED) return false;
    int min_r = 3, max_r = -1, min_c = 3, max_c = -1;
    for (int row = 0; row < 3; row++)
        for (int col = 0; col < 3; col++)
            if (grid[row * 3 + col] != 0) {
                if (row < min_r) min_r = row;
                if (row > max_r) max_r = row;
                if (col < min_c) min_c = col;
                if (col > max_c) max_c = col;
            }
    if (max_r < 0) return false;                  /* empty grid */
    if (max_r - min_r + 1 != r->height) return false;
    if (max_c - min_c + 1 != r->width)  return false;
    for (int rr = 0; rr < r->height; rr++)
        for (int cc = 0; cc < r->width; cc++)
            if (grid[(min_r + rr) * 3 + (min_c + cc)] !=
                r->items[rr * r->width + cc])
                return false;
    return true;
}

/* Shapeless match: the multiset of non-empty grid cell item ids equals
 * the ingredient multiset (v1: one grid cell per ingredient, matched by
 * item id; stack counts are not part of the match). */
static bool craft_match_shapeless(const recipe_entry *r, const uint32_t *grid)
{
    if (r->kind != RK_SHAPELESS) return false;
    uint32_t cells[9];
    int n = 0;
    for (int i = 0; i < 9; i++)
        if (grid[i] != 0) cells[n++] = grid[i];
    if (n != r->n_items) return false;
    bool used[9] = { false };
    for (int i = 0; i < r->n_items; i++) {
        bool found = false;
        for (int j = 0; j < n; j++)
            if (!used[j] && cells[j] == r->items[i]) {
                used[j] = true;
                found = true;
                break;
            }
        if (!found) return false;
    }
    return true;
}

/* The first registered crafting recipe (shaped or shapeless) that
 * matches the grid, or NULL. Smelting/stonecutting entries are never
 * grid recipes and are skipped by the two matchers. */
static const recipe_entry *craft_find_recipe(const uint32_t *grid)
{
    for (int i = 0; i < g_nrecipes; i++) {
        const recipe_entry *r = &g_recipes[i];
        if (craft_match_shaped(r, grid) || craft_match_shapeless(r, grid))
            return r;
    }
    return NULL;
}

/* Compute the result slot from the grid. Returns false when no recipe
 * matches (the result slot stays empty). */
static bool craft_compute_result(conn *c, uint32_t *out_item, int *out_count)
{
    const recipe_entry *r = craft_find_recipe(c->craft_grid);
    if (!r) return false;
    *out_item = r->result_item;
    *out_count = r->result_count;
    return true;
}

/* window_items (s2c 0x12) for the crafting window: the full 46 slots
 * (result computed from the grid, grid cells, inventory mirror) plus
 * the carried item. This is the authoritative resync vanilla sends
 * after a craft — it supersedes any incremental SetSlots. */
static void send_craft_window_items(conn *c)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x12);
    wbuf_u8(&w, CRAFT_WINDOW_ID);
    wbuf_varint(&w, ++c->craft_state);
    wbuf_varint(&w, HELD_SLOTS);
    for (int slot = 0; slot < HELD_SLOTS; slot++) {
        uint32_t item = 0;
        int count = 0;
        if (slot == 0) {
            uint32_t ri; int rc;
            if (craft_compute_result(c, &ri, &rc)) { item = ri; count = rc; }
        } else if (slot >= 1 && slot <= 9) {
            item = c->craft_grid[slot - 1];
            count = c->craft_grid_count[slot - 1];
        } else {
            item = c->inv_item[slot - 1];     /* inventory mirror */
            count = c->inv_count[slot - 1];
        }
        if (item == 0 || count == 0)
            wbuf_u8(&w, 0);
        else
            write_slot(&w, item, count);
    }
    if (c->craft_cursor == 0 || c->craft_cursor_count == 0)
        wbuf_u8(&w, 0);                        /* carriedItem: null */
    else
        write_slot(&w, c->craft_cursor, c->craft_cursor_count);
    if (w.oom) {
        slp_log("fd %d: OOM building craft window_items", c->fd);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
}

/* Open the crafting window: reset grid/cursor/state, then open_window
 * (0x30) + the initial window_items (0x12, stateId 1). */
static void open_crafting_window(conn *c)
{
    c->crafting_open = true;
    c->craft_state = 0;
    for (int i = 0; i < 9; i++) {
        c->craft_grid[i] = 0;
        c->craft_grid_count[i] = 0;
    }
    c->craft_cursor = 0;
    c->craft_cursor_count = 0;
    send_open_crafting_window(c);
    send_craft_window_items(c);
    slp_log("fd %d: crafting window opened (windowId %d)",
            c->fd, CRAFT_WINDOW_ID);
}

/* Left-click (button 0) an inventory-mirror slot: with an empty cursor
 * the stack moves to it; otherwise the cursor and slot swap. The
 * inventory (window-0 slots) is the source of truth and the mirror slot
 * only reflects it, so just window-1 SetSlots go out — vanilla sends
 * none for window 0 while the crafting window is active. */
static void craft_inv_pickup(conn *c, int inv_slot)
{
    uint32_t item = c->inv_item[inv_slot];
    int count = c->inv_count[inv_slot];
    if (item == 0 || count == 0) return;          /* empty slot */
    if (c->craft_cursor == 0 || c->craft_cursor_count == 0) {
        c->inv_item[inv_slot] = 0;
        c->inv_count[inv_slot] = 0;
        c->craft_cursor = item;
        c->craft_cursor_count = (uint8_t)count;
        craft_send_slot(c, inv_slot + 1, 0, 0);   /* mirror slot emptied */
        craft_send_cursor(c, item, count);
    } else {
        uint32_t oc = c->craft_cursor;
        int occ = c->craft_cursor_count;
        c->craft_cursor = item;
        c->craft_cursor_count = (uint8_t)count;
        c->inv_item[inv_slot] = oc;
        c->inv_count[inv_slot] = (uint8_t)occ;
        craft_send_slot(c, inv_slot + 1, oc, occ);
        craft_send_cursor(c, item, count);
    }
}

/* Left-click (button 0) a grid cell: pickup (empty cursor), cursor->cell
 * (empty cell), or swap. The grid change recomputes the result slot; a
 * changed result rides as its own SetSlot ahead of the clicked cell. */
static void craft_grid_pickup(conn *c, int g)
{
    uint32_t item = c->craft_grid[g];
    int count = c->craft_grid_count[g];

    uint32_t prev_item = 0; int prev_count = 0;
    bool prev_has = craft_compute_result(c, &prev_item, &prev_count);

    if (item == 0 || count == 0) {
        if (c->craft_cursor != 0 && c->craft_cursor_count > 0) {
            c->craft_grid[g] = c->craft_cursor;
            c->craft_grid_count[g] = c->craft_cursor_count;
            c->craft_cursor = 0;
            c->craft_cursor_count = 0;
        } else {
            return;                                /* nothing to move */
        }
    } else if (c->craft_cursor == 0 || c->craft_cursor_count == 0) {
        c->craft_grid[g] = 0;
        c->craft_grid_count[g] = 0;
        c->craft_cursor = item;
        c->craft_cursor_count = (uint8_t)count;
    } else {
        uint32_t oc = c->craft_cursor;
        int occ = c->craft_cursor_count;
        c->craft_cursor = item;
        c->craft_cursor_count = (uint8_t)count;
        c->craft_grid[g] = oc;
        c->craft_grid_count[g] = (uint8_t)occ;
    }

    uint32_t ni = 0; int nc = 0;
    bool nh = craft_compute_result(c, &ni, &nc);
    if (nh != prev_has || ni != prev_item || nc != prev_count) {
        if (nh) craft_send_slot(c, 0, ni, nc);
        else    craft_send_slot(c, 0, 0, 0);
    }
    craft_send_slot(c, g + 1, c->craft_grid[g], c->craft_grid_count[g]);
    craft_send_cursor(c, c->craft_cursor, c->craft_cursor_count);
}

/* Right-click (button 1) a grid cell with a cursor: place one item from
 * the cursor into the cell (empty cell, or the same item with room).
 * Wire order is the PLAN-pinned placement: result recalc FIRST, then the
 * clicked cell, then the cursor. */
static void craft_place_one(conn *c, int g)
{
    if (c->craft_cursor == 0 || c->craft_cursor_count == 0)
        return;                                    /* empty cursor: no-op */
    uint32_t item = c->craft_cursor;
    uint32_t grid_item = c->craft_grid[g];
    int grid_count = c->craft_grid_count[g];

    uint32_t prev_item = 0; int prev_count = 0;
    bool prev_has = craft_compute_result(c, &prev_item, &prev_count);

    if (grid_item == 0) {
        c->craft_grid[g] = item;
        c->craft_grid_count[g] = 1;
        c->craft_cursor_count--;
        if (c->craft_cursor_count == 0) c->craft_cursor = 0;
    } else if (grid_item == item && grid_count < 64) {
        c->craft_grid_count[g]++;
        c->craft_cursor_count--;
        if (c->craft_cursor_count == 0) c->craft_cursor = 0;
    } else {
        return;                                    /* different item / full */
    }

    uint32_t ni = 0; int nc = 0;
    bool nh = craft_compute_result(c, &ni, &nc);
    if (nh != prev_has || ni != prev_item || nc != prev_count) {
        if (nh) craft_send_slot(c, 0, ni, nc);
        else    craft_send_slot(c, 0, 0, 0);
    }
    craft_send_slot(c, g + 1, c->craft_grid[g], c->craft_grid_count[g]);
    craft_send_cursor(c, c->craft_cursor, c->craft_cursor_count);
}

/* Left-click the result slot (slot 0) with an empty cursor: craft. The
 * matching recipe consumes the grid; the result rides on the cursor.
 * Wire (capture-pinned): SetSlot(0, empty) then a full window_items
 * resync carrying the result. */
static void craft_result(conn *c)
{
    uint32_t res_item; int res_count;
    if (!craft_compute_result(c, &res_item, &res_count))
        return;                                    /* no matching recipe */
    for (int i = 0; i < 9; i++) {
        c->craft_grid[i] = 0;
        c->craft_grid_count[i] = 0;
    }
    c->craft_cursor = res_item;
    c->craft_cursor_count = (uint8_t)res_count;
    craft_send_slot(c, 0, 0, 0);                   /* result slot cleared */
    send_craft_window_items(c);                    /* authoritative resync */
}

/* Dispatch a window-1 mode-0 click. slot -999 (drop selected item) is a
 * vanilla NO-OP; the result slot crafts on a left-click with an empty
 * cursor; grid cells pickup (left) / place-one (right); inventory-mirror
 * slots pickup (left). Right-click on the result slot and right-click on
 * inventory slots are v1 no-ops. */
static void handle_craft_click(conn *c, int16_t slot, int8_t button)
{
    if (slot == -999) return;
    if (slot == 0) {
        if (button == 0 &&
            (c->craft_cursor == 0 || c->craft_cursor_count == 0))
            craft_result(c);
        return;
    }
    if (slot >= 1 && slot <= 9) {
        int g = slot - 1;
        if (button == 0)      craft_grid_pickup(c, g);
        else if (button == 1) craft_place_one(c, g);
        return;
    }
    if (slot >= 10 && slot <= 45) {
        if (button == 0) craft_inv_pickup(c, slot - 1);
        return;
    }
}

/* Add a stack to the inventory WITHOUT emitting SetSlots — vanilla sends
 * none when the player is no longer viewing window 0. Same merge order
 * as inv_add: existing non-full stacks first, then empty hotbar slots,
 * then empty main slots. */
static void inv_add_quiet(conn *c, uint32_t item, int count)
{
    int left = count;
    for (int s = 9; s < 45 && left > 0; s++) {
        if (c->inv_item[s] == item && c->inv_count[s] < 64) {
            int room = 64 - (int)c->inv_count[s];
            int put = room < left ? room : left;
            c->inv_count[s] = (uint8_t)(c->inv_count[s] + put);
            left -= put;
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
            }
        }
    }
    player_touch(c);
}

/* close_window (c2s 0x0c) for the crafting window: leftover grid +
 * cursor stacks return to the player inventory (silent), then the
 * crafting state resets. No packet goes out — the client is back in the
 * game view and the container is gone. */
static void close_crafting_window(conn *c)
{
    if (!c->crafting_open) return;
    for (int i = 0; i < 9; i++) {
        if (c->craft_grid[i] != 0 && c->craft_grid_count[i] > 0)
            inv_add_quiet(c, c->craft_grid[i], c->craft_grid_count[i]);
        c->craft_grid[i] = 0;
        c->craft_grid_count[i] = 0;
    }
    if (c->craft_cursor != 0 && c->craft_cursor_count > 0)
        inv_add_quiet(c, c->craft_cursor, c->craft_cursor_count);
    c->craft_cursor = 0;
    c->craft_cursor_count = 0;
    c->crafting_open = false;
    c->craft_state = 0;
    slp_log("fd %d: crafting window closed", c->fd);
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
        /*
         * M31: while the player is on the death screen, movement packets
         * are PARSED (so the format is consumed) but IGNORED — no
         * streaming, no tracking, no relay. The only thing the dead
         * client may send is client_command (play 0x07) actionId 0
         * (perform_respawn).
         */
        if (c->player_dead) {
            slp_log("fd %d: position packet from dead player — ignored", c->fd);
            break;
        }
        int pcx, pcz;
        if (!chunk_of(x, &pcx) || !chunk_of(z, &pcz) || !coord_ok(y)) {
            slp_log("fd %d: position out of bounds (x=%g y=%g z=%g) — killing",
                    c->fd, x, y, z);
            net_conn_kill(c);
            return;
        }
        stream_chunks_around(c, pcx, pcz);
        hunger_track_move(c, x, z, on_ground ? 1 : 0); /* M29: hunger from movement */
        fall_track_move(c, x, y, z, on_ground ? 1 : 0); /* M30: fall distance */

        /*
         * M4a: adopt, then relay what changed. An onGround-only change
         * rides along too (zero deltas + the new flag) — vanilla's
         * ServerEntity does the same on its next send.
         */
        c->px = x;
        c->py = y;
        c->pz = z;
        c->on_ground = on_ground ? 1 : 0;
        demo_record_player_sample(c); /* M42: real-recording capture */
        player_touch(c); /* Track D2: position changed */
        item_pickup_check(c); /* M33: collect drops within pickup range */
        orb_pickup_check(c);  /* M39: collect XP orbs within pickup range */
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
        /* M31: dead player — parse and ignore (see case 0x14). */
        if (c->player_dead) {
            slp_log("fd %d: position_look packet from dead player — ignored", c->fd);
            break;
        }
        int pcx, pcz;
        if (!chunk_of(x, &pcx) || !chunk_of(z, &pcz) || !coord_ok(y)) {
            slp_log("fd %d: position_look out of bounds (x=%g y=%g z=%g) — killing",
                    c->fd, x, y, z);
            net_conn_kill(c);
            return;
        }
        stream_chunks_around(c, pcx, pcz);
        hunger_track_move(c, x, z, on_ground ? 1 : 0); /* M29: hunger from movement */
        fall_track_move(c, x, y, z, on_ground ? 1 : 0); /* M30: fall distance */

        c->px = x;
        c->py = y;
        c->pz = z;
        c->yaw = yaw;
        c->pitch = pitch;
        c->on_ground = on_ground ? 1 : 0;
        demo_record_player_sample(c); /* M42: real-recording capture */
        player_touch(c); /* Track D2: position changed */
        item_pickup_check(c); /* M33: collect drops within pickup range */
        orb_pickup_check(c);  /* M39: collect XP orbs within pickup range */
        int16_t dx = move_delta_q(c->sent_px, x);
        int16_t dy = move_delta_q(c->sent_py, y);
        int16_t dz = move_delta_q(c->sent_pz, z);
        int8_t yq = rot_quant_move(yaw);
        int8_t pq = rot_quant_move(pitch);
        bool moved = (dx || dy || dz);
        bool turned = (yq != c->sent_yaw_q) || (pq != c->sent_pitch_q);
        bool landed = (c->on_ground != c->sent_on_ground);
        bool yaw_changed = (yq != c->sent_yaw_q);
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
             * Vanilla pairs a yaw change with an Entity Head Rotation
             * (0x42) right after the move relay — the real client's head
             * only turns on that packet (see relay_head_rotation).
             */
            if (yaw_changed)
                relay_head_rotation(c, (uint32_t)c->entity_id, yq);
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
        /* M31: dead player — parse and ignore (see case 0x14). */
        if (c->player_dead) {
            slp_log("fd %d: rotation packet from dead player — ignored", c->fd);
            break;
        }
        c->yaw = yaw;
        c->pitch = pitch;
        fall_track_move(c, c->px, c->py, c->pz, on_ground ? 1 : 0); /* M30: no position in packet */
        c->on_ground = on_ground ? 1 : 0;
        demo_record_player_sample(c); /* M42: real-recording capture */
        int8_t yq = rot_quant_move(yaw);
        int8_t pq = rot_quant_move(pitch);
        bool yaw_changed = (yq != c->sent_yaw_q);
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
            /*
             * Vanilla pairs a yaw change with an Entity Head Rotation
             * (0x42) right after the Rot relay — the real client's head
             * only turns on that packet (see relay_head_rotation).
             */
            if (yaw_changed)
                relay_head_rotation(c, (uint32_t)c->entity_id, yq);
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
        /* M31: dead player — parse and ignore (see case 0x14). */
        if (c->player_dead) {
            slp_log("fd %d: status_only packet from dead player — ignored", c->fd);
            break;
        }
        fall_track_move(c, c->px, c->py, c->pz, on_ground ? 1 : 0); /* M30: no position in packet */
        c->on_ground = on_ground ? 1 : 0;
        demo_record_player_sample(c); /* M42: real-recording capture */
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
                  * ADVENTURE and SPECTATOR break NOTHING (vanilla:
                  * minecraft.wiki "Adventure" — players "cannot directly
                  * destroy any blocks with any tools"; "Spectator" —
                  * observes the world "without interacting with it in any
                  * way"). The server ignores the whole packet: no edit,
                  * no broadcast, no resync. (An honest client never sends
                  * it — the client gates digging in these modes too.)
                  *
                  * SURVIVAL gates the break on time: START records the
                  * target + timestamp, ABORT cancels, and STOP destroys
                  * only if at least the block's hand-break time
                  * (slp_break_ticks_hand — vanilla's hardness formula)
                  * has passed, with BREAK_SLACK_MS of tolerance for
                  * network latency. Too fast = reject: no world edit, and
                  * the actor gets a 0x0a resync of the current state so
                  * their client stops believing the block is gone. The
                  * client enforces the same formula itself, so an honest
                  * client never trips the gate.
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
        /* Adventure/spectator cannot break blocks at all (vanilla) —
         * ignore the whole packet: no edit, no broadcast, no resync. */
        if (c->gamemode == SLP_GAMEMODE_ADVENTURE ||
            c->gamemode == SLP_GAMEMODE_SPECTATOR) {
            slp_log("fd %d: '%s' dig ignored — gamemode %d (adventure/"
                    "spectator cannot break blocks)",
                    c->fd, c->player_name, c->gamemode);
            break;
        }
        if (status == 1) { /* ABORT_DESTROY_BLOCK — client gave up */
            c->mining_active = false;
            break;
        }
        if (status != 0 && status != 2)
            break; /* DROP/RELEASE/SWAP: nothing to do in v1 */

        /* M43: mining starts with the client's arm-swing animation —
         * record one block-op swing per START_DESTROY_BLOCK so the ghost
         * swings when the recorded player digs. (ABORT/STOP add no
         * events: the swing is the START moment; the break itself is a
         * world update, which demos exclude.) */
        if (status == 0)
            demo_record_player_event(c, 3, NULL, 0, NULL, 0);

        if (c->gamemode == SLP_GAMEMODE_CREATIVE) { /* instant, M4b semantics */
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

        /* survival: the timing gate (adventure/spectator were ignored
         * above — they cannot break blocks at all). */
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
        loot_break_drops(c->srv, bx, by, bz, cur); /* M33: roll the loot */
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
        /* M43: record the held-item switch for a real demo — the ghost
         * re-equips at the recorded cadence. The recorded stack is the
         * one the relay just announced (item by NAME, count; ""/0 =
         * empty hand, matching the relay's present-0 shape). */
        {
            int ws = held_wire_slot(c);
            int32_t item_id = ws >= 0 ? inv_item_at(c, ws) : -1;
            const char *iname = item_id >= 0
                                    ? slp_item_name((uint32_t)item_id)
                                    : NULL;
            demo_record_player_event(c, 2, NULL, 0,
                                   iname ? iname : "",
                                   ws >= 0 ? (int)c->inv_count[ws] : 0);
        }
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
        /* M43: record the swing for a real demo — the ghost re-swings at
         * the recorded cadence. Only swings actually relayed (not dropped
         * by the vanilla arm-swing state machine above) are captured. */
        demo_record_player_event(c, 1, NULL, (uint8_t)hand, NULL, 0);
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
                  * Gamemode gate (vanilla): only survival and creative
                  * can place blocks. Adventure (minecraft.wiki
                  * "Adventure": players cannot "place any blocks") and
                  * spectator ("without interacting with it in any way")
                  * are ignored — no edit, no broadcast, no consumption.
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

        /* Adventure/spectator cannot place blocks (vanilla) — ignore the
         * whole packet: no edit, no broadcast, no consumption. */
        if (c->gamemode == SLP_GAMEMODE_ADVENTURE ||
            c->gamemode == SLP_GAMEMODE_SPECTATOR) {
            slp_log("fd %d: '%s' placement ignored — gamemode %d "
                    "(adventure/spectator cannot place blocks)",
                    c->fd, c->player_name, c->gamemode);
            break;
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

        /* M-item-6: right-clicking a crafting TABLE opens the crafting
         * window instead of placing. The CLICKED block is the table
         * itself — checked here, after the reach gate (an unreachable
         * table is ignored) and ahead of any held-item/placement logic,
         * so the interaction wins regardless of what is in hand. The
         * adventure/spectator gate above already rejected them. */
        if (world_overlay_block_at(bx, by, bz) == CRAFT_TABLE_STATE) {
            if (!c->crafting_open) {
                open_crafting_window(c);
            } else {
                slp_log("fd %d: crafting window already open — "
                        "use_item_on on a crafting table ignored", c->fd);
            }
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
        /* M43: placement swings the arm — record a block-op swing for
         * the ghost to replay at the recorded cadence. */
        demo_record_player_event(c, 3, NULL, 0, NULL, 0);
        /* M7: the script event — fires once the block is in the world
         * and broadcast, before survival consumption (the stack state
         * a handler's own setblock would see is post-placement). */
        slp_script_place(c, nx, ny, nz, state);

        /* M6: survival consumption — survival is the only non-creative
         * gamemode that reaches placement here (adventure/spectator were
         * gated above), so it spends one item from the stack. The client
         * predicts its own consumption, so no resync packet goes out
         * (vanilla sends none either); the state just tracks. An emptied
         * slot goes silent too — the client already shows it empty. */
        if (c->gamemode == SLP_GAMEMODE_SURVIVAL) {
            if (--c->inv_count[ws] == 0)
                c->inv_item[ws] = 0;
            player_touch(c); /* Track D2: survival consumption changed
                              * the inventory */
        }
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
        /* M43: record the chat for a real demo — the ghost re-says it at
         * the recorded cadence. */
        demo_record_player_event(c, 0, msg, 0, NULL, 0);
        break;
    }

    case 0x04: { /* chat_command {string message (readUtf(256)), ...} —
                  * M6: parsed here; since M10 the game-command
                  * semantics live in scripts/commands.slp (the claim
                  * above) — run_command() below answers empty/unknown
                  * and M12's /reload.
                  * Same cap as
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
        /* M8: the script event fires BEFORE the dispatcher. A handler
         * returning true CLAIMS the command. M10: the dispatcher has
         * no built-ins left — scripts/commands.slp owns /list /say
         * /help /time /gamemode /give, and an unclaimed command falls
         * through to run_command, which answers with the unknown-command
         * pair (or the empty-command no-op). Fail-open now means "the
         * command does not exist": a script that errors disables
         * ITSELF, never the server (there is no second implementation
         * to fall back to), and a script that kicks mid-handler must
         * not have run_command's reply queued at a tearing-down conn —
         * the wire layer guards `dead` but not `closing`, so
         * run_command rides an explicit liveness check.
         *
         * The command text has no leading slash (a real client strips
         * it itself; run_command strips one anyway for synthetic
         * clients, and the script sees the bare form either way). */
        bool claimed = slp_script_command(c, cmd[0] == '/' ? cmd + 1 : cmd);
        if (!claimed && !c->dead && !c->closing)
            run_command(c, cmd);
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
     *
     * M31 moved 0x07 (client_command) OUT of this set into a real
     * handler: the death screen's respawn button is the one packet a
     * dead client MUST have answered. Before M31 it sat in the
     * 0x03-0x1c fall-through into the 0x1e entity_action body — its
     * 1-varint body mis-parsed as 3 entity varints (the reader hits
     * the buffer end and logs "malformed", so it was format-safe but
     * semantically wrong — a latent M29 regression).
     *
     * M-item-4 moved 0x0b (window_click) OUT of this set into a real
     * handler: dropClick (mode 4) is the Q / Ctrl+Q item drop, which a
     * real client sends in normal play. Before it sat in the same
     * 0x03-0x1c fall-through into the 0x1e entity_action body — its
     * windowId/stateId/slot/button/mode head mis-parsed as 3 entity
     * varints (format-safe but semantically wrong, the same latent trap
     * M31 fixed for 0x07).
     */
    case 0x07: { /* client_command {varint actionId} — M31: the death
                  * screen's respawn button (actionId 0, perform_respawn)
                  * and the stats request (actionId 1, request_stats).
                  * 763 has NO payload field — just the actionId varint
                  * (protocol-763.json packet_client_command). */
        uint32_t action_id;
        if (!reader_varint(r, &action_id)) {
            slp_log("fd %d: malformed client_command — ignoring", c->fd);
            break;
        }
        if (action_id == 0) {
            /* perform_respawn: legal ONLY while player_dead. A living
             * client can send it (some clients do on odd paths), but
             * vanilla ignores it when not dead — we log + drop. */
            if (c->player_dead) {
                do_respawn(c);
            } else {
                slp_log("fd %d: perform_respawn while alive — ignored", c->fd);
            }
        } else if (action_id == 1) {
            /* request_stats: the client asks for stats-screen data. v1
             * has none beyond what join/respawn already sent — log + drop. */
            slp_log("fd %d: request_stats from '%s' — dropped (v1 has no stats screen)",
                    c->fd, c->player_name);
        } else {
            slp_log("fd %d: client_command actionId %u unknown — ignored",
                    c->fd, action_id);
        }
        break;
    }

    case 0x0b: { /* window_click (container_click) — M-item-4: item
                 * dropping. Schema (protocol-763.json
                 * packet_window_click): windowId u8, stateId varint,
                 * slot i16, mouseButton i8, mode varint, changedSlots[]
                 * (count varint + per-entry {location i16, item slot}),
                 * cursorItem slot. Only the first five fields are read —
                 * the drop logic needs slot/button/mode; the trailing
                 * changedSlots/cursorItem are the client's OWN prediction
                 * and are ignored. The dispatcher does not require full
                 * consumption, so stopping here is format-safe. */
        uint8_t  window_id;
        uint32_t state_id;
        uint16_t slot_u16;
        uint8_t  button_u8;
        uint32_t mode;
        if (!reader_u8(r, &window_id) || !reader_varint(r, &state_id) ||
            !reader_u16(r, &slot_u16) || !reader_u8(r, &button_u8) ||
            !reader_varint(r, &mode)) {
            slp_log("fd %d: malformed window_click — ignoring", c->fd);
            break;
        }
        (void)state_id;   /* read to advance the cursor; v1 does not
                           * validate the client's container state */
        int16_t slot = (int16_t)slot_u16;
        int8_t  button = (int8_t)button_u8;
        if (window_id == 0) {
            /* the player container: only dropClick (mode 4) is
             * implemented — button 0 = drop one, button 1 = whole
             * stack. mode 0 + slot -999 (dropSelectedItem) is a vanilla
             * NO-OP; every other mode is v1-unimplemented for window 0
             * and ignored here. */
            if (mode == 4)
                handle_drop_click(c, slot, button);
        } else if (window_id == CRAFT_WINDOW_ID && c->crafting_open &&
                   mode == 0) {
            /* M-item-6: the crafting window's mode-0 clicks — pickup /
             * placement / craft (handle_craft_click). The trailing
             * changedSlots/cursorItem are the client's OWN prediction
             * and are not read (the server's craft_* state is the
             * source of truth); stopping after mode is format-safe. */
            handle_craft_click(c, slot, button);
        }
        break;
    }

    case 0x0c: { /* close_window {windowId u8} — M-item-6: closing the
                  * crafting window (windowId 1) returns any leftover
                  * grid + cursor stacks to the player inventory and
                  * resets the crafting state. Vanilla sends NO packet
                  * back (the client is back in the game view). Closing
                  * the player container (windowId 0) or any other window
                  * is a no-op — the inventory is always "open." */
        uint8_t close_window_id;
        if (!reader_u8(r, &close_window_id)) {
            slp_log("fd %d: malformed close_window — ignoring", c->fd);
            break;
        }
        if (close_window_id == CRAFT_WINDOW_ID)
            close_crafting_window(c);
        break;
    }

    case 0x03: /* chat_ack — a chat-session receipt; we never run signed
                * chat sessions, so a client that sends one (1.20.1 can,
                * around chat) gets it dropped, not kicked */
    case 0x06: /* chat_session_update (only after a server session ask) */
    case 0x09: /* command_suggestion — typing "/" in chat */
    case 0x0a: /* container_button_click */
    case 0x0e: /* edit_book — creative-inventory book UI (insurance) */
    case 0x10: /* use_entity (the real client sent it — 9f0676a) */
    case 0x1a: /* pick_item (middle-click in the inventory) */
    case 0x1b: /* place_recipe (recipe book / crafting) */
    case 0x1c: /* player_abilities (vanilla has a handler; trigger
                * opaque — cheap insurance) */
    case 0x1e: { /* entity_action {varint entityId, varint actionId,
                  * varint jumpBoost} — M29 hunger: the client's sprint
                  * state rides here (1.20.1 actionId 3 start_sprinting /
                  * 4 stop_sprinting; mineflayer sends these on
                  * setControlState("sprint", …)). */
        uint32_t entity_id, action_id, jump_boost;
        if (!reader_varint(r, &entity_id) || !reader_varint(r, &action_id) ||
            !reader_varint(r, &jump_boost)) {
            slp_log("fd %d: malformed entity_action — ignoring", c->fd);
            break;
        }
        if ((int32_t)entity_id == c->entity_id) {
            if (action_id == 3)
                c->sprinting = true;  /* start_sprinting */
            else if (action_id == 4)
                c->sprinting = false; /* stop_sprinting */
            /* 0/1 sneak, 2 stop_sleeping, 5/6 riding-jump, 7 open
             * inventory, 8 fall-flying: not hunger-relevant. */
        }
        break;
    }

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

/*
 * ---------------- M24/M40 (Track B): wander movement + chase AI ----------------
 *
 * M24: every spawned mob drifts along an axis-aligned heading at a fixed
 * cadence, relaying MoveEntity$Pos (0x2b) the way vanilla's
 * ServerEntity does for a walking entity; when the heading turns the
 * quantized yaw rides an Entity Head Rotation (0x42), paired exactly
 * like the player-move relays pair it (see relay_head_rotation).
 *
 * Determinism is the point. Headings come from the entity id
 * (entity_id & 3 at spawn) and the turn cadence is fixed, so the whole
 * relay stream is a pure function of spawn time + id — byte-testable on
 * both engines. No rand(), no libm: axis-aligned steps only.
 *
 * v1 cuts (documented, honest):
 *   - onGround is always true — a toy mob walking the ground plane. The
 *     capture's 0-heavy onGround histogram reflects entities mid-air /
 *     in varied states, not a walking mob on flat ground.
 *   - velocity (0x54) and absolute-position teleports (0x68) are NOT
 *     emitted; only the relative MoveEntity relays + head rotation.
 *   - the axis↔yaw pairing below is THIS server's own convention
 *     (heading h moves along axis h and reports yaw h*90), not vanilla's
 *     exact facing semantics — that fidelity is the deferred
 *     rotation/velocity work.
 */
#define WANDER_STEP_MS    150  /* relay cadence: the capture's ~0.15 s */
#define WANDER_SPEED      0.25 /* blocks per step (a clean 1024-quant delta) */
#define WANDER_TURN_STEPS 4    /* turn 90° every N steps (square-ish wander) */

static uint64_t wander_next_ms = 0; /* M24: next wander-step deadline */

/*
 * Broadcast an already-built packet body (everything after the id) to
 * every joined player — the world-event pattern with no sender to
 * exclude (host_spawn_entity / host_destroy_entity inline this loop too;
 * relay_to_world can't serve here because it drops the "sender" and logs
 * through from->fd, and a world event has no sender). Built once, queued
 * to each recipient.
 */
static void wander_broadcast(net_server *s, uint32_t pid, const wbuf *body)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, pid);
    wbuf_bytes(&w, body->data, body->len);
    if (w.oom) {
        slp_log("[wander] OOM building relay 0x%02x", pid);
    } else {
        for (conn *o = s->conns; o; o = o->next)
            if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
                net_conn_send_packet(o, w.data, w.len);
    }
    wbuf_free(&w);
}

/*
 * ---------------- M40: living entity AI — chase ----------------
 *
 * Hostile-land mobs (the capture's hostile class: creeper 19, skeleton
 * 86, spider 95, enderman 29, zombie 118) chase the nearest joined
 * player within CHASE_RADIUS_SQ: each tick the mob steps one
 * WANDER_STEP_MS cadence step toward the player along the dominant
 * compass axis (8 compass directions, integer-only — no libm), riding
 * the SAME capture-confirmed 0x2b move relay + paired 0x42 head
 * rotation as M24's wander. The capture's hostile-land class moves via
 * 0x2b predominantly (1841 Pos vs 285 PosRot — protocol/1.20.1-entities.md),
 * so the mechanism is capture-proven for the class that chases. Passive
 * / aquatic / bat / horse mobs keep the M24 wander untouched (the
 * existing pins all spawn cow 18 / horse 49, so they stay green).
 *
 * v1 design decisions (documented, honest):
 *   - CHASE_RADIUS_SQ 256.0 (16 blocks, horizontal x/z — y is ignored,
 *     a toy ground plane). Vanilla's detection range varies per mob and
 *     is NOT provable from the capture (obfuscated jar) — 16 is this
 *     server's own choice.
 *   - CHASE_STOP_SQ 1.0 (1 block): inside the stop ball the mob goes
 *     idle (NO relay — vanilla's mob "reached the player"). This also
 *     keeps the fixed 0.25 step from oscillating around a nearby player:
 *     a step (max 0.354 diagonal) can only jump from outside the ball
 *     to inside it, never overshoot back out past it.
 *   - compass: the dominant axis wins unless the two deltas are within
 *     2x of each other (then diagonal). Yaw follows M24's axis<->yaw
 *     convention (+X 0, +Z 90, -X 180, -Z 270; diagonals interpolate
 *     45/135/225/315) — the section header already flags vanilla's exact
 *     facing semantics as deferred.
 *   - the 0x42 head rotation rides only when the quantized compass byte
 *     differs from the mob's last-emitted head byte (last_head_q).
 *   - nearest player: the first joined CONN_PLAY (not dead/closing) with
 *     the smallest squared horizontal distance; ties go to list order
 *     (deterministic). Fake players are NOT chase targets (no conn,
 *     script-owned) — v1 cut.
 *   - chase speed = the WANDER_STEP_MS cadence + WANDER_SPEED 0.25 per
 *     nonzero axis (diagonal = both axes). Vanilla per-mob chase speed
 *     (attributes) is deferred.
 */
#define CHASE_RADIUS_SQ 256.0 /* 16 blocks, horizontal x/z */
#define CHASE_STOP_SQ   1.0   /* 1 block: idle inside the stop ball */

/* the capture's hostile-land class — the only types that chase */
static const int32_t CHASE_TYPES[] = { 19, 86, 95, 29, 118 };

static bool mob_chases(int32_t type)
{
    size_t n = sizeof(CHASE_TYPES) / sizeof(CHASE_TYPES[0]);
    for (size_t i = 0; i < n; i++)
        if (CHASE_TYPES[i] == type)
            return true;
    return false;
}

/*
 * M40 chase direction: the 8-compass step from the mob toward
 * (ddx, ddz). Returns false when the target sits exactly on the mob's
 * column (no direction). Fills the step delta (WANDER_SPEED per nonzero
 * axis) and the M24-convention yaw degrees. Integer compass selection —
 * no libm (the build stays -lz-only): the dominant axis wins unless the
 * two deltas are within 2x of each other (diagonal).
 */
static bool chase_dir(double ddx, double ddz, double *dx, double *dz,
                      int *yaw_deg)
{
    int sx = (ddx > 0.0) ? 1 : (ddx < 0.0 ? -1 : 0);
    int sz = (ddz > 0.0) ? 1 : (ddz < 0.0 ? -1 : 0);
    if (sx == 0 && sz == 0)
        return false;
    double adx = (ddx < 0.0) ? -ddx : ddx;
    double adz = (ddz < 0.0) ? -ddz : ddz;
    *dx = 0.0;
    *dz = 0.0;
    if (adx >= 2.0 * adz) {                 /* dominant X */
        *dx = (sx > 0) ? WANDER_SPEED : -WANDER_SPEED;
        *yaw_deg = (sx > 0) ? 0 : 180;
    } else if (adz >= 2.0 * adx) {          /* dominant Z */
        *dz = (sz > 0) ? WANDER_SPEED : -WANDER_SPEED;
        *yaw_deg = (sz > 0) ? 90 : 270;
    } else {                                /* diagonal */
        *dx = (sx > 0) ? WANDER_SPEED : -WANDER_SPEED;
        *dz = (sz > 0) ? WANDER_SPEED : -WANDER_SPEED;
        if (sx > 0) *yaw_deg = (sz > 0) ? 45 : 315;
        else        *yaw_deg = (sz > 0) ? 135 : 225;
    }
    return true;
}

/*
 * M40: the nearest eligible player to the mob — the first joined
 * CONN_PLAY (not dead/closing) with the smallest squared horizontal
 * distance; ties go to list order (deterministic). *sq_out receives the
 * squared distance (0.0 when no player is eligible). Returns NULL when
 * no player is eligible.
 */
static conn *nearest_player(net_server *s, const mob *m, double *sq_out)
{
    conn *best = NULL;
    double best_sq = 0.0;
    for (conn *c = s->conns; c; c = c->next) {
        if (c->state != CONN_PLAY || !c->joined || c->dead || c->closing)
            continue;
        double ddx = c->px - m->x;
        double ddz = c->pz - m->z;
        double sq = ddx * ddx + ddz * ddz;
        if (!best || sq < best_sq) {
            best = c;
            best_sq = sq;
        }
    }
    *sq_out = best_sq;
    return best;
}

/*
 * M40 chase step: one cadence step toward the player along the compass
 * axis — the SAME 0x2b move relay shape as the wander step (move_delta_q
 * quantize-then-subtract, y never moves) — plus the paired 0x42 head
 * rotation when the quantized compass byte differs from last_head_q.
 * The relay is skipped when the quantized delta is zero (converged onto
 * the player's column).
 */
static void mob_chase_step(net_server *s, mob *m, conn *p)
{
    double ddx = p->px - m->x;
    double ddz = p->pz - m->z;
    double dx = 0.0, dz = 0.0;
    int yaw_deg = 0;
    if (!chase_dir(ddx, ddz, &dx, &dz, &yaw_deg))
        return;                            /* target on the column: stop */

    double nx = m->x + dx;
    double nz = m->z + dz;
    int16_t qdx = move_delta_q(m->x, nx);
    int16_t qdz = move_delta_q(m->z, nz);
    if (qdx == 0 && qdz == 0)
        return;                            /* converged: no relay */

    wbuf b;
    wbuf_init(&b);
    wbuf_varint(&b, (uint32_t)m->entity_id);
    wbuf_i16(&b, qdx);
    wbuf_i16(&b, 0);                       /* dy: y never moves */
    wbuf_i16(&b, qdz);
    wbuf_bool(&b, true);                   /* onGround: toy mob on ground */
    wander_broadcast(s, 0x2b, &b);
    wbuf_free(&b);
    m->x = nx;
    m->z = nz;

    int8_t yq = rot_quant_move((float)yaw_deg);
    if (yq != m->last_head_q) {
        m->last_head_q = yq;
        wbuf h;
        wbuf_init(&h);
        wbuf_varint(&h, (uint32_t)m->entity_id);
        wbuf_i8(&h, yq);
        wander_broadcast(s, 0x42, &h);
        wbuf_free(&h);
    }
}

/*
 * M24 wander step: the axis-aligned drift + the every-N-steps 90° turn
 * (extracted from the old mob_wander_tick loop body). The turn's 0x42
 * keeps M24's unconditional emission and records the byte in
 * last_head_q so a later chase snaps the head correctly.
 */
static void mob_wander_step(net_server *s, mob *m)
{
    /* axis-aligned step for the current heading */
    double dx = 0.0, dz = 0.0;
    switch (m->heading) {
    case 0:  dx =  WANDER_SPEED; break; /* +X */
    case 1:  dz =  WANDER_SPEED; break; /* +Z */
    case 2:  dx = -WANDER_SPEED; break; /* -X */
    default: dz = -WANDER_SPEED; break; /* -Z */
    }
    double nx = m->x + dx;
    double nz = m->z + dz;

    /*
     * MoveEntity$Pos (0x2b): {varint eid, i16 dx, i16 dy, i16 dz,
     * bool onGround} — the exact shape the player-move relay builds
     * (case 0x14 above). move_delta_q quantize-then-subtracts from
     * the running position; y never changes.
     */
    wbuf b;
    wbuf_init(&b);
    wbuf_varint(&b, (uint32_t)m->entity_id);
    wbuf_i16(&b, move_delta_q(m->x, nx));
    wbuf_i16(&b, 0);                       /* dy: y never moves */
    wbuf_i16(&b, move_delta_q(m->z, nz));
    wbuf_bool(&b, true);                   /* onGround: toy mob on ground */
    wander_broadcast(s, 0x2b, &b);
    wbuf_free(&b);
    m->x = nx;
    m->z = nz;

    /*
     * Turn: every WANDER_TURN_STEPS steps, rotate 90° and pair the
     * new quantized yaw with a 0x42 head rotation — the same pairing
     * the player-move handlers do on a yaw change.
     */
    if (++m->turn_count >= WANDER_TURN_STEPS) {
        m->turn_count = 0;
        m->heading = (m->heading + 1) & 3;
        int8_t yq = rot_quant_move((float)(m->heading * 90));
        m->last_head_q = yq;               /* M40: record for chase dedup */
        wbuf h;
        wbuf_init(&h);
        wbuf_varint(&h, (uint32_t)m->entity_id);
        wbuf_i8(&h, yq);
        wander_broadcast(s, 0x42, &h);
        wbuf_free(&h);
    }
}

static void mob_wander_tick(net_server *s, uint64_t now)
{
    if (!g_mobs)
        return;
    if (wander_next_ms == 0) { /* first wake with a mob: anchor the cadence */
        wander_next_ms = now + WANDER_STEP_MS;
        return;
    }
    if (now < wander_next_ms)
        return;
    wander_next_ms = now + WANDER_STEP_MS; /* anchor to now: no drift */

    for (mob *m = g_mobs; m; m = m->next) {
        /*
         * M40: a hostile-land mob chases the nearest player inside the
         * chase radius; inside the stop ball it idles (no relay — the
         * mob reached the player). Everyone else keeps the M24 wander.
         */
        if (mob_chases(m->type)) {
            double sq;
            conn *p = nearest_player(s, m, &sq);
            if (p && sq <= CHASE_RADIUS_SQ) {
                if (sq > CHASE_STOP_SQ)
                    mob_chase_step(s, m, p);
                /* inside the stop ball: idle — no relay */
                continue;
            }
        }
        mob_wander_step(s, m);
    }
}

void packets_tick(net_server *s)
{
    uint64_t now = slp_now_ms();

    world_clock_tick(s, now); /* M6: day/night cycle */
    slp_script_tick(now);     /* M7: once-per-second script clock */
    mob_wander_tick(s, now);  /* M24: mob wander relays (~150 ms cadence) */
    ghost_playback_tick(s, now); /* M42: real-demo ghost walkings */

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
    /* M10: run_command no longer HAS game-command semantics — the
     * built-ins are gone (scripts/commands.slp owns them). The only
     * things left here are the empty-command no-op, M12's /reload
     * (server lifecycle, deliberately in C), and the unknown-command
     * pair. This builtin routes through the same dispatcher a
     * player's 0x04 falls through to: the unknown-command pair (or
     * the empty-command no-op, or /reload). Kept so the slp_host
     * table — and with it the plugin ABI — stays stable. */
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
    c->fall_distance = 0.0; /* M30: a teleport resets any tracked fall */
    player_touch(c); /* Track D2: position changed */
    slp_log("[script] teleported '%s' to (%g, %g, %g)",
            c->player_name, x, y, z);
}

/*
 * M17: the entity registry. The registry IS the live joined-player
 * list — players are entities, and entity_id is the AddPlayer id
 * handed at login. Same eligibility filter as the `players` list the
 * script sees (CONN_PLAY + joined + not dead/closing), so entity(id)
 * and players[i] can never disagree about who exists. M17b spawning
 * grows this to non-player entities without changing the signature.
 */
static conn *host_entity_find(net_server *srv, int32_t entity_id)
{
    for (conn *o = srv->conns; o; o = o->next) {
        if (o->state == CONN_PLAY && o->joined && !o->dead &&
            !o->closing && o->entity_id == entity_id)
            return o;
    }
    return NULL;
}

/*
 * M17: teleport_face — the rotation-controllable teleport. The same
 * 0x3c shape as host_teleport, but yaw/pitch are EXPLICIT (degrees,
 * f32 on the wire) instead of the player's current facing. 0x3c is the
 * one proven wire that re-orients a player's OWN client (a look packet
 * only relays to OTHERS; the client owns its camera otherwise).
 *
 * Vanilla parity: the packet goes to the target ALONE — vanilla /tp
 * broadcasts nothing. Viewers learn the new facing from the target's
 * next look packet: 0x2c carries ABSOLUTE yawQ/pitchQ, so viewers snap
 * to it on the player's next move. sent_yaw_q/sent_pitch_q therefore
 * stay put (the forced facing is NOT relayed now, and the next relay
 * compares against the last RELAYED byte — which is what makes viewers
 * see the new facing). sent_* POSITION bases update exactly like
 * host_teleport: a stale base would make the next MoveEntity relay a
 * huge quantized delta the client rejects.
 */
static void host_teleport_face(conn *c, double x, double y, double z,
                               double yaw, double pitch)
{
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x3c);
    wbuf_f64(&w, x);
    wbuf_f64(&w, y);
    wbuf_f64(&w, z);
    wbuf_f32(&w, (float)yaw);
    wbuf_f32(&w, (float)pitch);
    wbuf_i8(&w, 0);
    c->teleport_id++;
    wbuf_varint(&w, c->teleport_id);
    if (w.oom) {
        slp_log("[script] OOM building teleport_face for '%s'",
                c->player_name);
        wbuf_free(&w);
        return;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);
    /* Server-side position + facing: BOTH the latest and the
     * relay-delta base, exactly like host_teleport. */
    c->px = c->sent_px = x;
    c->py = c->sent_py = y;
    c->pz = c->sent_pz = z;
    c->yaw = (float)yaw;
    c->pitch = (float)pitch;
    c->fall_distance = 0.0; /* M30: a teleport resets any tracked fall */
    player_touch(c); /* Track D2: position changed */
    slp_log("[script] teleported '%s' to (%g, %g, %g) facing yaw %g "
            "pitch %g", c->player_name, x, y, z, yaw, pitch);
}

/*
 * M17b: host_spawn_entity — broadcast a spawn_entity (play 0x01) for a
 * non-player entity. The wire is the capture-proven 1.20.1 shape
 * {entityId varint, objectUUID, type varint, x/y/z f64, pitch/yaw/
 * headPitch i8, objectData varint, velocityX/Y/Z i16}, decoded
 * byte-for-byte from a vanilla 25599 mob spawn. v1 sends pitch, yaw,
 * headPitch, objectData and all three velocity components zeroed — the
 * script controls position + type only; rotation/velocity are the
 * follow-up. The entity id comes from the same process-wide counter
 * players use (next_entity_id), so it is unique across players and mobs
 * and never 0. The UUID is 16 random bytes (rand(), seeded in main):
 * clients track the entity by its id, the UUID only needs to differ per
 * spawn. The broadcast reaches every joined player — the toy-scale
 * audience model relay_to_world uses, minus its sender-exclusion (a
 * spawn is a world event; nobody is "sending" it, so the caller sees
 * their own spawn too).
 *
 * M25: the 0x01 build is shared with the late-join re-send
 * (build_spawn_packet, defined with the join flow) — one wire shape,
 * one source of truth; the re-send reuses it per registry mob.
 */
static int32_t host_spawn_entity(net_server *srv, int32_t type,
                                 double x, double y, double z)
{
    int32_t entity_id = next_entity_id++;

    wbuf w;
    if (!build_spawn_packet(&w, (uint32_t)entity_id, type, x, y, z)) {
        slp_log("[script] OOM building spawn_entity for type %d", type);
        wbuf_free(&w);
        return -1;
    }
    for (conn *o = srv->conns; o; o = o->next) {
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    }
    wbuf_free(&w);

    /*
     * M26: spawn companion block — for a tabled mob type, follow the
     * 0x01 with the 0x52 metadata (health) + 0x6a attributes
     * (movement_speed) companions to the same audience, in that order
     * (the capture's bundle order: 0x01 -> 0x52 -> 0x6a). Types outside
     * the table ride bare. Both companions are built up front and sent
     * only if both build — a partial companion pair is never emitted;
     * an OOM logs loudly but the spawn (0x01) still went out.
     */
    const mob_companion *cmp = find_companion(type);
    if (cmp) {
        wbuf meta, attrs;
        bool meta_ok = build_metadata_packet(&meta, (uint32_t)entity_id,
                                             cmp->health);
        bool attrs_ok = build_attributes_packet(&attrs, (uint32_t)entity_id,
                                                (double)cmp->move_speed);
        if (meta_ok && attrs_ok) {
            for (conn *o = srv->conns; o; o = o->next) {
                if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing) {
                    net_conn_send_packet(o, meta.data, meta.len);
                    net_conn_send_packet(o, attrs.data, attrs.len);
                }
            }
        } else {
            slp_log("[script] OOM building companions for entity %d (type %d) "
                    "— the spawn (0x01) still went out", entity_id, type);
        }
        wbuf_free(&meta);
        wbuf_free(&attrs);
    }

    /*
     * M23: record the mob so destroy can remove it and later Track B
     * units can read it. The registry append happens AFTER the broadcast
     * — the wire is the contract (the spawn went out); the registry is
     * the server's bookkeeping. A failed append (OOM) is logged loudly
     * but the spawn still stands: the id is returned because the wire
     * event happened, and the mob is simply untracked (destroy won't
     * find it). That degraded state is an OOM edge case, not the norm.
     */
    mob *m = malloc(sizeof *m);
    if (!m) {
        slp_log("[script] OOM recording mob %d (type %d) — the spawn went "
                "out but the mob is untracked", entity_id, type);
        return entity_id;
    }
    m->entity_id = entity_id;
    m->type = type;
    m->x = x;
    m->y = y;
    m->z = z;
    /*
     * M24: deterministic wander state. The heading comes from the entity
     * id (& 3), so two mobs never share a heading by accident and the
     * whole relay stream is a pure function of the id — byte-testable.
     * turn_count starts at 0: the first 90° turn lands on step
     * WANDER_TURN_STEPS.
     */
    m->heading = (int)(entity_id & 3);
    m->turn_count = 0;
    m->last_head_q = 0;   /* M40: spawn yaw 0 (the 0x01 carries it zeroed) */
    m->next = g_mobs;
    g_mobs = m;

    slp_log("[script] spawned entity %d (type %d) at (%g, %g, %g)",
            entity_id, type, x, y, z);
    return entity_id;
}

/*
 * M39: host_spawn_orb — broadcast spawn_entity_experience_orb (play 0x02)
 * for an XP orb and record it in the orb registry. The wire is the
 * capture-proven 1.20.1 shape {entityId varint, x f64, y f64, z f64,
 * count i16} (build_orb_spawn_packet). `amount` is the XP the orb
 * carries; it must fit the i16 count field (1..32767 — the builtin
 * validates the same range, the host re-checks defensively). The entity
 * id comes from the same process-wide counter (next_entity_id) as
 * players/mobs, so ids never collide and are never 0. The broadcast
 * reaches every joined player (the world-event audience model
 * host_spawn_entity uses). The registry append happens AFTER the
 * broadcast — the wire is the contract; a failed append (OOM) is logged
 * loudly but the spawn still stands (the id is returned because the wire
 * event happened, and the orb is simply untracked — pickup won't find
 * it, the same degraded OOM edge case as host_spawn_entity).
 */
static int32_t host_spawn_orb(net_server *srv, double x, double y, double z,
                              int amount)
{
    if (amount < 1 || amount > 32767) {
        slp_log("[script] spawn_orb: amount %d outside the i16 count range "
                "(1..32767) — refused", amount);
        return -1;
    }
    int32_t entity_id = next_entity_id++;

    wbuf w;
    if (!build_orb_spawn_packet(&w, (uint32_t)entity_id, x, y, z, amount)) {
        slp_log("[script] OOM building xp_orb for amount %d", amount);
        wbuf_free(&w);
        return -1;
    }
    for (conn *o = srv->conns; o; o = o->next) {
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    }
    wbuf_free(&w);

    orb_ent *oe = malloc(sizeof *oe);
    if (!oe) {
        slp_log("[script] OOM recording orb %d — the spawn went out but the "
                "orb is untracked", entity_id);
        return entity_id;
    }
    oe->entity_id = entity_id;
    oe->amount = amount;
    oe->x = x;
    oe->y = y;
    oe->z = z;
    oe->next = g_orbs;
    g_orbs = oe;

    slp_log("[script] spawned xp orb %d (%d xp) at (%g, %g, %g)",
            entity_id, amount, x, y, z);
    return entity_id;
}

/*
 * M23: host_destroy_entity — remove a spawned mob. Finds it in the mob
 * registry (g_mobs), broadcasts RemoveEntities (0x3e: {varint count,
 * varint ids[]}) to every joined player, and forgets it. The wire is the
 * same 0x3e the player-leave broadcast uses, one id per packet — the
 * shape the 2026-12-21 capture proved vanilla sends for spawned-mob
 * removal (all 122 captured despawns were previously-spawned mob ids,
 * 0 unknown).
 *
 * Ordering: the packet is built BEFORE the registry is touched, so a
 * failed build (OOM) leaves the mob tracked and destroy is retryable —
 * the wire is the contract, the registry follows it. The unlink + free
 * happens only after the broadcast is queued. Returns true when the mob
 * was found and removed; false when no mob carries that id (a player
 * id, an already-destroyed id, or a never-spawned id) — the builtin
 * turns that into a plain false, not a loud error (same "not found"
 * convention as entity()/load()).
 */
static bool host_destroy_entity(net_server *srv, int32_t entity_id)
{
    mob *prev = NULL;
    mob *m = g_mobs;
    while (m && m->entity_id != entity_id) {
        prev = m;
        m = m->next;
    }
    if (!m) {
        slp_log("[script] destroy: no mob with entity id %d", entity_id);
        return false;
    }

    wbuf w;
    if (!build_destroy_ids_packet(&w, (uint32_t)entity_id)) {
        slp_log("[script] OOM building RemoveEntities for mob %d — mob "
                "stays tracked, destroy is retryable", entity_id);
        wbuf_free(&w);
        return false;
    }
    for (conn *o = srv->conns; o; o = o->next) {
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    }
    wbuf_free(&w);

    /* Unlink + free now that the wire is out. */
    if (prev)
        prev->next = m->next;
    else
        g_mobs = m->next;
    free(m);

    slp_log("[script] destroyed mob %d", entity_id);
    return true;
}

/*
 * M42: fake_player_create — allocate, announce, and register a fake
 * player with an EXPLICIT uuid. Shared by host_spawn_fake_player (uuid =
 * offline_uuid(name), the M36 script surface) and ghost demo playback
 * (uuid = ghost_uuid(name), the M42 replay). The presence broadcast +
 * registry append are the SAME capture-proven wire as M36, byte-for-byte
 * — only the uuid differs. Validation (name length, coord_ok) is the
 * CALLER's job; this assumes valid inputs. Returns the tracked
 * fake_player, or NULL on OOM.
 */
static fake_player *fake_player_create(net_server *srv, const char *name,
                                       const uint8_t uuid[16],
                                       double x, double y, double z,
                                       double yaw, double pitch)
{
    int32_t entity_id = next_entity_id++;

    fake_player *fp = malloc(sizeof *fp);
    if (!fp) {
        slp_log("[script] fake_player_create: OOM for fake player %d",
                entity_id);
        return NULL;
    }
    fp->entity_id = entity_id;
    memcpy(fp->uuid, uuid, 16);
    snprintf(fp->name, sizeof fp->name, "%s", name); /* <= 16 + NUL */
    fp->px = fp->sent_px = x;
    fp->py = fp->sent_py = y;
    fp->pz = fp->sent_pz = z;
    fp->yaw = (float)yaw;
    fp->pitch = (float)pitch;
    /* The spawn rotation bytes are the AddPlayer TRUNCATED flavor
     * (rot_quant_spawn) and double as the move-relay delta base anchor. */
    fp->sent_yaw_q = rot_quant_spawn((float)yaw);
    fp->sent_pitch_q = rot_quant_spawn((float)pitch);
    fp->on_ground = fp->sent_on_ground = 1; /* v1: the ground plane */
    fp->gamemode = 1;                       /* creative (v1 default) */
    fp->held_item = -1;                     /* empty hand */
    fp->held_count = 0;

    /* The presence broadcast: the same 5-packet sequence real players
     * get, to every joined player — a world event, no sender to exclude. */
    player_present_desc d;
    d.uuid = fp->uuid;
    d.name = fp->name;
    d.entity_id = fp->entity_id;
    d.px = fp->px;
    d.py = fp->py;
    d.pz = fp->pz;
    d.yaw = fp->yaw;
    d.pitch = fp->pitch;
    d.gamemode = fp->gamemode;
    for (conn *o = srv->conns; o; o = o->next) {
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            send_player_present_desc(o, &d);
    }

    /* Registry append AFTER the broadcast — the wire is the contract (the
     * same ordering host_spawn_entity uses). */
    fp->next = g_fake_players;
    g_fake_players = fp;
    return fp;
}

/*
 * M36: host_spawn_fake_player — announce a script-owned "minecraft:player"
 * entity (no client attached) to every joined player over the
 * capture-proven PRESENCE path. NOT spawn_entity 0x01: the 2026-12-22
 * two-client capture against 25599 proved a joining player never rides
 * 0x01 — players arrive via PlayerInfoUpdate 0x3a + AddPlayer 0x03 + the
 * companion trio (send_player_present_desc, the M4a wire), so every
 * client renders the fake player as a player. The offline UUID is minted
 * from the name (offline_uuid, md5.c) — stable per name, exactly like a
 * real offline player's — and the entity id comes from the same
 * process-wide counter players and mobs use (next_entity_id), so a
 * fake-player id can never collide with a player or mob id. Gamemode
 * defaults to creative (1). v1 cuts (documented): the fake player is NOT
 * a conn — entity() stays player-only, the `players` list never carries
 * it, and it fires no join/leave script events.
 */
static int32_t host_spawn_fake_player(net_server *srv, const char *name,
                                       double x, double y, double z,
                                       double yaw, double pitch)
{
    /* name: 1..16 chars (vanilla's username cap). An empty or over-long
     * name is refused loudly — two names truncating to one UUID would
     * confuse the client's uuid->entity mapping, so over-long is a hard
     * error, not a truncate. */
    if (!name || !*name) {
        slp_log("[script] spawn_fake_player: empty name");
        return -1;
    }
    size_t nlen = strlen(name);
    if (nlen > 16) {
        slp_log("[script] spawn_fake_player: name '%s' too long "
                "(%zu > 16)", name, nlen);
        return -1;
    }
    /* position: quantizer-safe (coord_ok on all three — dx/dy/dz all feed
     * move_delta_q). Out-of-bounds is refused loudly. */
    if (!coord_ok(x) || !coord_ok(y) || !coord_ok(z)) {
        slp_log("[script] spawn_fake_player: position out of bounds "
                "(%g, %g, %g)", x, y, z);
        return -1;
    }

    uint8_t uuid[16];
    offline_uuid(name, uuid); /* stable per name, like a real offline player */
    fake_player *fp = fake_player_create(srv, name, uuid, x, y, z, yaw, pitch);
    if (!fp)
        return -1;

    /* M37: capture the op into the active FAKE-OP demo — a no-op when
     * nothing is being recorded (or a real demo is being recorded), so
     * the M36 wire is unchanged by construction. */
    demo_record_op(0, name, x, y, z, yaw, pitch, NULL, 0);

    slp_log("[script] spawned fake player %d ('%s') at (%g, %g, %g)",
            fp->entity_id, fp->name, x, y, z);
    return fp->entity_id;
}

/*
 * M36: host_fake_player_move — drive the fake player's position +
 * rotation and relay the change to every joined client with the jar's
 * exact quantization. Mirrors the player position_look relay (case 0x15):
 * MoveEntity PosRot (0x2c) when position moved, Rot (0x2d) when only
 * rotation moved; a yaw change pairs an Entity Head Rotation (0x42) — the
 * same pairing the player-move relays use (the real client's head only
 * turns on 0x42). move_delta_q quantize-then-subtracts from the sent_*
 * delta base; the base re-anchors to the RAW position even on a
 * rotation-only send (vanilla re-encodes the codec there too).
 */
static bool host_fake_player_move(net_server *srv, int32_t entity_id,
                                   double x, double y, double z,
                                   double yaw, double pitch)
{
    fake_player *fp = g_fake_players;
    while (fp && fp->entity_id != entity_id)
        fp = fp->next;
    if (!fp) {
        slp_log("[script] fake_player_move: no fake player with id %d",
                entity_id);
        return false;
    }
    if (!coord_ok(x) || !coord_ok(y) || !coord_ok(z)) {
        slp_log("[script] fake_player_move: position out of bounds "
                "(%g, %g, %g)", x, y, z);
        return false;
    }

    fp->px = x;
    fp->py = y;
    fp->pz = z;
    fp->yaw = (float)yaw;
    fp->pitch = (float)pitch;
    /* on_ground stays 1 (v1: the fake player stands on the ground plane). */

    int16_t dx = move_delta_q(fp->sent_px, x);
    int16_t dy = move_delta_q(fp->sent_py, y);
    int16_t dz = move_delta_q(fp->sent_pz, z);
    int8_t yq = rot_quant_move((float)yaw);
    int8_t pq = rot_quant_move((float)pitch);
    bool moved = (dx || dy || dz);
    bool turned = (yq != fp->sent_yaw_q) || (pq != fp->sent_pitch_q);

    if (moved || turned) {
        wbuf b;
        wbuf_init(&b);
        wbuf_varint(&b, (uint32_t)fp->entity_id);
        if (moved) {
            wbuf_i16(&b, dx);
            wbuf_i16(&b, dy);
            wbuf_i16(&b, dz);
            wbuf_i8(&b, yq);
            wbuf_i8(&b, pq);
            wbuf_bool(&b, fp->on_ground != 0);
            wander_broadcast(srv, 0x2c, &b); /* MoveEntity$PosRot */
        } else {
            wbuf_i8(&b, yq);
            wbuf_i8(&b, pq);
            wbuf_bool(&b, fp->on_ground != 0);
            wander_broadcast(srv, 0x2d, &b); /* MoveEntity$Rot */
        }
        wbuf_free(&b);
        /* A yaw change pairs a head rotation (0x42) right after — the
         * player-move relays pair it the same way. */
        if (yq != fp->sent_yaw_q) {
            wbuf h;
            wbuf_init(&h);
            wbuf_varint(&h, (uint32_t)fp->entity_id);
            wbuf_i8(&h, yq);
            wander_broadcast(srv, 0x42, &h);
            wbuf_free(&h);
        }
        /* Re-anchor the delta base to the RAW position (vanilla re-encodes
         * the codec even on a rotation-only send). */
        fp->sent_px = x;
        fp->sent_py = y;
        fp->sent_pz = z;
        fp->sent_yaw_q = yq;
        fp->sent_pitch_q = pq;
        fp->sent_on_ground = fp->on_ground;
    }
    /* M37: capture the op (even a wire no-op — playback re-executes the
     * same intent, so the replay stays byte-identical). */
    demo_record_op(1, fp->name, x, y, z, yaw, pitch, NULL, 0);
    return true;
}

/*
 * M36: host_fake_player_set_hand — SetEquipment (0x55) the fake player's
 * main hand to every joined client. `item` is an SLP_ITEMS vocabulary
 * NAME (resolved to the registry item id, like give); `count` 1..64 is
 * the stack, count 0 clears the hand (present 0). The wire is the
 * capture-proven shape send_equipment_to builds: {varint eid, varint
 * slot 0, u8 present, [varint itemId, u8 count, varint nbtLen 0]}.
 */
static bool host_fake_player_set_hand(net_server *srv, int32_t entity_id,
                                       const char *item, int count)
{
    fake_player *fp = g_fake_players;
    while (fp && fp->entity_id != entity_id)
        fp = fp->next;
    if (!fp) {
        slp_log("[script] fake_player_set_hand: no fake player with id %d",
                entity_id);
        return false;
    }
    if (count < 0 || count > 64) {
        slp_log("[script] fake_player_set_hand: count %d outside 0..64",
                count);
        return false;
    }
    int32_t item_id = -1;
    if (count > 0) {
        if (!item || !*item) {
            slp_log("[script] fake_player_set_hand: empty item name");
            return false;
        }
        /* resolve the name through the SLP_ITEMS registry (like give). */
        for (size_t i = 0; i < sizeof SLP_ITEMS / sizeof SLP_ITEMS[0]; i++) {
            if (strcmp(SLP_ITEMS[i].name, item) == 0) {
                item_id = (int32_t)SLP_ITEMS[i].item;
                break;
            }
        }
        if (item_id < 0) {
            slp_log("[script] fake_player_set_hand: unknown item '%s'", item);
            return false;
        }
    }

    wbuf w;
    wbuf_init(&w);
    /* NO packet id in the body — wander_broadcast prepends 0x55 itself
     * (the same contract the move relays follow: body starts at eid). */
    wbuf_varint(&w, (uint32_t)fp->entity_id);
    wbuf_varint(&w, 0); /* slot 0: main hand */
    if (count > 0) {
        wbuf_u8(&w, 1);              /* present */
        wbuf_varint(&w, (uint32_t)item_id);
        wbuf_u8(&w, (uint8_t)count); /* the stack's real count */
        wbuf_varint(&w, 0);          /* no NBT */
    } else {
        wbuf_u8(&w, 0);              /* empty hand */
    }
    if (w.oom) {
        slp_log("[script] OOM building equipment for fake player %d",
                entity_id);
        wbuf_free(&w);
        return false;
    }
    wander_broadcast(srv, 0x55, &w);
    wbuf_free(&w);

    fp->held_item = item_id;
    fp->held_count = count;
    /* M37: capture the op — store the item NAME (playback re-resolves it
     * through the SLP_ITEMS registry, sidestepping id churn). */
    demo_record_op(2, fp->name, 0, 0, 0, 0, 0, item, count);
    slp_log("[script] fake player %d holding %s x%d", entity_id,
            count > 0 ? item : "(empty)", count);
    return true;
}

/*
 * M36: host_fake_player_despawn — remove the fake player. PlayerInfoRemove
 * (0x39: {varint count 1, UUID}) + RemoveEntities (0x3e: {varint count 1,
 * varint eid}) to every joined client — the leave pair, capture-proven
 * (the same wire packets_player_leave broadcasts for a real player). The
 * packets are built BEFORE the registry is touched, so a failed build
 * (OOM) leaves the fake player tracked and despawn is retryable — the
 * wire is the contract, the registry follows it.
 */
static bool host_fake_player_despawn(net_server *srv, int32_t entity_id)
{
    fake_player *prev = NULL;
    fake_player *fp = g_fake_players;
    while (fp && fp->entity_id != entity_id) {
        prev = fp;
        fp = fp->next;
    }
    if (!fp) {
        slp_log("[script] despawn: no fake player with entity id %d",
                entity_id);
        return false;
    }

    /* PlayerInfoRemove (0x39): {varint count, UUID[count]} — one UUID. */
    wbuf pi;
    wbuf_init(&pi);
    wbuf_varint(&pi, 0x39);
    wbuf_varint(&pi, 1);
    wbuf_uuid(&pi, fp->uuid);
    if (pi.oom) {
        slp_log("[script] OOM building PlayerInfoRemove for fake player %d "
                "— it stays tracked, despawn is retryable", entity_id);
        wbuf_free(&pi);
        return false;
    }
    /* RemoveEntities (0x3e): {varint count, varint ids[]} — one id. */
    wbuf re;
    if (!build_destroy_ids_packet(&re, (uint32_t)entity_id)) {
        slp_log("[script] OOM building RemoveEntities for fake player %d "
                "— it stays tracked, despawn is retryable", entity_id);
        wbuf_free(&pi);
        wbuf_free(&re);
        return false;
    }
    for (conn *o = srv->conns; o; o = o->next) {
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing) {
            net_conn_send_packet(o, pi.data, pi.len);
            net_conn_send_packet(o, re.data, re.len);
        }
    }
    wbuf_free(&pi);
    wbuf_free(&re);

    /* M37: capture the op BEFORE the registry is touched — fp->name dies
     * with fp, so the demo stores a copy while the fake player is alive. */
    demo_record_op(3, fp->name, 0, 0, 0, 0, 0, NULL, 0);

    /* Unlink + free now that the wire is out. */
    if (prev)
        prev->next = fp->next;
    else
        g_fake_players = fp->next;
    free(fp);

    slp_log("[script] despawned fake player %d", entity_id);
    return true;
}

/*
 * M37: host_demo_record — start capturing fake-player ops into a named
 * demo. While a demo is being recorded, every fake-player op the script
 * performs (spawn / move / set_hand / despawn) appends to the demo's
 * timeline in order (the recording hooks above). One recording at a time;
 * the demo name must be fresh — v1 has no overwrite, so demo_delete the
 * old one first. The demo node is malloc'd and lives until demo_delete;
 * a restart starts empty (in-memory only, like the mob / fake-player
 * registries — persistence is a documented follow-up). Returns false on
 * an empty/over-long name, an active recording, or a duplicate name.
 */
static bool host_demo_record(net_server *srv, const char *name)
{
    (void)srv;
    if (!name || !*name) {
        slp_log("[script] demo_record: empty name");
        return false;
    }
    size_t nlen = strlen(name);
    if (nlen > DEMO_NAME_MAX) {
        slp_log("[script] demo_record: name '%s' too long (%zu > %d)",
                name, nlen, DEMO_NAME_MAX);
        return false;
    }
    if (g_recording) {
        slp_log("[script] demo_record: '%s' is being recorded — stop it "
                "first", g_recording->name);
        return false;
    }
    if (find_demo(name)) {
        slp_log("[script] demo_record: demo '%s' already exists — delete "
                "it first", name);
        return false;
    }
    demo *d = malloc(sizeof *d);
    if (!d) {
        slp_log("[script] demo_record: OOM");
        return false;
    }
    snprintf(d->name, sizeof d->name, "%s", name);
    d->kind = 0;        /* fake-op timeline (M37) */
    d->ops = NULL;
    d->paths = NULL;
    d->start_ms = 0;
    d->next = g_demos;
    g_demos = d;
    g_recording = d;
    slp_log("[script] recording demo '%s' (fake-player ops)", name);
    return true;
}

/*
 * M42: host_demo_record_player — start capturing REAL player movement into
 * a named demo. While a demo is being real-recorded, the movement
 * handlers (0x14/0x15/0x16/0x17) sample every joined player's tracked
 * position/rotation/ground state into the demo as a per-player path
 * (demo_record_player_sample). One recording at a time (fake-op OR real);
 * the demo name must be fresh. The demo node is malloc'd and lives until
 * demo_delete; a restart starts empty (in-memory only). Playback of a
 * real recording spawns ghost fake players that re-walk the recorded
 * paths at the recorded cadence. Returns false on an empty/over-long
 * name, an active recording, or a duplicate name.
 */
static bool host_demo_record_player(net_server *srv, const char *name)
{
    (void)srv;
    if (!name || !*name) {
        slp_log("[demo] demo_record_player: empty name");
        return false;
    }
    size_t nlen = strlen(name);
    if (nlen > DEMO_NAME_MAX) {
        slp_log("[demo] demo_record_player: name '%s' too long (%zu > %d)",
                name, nlen, DEMO_NAME_MAX);
        return false;
    }
    if (g_recording) {
        slp_log("[demo] demo_record_player: '%s' is being recorded — stop it "
                "first", g_recording->name);
        return false;
    }
    if (find_demo(name)) {
        slp_log("[demo] demo_record_player: demo '%s' already exists — delete "
                "it first", name);
        return false;
    }
    demo *d = malloc(sizeof *d);
    if (!d) {
        slp_log("[demo] demo_record_player: OOM");
        return false;
    }
    snprintf(d->name, sizeof d->name, "%s", name);
    d->kind = 1;        /* real-player paths (M42) */
    d->ops = NULL;
    d->paths = NULL;
    d->start_ms = slp_now_ms(); /* sample timestamps are relative to this */
    d->next = g_demos;
    g_demos = d;
    g_recording = d;
    slp_log("[demo] recording demo '%s' (real player movement)", name);
    return true;
}

/*
 * M37/M42: host_demo_stop — end the active recording (fake-op OR real).
 * The demo keeps what it captured so far; demo_play can replay it later.
 * Returns false when no demo is being recorded (a plain false, the
 * destroy() convention).
 */
static bool host_demo_stop(void)
{
    if (!g_recording) {
        slp_log("[script] demo_stop: no demo is being recorded");
        return false;
    }
    if (g_recording->kind == 0) {
        int ops = 0;
        for (demo_op *op = g_recording->ops; op; op = op->next)
            ops++;
        slp_log("[script] stopped recording demo '%s' (%d op%s captured)",
                g_recording->name, ops, ops == 1 ? "" : "s");
    } else {
        int players = 0, samples = 0;
        for (demo_player_path *p = g_recording->paths; p; p = p->next) {
            players++;
            for (demo_sample *s = p->head; s; s = s->next)
                samples++;
        }
        slp_log("[demo] stopped recording demo '%s' (%d player%s, %d "
                "sample%s captured)",
                g_recording->name, players, players == 1 ? "" : "s",
                samples, samples == 1 ? "" : "s");
    }
    g_recording = NULL;
    return true;
}

/*
 * ---------------- M42: real-recording ghost playback ----------------
 *
 * A REAL recording plays back as TIMED GHOSTS: for each recorded
 * player's path, a ghost fake player is spawned at the path's FIRST
 * sample and re-walks the recorded samples at the recorded cadence,
 * driven by ghost_playback_tick (packets_tick, ~150 ms wake-up). The
 * ghost carries the RECORDED player's NAME but a ghost UUID
 * (ghost_uuid(name + "*"), md5.c) — so the ghost and the original never
 * share a uuid (two entities with one uuid collapse on the client) and
 * a ghost may coexist with the recorded player still online. The move
 * wire is the capture-proven M36 fake-player relay (host_fake_player_
 * move), byte-for-byte; the leave is the capture-proven despawn pair.
 * Ghosts despawn when their path ends (the replay is complete).
 */

/*
 * M42/M43: demo_play_ghosts — start timed ghost playback of a real
 * demo. Refuses if the SAME demo is already playing (its ghosts would
 * share a uuid — ghost_uuid is deterministic per name) or if nothing
 * was recorded. Each recorded player gets one ghost walking the recorded
 * path AND re-performing the recorded events (chat / swing / held-item /
 * block-op swing) at the recorded cadence; the ghost despawns when BOTH
 * its movement and its events are done. Event-only paths (a player who
 * never moved) spawn at the path's position anchor. Returns true when
 * every ghost was spawned; the walk runs asynchronously on the tick
 * loop.
 */
static bool demo_play_ghosts(net_server *srv, demo *d, const char *name)
{
    for (ghost_play *gp = g_ghost_plays; gp; gp = gp->next) {
        if (gp->demo == d) {
            slp_log("[demo] demo_play '%s': already playing — ghosts would "
                    "collide on uuid; wait for it to finish", name);
            return false;
        }
    }
    if (!d->paths) {
        slp_log("[demo] demo_play '%s': nothing recorded — no player moved "
                "or acted while recording", name);
        return false;
    }

    uint64_t now = slp_now_ms();
    int spawned = 0;
    for (demo_player_path *p = d->paths; p; p = p->next) {
        demo_sample *s0 = p->head;
        if (!s0 && !p->ev_head)
            continue; /* empty path: nothing recorded at all */
        /* Spawn point + time anchor: the first movement sample when the
         * player moved, else the path's position anchor (event-only).
         * The anchor for event times is the first sample's t_ms, or the
         * first event's t_ms when there are no samples (the first event
         * then plays at playback start, later ones at their gaps). */
        double sx = s0 ? s0->x : p->ax;
        double sy = s0 ? s0->y : p->ay;
        double sz = s0 ? s0->z : p->az;
        float  syaw = s0 ? s0->yaw : p->ayaw;
        float  spitch = s0 ? s0->pitch : p->apitch;
        uint64_t t_anchor = s0 ? s0->t_ms
                               : (p->ev_head ? p->ev_head->t_ms : 0);
        uint8_t uuid[16];
        ghost_uuid(p->name, uuid); /* same name, DIFFERENT uuid */
        fake_player *fp = fake_player_create(srv, p->name, uuid,
                                             sx, sy, sz, syaw, spitch);
        if (!fp) {
            slp_log("[demo] demo_play '%s': OOM spawning ghost '%s' — "
                    "playback aborted", name, p->name);
            return false;
        }
        ghost_play *gp = malloc(sizeof *gp);
        if (!gp) {
            slp_log("[demo] demo_play '%s': OOM tracking ghost '%s' — "
                    "playback aborted", name, p->name);
            host_fake_player_despawn(srv, fp->entity_id); /* stay clean */
            return false;
        }
        gp->demo = d;
        gp->ghost = fp;
        gp->cur = s0;
        gp->start_ms = now;
        gp->t0 = t_anchor; /* anchor: the ghost starts at the first frame */
        gp->done = 0;
        if (s0) {
            if (s0->next)
                gp->next_ms = now + (s0->next->t_ms - s0->t_ms);
            else
                gp->done = 1; /* single sample: nothing to walk */
        } else {
            gp->done = 1; /* event-only path: no movement to walk */
        }
        gp->ev = p->ev_head; /* M43: the event timeline starts at the top */
        gp->ev_done = (p->ev_head == NULL);
        gp->next = g_ghost_plays;
        g_ghost_plays = gp;
        spawned++;
    }
    if (spawned == 0) {
        slp_log("[demo] demo_play '%s': no playable paths", name);
        return false;
    }
    slp_log("[demo] playing demo '%s' as %d ghost%s (timed playback)",
            name, spawned, spawned == 1 ? "" : "s");
    return true;
}

/*
 * M43: ghost chat — re-say a recorded message as the GHOST's name on the
 * capture-proven SystemChat (0x64) wire broadcast_chat builds
 * ({"text":"<name> msg"}, regular chat, every joined conn). The ghost
 * carries the recorded player's name, so the replay reads identically to
 * the original chat.
 */
static void ghost_broadcast_chat(net_server *s, const char *name,
                                 const char *msg)
{
    char comp_in[SLP_CHAT_IN_MAX];
    snprintf(comp_in, sizeof comp_in, "<%s> %s", name, msg);

    char esc[6 * SLP_CHAT_IN_MAX + 32];
    if (!slp_json_escape(comp_in, esc, sizeof esc)) {
        /* unreachable at these sizes (the scratch is worst-case), but a
         * half-written component must never hit the wire. */
        slp_log("[demo] ghost chat component doesn't fit (bug!)");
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
        slp_log("[demo] OOM building ghost chat broadcast");
        wbuf_free(&w);
        return;
    }
    for (conn *o = s->conns; o; o = o->next)
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);
}

/*
 * M43: ghost swing — ClientboundAnimate (0x04 {varint entityId, u8
 * animation}) to every joined client, the capture-proven relay the
 * recorded player's swing rode (main hand 0, off hand 3). Rides
 * wander_broadcast — the same no-source-conn fan-out the fake-player
 * move relays use.
 */
static void ghost_broadcast_animate(net_server *s, int32_t entity_id,
                                    uint8_t anim)
{
    wbuf b;
    wbuf_init(&b);
    wbuf_varint(&b, (uint32_t)entity_id);
    wbuf_u8(&b, anim);
    wander_broadcast(s, 0x04, &b);
    wbuf_free(&b);
}

/*
 * M43: ghost_replay_event — perform ONE recorded event on the ghost:
 *   0 chat          -> 0x64 "<ghost> msg" (ghost_broadcast_chat)
 *   1 swing         -> 0x04 Animate, recorded hand (main 0 / off 3)
 *   2 held-item     -> 0x55 SetEquipment via host_fake_player_set_hand
 *                      (the capture-proven wire; ""/0 = empty hand)
 *   3 block-op swing-> 0x04 Animate, main hand (digging/placing swings)
 * The ghost's hand state tracks the switch, so a later empty-hand event
 * clears it. A held-item event with an unresolvable name logs and skips
 * (playback keeps the ghost's current hand) — recording only ever writes
 * SLP_ITEMS names or empty, so this is a guard, not a normal path.
 */
static void ghost_replay_event(net_server *s, ghost_play *gp)
{
    demo_event *e = gp->ev;
    switch (e->type) {
    case 0: /* chat */
        ghost_broadcast_chat(s, gp->ghost->name, e->text);
        break;
    case 1: /* swing — recorded hand */
        ghost_broadcast_animate(s, gp->ghost->entity_id,
                                e->hand == 0 ? 0 : 3);
        break;
    case 3: /* block-op swing — main hand */
        ghost_broadcast_animate(s, gp->ghost->entity_id, 0);
        break;
    case 2: /* held-item switch */
        if (!host_fake_player_set_hand(s, gp->ghost->entity_id,
                                       e->item, e->count))
            slp_log("[demo] ghost hand event skipped (item '%s', count %d)",
                    e->item, e->count);
        break;
    default:
        slp_log("[demo] ghost event type %d unknown — skipped", e->type);
        break;
    }
    gp->ev = e->next;
    if (!gp->ev)
        gp->ev_done = 1;
}

/*
 * M42/M43: ghost_finish — a ghost finished its replay (movement AND
 * events done): despawn it (the capture-proven leave pair) and free its
 * playback node.
 */
static void ghost_finish(net_server *s, ghost_play *gp)
{
    host_fake_player_despawn(s, gp->ghost->entity_id);
    ghost_play **pp = &g_ghost_plays;
    while (*pp && *pp != gp)
        pp = &(*pp)->next;
    if (*pp) {
        *pp = gp->next;
        free(gp);
    }
}

/*
 * M42/M43: ghost_playback_tick — advance every ghost through its
 * recording: walk the movement samples whose recorded time has come AND
 * replay the recorded events (chat / swing / held-item / block-op swing)
 * at their recorded cadence, whichever is due first. Event times anchor
 * like movement (start_ms + t_ms - t0); events recorded BEFORE the
 * anchor clamp to the playback start (they happened before the ghost's
 * first frame). The ghost despawns when BOTH its movement and its events
 * are done (the replay is complete). Multiple playbacks run concurrently
 * (each ghost_play node is independent). Called from packets_tick.
 */
static void ghost_playback_tick(net_server *s, uint64_t now)
{
    for (ghost_play *gp = g_ghost_plays; gp; ) {
        ghost_play *next = gp->next; /* gp may be freed in ghost_finish */
        for (;;) {
            /* When the next movement sample is due (UINT64_MAX = none). */
            uint64_t move_ms = UINT64_MAX;
            if (!gp->done && gp->cur && gp->cur->next)
                move_ms = gp->start_ms + (gp->cur->next->t_ms - gp->t0);
            /* M43: when the next event is due — events before the anchor
             * clamp to the playback start (UINT64_MAX = none). */
            uint64_t ev_ms = UINT64_MAX;
            if (gp->ev)
                ev_ms = gp->ev->t_ms >= gp->t0
                          ? gp->start_ms + (gp->ev->t_ms - gp->t0)
                          : gp->start_ms;
            bool move_due = (move_ms != UINT64_MAX && move_ms <= now);
            bool ev_due = (ev_ms != UINT64_MAX && ev_ms <= now);
            if (!move_due && !ev_due)
                break; /* nothing due yet (or nothing left): wait / done */
            if (ev_due && (!move_due || ev_ms <= move_ms)) {
                ghost_replay_event(s, gp);
            } else {
                gp->cur = gp->cur->next;
                /* carry the recorded ground state, then relay the move */
                gp->ghost->on_ground = gp->cur->on_ground;
                host_fake_player_move(s, gp->ghost->entity_id,
                                      gp->cur->x, gp->cur->y, gp->cur->z,
                                      gp->cur->yaw, gp->cur->pitch);
                if (gp->cur->next)
                    gp->next_ms = gp->start_ms + (gp->cur->next->t_ms - gp->t0);
                else
                    gp->done = 1;
            }
        }
        if (gp->done && gp->ev_done)
            ghost_finish(s, gp);
        gp = next;
    }
}

/* Cancel every ghost playback of a demo (despawn its ghosts, free its
 * nodes) — called when the demo is deleted mid-playback, so no
 * ghost_play node references freed sample memory. */
static void ghost_plays_cancel(net_server *s, demo *d)
{
    ghost_play *gp = g_ghost_plays;
    while (gp) {
        ghost_play *next = gp->next;
        if (gp->demo == d)
            ghost_finish(s, gp);
        gp = next;
    }
}

/*
 * M37: host_demo_play — re-execute a demo's timeline. Ops carry the fake
 * player's NAME; playback resolves name -> the live fake player in
 * g_fake_players (sidestepping entity-id churn between record and play)
 * and re-executes through the SAME M36 host functions, so the replay
 * rides the capture-proven wire verbatim. Playback requires a quiet
 * world: no active recording (a played op must not be captured into
 * another demo) and no fake player already carrying a spawn op's name
 * (a duplicate presence would confuse the client's uuid mapping).
 * Playback is fail-fast: the first op that cannot be replayed aborts the
 * whole timeline (logged loudly) — a partial replay is a v2 feature.
 * Returns true when the full timeline replayed.
 */
static bool host_demo_play(net_server *srv, const char *name)
{
    if (!name || !*name) {
        slp_log("[script] demo_play: empty name");
        return false;
    }
    demo *d = find_demo(name);
    if (!d) {
        slp_log("[script] demo_play: no demo named '%s'", name);
        return false;
    }
    if (g_recording) {
        slp_log("[script] demo_play: a demo is being recorded ('%s') — "
                "stop it first", g_recording->name);
        return false;
    }
    /* M42: a REAL recording plays back as timed ghosts (fake players that
     * re-walk the recorded paths); a fake-op demo replays synchronously
     * below. */
    if (d->kind == 1)
        return demo_play_ghosts(srv, d, name);
    int replayed = 0;
    for (demo_op *op = d->ops; op; op = op->next) {
        fake_player *fp = fake_player_by_name(op->name);
        switch (op->type) {
        case 0: /* spawn */
            if (fp) {
                slp_log("[script] demo_play '%s': fake player '%s' is "
                        "already live — playback aborted (play from a "
                        "clean state)", name, op->name);
                return false;
            }
            if (host_spawn_fake_player(srv, op->name, op->x, op->y, op->z,
                                       op->yaw, op->pitch) < 0) {
                slp_log("[script] demo_play '%s': spawn op '%s' failed — "
                        "playback aborted", name, op->name);
                return false;
            }
            break;
        case 1: /* move */
            if (!fp || !host_fake_player_move(srv, fp->entity_id,
                                              op->x, op->y, op->z,
                                              op->yaw, op->pitch)) {
                slp_log("[script] demo_play '%s': move op '%s' failed — "
                        "playback aborted", name, op->name);
                return false;
            }
            break;
        case 2: /* hand */
            if (!fp || !host_fake_player_set_hand(srv, fp->entity_id,
                                                  op->item, op->count)) {
                slp_log("[script] demo_play '%s': hand op '%s' failed — "
                        "playback aborted", name, op->name);
                return false;
            }
            break;
        case 3: /* despawn */
            if (!fp || !host_fake_player_despawn(srv, fp->entity_id)) {
                slp_log("[script] demo_play '%s': despawn op '%s' failed — "
                        "playback aborted", name, op->name);
                return false;
            }
            break;
        default:
            slp_log("[script] demo_play '%s': unknown op type %d — "
                    "playback aborted", name, op->type);
            return false;
        }
        replayed++;
    }
    slp_log("[script] played demo '%s' (%d op%s)", name, replayed,
            replayed == 1 ? "" : "s");
    return true;
}

/*
 * M37/M42: host_demo_delete — forget a demo and free its timeline (ops
 * OR per-player paths). Deleting the demo being recorded stops the
 * recording (no dangling g_recording). M42: any ghost playback of the
 * demo is cancelled FIRST (despawn its ghosts) — a ghost_play node
 * references the demo's sample memory, which this function frees.
 * Returns false when no demo carries the name.
 */
static bool host_demo_delete(net_server *srv, const char *name)
{
    if (!name || !*name) {
        slp_log("[script] demo_delete: empty name");
        return false;
    }
    demo *prev = NULL;
    demo *d = g_demos;
    while (d && strcmp(d->name, name) != 0) {
        prev = d;
        d = d->next;
    }
    if (!d) {
        slp_log("[script] demo_delete: no demo named '%s'", name);
        return false;
    }
    if (g_recording == d)
        g_recording = NULL; /* the recording dies with the demo */
    if (prev)
        prev->next = d->next;
    else
        g_demos = d->next;
    /* M42: cancel ghost playbacks of this demo before freeing its
     * samples (ghost_play nodes reference them). */
    ghost_plays_cancel(srv, d);
    demo_op_free_all(d);
    demo_paths_free_all(d);
    free(d);
    slp_log("[script] deleted demo '%s'", name);
    return true;
}

/*
 * M42: host_demo_count / host_demo_name_at — the registry accessors
 * behind the demo_list builtin (the /lsdemo chat command). CREATION
 * order (oldest first): the registry is newest-first at the head, so
 * the i-th created demo is the (n-1-i)-th node from the head. Both
 * are O(n) list walks — toy scale, same model as the rest of the
 * registries. demo_name_at returns static storage (the demo node's
 * name buffer), NULL when out of range — the item_name_at contract.
 */
static int host_demo_count(void)
{
    int n = 0;
    for (demo *d = g_demos; d; d = d->next)
        n++;
    return n;
}

static const char *host_demo_name_at(int i)
{
    int n = host_demo_count();
    if (i < 0 || i >= n)
        return NULL;
    demo *d = g_demos;
    for (int k = 0; k < n - 1 - i; k++)
        d = d->next;
    return d->name;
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

/*
 * M14: the world's read path — what getBlock(x, y, z) sees. The edit
 * when there is one, the flat generator otherwise
 * (world_overlay_block_at). y outside the world's vertical extent is
 * "no block here" (-1): the same bounds world_overlay_set refuses, so
 * reads and writes agree on where the world ends. script.c's builtin
 * turns -1 into nil and every state into a block name.
 */
static int host_get_block(int x, int y, int z)
{
    if (y < WORLD_MIN_Y || y >= WORLD_MAX_Y)
        return -1;
    return world_overlay_block_at(x, y, z);
}

/*
 * M15: persistent storage — the save/load/save_at/load_at builtins'
 * path. The bridge holds the store* (main() attaches it after the
 * config's "store" key is read); every builtin goes through these.
 * Storage off (no "store" key) means store_ready() is false and the
 * builtins raise loudly — a script that expects persistence never
 * silently loses data. Every successful set flushes immediately
 * (write-on-each-save durability); main() flushes once more at
 * shutdown as a safety net. The server is one epoll thread, so the
 * store needs no locking.
 */
static store *g_store = NULL;

void slp_store_attach(store *s)
{
    g_store = s;
}

static bool host_store_ready(void)
{
    return g_store != NULL;
}

static bool host_store_set(const char *key, const char *value)
{
    if (!g_store)
        return false;
    if (!store_set(g_store, "", key, value))
        return false;
    return store_flush(g_store);
}

static const char *host_store_get(const char *key)
{
    if (!g_store)
        return NULL;
    return store_get(g_store, "", key);
}

static bool host_store_set_at(const char *uuid, const char *key,
                              const char *value)
{
    if (!g_store)
        return false;
    if (!store_set(g_store, uuid, key, value))
        return false;
    return store_flush(g_store);
}

static const char *host_store_get_at(const char *uuid, const char *key)
{
    if (!g_store)
        return NULL;
    return store_get(g_store, uuid, key);
}

/* --- M8: the command port's host functions ---------------------------
 *
 * The wire effects scripts/commands.slp needs that say/msg/command
 * can't express: verbatim-component chat, the world clock, the give
 * and gamemode cores, the item registry, the player cap. */

/*
 * Strict JSON validity — the raw-component path's gate. The 1.20.1
 * client KICKS on invalid JSON (the /give missing-brace incident,
 * 2026-12-16: one brace short and every client that received it was
 * gone), and script-built components are string concatenations —
 * exactly the kind of code that drops a brace. So host_chat_raw
 * validates before sending and drops + logs instead: a script bug
 * costs a log line, never a connection.
 *
 * Full RFC 8259 grammar, plus two deliberate tightenings: nesting is
 * capped (a concat-bug bomb can't blow the C stack — components nest
 * ~8 deep in practice), and lone \u surrogates are rejected (the
 * client's parser is stricter than the spec's letter, and a surrogate
 * pair split by a concat bug is exactly what we're guarding against).
 */
typedef struct {
    const char *p;
    int depth;
} json_chk;

#define JSON_MAX_DEPTH 200

static void json_ws(json_chk *j)
{
    while (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r')
        j->p++;
}

static bool json_string(json_chk *j)
{
    if (*j->p != '"')
        return false;
    j->p++;
    for (;;) {
        unsigned char ch = (unsigned char)*j->p;
        if (ch == '"') {
            j->p++;
            return true;
        }
        if (ch == '\\') {
            j->p++;
            char e = *j->p;
            if (e == '"' || e == '\\' || e == '/' || e == 'b' ||
                e == 'f' || e == 'n' || e == 'r' || e == 't') {
                j->p++;
                continue;
            }
            if (e == 'u') {
                j->p++;
                unsigned cp = 0;
                for (int k = 0; k < 4; k++) {
                    char h = *j->p;
                    unsigned d;
                    if (h >= '0' && h <= '9')      d = (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') d = (unsigned)(h - 'a') + 10;
                    else if (h >= 'A' && h <= 'F') d = (unsigned)(h - 'A') + 10;
                    else return false;
                    cp = cp * 16 + d;
                    j->p++;
                }
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    /* high surrogate: must be followed by \uDC00-\uDFFF */
                    if (j->p[0] != '\\' || j->p[1] != 'u')
                        return false;
                    unsigned lo = 0;
                    for (int k = 0; k < 4; k++) {
                        char h = j->p[2 + k];
                        unsigned d;
                        if (h >= '0' && h <= '9')      d = (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') d = (unsigned)(h - 'a') + 10;
                        else if (h >= 'A' && h <= 'F') d = (unsigned)(h - 'A') + 10;
                        else return false;
                        lo = lo * 16 + d;
                    }
                    if (lo < 0xDC00 || lo > 0xDFFF)
                        return false;
                    j->p += 6;
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    return false; /* lone low surrogate */
                }
                continue;
            }
            return false; /* invalid escape */
        }
        if (ch < 0x20)
            return false; /* control characters must be escaped */
        j->p++; /* everything else — ASCII printable and UTF-8 — passes */
    }
}

static bool json_number(json_chk *j)
{
    if (*j->p == '-')
        j->p++;
    if (*j->p == '0') {
        j->p++;
    } else if (*j->p >= '1' && *j->p <= '9') {
        while (*j->p >= '0' && *j->p <= '9')
            j->p++;
    } else {
        return false;
    }
    if (*j->p == '.') {
        j->p++;
        if (*j->p < '0' || *j->p > '9')
            return false;
        while (*j->p >= '0' && *j->p <= '9')
            j->p++;
    }
    if (*j->p == 'e' || *j->p == 'E') {
        j->p++;
        if (*j->p == '+' || *j->p == '-')
            j->p++;
        if (*j->p < '0' || *j->p > '9')
            return false;
        while (*j->p >= '0' && *j->p <= '9')
            j->p++;
    }
    return true;
}

static bool json_value(json_chk *j)
{
    if (++j->depth > JSON_MAX_DEPTH)
        return false;
    json_ws(j);
    bool ok;
    switch (*j->p) {
    case '{':
        j->p++;
        json_ws(j);
        if (*j->p == '}') {
            j->p++;
            ok = true;
            break;
        }
        for (;;) {
            json_ws(j);
            if (*j->p != '"' || !json_string(j)) {
                ok = false;
                break;
            }
            json_ws(j);
            if (*j->p != ':') {
                ok = false;
                break;
            }
            j->p++;
            if (!json_value(j)) {
                ok = false;
                break;
            }
            json_ws(j);
            if (*j->p == ',') {
                j->p++;
                continue;
            }
            if (*j->p == '}') {
                j->p++;
                ok = true;
                break;
            }
            ok = false;
            break;
        }
        break;
    case '[':
        j->p++;
        json_ws(j);
        if (*j->p == ']') {
            j->p++;
            ok = true;
            break;
        }
        for (;;) {
            if (!json_value(j)) {
                ok = false;
                break;
            }
            json_ws(j);
            if (*j->p == ',') {
                j->p++;
                continue;
            }
            if (*j->p == ']') {
                j->p++;
                ok = true;
                break;
            }
            ok = false;
            break;
        }
        break;
    case '"':
        ok = json_string(j);
        break;
    case 't':
        ok = memcmp(j->p, "true", 4) == 0;
        if (ok)
            j->p += 4;
        break;
    case 'f':
        ok = memcmp(j->p, "false", 5) == 0;
        if (ok)
            j->p += 5;
        break;
    case 'n':
        ok = memcmp(j->p, "null", 4) == 0;
        if (ok)
            j->p += 4;
        break;
    default:
        ok = json_number(j);
        break;
    }
    j->depth--;
    return ok;
}

static bool json_valid(const char *s)
{
    json_chk j = { s, 0 };
    if (!json_value(&j))
        return false;
    json_ws(&j);
    return *j.p == '\0'; /* trailing garbage is not JSON */
}

/*
 * 0x64 with a VERBATIM JSON component — the command port's wire path
 * (byte-exact replies the text say/msg builtins can't express).
 * dst == NULL: every joined player (the /say broadcast); otherwise one
 * player. No length cap: components are built to a captured shape, and
 * truncating JSON would only produce the invalid-JSON kick this gate
 * exists to prevent. C's own command paths send same-shaped components
 * with no cap either (the 2 MB SLOPCRAFT_MAX_PACKET bounds INCOMING
 * packets only), so the script matches them byte for byte; the
 * practical bound is scratch memory, reset at dispatch end.
 */
static bool host_chat_raw(net_server *s, conn *dst, const char *component)
{
    if (!json_valid(component)) {
        slp_log("[script] dropped an invalid-JSON chat component — a "
                "script string bug, and the client would have been "
                "kicked for it");
        return false;
    }
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x64);
    wbuf_string(&w, component);
    wbuf_bool(&w, false); /* regular chat, not an action-bar toast */
    if (w.oom) {
        slp_log("[script] OOM building raw chat");
        wbuf_free(&w);
        return false;
    }
    if (dst) {
        if (dst->state == CONN_PLAY && !dst->dead && !dst->closing)
            net_conn_send_packet(dst, w.data, w.len);
    } else {
        for (conn *o = s->conns; o; o = o->next)
            if (o->state == CONN_PLAY && o->joined && !o->dead &&
                !o->closing)
                net_conn_send_packet(o, w.data, w.len);
    }
    wbuf_free(&w);
    return true;
}

/* The world clock: the script reads and sets through these; the
 * /time command's replies and error shapes are its own. time_set is
 * the captured order — set, then the immediate world-wide 0x5e (the
 * asker's 0x64 reply is the script's job, sent before this). */
static int64_t host_time_daytime(void)  { return world_day_time; }
static int64_t host_time_day(void)      { return world_day_time / 24000; }
static int64_t host_time_gametime(void) { return (int64_t)world_age_ticks; }

static bool host_time_set(net_server *s, int64_t ticks)
{
    world_day_time = ticks;
    broadcast_update_time(s);
    return true;
}

/*
 * The wire half of /gamemode — the captured vanilla 1.20.1 sequence
 * (2026-12-21, two-bot capture on the reference server, EVERY mode):
 *   1. 0x34 abilities {flags, 0.05, 0.1}              -> the actor
 *   2. 0x3a player_info {mask 4, count 1, uuid, mode} -> EVERYONE joined
 *   3. 0x1f game_state_change {reason 3, f32 mode}    -> the actor
 *   4. 0x34 abilities {flags, 0.05, 0.1}              -> the actor (again)
 * Vanilla sends the 0x34 TWICE — the second is byte-identical to the
 * first (the mode-transition sync the real client's HUD / inventory
 * react to); the 0x1f carries the mode id as an f32 (0.0/1.0/2.0/3.0,
 * reason 3 = change_game_mode). The script sends the 0x64 success
 * AFTER this block (captured order). A no-op (mode unchanged) sends
 * NOTHING in vanilla — gamemode_go guards it before ever calling this.
 * Factored out of command_gamemode (deleted in M10 — the script owns
 * the command now); the script's /gamemode port and the gamemode()
 * builtin both ride this through apply_gamemode, so there is exactly
 * ONE implementation. False only on OOM (logged there); the mode is
 * applied before the wire either way, exactly like the original inline
 * code.
 */
static bool host_gamemode_apply(conn *c, int gm)
{
    c->gamemode = gm;
    player_touch(c); /* Track D2: the gamemode changed */

    /* 1/4: abilities to the actor (the captured per-mode bytes) */
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, 0x34);
    wbuf_i8(&w, (int8_t)slp_ability_flags(gm));
    wbuf_f32(&w, 0.05f);
    wbuf_f32(&w, 0.1f);
    if (w.oom) {
        slp_log("fd %d: OOM building gamemode abilities", c->fd);
        wbuf_free(&w);
        return false;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);

    /* 2/4: gamemode-only PlayerInfoUpdate to everyone joined */
    wbuf_init(&w);
    wbuf_varint(&w, 0x3a);
    wbuf_i8(&w, 4);      /* action mask: the gamemode field only */
    wbuf_varint(&w, 1);  /* one entry */
    wbuf_uuid(&w, c->player_uuid);
    wbuf_varint(&w, (uint32_t)gm);
    if (w.oom) {
        slp_log("fd %d: OOM building gamemode PlayerInfo", c->fd);
        wbuf_free(&w);
        return false;
    }
    for (conn *o = c->srv->conns; o; o = o->next)
        if (o->state == CONN_PLAY && o->joined && !o->dead && !o->closing)
            net_conn_send_packet(o, w.data, w.len);
    wbuf_free(&w);

    /* 3/4: game_state_change {reason 3 = change_game_mode, f32 mode}
     * to the actor — the captured 0x1f (reason u8, gameMode f32 = the
     * mode id) the real client's HUD / inventory react to */
    wbuf_init(&w);
    wbuf_varint(&w, 0x1f);
    wbuf_i8(&w, 3);            /* reason: change_game_mode */
    wbuf_f32(&w, (float)gm);   /* gameMode as f32: 0.0 / 1.0 / 2.0 / 3.0 */
    if (w.oom) {
        slp_log("fd %d: OOM building gamemode game_state_change", c->fd);
        wbuf_free(&w);
        return false;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);

    /* 4/4: abilities to the actor AGAIN — vanilla sends the 0x34 twice
     * (byte-identical); the second is the mode-transition sync
     * (captured 2026-12-21). Sending it once diverges from the wire. */
    wbuf_init(&w);
    wbuf_varint(&w, 0x34);
    wbuf_i8(&w, (int8_t)slp_ability_flags(gm));
    wbuf_f32(&w, 0.05f);
    wbuf_f32(&w, 0.1f);
    if (w.oom) {
        slp_log("fd %d: OOM building gamemode abilities (2nd)", c->fd);
        wbuf_free(&w);
        return false;
    }
    net_conn_send_packet(c, w.data, w.len);
    wbuf_free(&w);

    return true;
}

/*
 * The give core: registry lookup + vanilla-style placement (inv_add:
 * merge-first, hotbar-then-main) + the held-slot equipment resync
 * (captured 2026-12-16) + the overflow log. Factored out of
 * command_give (deleted in M10); the script's /give port and the
 * give() builtin ride this through give_item, so target parsing stays
 * in the script while the inventory bytes stay here. Returns the
 * number actually placed (the remainder
 * overflows — vanilla pops it as an item entity, v1 drops it), or -1
 * for a name the registry doesn't know (logged; the script validates
 * against items() first, so this is belt-and-braces).
 *
 * The overflow log carries the TARGET's fd — the line is about the
 * target's inventory. C's inline version logged the actor's fd; a
 * log-only difference, the wire never sees it.
 */
static int host_give_item(conn *t, const char *name, int count)
{
    uint32_t item = 0;
    bool found = false;
    for (size_t i = 0; i < sizeof SLP_ITEMS / sizeof SLP_ITEMS[0]; i++)
        if (strcmp(SLP_ITEMS[i].name, name) == 0) {
            item = SLP_ITEMS[i].item;
            found = true;
            break;
        }
    if (!found) {
        slp_log("[script] give_item: unknown item name '%s' — ignored",
                name);
        return -1;
    }

    int ws = held_wire_slot(t);
    uint32_t item_before = ws >= 0 ? t->inv_item[ws] : 0;
    uint8_t count_before = ws >= 0 ? t->inv_count[ws] : 0;
    int placed = inv_add(t, item, count);
    if (placed < count)
        slp_log("fd %d: /give to '%s': %d of %d %s placed — %d "
                "dropped (inventory full; v1 has no item entities)",
                t->fd, t->player_name, placed, count, name,
                count - placed);
    /* a give into the target's HELD slot re-syncs their equipment to
     * everyone else (captured 2026-12-16) */
    if (ws >= 0 && (t->inv_item[ws] != item_before ||
                    t->inv_count[ws] != count_before))
        broadcast_equipment(t);
    return placed;
}

/* The registry the items() builtin lists, and the config's player cap
 * for /list — both read-only peeks; the tables and slp_cfg are the
 * single source of truth, so script and C can never drift. */
static int host_item_count(void)
{
    return (int)(sizeof SLP_ITEMS / sizeof SLP_ITEMS[0]);
}

static const char *host_item_name_at(int i)
{
    if (i < 0 || (size_t)i >= sizeof SLP_ITEMS / sizeof SLP_ITEMS[0])
        return NULL;
    return SLP_ITEMS[i].name;
}

static int host_max_players(void) { return slp_cfg.max_players; }

/*
 * M12: the reload() builtin's request lands here. The bridge owns the
 * pending flag and the tick-boundary application (script_engine.c);
 * this is just the host-table endpoint.
 */
static void host_request_reload(void)
{
    slp_request_reload();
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
    /* M8: the command port */
    .chat_raw = host_chat_raw,
    .time_daytime = host_time_daytime,
    .time_day = host_time_day,
    .time_gametime = host_time_gametime,
    .time_set = host_time_set,
    .gamemode_apply = host_gamemode_apply,
    .give_item = host_give_item,
    .item_count = host_item_count,
    .item_name_at = host_item_name_at,
    .max_players = host_max_players,
    /* M12: hot reload */
    .request_reload = host_request_reload,
    /* M14: world query */
    .get_block = host_get_block,
    /* M15: persistent storage */
    .store_ready = host_store_ready,
    .store_set = host_store_set,
    .store_get = host_store_get,
    .store_set_at = host_store_set_at,
    .store_get_at = host_store_get_at,
    /* M17: entity registry + player control */
    .entity_find = host_entity_find,
    .teleport_face = host_teleport_face,
    /* M17b: non-player spawning */
    .spawn_entity = host_spawn_entity,
    /* M18: command registration (declare_commands 0x10) */
    .declare_command = host_declare_command,
    .cmd_tree_reset = host_cmd_tree_reset,
    /* M19: recipe registration (declare_recipes 0x6d) */
    .declare_shapeless = host_declare_shapeless,
    .declare_shaped = host_declare_shaped,
    .declare_smelting = host_declare_smelting,
    .declare_stonecutting = host_declare_stonecutting,
    .recipe_reset = host_recipe_reset,
    /* M23: spawned-mob tracking + destroy (Track B) */
    .destroy_entity = host_destroy_entity,
    /* M33: loot-table registration (item drops) */
    .declare_loot = host_declare_loot,
    .loot_reset = host_loot_reset,
    /* M36: fake players (spawn + manipulate) */
    .spawn_fake_player = host_spawn_fake_player,
    .fake_player_move = host_fake_player_move,
    .fake_player_set_hand = host_fake_player_set_hand,
    .fake_player_despawn = host_fake_player_despawn,
    /* M37: demo recording + playback */
    .demo_record = host_demo_record,
    .demo_record_player = host_demo_record_player, /* M42: real-player capture */
    .demo_stop = host_demo_stop,
    .demo_play = host_demo_play,
    .demo_delete = host_demo_delete,
    /* M42: demo_list (the /lsdemo registry accessor) */
    .demo_count = host_demo_count,
    .demo_name_at = host_demo_name_at,
    /* M39: XP orbs (roadmap #12 entity behavior) */
    .spawn_orb = host_spawn_orb,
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
        case 0x01: /* encryption_begin: the Encryption Response — only valid
                    * if we sent an Encryption Request (M38 encryption on) */
            if (c->enc_pending)
                handle_encryption_response(c, &r);
            else
                send_login_disconnect(c,
                    "{\"text\":\"Slopcraft did not request encryption.\"}");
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
