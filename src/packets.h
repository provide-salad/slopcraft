// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * packets.h — protocol semantics for M2.
 *
 *   HANDSHAKE state:  0x00 Handshake        -> switch to STATUS or LOGIN
 *   STATUS state:     0x00 Status request   -> 0x00 JSON status response
 *                     0x01 Ping             -> 0x01 echo the nonce back
 *   LOGIN state:      0x00 Login Start      -> compression(-1) + Login Success,
 *                                            then straight into PLAY
 *   PLAY state:       Join Game & friends, server-driven keep-alives,
 *                     everything else politely ignored
 *
 * Packet IDs and field order follow protocol 763 (Java 1.20.1); see
 * protocol/1.20.1-handshake-status.md for the reference table.
 */
#ifndef SLOPCRAFT_PACKETS_H
#define SLOPCRAFT_PACKETS_H

#include <stddef.h>
#include <stdint.h>

#include "net.h"
#include "script.h"
#include "store.h" /* M15: slp_store_attach carries the persistent store */

/*
 * Handle one length-delimited packet (payload = packet-ID VarInt + body).
 * May send responses, mutate the connection state, or kill/close it.
 */
void packets_handle(conn *c, const uint8_t *payload, size_t len);

/*
 * Per-loop-iteration housekeeping: keep-alive challenges and timeouts for
 * every PLAY-state connection. Called from main.c's epoll loop with a
 * bounded epoll_wait timeout so idle servers still wake up.
 */
void packets_tick(net_server *s);

/*
 * M4a: a connection that had joined the world is being torn down
 * (net_conn_free is the single teardown point). Tell everyone else:
 * PlayerInfoRemove (0x39) + RemoveEntities (0x3e). No-op for
 * connections that never made it into the world.
 */
void packets_player_leave(conn *c);

/*
 * M7: the slp_host implementation — every server action a script can
 * ask for (say/msg/command/teleport/setblock/kick/log/block_name),
 * built from the wire machinery in packets.c. main() passes it to
 * slp_script_init() when slopcraft.conf has a `script` key.
 */
extern const slp_host slp_host_packets;

/*
 * M15: hand the persistent store to the bridge. main() calls this once
 * at startup (after the config's "store" key is read) with the store*
 * from store_open(); NULL disables storage. The slp_host store
 * callbacks above serve every save/load builtin through it.
 */
void slp_store_attach(store *s);

#endif /* SLOPCRAFT_PACKETS_H */