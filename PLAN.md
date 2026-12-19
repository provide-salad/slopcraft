# Slopcraft — Plan

A vibe-coded Minecraft server written in C.

## Goals

- Target: **Minecraft Java Edition 1.20.1** (protocol **763**).
- A vanilla 1.20.1 client can connect, see a flat world, walk around, place/break blocks, chat, and stay connected.
- Single-threaded **epoll** event loop.
- Offline mode only (no encryption / no OpenSSL).
- Deliberate "slop" aesthetic in comments/naming where it doesn't compromise correctness.

## Architecture

```
slopcraft/
├── Makefile              # GNU make, -std=c11, deps: zlib
├── slopcraft.conf        # example server config (MOTD, max players, messages)
├── src/
│   ├── main.c            # argv, config load, server init, epoll loop, signal handling
│   ├── config.c/h        # key=value config file: MOTD, max players, messages + JSON escaping
│   ├── net.c/h           # non-blocking socket accept/read/write, per-conn send buffer
│   ├── protocol.c/h      # VarInt, VarLong, packet length framing, state machine
│   ├── nbt.c/h           # NBT encoder over wbuf (frame-stack builder, feeds Join Game)
│   ├── player.c/h        # per-connection state: position, seq, keep-alive, inventory slot
│   ├── world.c/h         # the flat world: pure block_at(x,y,z) -> state id
│   ├── chunk.c/h         # chunk serialize to 1.20.1 chunk-data packet (0x24)
│   └── packets.c/h       # handshake, login (offline mode), play-state packets
├── protocol/             # packet ID tables for 1.20.1 (reference data)
└── protocol-763.json     # full protocol-763 packet schema dump (type defs +
                          #   handshaking/status/login/play C→S & S→C tables) —
                          #   i.e. the field shapes of every 1.20.1 packet.
                          #   CAVEAT: field SHAPES only, no packet-ID table —
                          #   the order of the "types" objects is NOT packet-id
                          #   order (verified 2026-12-15: e.g. custom_payload
                          #   sits at index 21 there but is 0x0d on the wire).
                          #   Wire IDs come from real-client traffic + vanilla
                          #   cross-checks; shapes from this file. The lookup
                          #   table for M3/M4 packet work.
```

### Key design points

- **Event loop**: one `epoll_wait` loop; each connection has a state
  (`HANDSHAKE → LOGIN → PLAY`), a per-connection read buffer (TCP is a stream —
  packets can split/coalesce), and an outgoing queue flushed on `EPOLLOUT`.
- **Offline mode only**: skip the encryption/key handshake entirely. No OpenSSL.
  (Online-mode is a later stretch goal.)
- **Login flow**: `Handshake (next state=2)` → `Login Start` → server replies
  `Login Success` → send `Join Game` + chunks.
- **Chunk format**: 1.20.1 chunk data packet (protocol 763). Flat world = cheap:
  all chunks generated procedurally (grass/dirt/stone layers), no persistence
  in the prototype.
- **Physics**: none server-side. Trust the client's `Position Look` packets,
  relay to other players, do basic block-place/break validation (distance, not
  out of world).
- **Keep-alive**: respond to client keep-alives or clients get kicked after
  ~15s — the #1 "why did I get disconnected" trap.

## Milestones

1. **M1 — Handshake & ping**: server accepts TCP and speaks enough of the
   protocol that `ping` against it via a real client shows the server list
   entry (server list ping/status is a tiny JSON exchange; optional but nice).
2. **M2 — Login**: client gets into the world (Join Game packet), sees a
   flat/void world, keep-alive works, no kicks.
3. **M3 — World visible**: chunk send + block change packets work; terrain
   renders correctly.
4. **M4 — Interaction**: block place/break broadcast, movement sync between
   two clients, chat in/out.
5. **M5 — Polish**: clean disconnects, multiple players, config for port/world
   seed, README.

### M4 plan — Interaction (detailed)

Ground truth: every layout below was decoded from the official 1.20.1
server jar (record read-constructors + the FriendlyByteBuf method map)
with the class-file walker, and the packet IDs come from the
registration-order tables (see gotchas). Re-provision the jar + mappings
per the testserver gotcha if `/tmp` is cold. Layouts marked *decode-at-
impl* still need one more disassembly pass when their phase starts.

**Phase M4a — Presence + movement sync** (two clients see each other move) — **DONE**

- Per-conn player model (net.h): `entity_id` (the Join Game entityId —
  one per player, reused everywhere), position `x/y/z` + `yaw/pitch` +
  `on_ground` from the latest movement packet, and `last_sent_*` for
  delta computation. A `joined` flag marks "in the world" for the leave
  hook.
- Join broadcast (in `send_join_sequence`, AFTER the strict join batch —
  test_m2 reads it packet-by-packet; presence, like the welcome and the
  chunk burst, lives outside it): PlayerInfoUpdate (0x3a, add-entry) +
  AddPlayer (0x03: `{varint entityId, UUID 16B, f64 x, f64 y, f64 z,
  i8, i8}` — resolved: the record is `(I, UUID, D, D, D, B, B)`, the two
  rotation bytes are the TRUNCATED flavor, `uu`'s constructor) to every
  other PLAY conn, and the joiner gets the same for each already-present
  player. **2026-12-17**: + the three companion packets vanilla sends
  with every AddPlayer — Entity Metadata (0x52), Update Attributes
  (0x6a, movement_speed (double)(float)0.1), initial zero-delta
  MoveEntity (0x2b) — without which real clients never rendered each
  other (see the gotcha).
- Leave broadcast: hook in `net_conn_free` (the single teardown point) —
  PlayerInfoRemove (0x39: VarInt count + 16-byte UUIDs) + RemoveEntities
  (0x3e: VarInt count + VarInt ids) to the others. Chunks already
  streamed stay; no ForgetLevelChunk needed.
- Movement relay: c2s 0x14 Pos / 0x15 PosRot / 0x16 Rot / 0x17
  StatusOnly (registry-verified names) update the conn's position;
  0x14/0x15/0x16 relay to every other PLAY conn as Clientbound
  MoveEntity: Pos (0x2b) `{varint id, i16 dx, i16 dy, i16 dz, bool
  onGround}`, PosRot (0x2c) `{…, i8 yaw, i8 pitch, bool}`, Rot (0x2d)
  `{varint id, i8 yaw, i8 pitch, bool}`. Deltas are fixed-point:
  `i16 = clamp(round(delta_blocks * 4096), -32768, 32767)` (the jar's
  `VecDeltaCodec`: `Math.round(d * 4096.0)` → long → clamp; verified
  from `ServerEntity`'s send path — each coordinate is quantized
  INDEPENDLY, then subtracted in long space). Yaw/pitch bytes resolved:
  `ServerEntity` (aie) uses `(byte) floor(deg * 256.0f / 360.0f)` —
  FLOAT multiply, FLOAT divide, floor, byte wrap (yaw 180 → 0x80 =
  −128, the vanilla quirk); AddPlayer instead TRUNCATES (uu). Variant
  choice v1: PosRot when position changed, Rot when
  rotation/onGround-only changed. All receivers apply deltas
  additively and stay in sync because every relay packet reaches every
  conn (late joiners get absolute positions from AddPlayer). Chunk
  streaming (M3/M3.5) is untouched: 0x14/0x15 keep calling
  `stream_chunks_around` exactly as now. One v1 simplification: a pure
  0x17 StatusOnly onGround change stores the flag but relays nothing —
  the change rides the next position/rotation packet with zero deltas.
- Tests (`tests/test_m4_presence.py`, two synthetic clients): join
  ordering + AddPlayer/PlayerInfoUpdate both ways; A walks → B receives
  the MoveEntity with the exact ×4096 delta; A turns → B receives Rot;
  A disconnects → B receives PlayerInfoRemove + RemoveEntities; mover's
  own chunk window unaffected.

**Phase M4b — Block place/break** (the world becomes mutable) — **DONE**

- World overlay (`src/world_overlay.c/h`, new): sparse edits on top of
  the stateless flat generator — a growable array of
  `{chunkX, chunkZ, localX, localY, localZ, globalStateId}`. v1: linear
  scan per chunk build (toy scale; note the hash-by-chunk upgrade path).
  `chunk_build` consults it before serializing, so every future send
  (new joins, re-centers, window growth) reflects edits.
- Serializer generalization — the fiddly part: flat sections are
  currently single-value (stone) or fixed indirect (bedrock/dirt/grass).
  An edit inside a single-value section must switch it to an indirect
  container (flat-world palette + arbitrary bits). Pin with the
  independent Python decoder from test_m3_chunks.py, re-parsing patched
  chunks byte-exact (edit in a stone section → air; edit the grass layer
  both ways).
- Global state ids: reuse the ones test_m3_chunks.py already pins
  (air 0, stone 1, grass 9, dirt 10, bedrock 79 — cross-checked by
  prismarine-chunk).
- Parse + apply:
  - PlayerAction (c2s 0x1d): `{varint status, BlockPos, u8 face, varint
    sequence}` — status enum values *decode-at-impl* (the `aad$a`
    record); creative = instant break, so react to the start/finish
    statuses by editing to air (dedupe: already-air → no broadcast).
  - UseItemOn (c2s 0x31): `{varint hand, target…, varint sequence}` —
    the target's wire shape *decode-at-impl* (the jar reads it via one
    FriendlyByteBuf helper returning a compound record). Placement:
    clicked pos + face offset; reach check ≤ 6 blocks from the player's
    position (out-of-reach: ignore + log); held block from
    SetCarriedItem (c2s 0x28 — start parsing it) via a small hardcoded
    item→block table (ids pinned from the test-time minecraft-data
    corpus; unknown item → stone fallback).
  - Broadcast: ClientboundBlockUpdate (0x0a) `{BlockPos, varint
    globalStateId}` (registry-read state = the global flattened id) to
    every PLAY conn including the actor (client prediction makes this
    idempotent). BlockDestruction (0x07, crack animation) deferred —
    creative breaks are instant.
- Tests (`tests/test_m4_blocks.py`): A breaks the grass under spawn →
  B receives 0x0a with the right coords + state 0; A's window regrows
  over the edit → streamed chunk shows air (byte-diff vs. pristine);
  A places with a held item → B's 0x0a carries the block; out-of-reach
  ignored; edit survives a re-login (overlay is global).

**Phase M4c — Chat** (in/out) — **DONE**

- c2s Chat (0x05) / ChatCommand (0x04): the record constructors prove
  the MESSAGE is the first field (`readUtf(256)` — cap 256 chars,
  buffer 257); everything after it is signed-chat/session metadata this
  server doesn't verify, and it doesn't need to be skipped: the packet
  is length-framed, so read the string and drop the rest. (This was the
  phase's biggest risk — the trailing `sf.c(...)` codec reads — and it
  dissolves once the record field order is known.)
- Broadcast: SystemChat (0x64 — the welcome-message path, real-client
  proven) with `{"text":"<name> message"}` via `slp_json_text`;
  trim + drop empty; 256-char cap enforced at parse.
- ChatCommand: parse + log for v1 (no command semantics yet).
- ClientboundPlayerChat (0x35, the signed-chat broadcast) deliberately
  skipped: SystemChat renders fine for a toy server; 0x35's structure
  (`(UUID, int, signer…, component…, …)`) is M5+ material.
- Tests (`tests/test_m4_chat.py`): A chats → B receives 0x64 containing
  `<A>` + the message; empty/whitespace dropped; >256 chars rejected at
  parse; JSON-escaping holds for quotes/newlines in the message.

**Cross-cutting invariants** (all phases)

- The join batch's wire shape stays byte-identical (test_m2 is strict);
  every new packet goes outside it.
- Connections that never send the new packets keep behaving exactly as
  before (the M3 suite is the regression guard).
- New files carry the SPDX GPL-3.0-or-later header; C11; no new deps.
- Broadcasts are O(nconn²) worst case — fine under max_players 20.
- Keep-alive/tick loop unchanged; everything stays single-threaded.
- Real-client acceptance is user-driven (Docker bridge 172.17.0.1);
  wire suites must be green before handing over.

**M5 (if M4 lands early)** — clean-disconnect polish (the leave hook
from M4a is most of it), port + world-seed config keys, README refresh,
and the deferred niceties: BlockDestruction cracks, Animate/arm-swing
relay (0x04/0x2f), chat sessions.

## Dependencies

- `zlib` (packet compression). Plan: start with compression **off** (simpler,
  works fine), enable later.
- Nothing else. C11, GNU make, Linux only (epoll).

## Known risks / gotchas

- **Packet framing**: 1.20.1 uses VarInt packet length, then optionally a
  VarInt compression-length when compression is on. Getting this wrong =
  silent desync.
- **Protocol version pinning**: 1.20.1 = protocol **763**. Newer clients will
  refuse to connect; that's fine and expected.
- **Chunk serialization** is the single fiddliest packet — the full
  1.20.1 wire format (paletted containers, bit packing, the +64
  heightmap bias, light masks/arrays, the ignorable zero tail) is pinned
  and capture-verified in `protocol/1.20.1-chunk-data.md`; read that
  before touching `src/chunk.c`.
- **Sky-light mask bits are section+1**: wire bit b = chunk section
  b-1; bit 0 is the *virtual section below the world*. The empty masks
  cover the contiguous range [-1, T] (T = topmost section with any
  light data), and sections above T belong to **neither** mask — that
  is vanilla's own superflat shape and the real client renders it fine.
  An earlier revision had bit = section and lit sections 4..23 — and
  also forgot the -64 world offset when locating the surface (section 4
  is y 0..15; the grass block at y=64 is section **8**). Fully pinned
  in `protocol/1.20.1-chunk-data.md`; prismarine-chunk's slot layout
  (`numSections + 2` light slots, `getLightSectionIndex` = section+1)
  independently corroborates the convention.
- **Batched sends still need per-packet framing**: a burst of packets in
  one TCP write must carry each packet's own VarInt length (the join
  batch's `batch_append` pattern). M3 first shipped the chunk burst as
  one raw write and the client read the first packet id (0x24) as a
  packet length, desyncing forever.
- **Tolerate unknown packets**: the client sends `Chat Command`,
  `Client Command`, `Container Click`, etc. Read and discard unknown IDs
  gracefully or the client stalls. (`Settings`/Client Information — play
  0x08 — stopped being unknown in M3.5: it is parsed to size the chunk
  window.)
- **Client Information (play 0x08) wire format** (decoded from the 1.20.1
  jar's record constructor, `ServerboundClientInformationPacket`):
  `string language` (VarInt length, capped at 16 chars by `readUtf(16)`),
  `i8 viewDistance` (**signed** byte), `varint chatVisibility` + `varint
  mainHand` — enums travel as **VarInt ordinals** (`FriendlyByteBuf.readEnum`
  is `getEnumConstants()[readVarInt()]`), `bool chatColors`, `u8
  modelCustomisation`, `bool textFiltering`, `bool allowsListing`. The
  vanilla server parses viewDistance but **never uses it** — zero callers
  of the getter in the whole server jar; chunk sending runs off the
  server's own view-distance. Sizing our window to the client's render
  distance (M3.5) is a slopcraft bandwidth choice, not a fidelity fix.
- **Packet IDs are assigned sequentially in registration order**: 1.20.1
  packet classes carry no id of their own (Record-based, no `super(id)`).
  The tables live in `ConnectionProtocol$PacketSet` in the server jar:
  each registration assigns `id = list.size()`. Walking the protocol
  class's `<clinit>` (resolving the `ldc_w` class constants, grouping by
  flow) yields the complete handshake/login/status/play ID tables;
  cross-check them against traffic-verified IDs (teleport_confirm 0x00,
  custom_payload 0x0d, keep-alive 0x12/0x23, chunk data 0x24, disconnect
  0x1a) before trusting a new one. The official-name mapping (server.txt)
  is EULA-encumbered: use it locally, never commit mapping-derived
  tables.
- **Set Compression threshold**: `-1` ("never compress") must go on the wire
  as the 5-byte VarInt `ff ff ff ff 0f` — i.e. `0xFFFFFFFF` in 32-bit
  unsigned land. Writing `0x0FFFFFFF` instead (28 bits set — an easy typo)
  leaves the client in "compression enabled" mode, where every play packet
  needs a data-length prefix; the real client misparses everything and
  bails seconds after Join Game. Found via the real client, 2026-12-13.
- **Vanilla join-preamble audit (2026-12-15)**: between Join Game and
  the first 0x24, the reference server sends ~20 packets: difficulty,
  a chat-completion tree, a brand *response* (custom payload 0x17,
  channel `minecraft:brand` = "vanilla" — we don't send ours; M4/M5
  candidate), position, and the big join-time registry syncs (the
  ~136 KB and ~19 KB packets are the recipe and damage-type registries;
  attributes likewise). **None of them gate chunk parsing**: the
  client's chunk handler is self-contained, M2 already proved a real
  client joins and runs (gravity, creative, no kicks) without any of
  them, and our 0x24s are byte-verified against the same server's.
  Without recipes/attributes the client falls back to built-in
  defaults (recipe book empty etc.) — polish material, not blockers.
- **The AddPlayer companions (2026-12-17 — the invisibility fix)**:
  M4a's presence (PlayerInfoUpdate 0x3a + AddPlayer 0x03) was
  byte-exact against synthetic captures — and two REAL clients could
  join and see NOTHING of each other. A two-client capture diff
  (same scenario against 25599 and slopcraft, filtered by the joiner's
  entity id AND uuid — note vanilla eids are >127, so the eid is a
  2-byte VarInt and a `body[0] == eid` filter silently misses
  everything) showed vanilla sends three packets with EVERY AddPlayer
  that we didn't: Entity Metadata (0x52: one entry — index 9, type 3
  (4-byte float), 20.0 — then 0xff; constant across captures), Update
  Attributes (0x6a: "minecraft:generic.movement_speed", base
  **(double)(float)0.1 = 3fb99999a0000000** — NOT the double 0.1
  (3fb999999999999a): the attribute base goes through a float, the
  capture shows it; zero modifiers), and an initial zero-delta
  MoveEntity (0x2b) with onGround. Sent by `send_player_present` right
  after the AddPlayer, both directions. Lesson: a synthetic-client
  wire test proves the bytes you send match what you think — it does
  NOT prove the real client renders. The real client is the oracle;
  when it disagrees, capture BOTH servers with the same scenario and
  diff.
- **Spawn stacking — the REAL invisibility root cause (2026-12-18)**:
  the companion trio (d204a64) did NOT cure "invisible but solid":
  the entity had collision and stayed F3-targetable, yet no model
  rendered. The wire was already byte-exact, so the diff moved to the
  world state: `spawnpair.py` (two synthetic clients, read each one's
  OWN 0x3c position) showed vanilla NEVER stacks players — every
  player gets a different, deterministic spawn (SPA always
  (91.5, 72, 209.5), SPB always (96.5, 67, 199.5), …, stable across
  runs, pair-independent, ~10 blocks apart). Slopcraft pinned EVERY
  player at (8, 65, 8) — two real clients therefore spawned with each
  camera INSIDE the other's model: the model's faces all backface-
  cull from the inside (nothing renders) while the hitbox still
  collides and stays targetable — exactly the reported symptom.
  (Synthetic clients never noticed: they don't render, and the old
  tests even PINNED the stacking — `pos == SPAWN` for both players.)
  Fix: spawn slots — `SPAWN_SLOT_DX/DZ` ring (17 offsets, ±6/±12
  blocks, all inside the 5×5 chunk window every conn streams at join,
  all walkable on the flat world); slot 0 = the classic spawn (the
  single-client tests pin it), later joiners take the lowest FREE
  slot (`spawn_slot_alloc` — dead/closing conns don't hold slots, so
  a closing client frees its spot without waiting for the reaper;
  freed again at teardown in `packets_player_leave`). The 0x3c
  teleport carries the slot position; 0x50 Set Default Spawn Position
  stays the WORLD spawn (vanilla's semantics: the respawn anchor, not
  the player's spot). Rejoin reclaims the same slot. **Still pending
  real-client acceptance** — but the diagnosis now has vanilla's own
  behavior behind it.
- **Deferred fidelity items from the same captures (2026-12-18)**:
  vanilla wraps the spawn+config in **bundle delimiters** (0x00 frames
  — the reference conformance run saw 312 of them in one session;
  capture5/6 show `0x3a` then `0x00 [0x03, 0x52, 0x6a] 0x00`), and
  re-sends the player position periodically (~every 3 s, zero deltas
  + onGround, forever while the client sits still) plus an immediate
  triple of 0x2b right after the trio. The client processes bundled
  packets sequentially, so none of this gates rendering — but it's
  what vanilla's wire looks like, and the reference stats confirm the
  delimiters are real. Revisit as a fidelity pass (the periodic 0x2b
  has a clean home in `packets_tick`).
- **Chat-suite robustness (2026-12-18)**: `drain_welcome` used to
  consume exactly ONE join-time 0x64. With `welcome_message` in the
  conf AND a script enabled (example.slp's on-join `say`/`msg`), the
  join flow emits a burst of 0x64s and the suite misread a script
  greeting as the first chat broadcast (5 red scenarios). The drain
  now consumes the whole burst (quiet-window: no 0x64 for 0.4 s).
  Lesson: the suites run against the USER's runtime conf — a suite
  that assumes a quiet server is a suite that fails in the field.
- **Post-join client noise grows with real clients**: a vanilla 1.20.1
  client fires a `custom_payload` (C→S 0x0d, channel `minecraft:brand`) the
  instant it spawns. The "unknown packet → graceful disconnect" policy
  nearly kicked a real client for being too vanilla. Keep the idle set in
  `handle_play` growing as real-client logs reveal more noise. As of
  commit 2be26bc (hand-edited, after an LLM rabbit hole) the idle set also
  swallows `close_window` (0x0c), `block_dig` (0x1d), `entity_action`
  (0x1e), `set_creative_slot` (0x2b) and `use_item` (0x32) — ignored, not
  implemented, so a real client can dig/use items without getting kicked.
  That's M4 groundwork; wire real handlers (and block-update broadcasts)
  when we get there. Cross-check packet SHAPES against
  `protocol-763.json` (`play.toServer` / `play.toClient`) — but note it
  carries no packet-ID table (see the layout-tree caveat); the IDs in
  `handle_play` came from real-client traffic and vanilla cross-checks,
  and that stays the source of truth. (M4b update: 0x1d PlayerAction and
  0x28 SetCarriedItem left the idle set for real handlers; 0x31
  UseItemOn was never in it.)
- **M4b wire gotchas (all decoded from the jar, see
  `/tmp/opencode/proto/m4_layouts.txt`)**:
  - **BlockPos is ONE packed big-endian int64**, not three varints:
    `((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)`
    — 26/12/26 bits with sign-extension on read. `BlockPos.asLong`'s
    `gu.<clinit>` constants were the ground truth.
  - **The face field differs by packet**: PlayerAction (c2s 0x1d)
    carries a raw u8 (Direction.a's byId wraps mod 6); UseItemOn
    (c2s 0x31) carries a VarInt Direction ORDINAL (`readEnum`).
    Ordinals: DOWN 0, UP 1, NORTH 2 (−z), SOUTH 3, WEST 4, EAST 5
    (+x). Same enum, two wire encodings — don't cross them.
  - **Global state ids**: BlockUpdate carries the flattened block-state
    id; the flat generator's ids match minecraft-data 1.20.1
    `defaultState` exactly (also capture-pinned: air 0, stone 1, grass
    9, dirt 10, bedrock 79). Block id ≠ state id; the wire wants the
    state id.
  - **v1 overlay does not move heightmaps or light**: heightmaps stay
    all-129 and light masks/arrays stay pristine after edits, so a
    client walking into an edited chunk sees the original lighting.
    Correct-looking in practice (the sky arrays are uniform 15s), but
    it's the documented v1 limitation — a block placed above the
    surface won't cast a shadow until M5+ wires heightmap/light
    updates.
  - **Held items — RESOLVED IN M5 (this note previously said
    "SetInventory (s2c 0x37)", which is WRONG)**: 1.20.1 has NO
    SetInventory packet at all — that's 1.21+, and s2c 0x37 here is
    PlayerCombatEnter. The join inventory rides on SetCarriedItem
    (s2c 0x4d, `{u8 selectedSlot}`) + ContainerSetContent (s2c 0x12,
    window 0: `{u8 windowId, varint stateId, varint slotCount,
    Slot[46], ItemStack trailing}` — slot = `{bool present; if present:
    varint itemId, u8 count, varint nbtLen (0 = no tag)}`; the 46-slot
    layout is [main 27][armor 4][offhand 1][crafting 4][hotbar 9]
    [result 1], so hotbar k = wire index 36+k). M5 sends exactly this
    at join (HELD_BLOCKS now carries BOTH registries per slot: item id
    for the inventory wire, block-state id for placement — stone 1/1,
    cobblestone 22/14, dirt 15/10, oak_planks 23/15, glass 166/519),
    so a REAL client can place blocks. Before M5 the hardcoded
    slot→block table only served synthetic clients (empty hotbar =
    nothing to place from a real client).
  - **No break-reach / no replaceability check (v1)**: breaks react to
    status 0/2 from anywhere (PLAN scopes the ≤6 gate to placement
    only), and placement doesn't verify the clicked face is actually
    replaceable (a real client never clicks non-replaceable faces, so
    the client is the gate). Both are logged-if-noisy candidates for
    M5 hardening, not correctness bugs for honest clients.
- **M4c chat gotchas**:
  - **The jar's bytecode is untrustworthy; the wire is the truth**:
    `server-versions-1.20.1.jar`'s class files are repackaged/corrupted
    at the opcode level — BootstrapMethods stripped (invokedynamic
    unresolvable), StackMapTables emptied, and at least one opcode
    byte altered (`sf.g(I)I` contains 0x68 where imul 0x62 is
    required). CP refs and string constants still resolve meaningfully,
    so the jar remains good for field ORDER and constant values — but
    any question about exact wire bytes (like chat's tail) gets settled
    empirically against the reference server on 25599, never by
    trusting decoded opcode streams. The chat tail took two attempts:
    the codec-shaped guess (raw-256 signature) kicked with "found 259
    bytes extra"; the consumption-trace result (varint-length
    signature + 4-byte bitset) logged `[Not Secure] <name> hello`.
  - **readUtf(256) is a two-stage cap**: a wire-byte precheck (max 3
    UTF-8 bytes per char → 768) fires first, then Java's
    `String.length()` — UTF-16 code UNITS, not bytes, not code points.
    128 emoji (512 bytes) is fine; 129 is not. Malformed UTF-8 counts
    one unit per bad byte (over-counts — safe for a cap). Both stages
    measured on 25599: 256 ASCII broadcast, 300 →
    "The received string length is longer than maximum allowed
    (300 > 256)" + disconnect. We mirror both as graceful 0x1a
    disconnects; vanilla's raw DecoderException EOF is nastier for no
    benefit (a real client never trips either stage).
  - **0x64 goes to the actor too**: SystemChat has no client-side echo
    (unlike 0x35 signed chat, where the sender's client already knows
    what it said), so the actor receives its own broadcast like
    everyone else — same audience predicate as M4b's 0x0a. If M5+
    moves to 0x35, the actor gets EXCLUDED (and the packet needs
    timestamp/salt/signature the server would have to forge).
  - **Test-suite eager-evaluation trap** (fixed in both M4b and M4c
    suites): `check(got[0] != PID, "... %s" % parse_body(got[1]))`
    formats the detail string for EVERY packet, including chunks —
    parse crashes on non-matching bodies. Guard the parse behind the
    predicate. This only bites when unrelated traffic (chunk bursts)
    rides through the assertion window, which is why the M4b suite got
    lucky and the M4c command scenario didn't.
- **M5 gotchas**:
  - **ChatCommand arrives WITHOUT a leading slash**: the client strips
    it — sending "/list" executes "//list" ("command.unknown.command"
    + a "//list" suggestion on 25599); "list" works. Synthetic tests
    must omit the slash (vanilla prepends it itself).
  - **The M3 chunk blob lengths assume a PRISTINE overlay**: the edit
    overlay is a static in-memory array that lives for the server's
    whole uptime. Any suite that places/breaks blocks (M4b, M5) leaves
    edits in chunk (0,0) — a later `test_m3_chunks.py` run against the
    same server sees +2 bytes of palette and fails all 4 scenarios.
    Restart the dev server before the M3 chunk suite (the regression
    order in the run notes does exactly that).
  - **Header-only edits need the .d includes**: the Makefile generated
    `-MMD` dep files but never `-include`d them until 2026-12-16
    (commit 2c983d4) — a struct-conn change then left net.o stale and
    corrupted the heap (calloc'd old size, written new size). If a
    server ever dies mysteriously ~1 s after a scenario, suspect a
    stale-object build first; `make clean && make` is the cure.
  - **Vanilla never sends a join inventory to an EMPTY inventory** —
    the sync is change-driven plus join-time for non-empty inventories.
    Slopcraft always sends it (the hotbar is never empty), which is
    also what makes placement work; a real client is happy either way.
  - **Swing relay has no echo and a 250 ms window**: the actor never
    receives their own Animate (client-side prediction), and swings
    inside the previous swing's 250 ms animation window are dropped —
    both measured on 25599 (150 ms apart → 1 Animate, 250 ms apart →
    2). Out-of-range hand values kick the actor (vanilla's decoder
    throws ArrayIndexOutOfBounds); we mirror it as a graceful 0x1a.

## Open decisions (from planning, defaults assumed)

1. Server list ping (M1): worth the small extra effort? Default: **yes**, it
   makes testing feel magical.
2. Compression: default **off** initially, zlib added later.

## Status

- [x] M1 — Handshake & ping *(handshake parse, status JSON + favicon, ping/pong echo, framing hardening; verified with a scripted client **and the real vanilla 1.20.1 client** — server list shows MOTD + player count + ping latency. The ping nonce is a fixed 8-byte Long, NOT a VarLong: commit 6f227fb fixed the "no connection"-latency bug the real client exposed; see the gotcha note in protocol/1.20.1-handshake-status.md)*
- [x] M2 — Login *(login_start → Set Compression(-1) → Login Success → Join Game + join-sequence batch → keep-alive pump; offline UUIDs via MD5; creative-mode spawn at 8/65/8, no chunks yet so the client stands on nothing and falls — harmless in creative. dimensionCodec is the 39 KB captured byte-for-byte from a real vanilla 1.20.1 server (`dimension_codec.bin`, capture tool in `tools/capture_joingame.py`), replayed at join through the real NBT encoder (`src/nbt.c`) from generated structured C (`src/dimension_codec_gen.c`, via `tools/nbt2c.py` — no opaque hex blob in the server binary). Verified by `tests/test_m2_login.py` (61 wire checks, incl. byte-for-byte codec comparison and keep-alive timeout/wrong-id kicks) + `make test` (MD5 vectors, nbt2snbt self-test, `tests/test_nbt.c` encoder byte-exactness, generated-code drift check).)*
- [x] M3 — World visible *(chunk streaming: initial 5×5 burst around spawn chunk (0, 0), then stream-on-move — position/position_look (0x14/0x15) parsed, and when the player's chunk leaves the streamed window the server re-centers and sends only the delta strip; chunk_of() hardened against NaN/out-of-range client positions (conn killed), floor (not truncation) semantics on the negative axis. The 0x24 serializer is capture-verified byte-exact: format spec in `protocol/1.20.1-chunk-data.md`, pinned by four full vanilla 1.20.1 chunk captures parsed to the last byte (tool: `tools/capture_chunks.py`) plus a flat-world ground-truth corpus from a second vanilla superflat server, every corner corroborated by the minecraft.wiki chunk-format page (wiki.vg's successor): paletted containers incl. the vestigial single-value size byte, 4-bit block floor / no biome floor, 64-value biome capacity, +64 heightmap bias, MC-131684-style zero tail (omitted — clients skip it; measured 11–23 B all-zero). Flat world: bedrock/stone/dirt/grass layers, plains biomes; light mirrors vanilla superflat exactly — sky arrays for the surface section (8) + the one air section above it (9) only, rest of the column in neither mask (mask bit b = section b-1, bit 0 = the virtual subworld section; empty masks cover [-1, T], T = topmost lit section). Light ground truth proven: vanilla flat captures are fresh-gen == disk-load byte-identical, 10-min-hold stable, restart stable. Verified by `tests/test_chunk.c` (44 checks against the spec) + `tests/test_m3_chunks.py` (independent Python wire decoder: 25 byte-exact chunks, translation invariance, delta strips, quiet inside the window, negative-coord floor deltas, bounds kills, structural light invariants) + `tests/test_m3_stress.py` (concurrent clients, teleport-style jumps, byte-identical resends) + `tools/validate_prismarine.js` (prismarine-chunk — the reference JS parser behind mineflayer — reads the live packet as the correct flat world: blocks, biome, light probe; 17/17) + full regression (M1/M2/ping/config/nbt/md5). Block-change packets deferred to M4 per scope; **real-client acceptance pending** (user drives via 172.17.0.1).)*
- [x] M3.5 — Render-distance chunk window *(the chunk window now follows the client's render distance: the Client Information packet (play 0x08 — layout decoded from the 1.20.1 jar, enums as VarInt ordinals, language capped at 16 chars) sets a per-connection window radius, clamped to [1, 10] (10 = the view distance Join Game advertises); connections that never send it keep the 5×5 default, so M3-era test clients are unaffected. A radius change is a pure delta: the skip-set is the previous window at the radius it actually went out at (`sent_radius`), so growing streams the new ring and shrinking streams nothing (new window ⊆ old one). Verified by `tests/test_m35_renderdist.py` (5 scenarios: grow ring + exact strip on the move, shrink no-op + stream-on-move resumption, clamping both ends, idempotent re-sends, truncated/oversized-language kills) + full regression (M1/M2/M3/stress/300 s soak/reference-conformance/prismarine 17 probes). Note: vanilla parses viewDistance and never uses it (see gotchas) — this is a bandwidth optimization, not a fidelity fix. **Real-client acceptance pending** (user drives via 172.17.0.1).)*
- [x] M4 — Interaction *(done — M4a presence, M4b blocks, M4c chat; see sub-entries)*
  - [x] M4a — Presence & movement sync *(players see each other: on join, outside the strict join batch and after the chunk burst, every other PLAY conn gets PlayerInfoUpdate (0x3a, action 63 — the join batch's own capture-proven entry shape) + AddPlayer (0x03: `{varint eid, UUID, f64×3, i8 yawQ, i8 pitchQ}`, resolved record `(I, UUID, D, D, D, B, B)`, truncating rotation bytes) and the joiner gets the same for everyone already present — AddPlayer carries their CURRENT position; entity ids come from the Join Game entityId, now stored per-conn. Movement: c2s 0x14/0x15/0x16 relay to the audience as MoveEntity Pos (0x2b) / PosRot (0x2c) / Rot (0x2d) with the jar's exact quantization — deltas `clamp(round(cur·4096) − round(lastSent·4096), −32768, 32767)` per coordinate quantized independently (VecDeltaCodec/aaz; pure-C `slp_round` = floor(d+0.5), no libm); rotation bytes `(byte) floor(deg·256.0f/360.0f)` in FLOAT math with Java-saturating f→i (aie; yaw 180 → 0x80 = −128, mirrored faithfully). 0x17 StatusOnly stores on_ground only (v1: the flag change rides the next packet with zero deltas); sent_* re-anchors only when relaying; chunk streaming untouched (0x14/0x15 still stream). Leave: hook in `net_conn_free` (single teardown point, before unlink, skips self) broadcasts PlayerInfoRemove (0x39) + RemoveEntities (0x3e) as two separate frames to the joined audience; `joined` flips before the join broadcast so a mid-broadcast send failure still unwinds. Ground truth pinned while decoding: Join Game entityId is a FIXED i32 (`writeInt` in ClientboundLoginPacket.write — not a VarInt; test_m2 always read it that way). Verified by `tests/test_m4_presence.py` (5 scenarios: two-client presence both ways + unique eids, exact-delta walk with accumulate/clamp/PosRot/floor-rot/onGround-only relay + StatusOnly silence, late joiner receives everyone with current positions, leave removals with no kick, chunk-stream regression incl. no self-relay) + full regression (M1/M2/M3/M3.5/stress/faithful-ping/reference/prismarine 17/17; M2's two strict-read kick scenarios taught to tolerate other players' leave broadcasts — the slow scenarios run in parallel threads, so a kicked peer's legitimate 0x39/0x3e lands in their windows). **Real-client acceptance pending** (user drives via 172.17.0.1). **CORRECTION (2026-12-17)**: acceptance FAILED — players could not see each other despite the byte-exact 0x3a/0x03; the three AddPlayer companions (0x52 metadata / 0x6a attributes / 0x2b initial move) were missing and are now sent by `send_player_present` (see the 2026-12-17 gotcha); presence test pins them byte-exact; pending re-test. **CORRECTION 2 (2026-12-18)**: the trio alone did NOT cure it — the real root cause was spawn stacking (every player pinned at 8/65/8; two real clients spawned camera-inside each other's model → backface-culled → "invisible but solid"). Vanilla never stacks: per-player deterministic spawns ~10 blocks apart (spawnpair capture). Slopcraft now assigns spawn slots (17-offset ring; slot 0 = the classic spawn) — see the 2026-12-18 gotcha; presence tests pin the unstacked slots. Pending re-test.)*
  - [x] M4b — Block place/break *(the world becomes mutable via a global sparse overlay — `src/world_overlay.c/h`: a static 4096-entry array of `{chunkX, chunkZ, localX, localY, localZ, globalStateId}`; `set()` replaces in place and rejects y outside the world or a full table, never drops silently; `chunk_build` gathers a chunk's edits (bounded by the total cap so the serializer's stack array can never truncate) and applies them to the values array BEFORE the existing uniform/palette logic, so container form is a pure function of final values — single↔indirect switches both directions for free, MAX_PALETTE 16→64. Wire (all decoded from the 1.20.1 jar): PlayerAction c2s 0x1d `{varint status, packed-long pos, u8 face, varint seq}` — status 0 START / 2 STOP, face is the raw u8 byte (Direction.a byId wraps mod 6); UseItemOn c2s 0x31 `{varint hand, pos, varint face (Direction ORDINAL — readEnum), f32 click ×3, bool inside, varint seq}` — new block = clicked pos + face offset (NORTH = −z, EAST = +x), reach ≤ 6 blocks squared-distance from the player to the hit location; SetCarriedItem c2s 0x28 `{i16 slot}` — the wire carries only the slot NUMBER, the server maps slot→block via a hardcoded table (slot 0 stone, 1 cobblestone, 2 dirt, 3 planks, 4 glass; unknown slot → stone fallback). BlockPos wire form = ONE packed big-endian int64 `((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)` (26/12/26 bits, NOT three varints — `gu.<clinit>` constants decoded). Broadcast: ClientboundBlockUpdate 0x0a `{packed-long pos, varint globalStateId}` to every PLAY conn INCLUDING the actor (client prediction makes the echo idempotent — a different audience predicate from M4a's world_audience_ok). Global state ids = minecraft-data 1.20.1 `defaultState`, cross-checked against the capture-pinned ids (air 0, stone 1, grass 9, dirt 10, bedrock 79; glass 519). v1 scope cuts (per the phase spec, documented in code comments): no reach check on breaks (PLAN scopes the ≤6 gate to placement only), no replaceability check on placement (the client gates it), edits do NOT move heightmaps or light arrays (v1 limitation — the fresh-join decode pins heightmaps still all-129 and light masks untouched). Real-client caveat: breaking works from a real client (PlayerAction needs no item) but PLACING does not — the server never sends an inventory, so the hotbar is empty; the held-block table only serves synthetic clients until M5's SetInventory. Verified by `tests/test_chunk.c` (+blockpos round-trip incl. field extremes and hand-computed bytes; +overlay edit semantics, per-column gather, serializer generalization both directions, whole-grass-layer collapse, locality byte-identity; 81 checks) + `tests/test_m4_blocks.py` (4 scenarios: break broadcast to actor AND peer with STOP/air-break dedupe, place table-hit + stone fallback + out-of-reach silence, persistence across disconnect/re-login with cross-scenario edits visible in the fresh burst, and the serializer generalization pinned byte-exactly through an independent lenient-structural chunk decoder — single stone → [stone, air] 4095 solid, single air → [air, glass] 1 solid, grass layer edited both ways → [grass, air, glass], untouched sections keep pristine container forms) + full regression (M1/M2 61/M3 chunks+stress/M3.5/M4a presence/faithful-ping/reference/prismarine 17/17). **Real-client acceptance pending** (user drives via 172.17.0.1; placement needs M5's SetInventory first).)*
  - [x] M4c — Chat *(players talk. c2s Chat 0x05 / ChatCommand 0x04: the message is the first field — `readUtf(256)` — and everything after it is signed-chat/session metadata (timestamp 8-byte millis long, salt long, signature as VARINT-LENGTH-prefixed bytes, acknowledged bitset); the packet is length-framed, so we read the string and drop the rest. The tail shape was DERIVED EMPIRICALLY against the reference 1.20.1 server (25599): a 27-byte-exact consumption trace proved the signature is length-prefixed, not raw-256 (the first guess kicked with "was larger than I expected, found 259 bytes extra"; the corrected tail logged `[Not Secure] <name> hello`). The cap is enforced at parse with vanilla's exact two-stage semantics, also measured on 25599: wire byte count > 768 (256 chars × 3 UTF-8 bytes/char — getMaxEncodedUtfLength's precheck) → DecoderException; decoded UTF-16 code-unit count > 256 → "The received string length is longer than maximum allowed (300 > 256)"; 256 ASCII broadcast, 300 kicked, both observed. `slp_utf16_units` counts Java's `String.length()` units exactly on well-formed input (surrogate pairs = 2) and OVER-counts malformed bytes (one unit each — the safe direction, the cap can never be bypassed with junk); we mirror both stages as graceful disconnects (0x1a + close) instead of vanilla's raw-exception EOF — a real client caps chat at 256 chars, so only synthetic/malicious clients trip this; it is the DoS guard. Broadcast: SystemChat 0x64 `{"text":"<name> message"}` (escaped via `slp_json_escape` — quotes/backslash/control bytes all escaped, no raw control bytes on the wire) + `isActionBar=false`, to every joined PLAY conn INCLUDING the actor (vanilla's broadcastSystemMessage does the same; with 0x64 there is no client-side echo to suppress). `chat_trim` = String.trim() semantics (strip ≤ 0x20 both ends; multi-byte UTF-8 safe — a control byte can never legally appear inside a multi-byte sequence); empty/whitespace-only messages dropped silently. ChatCommand: parse + log only, no semantics (v1 per spec), same cap. ClientboundPlayerChat 0x35 deliberately skipped (M5+). Verified by `tests/test_m4_chat.py` (5 scenarios: echo to actor AND peer with exact text + action-bar false; trim/drop-empty incl. control-whitespace; JSON escaping with wire-level control-byte + escape-sequence assertions and json.loads round-trip; the cap matrix — 256 ASCII / 128 emoji (512 bytes, 256 units) / 200 CJK accepted, 257 ASCII / 129 emoji / 300 CJK (900-byte precheck) kicked with 0x1a "too long" + EOF; command parse + silence + conn-survives + over-long kick) + full regression (81 C checks, M1/M2 61/M3 chunks+stress/M3.5/M4a presence/faithful-ping/reference/prismarine 17/17/M4b blocks). **Real-client acceptance pending** (user drives via 172.17.0.1).*
- [x] M5 — Polish *(three of the planned items landed; the rest are documented deferrals. **Join inventory**: 1.20.1 has NO SetInventory packet (1.21+; s2c 0x37 is PlayerCombatEnter — the M4b gotcha note said otherwise and is fixed). The join sync is SetCarriedItem (s2c 0x4d, `{u8 selectedSlot}`) + ContainerSetContent (s2c 0x12) for window 0: `{u8 windowId, varint stateId, varint slotCount, Slot[46], ItemStack trailing}` where a slot is `{bool present; if present: varint itemId, u8 count, varint nbtLen (0 = no tag)}` and the trailing field is always null (00) in the join sync. Wire form decoded from the jar's vk/xr write methods AND captured byte-for-byte from the reference server (/give + rejoin, 2026-12-16): the 46-slot window-0 layout is [main 27][armor 4][offhand 1][crafting 4][hotbar 9][result 1] — /give filled wire slots 36..40 in hotbar order, so hotbar k = wire 36+k; item ids pinned empirically (stone 1, dirt 15, cobblestone 22, oak_planks 23, glass 166 — the ITEM registry, distinct from the block-state registry used for placement; HELD_BLOCKS now carries both per slot). `send_inventory()` fires after the strict join batch (test_m2's byte-identical batch invariant) and before the welcome message/chunk burst; `held_slot` now defaults to 0 — the selection the client was just told about (was -1; both mapped to the stone fallback, so no behavior change for existing tests). This is what makes PLACING work from a real client. Vanilla never sends a join inventory to an empty inventory (change-driven sync) — slopcraft always sends its 5×64 hotbar. **Port config key**: `port = N` in slopcraft.conf (1-65535, same garbage-tolerant validation shape as max_players); precedence CLI positional > file key > built-in default (25565, `SLP_DEFAULT_PORT`). The PLAN's world_seed key was deliberately NOT added: the v1 flat generator has no seed input at all, and a key that does nothing is worse than no key — revisit with a seeded generator. **Arm-swing relay**: c2s 0x2f Swing `{varint hand}` → s2c 0x04 Animate `{VarInt entityId, u8 animation}` to the world via relay_to_world (actor excluded — their client animates locally); animation byte: main hand → 0, off hand → 3 (both pinned in isolation on 25599). The vanilla arm-swing state machine drops swings while the previous animation plays — measured: 150 ms apart → one Animate, 250 ms apart → two — mirrored as a per-connection 250 ms window (`conn.swing_ready_ms`). Out-of-range hand kicks the actor (vanilla's readEnum throws → DecoderException → genericReason disconnect, measured); mirrored as a graceful 0x1a `{"text":"Invalid swing hand"}` (house style, like the chat caps). v1 cut: vanilla's audience is the entity tracker; we relay world-wide like every other M4 broadcast. 0x2f leaves the M2 idle set it sat in since M2. **C2S idle-set audit** (2026-12-16): walked the decoded full 1.20.1 c2s table (0x00-0x32) against the dispatch — ten packets a real client CAN send in normal play were falling through to the "unknown packet" kick: 0x09 (command suggestions — typed on EVERY "/" keystroke), 0x0a/0x0b (container buttons/clicks), 0x1a (middle-click pick), 0x1b/0x21/0x22 (recipe book — on by default), 0x1c (abilities; vanilla handler exists, trigger opaque), 0x1f (player input; same), 0x25 (seen advancements). All moved into the idle set (log + drop; the idle path never parses bodies, so format-safe). Deliberately still kickable: everything the client can't send in our world (server-query/pack answers, entity/vehicle/anvil/villager/beacon/sign/jigsaw/command-block packets, spectator teleport, singleplayer lock-difficulty). Without this, typing "/" during acceptance would have kicked the player. **Deferred** (documented, not forgotten): BlockDestruction cracks, chat sessions / ClientboundPlayerChat 0x35 (needs server-side signature crypto — no-dependency C means writing it from scratch or staying unsigned), clean-disconnect polish beyond M4a's leave hook, per-connection inventory state (placement still reads the static HELD_BLOCKS table, so shuffling items in the creative inventory UI doesn't change what places). Verified by `tests/test_m5_inventory.py` (3 scenarios: sync — batch → 0x4d{0} → byte-exact 0x12 with nothing between; place — no-0x28 default = stone + slot-2 = dirt, broadcast to actor AND peer; relogin — identical bytes) + `tests/test_m5_swing.py` (4 scenarios: relay, offhand byte 03, the 250 ms window, bad-hand kick with exact JSON + peer lives) + full regression (81 C checks, M1/M2 61/M3 chunks+stress/M3.5/M4a presence/faithful-ping/reference/prismarine 17/17/M4b/M4c). Build fix alongside: the Makefile never `-include`d its -MMD dep files — header-only edits left stale objects (heap corruption, commit 2c983d4). **Real-client acceptance pending** (user drives via 172.17.0.1 — placing blocks now works from a real client; swings are visible to other players).*

- [x] M6 — Survival & vanilla polish *(survival becomes real, and the server grows commands, a world clock, and vanilla's exact ability bytes. **Gamemode config key** (`gamemode = survival|creative`, default creative): the Join Game gameMode byte, the PlayerInfo gamemode field, and the abilities flags all follow it — per-connection `conn.gamemode` (net.h), initialized from the config at login. **Abilities fix** (captured 2026-12-16, 25599, `/gamemode` round-trips on an op account): the join batch's 0x34 had been pinned all-zero on a pre-M3 guess ("Speeds 0.0/0.0 are what vanilla sends" — the capture disproves it). Vanilla's real bytes: creative `0d 3d4ccccd 3dcccccd` (flags 0x0d = invulnerable + ALLOW-FLY + instabuild, fly 0.05, walk 0.1), survival `00 …` with the same speeds, spectator `07 …`, adventure `00 …`. The missing allow-fly bit is why creative players couldn't double-tap to fly, and the zero speeds starved the client's movement prediction — the leading candidate for the user's "some things are broken" report. **Join/leave notices**: 0x64 in vanilla's captured translate form (`{"color":"yellow","translate":"multiplayer.player.joined/left","with":[<profile card>]}` — insertion + click-to-/tell + show_entity hover card with the dashed offline UUID); to the world, never to the joiner. **Held-item relay**: SetEquipment (s2c 0x55 `{varint entityId, varint slot, u8 present, varint itemId, u8 count, varint nbtLen}` — capture-pinned: `91 02 00 01 01 40 00`) at join both ways + one per c2s 0x28 switch; empty hand = present 0; the actor never hears their own. **Commands on 0x04** (every reply shape captured 2026-12-16): /list (commands.list.players translate; count/max as JSON STRINGS; join order; hoverable name cards; private), /say (v1 rides 0x64 with vanilla's `[name]` decoration baked in, to everyone incl. the sender — vanilla's real path is ClientboundPlayerChat 0x35, decoded from the jar but deferred: {UUID, index byte, MessageSignature (empty unsigned), packed body = message + timestamp(long) + salt(long) + list, unsignedContent component, filterMask, chatType}; the component framing and filterMask/chatType layouts are still open — the varint before the JSON read 258 vs a 255-byte JSON), /help (five plain lines, no footer), /gamemode <mode> (0x34 abilities to the actor with the per-mode captured flags + 0x3a PlayerInfoUpdate {mask 4, count 1, uuid, mode} to EVERYONE joined — the capture was on the actor's own stream, so vanilla sends it there too — + 0x64 commands.gamemode.success.self; no [<target>], no persistence), /time set|add|query (KEY FINDING: vanilla's dayTime is UNBOUNDED — the reference server's was ~1.65M ticks, the client mods 24000 itself; set/add reply commands.time.set with the string tod + an immediate 0x5e world-wide; query replies commands.time.query — daytime = dayTime, day = dayTime/24000 (confirmed by capture arithmetic: the reference's "0" was 18260//24000), gametime = age). **Error pairs — brigadier's four shapes, all captured**: unknown command (whole typed string underlined + leading empty), incomplete (bare /say, /time, /time set, /gamemode: unknown.command + the plain parsed prefix, no underline), bad argument (command.unknown.argument / parsing.float.expected + the bad token underlined, prefix plain), bad gamemode (argument.gamemode.invalid + with:[bad]; the enum shape has NO gray wrapper and NO click event — extra = [{"text":"..."},{"text":"mode <bad>"},{italic context.here}], verbatim). **World clock**: packets_tick advances age and dayTime at vanilla's 20 ticks/s (no drift: `last_ms += ticks*50`) and broadcasts Update_time (0x5e {i64 age, i64 timeOfDay} — the same fixed-long form as the batch's own 0x5e) to joined conns at ~1 Hz, riding the epoll loop's existing 1000 ms wake-up (no new timer); the client interpolates, so 1 Hz is plenty where vanilla pushes every tick. The join batch keeps its byte-identical {0,0} (test_m2 pins it; the batch must stay deterministic) — a mid-day joiner sees {0,0} for its first second, then the periodic update snaps it (invisible: client-side interpolation). An earlier clock version sent tod = age % 24000 — wrong once /time existed (it made query day always 0); the delta invariant in the tests (dayTime advances with age) replaced it. **Idle-set gaps**: 0x0e (edit_book) and 0x30 (teleport_to_entity) joined the idle set once /gamemode made the creative book UI and spectator tab-list teleports reachable; the audit comment now tells the 0x10 story (the real client DID send interact — 9f0676a). **Survival break times**: the 0x1d handler branches on gamemode — creative keeps M4b's instant START/STOP break (all M4b tests pass unmodified), while survival/adventure/spectator gate the dig on time: START records the target + timestamp (per-conn record), ABORT cancels, STOP destroys only after the block's hand-break time `hardness * (harvestable_by_hand ? 1.5 : 5.0) * 20` ticks (vanilla's formula at empty-hand speed; hardness from minecraft-data, results match vanilla's known times — stone 7.5 s, cobble 10 s, planks/log 3 s, grass/gravel 0.9 s, dirt/sand 0.75 s, glass 1.5 s; bedrock never breaks). 200 ms slack covers the client's dig timer starting before the server sees the START; too-fast STOPs get a 0x0a resync of the current state (no phantom holes); STOP-without-START and STOP-at-a-different-pos are ignored. **/give + per-connection inventory** (every wire shape captured 2026-12-16 on 25599): the join kit now lives in per-connection state (`inv_item[46]`/`inv_count[46]`/`inv_state` in net.h, seeded from the kit table at join — nothing persists across reconnects), and placement reads the held stack: the held hotbar stack decides the block (EMPTY HAND → NO placement — M4b's "unknown slot → stone" fallback is gone), and non-creative placement decrements the stack silently (the client predicts; no resync packet, matching vanilla). `/give <target> <item> [count]` — targets: @s/@p (the actor; a player source sits at distance 0), @a (everyone joined), @e (the argument.player.entities whole-input pair), @? (argument.entity.selector.unknown with ["@?"], the prefix ending AFTER the '@'), or a name token — name-shaped tokens parse at ANY length ≤ 16 and resolve at EXECUTION, after the item/count parse (captured: "give Nobody" with no item → the incomplete pair; "give Nobody stone abc" → the count parse error, not notfound; the exact-case match against the actor → self, else the single argument.entity.notfound.player; > 16 chars → the PARSE-time argument.entity.invalid pair — "give abcdefghijklmnopqr" with no item still gets it). Items: exact lowercase registry names, optionally "minecraft:"-prefixed (":stone" also parses); unknown → argument.item.id.invalid with ["<ns>:<longest valid prefix>"] — an uppercase char ends the valid prefix ("SToNe" → "minecraft:"). Count: default 1; non-numeric → parsing.int.expected (no with), numeric-but-not-an-int ("1.5", overflow) → parsing.int.invalid with [tok], < 1 → argument.integer.low with ["1", tok], > 6400 → the SINGLE commands.give.failed.toomanyitems with ["6400", item component] (vanilla's ceiling); anything after → command.unknown.argument. Success (to the ACTOR only, even for @a): commands.give.success.single with [count-string, item component, target card] — the item component omits the count key at 1, the card is insertion + click-to-/tell + show_entity hover with the dashed offline UUID and the card-level "text" LAST; for multiple targets the third element is the target COUNT as a string and the key STAYS "single" (1.20.1 quirk). Allocation: merge into non-full same-item stacks first (scan 9..44), then empty slots hotbar 36..44 FIRST, then main 9..35; one s2c 0x14 SetSlot per changed slot {u8 windowId 0, VarInt stateId, Short slot BE, ItemStack?} with stateId +1 PER PACKET (the join sync's 1, then 2, 3, …); a give into a target's HELD slot re-syncs that target's SetEquipment (0x55) to everyone else (captured). **Exception-display truncation** (re-verified on /time query): a parsed prefix > 10 chars renders as TWO components "..." + the last 10; the prefix is the typed text up to the bad token VERBATIM (trailing space included when a space separated them — an early version appended a space and truncated to the wrong tail). **Real-client kick, reported and fixed the same day**: the first success-component build misplaced the target card's closing brace — the component was invalid JSON and the 1.20.1 client dropped the connection on receipt; the success component is now pinned byte-exactly in the tests against a literal transcribed from the RAW vanilla capture. v1 cuts (documented in packets.c): no permission levels (/say, /gamemode and /give are open to everyone — vanilla gates /give at op 2 and shows non-ops the unknown-command shape, captured), no item entities (a /give remainder past a full inventory is dropped + logged), selector arguments (@a[name=...]) unsupported, /time integers only, /list ignores extra args, /help ignores args, command names case-sensitive. Verified by `tests/test_m6_survival.py` (gamemode config: Join Game byte + HUD packet order on a scratch survival server) + `tests/test_m6_polish.py` (4 scenarios: join/leave notice component shapes, equipment join-sync + per-switch relay + empty hand + no self-echo, world clock: batch {0,0} intact then ~1 Hz at 20 ticks/s) + `tests/test_m6_commands.py` (7 scenarios: list shape/order/privacy, say broadcast + sender echo, help lines, unknown + incomplete pairs, connection health, gamemode per-mode 0x34/0x3a/0x64 + world-wide 0x3a + privacy + error pairs, time set/add/query + world-wide 0x5e + error shapes) + `tests/test_m6_give.py` (5 scenarios: byte-exact success component + merge + hotbar-then-main allocation + per-packet stateId + count-1 omission, @a deltas + "2" + privacy, held-slot 0x55 re-sync, 19 captured error shapes byte-exact, survival consumption on a scratch server — silent decrement, empty-hand silence, merge proves the count) + full regression (C suite 81, M1/M2 61/M3 chunks+soak/M3.5/M4a/M4b/M4c/M5/M6 give). **Real-client acceptance pending** (user drives via 172.17.0.1 — creative flight is the headline fix).*

- [x] M7 — Scripting *(the server grows an embedded scripting language — **slp** — for server logic: welcome messages, chat bots, command responders, block watchers. **The language** (`src/script.c`, ~2200 lines, C11, no deps, no libm): a lexer → parser → tree-walking interpreter, pure — it knows nothing about packets or the world; every server action goes through the `slp_host` callback table implemented in packets.c (`slp_host_packets`), which keeps the core unit-testable with a mock host and all wire knowledge in one place. Values: nil/bool/number(double)/string/player/list; truthiness is Lua-style (only nil/false falsy — 0 and "" are truthy); equality is same-type-only. Syntax: `on <event>(params) { }` handlers (multiple per event, source order), top-level `fn name(params) { }` (forward refs, strict arity, no nested fns), if/else-if/else, while, break/continue/return; statements end at newline or `;`, **expressions never span newlines**; comments `#` and `//`. **Memory model** (observable, documented): three arenas — load (parse-time, never freed), scratch (one dispatch: locals, concats, the `players` list — reset after every dispatch, error paths included, so a buggy script cannot leak per-event), and a 1 MB-capped pool for strings stored into globals (a runaway `g = g + "x"` errors out instead of OOMing). **Variables**: fn params are locals shadowing globals; everything else assigned is a **global that persists across events** (top-level statements run once at load — where scripts init state); builtins/fn/`players` names are unassignable; lists cannot be stored in globals (the only list dies with the dispatch). **Events**: join(p) (end of the join flow, after presence), leave(p) (from the reaper — documented quirk: the leaver is still in `players`), chat(p, message) (the trimmed text), command(p, command) (no leading slash, fires after the real command ran), place/break(p, x, y, z, block) (block = registry name via the SLP_ITEMS reverse lookup, "air" for breaks, "block#<id>" fallback), tick() (once per second, riding packets_tick's existing 1 Hz wake-up — no new timer). **Builtins** (18): say/msg (0x64 system chat without the <name> prefix), give/gamemode (ride run_command — identical item table and error messages to typing them), teleport (0x3c with a fresh teleport id + px/py/pz AND sent_* updated so the next movement relay doesn't interpolate from the old spot), setblock (name → SLP_ITEMS state → world_overlay + own audience loop), kick (0x1a), log, time, random, len (string OR list — len(players) is the only iteration primitive), contains, substr, abs, floor, ceil (hand-rolled from truncating casts), min, max. **Player fields** (read-only): name, x/y/z, gamemode, id (entity id), uuid (dashed hex); `players` is a read-only per-dispatch list of joined conns. **Safety**: 1M-op dispatch limit ("operation limit exceeded (infinite loop?)"), 1000-deep call stack, errors longjmp to the dispatch boundary and log as `[script] <file>:<line>: <msg>` — the server and the other handlers keep running. **Config**: new `script = <path>` key (512 chars, empty = off, zero behavior change without it); load/parse errors and missing files are **fatal startup errors** (exit non-zero, reason logged — same philosophy as an unreadable explicit -c file); no hot reload in v1. **Verified by** `tests/test_script.c` (114 checks against a mock host: lexing/escapes/comments, 20 parser-error shapes with line numbers, precedence/associativity, truthiness, same-type equality, control flow incl. else-if-across-newlines, recursion (fib 10), forward refs, arity errors, op limit, call depth, global persistence across dispatches, string-copy-into-pool semantics, players list + field access + OOB, every builtin, event hooks incl. handler order and the block-name fallback, tick timing (arm/1s/fire), re-init wiping handlers, missing-file failure) + `tests/test_script.py` (16 checks on a real scratch server, port 25571, with `tests/fixtures/script_test.slp`: join welcome + persistent `joins` global (#2 for the second client), tick msg, chat pong, /build setblock 0x0a + /tp 0x3c exact coords, /boom deliberate runtime error → logged + server keeps serving, leave notice, kick 0x1a + close, and the fatal-startup contract for parse errors and missing files) + `scripts/example.slp` (commented tour, loads clean) + `docs/SCRIPTING.md` (full reference). v1 cuts (documented): no hot reload, no user lists/maps/string-interpolation, no player-field writes, tick is a clock not a game-tick hook, no script-state persistence across restarts.)*

> Note (2026-12-15): the test suites no longer need the deleted capture
> artifacts. The codec's byte-exactness is now guarded by golden
> fingerprints derived from the capture (length 39164, sha256
> `962917ce…ac98`, FNV-1a-64 `0x5019378da8fea1b3`) baked into
> `tests/test_nbt.c` and `tests/test_m2_login.py`. Full suite green
> without any blob — see Run & test notes.

## Run & test notes (current state)

- **Capture artifacts deleted (2026-12-14, commit c975d7f "manual
  cleanup"); tests decoupled from them (2026-12-15)**:
  `dimension_codec.bin`, `joingame_full.bin` and `sequence.json` are no
  longer in the tree, and no test needs them anymore. The codec's
  byte-exactness guarantee moved into **golden fingerprints** — the
  capture's length (39164) and digests: sha256
  `962917ce614ecc4cd32bb477e2ce48c2766ba1f30c34f922073a102ff201ac98`
  (recorded in the `src/dimension_codec_gen.c` banner) and FNV-1a-64
  `0x5019378da8fea1b3` (the C side). `tests/test_nbt.c` checks the
  encoder output against them, `tests/test_m2_login.py` checks what
  actually goes out on the wire (sha256). Drift-proofed both ways:
  length-changing and same-length mutations of the generated builder
  both fail the suite. The old `check-generated` Makefile gate is gone
  (it needed the blob to regenerate from); `tools/nbt2c.py --check`
  remains for regeneration-time diffs when a capture is around. The
  blobs still exist in git history — restore with
  `git checkout c975d7f^ -- dimension_codec.bin joingame_full.bin sequence.json`,
  or re-capture (`tools/capture_joingame.py`, port 25599) — needed only
  to re-derive fingerprints or regenerate the builder.
- Server binary: `/home/slopcraft/slopcraft`, run as `./slopcraft` (defaults
  to port 25565; `make run` works too). Check with `pgrep -a slopcraft` /
  `ss -ltn 'sport = :25565'`; dev log: `/tmp/opencode/slopcraft.log`.
- **Config file (2026-12-15)**: `slopcraft.conf` (repo root) is the
  project's own config — the server auto-loads `./slopcraft.conf` from its
  working directory at startup, or takes an explicit `-c <file>` /
  `--config <file>` (an unreadable explicit file is a startup error; a
  missing or broken auto-loaded file warns and falls back to built-in
  defaults). Keys — all optional: `motd` (server-list MOTD), `max_players`
  (1-65535; advertised in the status JSON *and* the Join Game packet, and
  **enforced at login**: joiners past the cap get a login Disconnect with
  `server_full_message`), `port` (1-65535 TCP listen port; a positional
  CLI argument wins over the key, which wins over the built-in default
  25565), `welcome_message` (system chat 0x64 right after
  the join-sequence batch; empty/omitted = off), `server_full_message`.
  Format: `key = value` lines, `#` comments, CRLF + BOM tolerated; unknown
  keys and garbage lines warn and are skipped (a typo'd config shouldn't
  stop the server). Strings are plain text and get JSON-escaped on the way
  to the wire (`slp_json_escape` / `slp_json_text` in `src/config.c`), so
  quotes and backslashes in a MOTD can't shred the status JSON. The shipped
  config carries the built-in defaults (MOTD byte-identical to the old
  hardcoded string; max_players 20 — `tests/test_m2_login.py` pins that),
  so running with vs. without it differs only in the welcome message.
  Unit tests: `tests/test_config.c` (parser, defaults, validation,
  escaping — wired into `make test`). Verified end-to-end against a
  scratch instance: quoted MOTD round-trips through the status JSON,
  welcome 0x64 observed on the wire, and a 3rd login against a
  `max_players = 2` server was kicked with the configured text.
- Tests (server must be listening on 127.0.0.1:25565 for the wire suites;
  every suite accepts `TARGET_HOST`/`TARGET_PORT` env overrides):
  - `make test` — MD5 / offline-UUID unit vectors, the `tools/nbt2snbt.py`
    self-test (synthetic blob: all 13 tag types + error cases),
    `tests/test_nbt.c` (encoder output vs the independent Python writer,
    plus the real codec vs the capture's golden fingerprint — length +
    FNV-1a-64, no blob needed; `./tests/test_nbt --golden` prints the
    current fingerprint for re-derivation), `tests/test_config.c`
    (config parser: defaults, trimming, garbage tolerance, validation,
    truncation, JSON escaping), and `tests/test_chunk.c` (flat-world
    chunk serializer: bit packing, container shapes, heightmap longs,
    full 0x24 packet structure, translation invariance). No server
    needed.
  - `python3 tests/test_m1.py` — handshake, status JSON, ping/pong, framing.
  - `python3 tests/test_faithful_ping.py` — server-list ping done the way
    the real client does it (per-packet flush, TCP_NODELAY, full status
    read, epoch-millis 8-byte Long nonce, client-style pong read); the
    refined companion to test_m1.py's crude smoke test.
  - `python3 tests/test_m2_login.py` — full login → Join Game → keep-alive
    wire sim (~40 s; the three slow keep-alive scenarios run in parallel
    threads on purpose — the 15 s cadence is the protocol, not us). The
    Join Game codec is checked against the capture's sha256 fingerprint
    (constants at the top of the file — keep in sync with `test_nbt.c`).
  - `python3 tests/test_m3_chunks.py` — chunk streaming on the wire
    (~9 s): the initial 5×5 burst re-parsed byte-exact by an independent
    Python decoder written from `protocol/1.20.1-chunk-data.md` (not
    from the C code — two implementations agreeing is the point), plus
    stream-on-move (delta strips, quiet inside the window), negative
    -coordinate floor deltas, NaN/out-of-range position kills, and the
    structural light invariants (one array per mask bit, full+empty
    masks partitioning a contiguous range from bit 0).
  - `python3 tests/test_m3_stress.py` — real-client robustness (~30 s):
    two concurrent clients get byte-identical bursts; teleport-style
    jumps (>100 blocks) re-center the window fully, and jumping back to
    spawn re-sends the spawn 5×5 byte-identically (the skip-set is the
    previous window only — resends are legal); drift inside the window
    is quiet. **Run this and the chunk suite against a FRESHLY
    RESTARTED server** — any suite that places/breaks blocks (M4b, M5)
    dirties the in-memory overlay for the server's uptime, and the
    chunk suite's byte-exact blob lengths assume pristine terrain.
  - `python3 tests/test_m4_presence.py` — two-client presence: join/leave
    broadcasts (0x3a/0x03 in, 0x39/0x3e out), exact-delta movement relay
    (Pos/PosRot/Rot with the jar's quantization), late joiners, no
    self-relay (~12 s).
  - `python3 tests/test_m4_blocks.py` — break/place wire suite: 0x0a
    broadcast to actor AND peer, the held-block table + stone fallback,
    out-of-reach silence, overlay persistence across re-login (~13 s).
  - `python3 tests/test_m4_chat.py` — chat wire suite: 0x64 echo with
    exact text, trim/drop-empty, JSON escaping round-trip, the two-stage
    readUtf(256) cap matrix (accept/kick boundaries), ChatCommand parse
    (~8 s). Commands carry NO leading slash (the client strips it).
  - `python3 tests/test_m5_inventory.py` — join inventory: the join
    batch is followed by 0x4d{0} + the byte-exact 0x12 (46 slots,
    hotbar wire 36..40), nothing between; placement with no 0x28
    defaults to stone; re-login bytes identical (~1 s).
  - `python3 tests/test_m5_swing.py` — arm-swing relay: hand 0 → peer
    0x04{varint eid, 00}, hand 1 → 03, actor hears nothing, the 250 ms
    state-machine window, bad-hand kick (~5 s).
  - `python3 tests/test_m6_survival.py` — the gamemode config key on a
    scratch survival server: Join Game carries gameMode 0, the join
    batch's 0x3a/0x34 follow, HUD packet order intact; survival_play
    also proves the break-time gate (a 100 ms dig on dirt is rejected
    with a dirt resync, a 1.0 s dig broadcasts air) (~4 s; spins up
    its own server).
  - `python3 tests/test_m6_polish.py` — join/leave notices (vanilla
    translate components, hover cards, never to the joiner), SetEquipment
    relay (join sync + per-switch + empty hand + no self-echo), world
    clock (batch {0,0} intact, then ~1 Hz Update_time at 20 ticks/s —
    the delta invariant, dayTime advances with age, survives /time on
    the server between runs) (~15 s).
  - `python3 tests/test_m6_commands.py` — the command suite (7
    scenarios): /list component shape + join order + privacy, /say
    broadcast + sender echo, /help's five lines, the unknown-command
    and incomplete red pairs, /gamemode's captured 0x34/0x3a/0x64 per
    mode (world-wide 0x3a, private abilities/success) + error pairs,
    /time set/add/query (string tod, world-wide 0x5e, day ==
    daytime//24000) + the captured error shapes (~40 s). Commands
    carry NO leading slash; a leading "/" is stripped for convenience.
  - `python3 tests/test_m3_soak.py [host] [port] [secs] [pid]` —
    OPTIONAL ~5-min soak (not part of the standard suites): random-walk
    client, checks for kicks, duplicate chunks within a window, and RSS
    growth. Last run 2026-12-15: 2543 chunks / 143 re-centers / 0 dups
    / 0 kicks / RSS flat.
  - `tools/validate_prismarine.js` — third-party chunk validation
    (node): logs into a running server, captures one 0x24, parses it
    with freshly written wire walkers, and hands the blob + light
    fields to prismarine-chunk (the reference JS parser behind
    mineflayer). Proves an independent, widely-deployed parser reads
    slopcraft's chunks as the correct flat world — blocks, biome,
    light. Setup: `cd tools && npm install` (package.json pins
    prismarine-chunk); run: `node tools/validate_prismarine.js
    [host] [port]` (defaults 127.0.0.1:25565; server must be
    listening). Last run 2026-12-15: 17/17 checks pass.
  - `python3 tests/test_reference.py` — cross-server conformance: only
    protocol-universal behavior (status/ping shape, offline login, Join
    Game structure, keep-alive framing). Run it against the reference
    vanilla server to validate the test harness itself, then against
    slopcraft to prove we conform (see below). `make test-ref` runs the
    reference-server flavor.
- **Reference vanilla 1.20.1 server** — `testserver/` (gitignored; ~110 MB
  of jar + world + libraries), port 25599, `online-mode=false`,
  `network-compression-threshold=-1`, world `capture`. Manage it with
  `tools/run_testserver.sh start|stop|status` (**currently DOWN** —
  stopped 2026-12-16 after the M5 wire work; start it before running
  `test_reference.py`'s reference flavor. Last validated 2026-12-16:
  `test_reference.py` passed against it and against slopcraft). This is the same server the Join Game capture came from;
  `tests/test_reference.py` uses it as the known-good cross-check. The
  capture artifacts used to live in the repo root — `joingame_full.bin`
  (the 39 KB packet), `dimension_codec.bin` (source for
  `src/dimension_codec.h`), `sequence.json` (full capture) — but were
  deleted in c975d7f (see the capture note above). Regenerate with
  `python3 tools/capture_joingame.py`.
  If `testserver/` is ever missing, re-provision: download the official
  1.20.1 server jar (`curl -o server.jar
  https://piston-data.mojang.com/v1/objects/84194a2f286ef7c14ed7ce0090dba59902951553/server.jar`,
  sha1 `84194a2f...553`), drop it in `testserver/`, set `eula.txt` to
  `eula=true`, copy `server.properties` from the capture notes above
  (port 25599, online-mode=false, compression -1), and run it once.
  Known legal differences from slopcraft, observed in `sequence.json`:
  vanilla omits Set Compression at threshold -1 (we always send it —
  real-client verified both ways), join-sequence ordering differs, and
  vanilla streams chunks after join (so do we since M3 — a 5×5 window
  instead of vanilla's full view distance).
- **Reading NBT** — `python3 tools/nbt2snbt.py` is the canonical binary
  NBT → SNBT converter for captured blobs (dimension codec, Join Game,
  later chunk data): `[file|-] [--skip N] [--pretty] [--hex HEX]`.
  Self-tested (`--selftest`, wired into `make test`) against a synthetic
  blob covering all 13 tag types (the selftest's real-capture case went
  away with the blob in c975d7f; codec fidelity is now the fingerprint
  checks in `tests/test_nbt.c` / `tests/test_m2_login.py`). The old
  ad-hoc parsers kept dying on endianness and list-element-vs-member-tag
  confusion; this one encodes both lessons (and the codec turned out to
  be a six-registry snapshot — trim_pattern, trim_material, chat_type,
  dimension_type, damage_type, worldgen/biome). Don't hand-roll another.
- **Writing NBT (C)** — `src/nbt.h`/`src/nbt.c` is a builder that borrows a
  `wbuf`: named-tag calls (`nbt_string(&n,"name","v")`) plus bare payloads
  (`nbt_pl_*`), compounds (`nbt_compound_begin/_elem_begin/_compound_end`)
  and lists (`nbt_list_begin/_list_begin_elem/_list_end`, or
  `nbt_empty_list`/`nbt_pl_empty_list`). A frame stack tracks open
  compounds/lists and back-patches each list's ELEMENT count (not bytes)
  at `nbt_list_end`; errors are sticky (`n.bad` mirrors wbuf's `oom`),
  writes after failure are no-ops, depth capped at `NBT_MAX_DEPTH` (64).
  `tools/nbt2c.py` turns a bare NBT capture into a C builder function
  (floats shortest-round-trip, strings octal-escaped, arrays as compound
  literals); `--check` diffs a fresh regeneration against the committed
  file (regeneration-time gate — needs the capture blob, which is no
  longer in the tree; drift in the tests is guarded by the golden
  fingerprints instead). The dimension
  codec is the canonical user: `dimension_codec_build(nbt *)` in
  `src/dimension_codec_gen.c` (regenerate with `python3 tools/nbt2c.py
  --out src/dimension_codec_gen.c dimension_codec.bin` — never hand-edit).
  `tests/test_nbt.c` proves byte-exactness two ways: a synthetic blob
  (all 13 tags + empty collections + nested lists + escaping) vs the
  independent Python writer in `nbt2snbt.py` (expected bytes injected by
  `tools/make_nbt_vectors.py`), and the full codec vs the capture's
  golden fingerprint (length + FNV-1a-64 — the blob itself is gone).
- The user's real client reaches the server via the Docker bridge
  (source `172.17.0.1`) and its server-list ping nonce is a monotonic-ms
  value (~4e6 in Dec 2026), i.e. six leading 0x00 bytes on the wire —
  exactly the shape that broke the old VarLong reader.