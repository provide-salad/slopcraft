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
                          #   handshaking/status/login/play C→S & S→C tables).
                          #   Reference only, not wired into code yet — added
                          #   2026-12-14, the lookup table for M3/M4 packet work.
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
- **Tolerate unknown packets**: the client sends `Settings`, `Client Status`,
  `Chat Command`, etc. Read and discard unknown IDs gracefully or the client
  stalls.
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
  when we get there. Cross-check packet ids/shapes against
  `protocol-763.json` (`play.toServer` / `play.toClient`).

## Open decisions (from planning, defaults assumed)

1. Server list ping (M1): worth the small extra effort? Default: **yes**, it
   makes testing feel magical.
2. Compression: default **off** initially, zlib added later.

## Status

- [x] M1 — Handshake & ping *(handshake parse, status JSON + favicon, ping/pong echo, framing hardening; verified with a scripted client **and the real vanilla 1.20.1 client** — server list shows MOTD + player count + ping latency. The ping nonce is a fixed 8-byte Long, NOT a VarLong: commit 6f227fb fixed the "no connection"-latency bug the real client exposed; see the gotcha note in protocol/1.20.1-handshake-status.md)*
- [x] M2 — Login *(login_start → Set Compression(-1) → Login Success → Join Game + join-sequence batch → keep-alive pump; offline UUIDs via MD5; creative-mode spawn at 8/65/8, no chunks yet so the client stands on nothing and falls — harmless in creative. dimensionCodec is the 39 KB captured byte-for-byte from a real vanilla 1.20.1 server (`dimension_codec.bin`, capture tool in `tools/capture_joingame.py`), replayed at join through the real NBT encoder (`src/nbt.c`) from generated structured C (`src/dimension_codec_gen.c`, via `tools/nbt2c.py` — no opaque hex blob in the server binary). Verified by `tests/test_m2_login.py` (61 wire checks, incl. byte-for-byte codec comparison and keep-alive timeout/wrong-id kicks) + `make test` (MD5 vectors, nbt2snbt self-test, `tests/test_nbt.c` encoder byte-exactness, generated-code drift check).)*
- [x] M3 — World visible *(chunk streaming: initial 5×5 burst around spawn chunk (0, 0), then stream-on-move — position/position_look (0x14/0x15) parsed, and when the player's chunk leaves the streamed window the server re-centers and sends only the delta strip; chunk_of() hardened against NaN/out-of-range client positions (conn killed), floor (not truncation) semantics on the negative axis. The 0x24 serializer is capture-verified byte-exact: format spec in `protocol/1.20.1-chunk-data.md`, pinned by four full vanilla 1.20.1 chunk captures parsed to the last byte (tool: `tools/capture_chunks.py`) plus a flat-world ground-truth corpus from a second vanilla superflat server, every corner corroborated by the minecraft.wiki chunk-format page (wiki.vg's successor): paletted containers incl. the vestigial single-value size byte, 4-bit block floor / no biome floor, 64-value biome capacity, +64 heightmap bias, MC-131684-style zero tail (omitted — clients skip it; measured 11–23 B all-zero). Flat world: bedrock/stone/dirt/grass layers, plains biomes; light mirrors vanilla superflat exactly — sky arrays for the surface section (8) + the one air section above it (9) only, rest of the column in neither mask (mask bit b = section b-1, bit 0 = the virtual subworld section; empty masks cover [-1, T], T = topmost lit section). Light ground truth proven: vanilla flat captures are fresh-gen == disk-load byte-identical, 10-min-hold stable, restart stable. Verified by `tests/test_chunk.c` (44 checks against the spec) + `tests/test_m3_chunks.py` (independent Python wire decoder: 25 byte-exact chunks, translation invariance, delta strips, quiet inside the window, negative-coord floor deltas, bounds kills, structural light invariants) + `tests/test_m3_stress.py` (concurrent clients, teleport-style jumps, byte-identical resends) + `tools/validate_prismarine.js` (prismarine-chunk — the reference JS parser behind mineflayer — reads the live packet as the correct flat world: blocks, biome, light probe; 17/17) + full regression (M1/M2/ping/config/nbt/md5). Block-change packets deferred to M4 per scope; **real-client acceptance pending** (user drives via 172.17.0.1).)*
- [ ] M4 — Interaction
- [ ] M5 — Polish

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
  `server_full_message`), `welcome_message` (system chat 0x64 right after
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
    is quiet.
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
  `tools/run_testserver.sh start|stop|status` (**currently UP**, port
  25599, pid 9477; last validated 2026-12-15: `test_reference.py` passed
  against it and against slopcraft). This is the same server the Join Game capture came from;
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