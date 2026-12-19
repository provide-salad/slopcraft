
> "You are absolutely wrong. Your misunderstanding is gated on
> an assumption about the fundamental shape of the program.
> The honest shape of the matter is that the crutial step is to
> verify facts when you delve into the function of the code."
>       — The Machine

# slopcraft

Slopcraft is a vibe-coded Minecraft server in C. I haven't the slightest idea how it works.

The project is a test of `Qwen4-35B-A3B` to see how well it does software engineering on its own, without me.

Anyway, here's what the machine says about this project:

---

A Minecraft **Java 1.20.1** (protocol 763) server written from scratch in C.
No framework, no runtime dependencies beyond libc — one single-threaded
epoll loop, a hand-rolled NBT encoder, and every packet built byte-by-byte
to match what a real vanilla server puts on the wire.

**Status: unfinished, early-milestone product.** You can connect with a
real 1.20.1 client, walk around a flat world, place and break blocks,
chat, and see other players move — all of it wire-verified against a
real vanilla server. Persistence, compression, and everything but
offline-mode auth don't exist yet. See [Roadmap](#roadmap) and
[PLAN.md](PLAN.md).

```
what works today:        server list ping → login → Join Game →
                         flat world renders → chunk streaming while
                         you move → block place/break (real clients
                         too — the join inventory fills the hotbar) →
                         chat → players see each other move and swing →
                         keep-alives, no kicks
what doesn't exist yet:  persistence, compression, mobs/entities,
                         crafting, anything but offline-mode auth
```

## What it does

- **Server list ping** — MOTD, player count, favicon, latency, done the
  way the real client does it (verified against an actual 1.20.1 client).
- **Offline-mode login** — no Microsoft auth, no encryption, no OpenSSL.
  Players join by name. (Fine for a LAN toy; do not expose to the internet.)
- **Full Join Game sequence** — Set Compression, Login Success, Join Game
  with the real dimension codec (captured byte-for-byte from a vanilla
  1.20.1 server and replayed through this server's own NBT encoder),
  join-sequence batch, welcome message, keep-alive pump.
- **Chunk streaming** — an initial chunk burst around spawn sized to the
  client's render distance (its Client Information packet; a 5×5 default
  until the client says otherwise, capped at the view distance Join Game
  advertises), then stream-on-move: when the player's chunk leaves the
  streamed window the server re-centers and sends only the delta. The 0x24
  chunk packet is **capture-verified byte-exact** against real vanilla
  traffic — paletted containers, biome sections, heightmaps, and the light
  masks/arrays, down to the ignorable zero tail (see
  [protocol/1.20.1-chunk-data.md](protocol/1.20.1-chunk-data.md)).
- **Flat world** — bedrock/stone/dirt/grass layers, plains biomes,
  generated procedurally at send time; no persistence yet.
- **Blocks** — break and place, broadcast to everyone in the world
  (edits ride a sparse overlay applied before chunk serialization, so
  re-sends stay byte-exact). Join inventory (SetCarriedItem +
  ContainerSetContent) gives real clients a hotbar to place with;
  since M6 the inventory is per-connection state — placement reads
  the held stack (item-driven, consumed in survival), and `/give`
  modifies it at runtime.
- **Chat** — player chat rebroadcast as system chat, with vanilla's
  exact two-stage length caps and JSON escaping.
- **Commands** — `/list`, `/say`, `/help`, `/gamemode`, `/time`
  (set/add/query), `/give` (target/item/count, vanilla's captured
  shapes), with vanilla's captured reply components and all
  four of brigadier's error-pair shapes. `/gamemode` switches the
  world between survival and creative at runtime; `/time` moves the
  day/night clock for everyone; `/give` fills the per-connection
  inventory (merge-first, hotbar-then-main) with one SetSlot delta
  per changed slot.
- **Survival & creative** — a `gamemode` config key picks the join
  mode; the abilities packet carries vanilla's exact captured bytes,
  so creative flight works (double-tap jump) and survival gets the
  health/hunger HUD. Survival digging is server-validated with
  vanilla's hardness formula — blocks take their real break time
  (stone 7.5 s by hand), creative stays instant. The world clock runs
  at vanilla's 20 ticks/s and the sky cycles day and night.
- **Presence & movement** — players see each other join, move (the
  jar's delta-quantized MoveEntity packets), swing their arm, and
  leave; joins/leaves broadcast vanilla-shaped translate notices
  (hover cards, click-to-`/tell`), and each player's held item is
  relayed as they switch hotbar slots.
- **Scripting** — an embedded event-driven language (**slp**) for
  server logic: `on join(p) { say("welcome, " + p.name) }`, chat bots,
  command responders, block watchers, a once-per-second tick. The
  interpreter is pure C11 (no deps, no libm) and talks to the server
  only through a callback table; scripts get 18 builtins (say/msg/give/
  teleport/setblock/kick/…), read-only player fields, and a persistent
  global store with hard memory caps. A broken script is a loud startup
  failure, a buggy handler is a logged skip — the server never goes
  down because of one. Full reference:
  [docs/SCRIPTING.md](docs/SCRIPTING.md), tour:
  [scripts/example.slp](scripts/example.slp).
- **Config file** — MOTD, max players (enforced at login), listen port,
  gamemode, welcome and server-full messages, script path;
  JSON-escaped on the way out.

## Build & run

Requirements: **Linux** (epoll), a C11 compiler (gcc/clang), GNU make.
That's the whole list — the server links nothing but libc.

```sh
make            # builds ./slopcraft
./slopcraft     # listens on 0.0.0.0:25565
```

Then point a **Minecraft Java 1.20.1** client at it: Multiplayer → Add
Server → `localhost:25565` (or your machine's address). Offline mode
means there's no auth step — you're in.

`make run` is the same thing. Config is auto-loaded from
`slopcraft.conf` in the working directory, or pass `-c <file>`:

```ini
motd = Slopcraft — a vibe-coded Minecraft server
max_players = 20
port = 25565
welcome_message = Welcome to Slopcraft! An infinite flat world awaits.
server_full_message = The server is full, come back later!
script = scripts/example.slp
```

Every key is optional; unknown keys warn and are skipped. A positional
CLI port (`./slopcraft 25570`) overrides the `port` key. A `script` key
that names an unloadable file is a fatal startup error (see
[docs/SCRIPTING.md](docs/SCRIPTING.md)).

## Tests

Unit tests need no server:

```sh
make test       # MD5/UUID vectors, NBT encoder byte-exactness,
                # config parser, chunk serializer spec checks,
                # the slp scripting interpreter (mock-host suite)
```

The wire suites simulate a vanilla client against a running server
(Python 3, stdlib only):

```sh
./slopcraft &
python3 tests/test_m1.py           # handshake, status JSON, ping/pong
python3 tests/test_faithful_ping.py # server-list ping, real-client style
python3 tests/test_m2_login.py     # full login -> Join Game -> keep-alive
python3 tests/test_m3_chunks.py    # chunk streaming, byte-exact re-parse
python3 tests/test_m3_stress.py    # concurrent clients, teleport jumps
python3 tests/test_m4_presence.py  # join/leave broadcasts, movement relay
python3 tests/test_m4_blocks.py    # break/place wire semantics
python3 tests/test_m4_chat.py      # chat echo, caps, JSON escaping
python3 tests/test_m5_inventory.py # join inventory byte-exactness
python3 tests/test_m5_swing.py     # arm-swing relay + rate window
python3 tests/test_m6_survival.py  # gamemode config key (scratch server)
python3 tests/test_m6_polish.py    # notices, held-item relay, world clock
python3 tests/test_m6_commands.py  # /list /say /help /gamemode /time
python3 tests/test_m6_give.py     # /give + per-conn inventory + consumption
python3 tests/test_script.py      # slp scripting on the wire (spawns its own server)
python3 tests/test_m3_soak.py      # optional 5-min random-walk soak
```

(Restart the server between the block-placing suites and the chunk
suite — the chunk byte-exactness checks assume pristine terrain.)

Two extra layers most hobby servers skip:

- **Independent parsers.** `tests/test_m3_chunks.py` re-parses every
  streamed chunk with a decoder written from the protocol doc, not from
  the C code. `tools/validate_prismarine.js` (needs node; `cd tools &&
  npm install`) feeds a live chunk to **prismarine-chunk** — the reference
  JS parser behind mineflayer — and checks it reads slopcraft's world
  back correctly: blocks, biome, sky light.
- **Ground truth.** The chunk format was pinned by capturing full packets
  from real vanilla 1.20.1 servers (`tools/capture_chunks.py`) and
  cross-checking the light model against a second vanilla superflat
  server. `tests/test_reference.py` runs protocol-universal conformance
  checks against both a reference vanilla server and slopcraft.

## How it works

One thread, one `epoll_wait` loop. Each connection is a state machine
(`HANDSHAKE → LOGIN → PLAY`) with its own read buffer (TCP is a stream;
packets split and coalesce) and an outgoing queue flushed on `EPOLLOUT`.
No server-side physics: the client's position packets are trusted and
drive chunk streaming.

The interesting part is the wire format. 1.20.1's chunk packet is a
paletted-container blob with bit-packed block/biome data, NBT heightmaps,
and a light section whose mask bits have a deliberately confusing
convention (bit 0 is a *virtual* section below the world). Everything
here is capture-verified — two protocol docs in `protocol/` pin the
byte layout with the evidence, and the tests hold the implementation to
it. `PLAN.md` records the gotchas the hard way (each one found via a
real client or a real capture).

## Layout

```
src/            the server (~9k lines of C: net, protocol, login, chunks,
                NBT encoder, config, flat world, the slp script interpreter)
protocol/       capture-verified wire-format docs (chunk data, ping/status)
protocol-763.json   full protocol-763 schema dump (reference data)
tests/          C unit tests + Python wire suites + soak + script fixtures
tools/          capture tools, NBT converters, prismarine validator,
                reference-server launcher
scripts/        example slp scripts
docs/           the slp language reference (SCRIPTING.md)
PLAN.md         roadmap, architecture notes, hard-won gotchas
```

## Roadmap

| Milestone | What | Status |
|---|---|---|
| M1 | Handshake & server-list ping | ✅ done, real-client verified |
| M2 | Login: Join Game, keep-alive, no kicks | ✅ done, real-client verified |
| M3 | World visible: chunk streaming, byte-exact 0x24 | ✅ done, capture-verified |
| M4 | Interaction: block place/break, chat, movement sync | ✅ done, wire-verified |
| M5 | Polish: join inventory, port config, arm-swing relay | ✅ done (cracks/chat-sessions deferred) |
| M6 | Survival: gamemode config, commands, world clock, vanilla abilities, /give + inventory | ✅ done (0x35 chat deferred) |
| M7 | Scripting: the slp language — events, builtins, persistent globals, safety nets | ✅ done (no hot reload, no user lists) |

## License

**GPL-3.0-or-later** — see [LICENSE](LICENSE). Every source file carries
its SPDX identifier.

(The chunk-validation tooling pulls MIT-licensed `prismarine-chunk` /
`minecraft-data` from npm at test time; nothing third-party is vendored
in this repo.)
