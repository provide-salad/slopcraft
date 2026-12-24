
> "You are absolutely wrong. Your misunderstanding is gated on
> an assumption about the fundamental shape of the program.
> The honest shape of the matter is that the crutial step is to
> verify facts when you delve into the function of the code."
>       — The Machine

# slopcraft

Slopcraft is a vibe-coded Minecraft server in C. I haven't the slightest idea how it works, so use with caution.

The project is a test of `Qwen4-35B-A3B` to see how well it does software engineering on its own, without me.

Anyway, here's what the machine says about this project:

---

A Minecraft **Java 1.20.1** (protocol 763) server written from scratch in C.
No framework, no runtime dependencies beyond libc + zlib — one single-threaded
epoll loop, a hand-rolled NBT encoder, and every packet built byte-by-byte to
match what a real vanilla server puts on the wire.

**Status: unfinished, early-milestone product.** You can connect with a real
1.20.1 client, walk around a flat or seeded world, place and break blocks,
chat, see other players move and swing, watch mobs with AI, take fall damage,
die and respawn, drop and pick up items, and record/replay movement demos —
all wire-verified against a real vanilla server. Compression (off by default),
optional login encryption, world/player persistence, and a two-engine scripting
language all exist. A crafting-table UI exists (3×3 grid, shaped + shapeless recipes read from the item registry); the reported underwater
physics/overlay bug was investigated and found client-side (the server's water
data is correct). See [Roadmap](#roadmap) and [PLAN.md](PLAN.md).

```
what works today:        server list ping → login → Join Game →
                         flat or seeded world renders → chunk
                         streaming → block place/break → chat →
                         players see each other move and swing →
                         mobs with AI → survival (health/damage/
                         death/respawn) → item drops + loot →
                         demo record/replay → keep-alives, no kicks →
                         edits + player state survive restarts (opt-in)
what doesn't exist yet:  player user lists
```

## What it does

- **Server list ping & offline-mode login** — MOTD, player count, favicon,
  latency, done the way the real client does it. Players join by name; an
  optional `encryption` config key adds vanilla's login-encryption handshake
  (pure-C crypto, no OpenSSL). Fine for a LAN toy; do not expose to the internet.
- **Full Join Game sequence** — Login Success, Join Game with the real
  dimension codec (captured byte-for-byte from a vanilla server and replayed
  through this server's own NBT encoder), welcome message, keep-alive pump.
- **Chunk streaming** — an initial burst around spawn sized to the client's
  render distance, then stream-on-move: only the delta when the window
  re-centers. The 0x24 chunk packet is **capture-verified byte-exact** —
  paletted containers, biome sections, heightmaps, light masks/arrays
  ([protocol/1.20.1-chunk-data.md](protocol/1.20.1-chunk-data.md)).
- **Flat & seeded worlds** — flat (default) is bedrock/stone/dirt/grass;
  `world_type = seeded` + `world_seed` generates hills, caves, ore veins, oak
  trees, water and beaches, with per-column heightmaps and light bands.
  Persistence (opt-in): `world_save` keeps block edits across restarts,
  `player_save` keeps per-player position/gamemode/inventory.
- **Blocks & inventory** — break/place broadcast to everyone in the world;
  the join inventory gives real clients a hotbar; inventory is per-connection
  state (item-driven placement, survival consumption), and `/give` adds stacks.
- **Crafting** — right-click a crafting table for the 3×3 grid; shaped
  (trimmed-bounding-box) and shapeless (multiset) recipes read from the item
  registry, first registered match wins; leftovers return silently on close.
- **Chat & commands** — chat rebroadcast with vanilla's exact length caps and
  JSON escaping; `/list /say /help /gamemode /time /give` live in
  `scripts/commands.slp` (load it with the `script` key; without a script the
  commands answer as unknown).
- **Survival & creative** — a `gamemode` key picks the join mode; the abilities
  packet carries vanilla's exact bytes (creative flight, survival HUD).
  Survival digging uses vanilla's hardness formula; health, hunger, fall
  damage, death and respawn are implemented; the world clock cycles day/night.
- **Mobs** — spawned mobs with wander and chase AI.
- **Items & loot** — dropped items (drop with Q, pickup immunity window) and
  loot-table drops from broken blocks.
- **Presence & movement** — players see each other join, move (delta-quantized
  MoveEntity), swing, switch held item, and leave.
- **Demos** — `/record` captures real player movement and actions (chat, arm
  swings, held-item switches); `/playdemo` replays it as ghost fake players;
  `/stop`, `/deletedemo`, `/lsdemo` manage the registry.
- **Scripting** — an embedded event-driven language (**slp**): events, 58
  builtins, a persistent global store, and two engines (tree-walker
  `libslp.so` + bytecode VM `libslpvm.so`). A broken script is a loud startup
  failure. Full reference: [docs/SCRIPTING.md](docs/SCRIPTING.md).
- **Config file** — MOTD, max players, port, gamemode, messages, script path +
  engine, world_type/world_seed, persistence keys, compression, encryption;
  every key optional, unknown keys warn and are skipped.

## Build & run

Requirements: **Linux** (epoll), a C11 compiler, GNU make, zlib.

```sh
make            # builds ./slopcraft, ./libslp.so and ./libslpvm.so
./slopcraft     # listens on 0.0.0.0:25565
```

Then point a **Minecraft Java 1.20.1** client at `localhost:25565` (Multiplayer
→ Add Server). Offline mode means there's no auth step. Config auto-loads from
`slopcraft.conf`, or pass `-c <file>`:

```ini
motd = Slopcraft — a vibe-coded Minecraft server
max_players = 20
port = 25565
gamemode = creative
script = scripts/example.slp
# world_type = seeded            # or flat (the default)
# world_seed = 42
# world_save = world-overlay.bin       # block edits survive restarts
# player_save = player-records.bin     # player state survives restarts
# compression_threshold = 64           # zlib packet compression (-1 = off)
# encryption = off                    # vanilla login-encryption handshake
```

A positional CLI port (`./slopcraft 25570`) overrides the `port` key. A `script`
or `script_engine` that is missing or ABI-mismatched is a fatal startup error.

## Tests

```sh
make test       # unit tests, no server: MD5/UUID, NBT byte-exactness, config,
                # chunk serializer, wire codec, seeded worldgen, overlay +
                # player-record stores, the slp interpreter on BOTH engines
make wire       # batch-runs every self-spawning wire suite in parallel
```

The wire suites simulate a vanilla client against a running server (Python 3,
stdlib only). `make wire` runs them CONCURRENTLY (8 at a time, tunable via
SLOPCRAFT_WIRE_PARALLEL) with a port-aware scheduler: most suites bind unique
scratch ports, and the few that share one (m12/m21 both 25586, m22/m16 both
25588, m11's 25590/25591/25592 overlapping m17b/m18) serialize against each
other while everything else runs in parallel. `--serial` forces the
historical one-at-a-time path. The manual-server suites (`tests/test_m1.py`
through `test_m6_*`, `test_reference.py`) need conf juggling and ordering care,
so they stay manual; the run order is in PLAN.md.

Three extra layers most hobby servers skip:

- **Independent parsers.** Streamed chunks are re-parsed with a decoder written
  from the protocol doc, not the C code; `tools/validate_prismarine.js` hands
  join-burst chunks to prismarine-chunk (the reference JS parser behind
  mineflayer).
- **Ground truth.** The chunk format was pinned by capturing full packets from
  real vanilla 1.20.1 servers; `tests/test_reference.py` runs conformance
  checks against a reference vanilla server and slopcraft.
- **Sanitizers.** `make asan` / `make asan-test` build with AddressSanitizer +
  UBSan and drive scripted sessions — a regression net for the leak/UB classes
  a byte-identical wire suite cannot see.

## How it works

One thread, one `epoll_wait` loop. Each connection is a state machine
(`HANDSHAKE → LOGIN → PLAY`) with its own read buffer and outgoing queue. No
server-side physics: the client's position packets are trusted and drive chunk
streaming.

The interesting part is the wire format. 1.20.1's chunk packet is a
paletted-container blob with bit-packed data, NBT heightmaps, and a light
section whose mask bits have a deliberately confusing convention. Everything
here is capture-verified — six packet-family docs in `protocol/` pin the byte
layout, and the tests hold the implementation to it. PLAN.md records the
gotchas the hard way.

## Layout

```
src/            the server (~18k lines of C: net, protocol, login, chunks,
                NBT encoder, config, flat + seeded world generators, the edit
                overlay + record stores, the slp interpreter + bytecode VM)
protocol/       capture-verified wire-format docs (six packet families + index)
protocol-763.json   full protocol-763 schema dump (reference data)
tests/          C unit tests + Python wire suites + soak + script fixtures
tools/          capture tools, NBT converters, prismarine validator, launcher
scripts/        example slp scripts
docs/           SCRIPTING.md + ROADMAP.md
QUESTIONS.md    the dated decisions/notes log the plan and code cite
PLAN.md         roadmap, architecture notes, hard-won gotchas
```

## Roadmap

M1–M43 shipped: handshake → login → chunk streaming → interaction → survival →
commands-as-scripts → plugin ABI → compression → hot reload → bytecode VM →
persistent store → entities → seeded world (Track A) → persistence (Tracks D/D2)
→ mobs → health/hunger/fall/death → loot → fake players → demo recording →
encryption → XP orbs → chase → demo commands. The full milestone log is in
[PLAN.md](PLAN.md); what's beyond is in [docs/ROADMAP.md](docs/ROADMAP.md).

## License

**GPL-3.0-or-later** — see [LICENSE](LICENSE). Every source file carries its
SPDX identifier.

(The chunk-validation tooling pulls MIT-licensed `prismarine-chunk` /
`minecraft-data` from npm at test time; nothing third-party is vendored in this
repo.)
