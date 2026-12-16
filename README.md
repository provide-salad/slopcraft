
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
real 1.20.1 client and walk around a flat world; you can't yet do almost
anything else. See [Roadmap](#roadmap) and [PLAN.md](PLAN.md).

```
what works today:        server list ping → login → Join Game →
                         flat world renders → chunk streaming while
                         you move → keep-alives, no kicks
what doesn't exist yet:  block place/break, chat, movement sync
                         between players, persistence, compression,
                         anything but offline-mode auth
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
- **Chunk streaming** — an initial 5×5 chunk burst around spawn, then
  stream-on-move: when the player's chunk leaves the streamed window the
  server re-centers and sends only the delta. The 0x24 chunk packet is
  **capture-verified byte-exact** against real vanilla traffic — paletted
  containers, biome sections, heightmaps, and the light masks/arrays,
  down to the ignorable zero tail (see
  [protocol/1.20.1-chunk-data.md](protocol/1.20.1-chunk-data.md)).
- **Flat world** — bedrock/stone/dirt/grass layers, plains biomes,
  generated procedurally at send time; no persistence yet.
- **Config file** — MOTD, max players (enforced at login), welcome and
  server-full messages; JSON-escaped on the way out.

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
welcome_message = Welcome to Slopcraft! An infinite flat world awaits.
server_full_message = The server is full, come back later!
```

Every key is optional; unknown keys warn and are skipped.

## Tests

Unit tests need no server:

```sh
make test       # MD5/UUID vectors, NBT encoder byte-exactness,
                # config parser, chunk serializer spec checks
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
python3 tests/test_m3_soak.py      # optional 5-min random-walk soak
```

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
src/            the server (~6k lines of C: net, protocol, login, chunks,
                NBT encoder, config, flat world)
protocol/       capture-verified wire-format docs (chunk data, ping/status)
protocol-763.json   full protocol-763 schema dump (reference data)
tests/          C unit tests + Python wire suites + soak
tools/          capture tools, NBT converters, prismarine validator,
                reference-server launcher
PLAN.md         roadmap, architecture notes, hard-won gotchas
```

## Roadmap

| Milestone | What | Status |
|---|---|---|
| M1 | Handshake & server-list ping | ✅ done, real-client verified |
| M2 | Login: Join Game, keep-alive, no kicks | ✅ done, real-client verified |
| M3 | World visible: chunk streaming, byte-exact 0x24 | ✅ done, capture-verified |
| M4 | Interaction: block place/break, chat, movement sync | next |
| M5 | Polish: clean disconnects, multi-player, port/world-seed config | planned |

## License

**GPL-3.0-or-later** — see [LICENSE](LICENSE). Every source file carries
its SPDX identifier.

(The chunk-validation tooling pulls MIT-licensed `prismarine-chunk` /
`minecraft-data` from npm at test time; nothing third-party is vendored
in this repo.)
