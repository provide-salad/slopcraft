# The slp scripting language

Slopcraft can run a small event-driven script — **slp** — that controls
server logic: welcome messages, chat bots, command responders, world
edits. The interpreter (`src/script.c`) is pure C11 with no server
knowledge; every action a script can ask for goes through a callback
table (`slp_host`) implemented in `src/packets.c`. That split keeps the
language unit-testable (`tests/test_script.c` runs the whole language
against a mock host — 337 checks on the tree-walker, 362 on the bytecode
VM) and all wire knowledge in one place. The wire shapes behind every
hook are documented in `protocol/` — see [The wire behind the
hooks](#the-wire-behind-the-hooks). Since M9 the
interpreter also builds as a dlopen(3) **plugin** (libslp.so — see
[The engine is a plugin](#the-engine-is-a-plugin)); the source, the
split, and the unit tests are unchanged by that.

## Enabling it

Add a `script` key to `slopcraft.conf`:

```
script = scripts/example.slp
```

and restart. The path is relative to the server's working directory.
The file is loaded **once at startup**:

- the **engine** is dlopen(3)ed first (M9 — see
  [The engine is a plugin](#the-engine-is-a-plugin)); a missing or
  ABI-mismatched engine is a fatal startup error like everything
  below;
- a script that fails to parse, or a missing file, is a **fatal startup
  error** — the server exits non-zero and logs why (a silently disabled
  script is worse than a loud failure);
- script changes need **no restart** since M12 — edit the file, then
  SIGHUP / `/reload` / `reload()` (see
  [Hot reload](#hot-reload-m12)); startup failures stay fatal;
- with no `script` key, every hook is a no-op: zero behavior change
  (and no engine is ever dlopen'd).

`scripts/example.slp` is a commented tour of the language; the
integration suite (`tests/test_script.py`) runs
`tests/fixtures/script_test.slp` against a real server.

`scripts/commands.slp` is the second shipped script: the whole M6
command table (`/list` `/say` `/help` `/time` `/gamemode` `/give`)
ported to slp, claiming exactly those six commands and falling
through for everything else (see [Claiming
commands](#claiming-commands)). Since M18 the script also DECLARES
those same six names at the top level (`declare_command`), so every
join carries a declare_commands (play 0x10) advertising them for the
client's tab-completion — registration is metadata-only, behavior
stays in the claim hook. It is opt-in like every script — and
since M10 it is the ONLY implementation of those six commands (C's
were deleted): with no `script` key they answer with the
unknown-command pair. The M6 wire suites run against
`make run-scripted` for this reason.

## The engine is a plugin

Since M9 the interpreter is **not linked into the server binary**:
`make` builds it as **libslp.so**, exporting exactly one symbol —
`slp_api_v1`, a struct of {abi version, struct size, function
pointers} covering the two loaders, the `reload` member (M12), the
nine event hooks (claim-returning `command` and `status` included), and the
`slp_host` typedef the engine calls through (M12 grew that table with
`request_reload`, M14 with `get_block` — the read path behind the
`getBlock` builtin — and M15 with the five store callbacks behind the
`save`/`load`/`save_at`/`load_at` builtins, which put the abi at 4;
M16 added the `chunk_load` hook to the api struct — bridge→engine
direction, the host table untouched — which put the abi at 5; M17 grew
the host table with `entity_find` (the registry behind `entity(id)`)
and `teleport_face` (the rotation-explicit 0x3c behind
`teleport_face`), which put the abi at 6; M17b grew the host table with
`spawn_entity` (the capture-proven 0x01 spawn broadcast behind the
`spawn` builtin), which put the abi at 7; M18 grew it with
`declare_command` (the registration behind the `declare_command`
builtin) and `cmd_tree_reset` (the per-load tree wipe `init_mem`
performs before re-running top-level code), which put the abi at 8 —
`sizeof(slp_host)` 224 → 240; M19 grew it with the four recipe
registration callbacks `declare_shapeless`/`declare_shaped`/
`declare_smelting`/`declare_stonecutting` (the declare_recipes wire
behind the matching builtins) and `recipe_reset` (the per-load recipe
wipe `init_mem` performs, mirroring `cmd_tree_reset`), which put the
abi at 9 — `sizeof(slp_host)` 240 → 280; M23 grew it with
`destroy_entity` (the mob-registry removal behind the `destroy`
builtin — M17b's `spawn` now records every mob, and `destroy_entity`
removes it via RemoveEntities 0x3e), which put the abi at 10 —
`sizeof(slp_host)` 280 → 288; M32 added the `status` hook to the api
struct (the claim-returning hook behind the `on status` event) —
bridge→engine direction, the host table untouched — which put the abi
at 11 — `sizeof(slp_api)` 104 → 112;
`src/slp_api.h`; the bridge
the binary links instead is `src/script_engine.c`). Since M13 there are
**two engine builds** —
`libslp.so` (the tree-walker, the default) and `libslpvm.so` (the
bytecode VM) — both exports of this same symbol; see
[Two engines](#two-engines-tree-walker-and-bytecode-vm-m13).

When a config has a `script` key, startup dlopen(3)s the engine —
default `libslp.so`, resolved next to the binary via its `$ORIGIN`
run path (dlopen does not search the working directory); override
with the `script_engine` key, whose value follows the same path rules
as the script key. Then it dlsyms `slp_api_v1` and checks **abi,
struct size, and host-table size** against the server's own headers.

Every failure is the loud startup error the script load already was —
missing engine, missing symbol, abi/struct/host-size mismatch: the
server exits non-zero and logs which numbers disagreed. A stale .so is
a startup error, not heap corruption — the engine reads `struct conn`
fields directly, so a `net.h` layout change rides the same
`SLP_ABI_VERSION` bump, and a `slp_host` that grows between builds is
caught by the host-size check even if nobody bumped the version.
`tests/test_m9_plugin.py` pins all of it, including a fixture engine
that lies about every number.

Two boundaries worth remembering:

- `script_engine` **without** a `script` key is never dlopen'd — the
  engine is a script-time concern only;
- the unit tests stay **static**: `tests/test_script.c` compiles
  `src/script.c` directly (same source, mock host). The .so path is
  integration-only, covered by the wire suites against a
  dlopen-loaded server.

## A first script

```
on join(p) {
    say("welcome, " + p.name)
    msg(p, "you are player #" + p.id)
}

on chat(p, message) {
    if (contains(message, "!ping")) {
        msg(p, "pong")
    }
}
```

Statements end at a newline or `;`. Comments run from `#` or `//` to
end of line. **Expressions never span newlines** — build long values in
intermediate variables.

## Events

`on <event>(params) { ... }` subscribes a handler. Several handlers may
subscribe to one event; they run in **source order**.

| Event | Parameters | Fires when |
|---|---|---|
| `join(p)` | the player | the join flow completed (presence, chunks, everything) |
| `leave(p)` | the player | a joined player is being torn down |
| `chat(p, message)` | player, trimmed text | a player sent a chat message |
| `command(p, command)` | player, command text | a player ran `/command` (no leading slash; fires **before** C's dispatcher — see [Claiming commands](#claiming-commands)) |
| `place(p, x, y, z, block)` | player, coords, block name | a block was placed |
| `break(p, x, y, z, block)` | player, coords, `"air"` | a block was broken (the broken block is always air) |
| `chunk_load(p, x, z)` | player, chunk x, chunk z | a chunk column is being streamed to the player **for the first time** (M16 — see [Chunk loads](#chunk-loads-m16)) |
| `status()` | — | a server-list status request arrived (STATUS 0x00) — a handler returning a string **claims** the status JSON response (M32 — see [Status claims](#status-claims-m32)) |
| `tick()` | — | at most once per second (server clock) |

A handler that errors is logged (`[script] file:line: message`) and
**skipped** — the server, the connection, and the other handlers keep
running.

### Chunk loads (M16)

`chunk_load(p, x, z)` fires from the streaming path for every chunk
column that goes out on the wire for a player **for the first time**:
the initial join burst is the whole window (5x5 at the default render
distance), and every later re-center fires only the columns the
previous window didn't already cover — columns already streamed never
re-fire. `x`/`z` are **chunk** coordinates (`floor(block / 16)`), not
block coordinates.

The event fires **before** the chunk data is built, which is the whole
point: a handler that `setblock`s inside it edits the world before the
column is serialized, so the edit **rides the chunk** to the client
(the chunk packet on the wire carries it — `tests/test_m16_chunk_load.py`
pins this byte-for-byte on both engines). A handler error fails open
like every event: it is logged, and the burst continues.

One quirk, documented rather than fixed: inside a `leave` handler the
leaving player is **still in `players`** (the hook runs from the
teardown path, before the connection is unlinked; whether it counts
depends on whether it is already marked dead). Filter by `p.name` if
that matters.

### Claiming commands

`on command(p, c)` fires **before** C's command dispatcher, with the
command text and no leading slash. The handler's return value decides
the command's fate:

- returning the boolean **`true`** claims the command — C's
  dispatcher is **skipped**;
- returning `false`, `nil`, or anything else — or **erroring** — lets
  the command fall through to C.

All subscribed handlers run in **source order**; any one of them
returning strict `true` claims the command. If a handler errors, the
later handlers are skipped, but claims made before the error still
count.

Since M10 C's dispatcher has no built-ins left: the six commands
(`/list` `/say` `/help` `/time` `/gamemode` `/give`) exist ONLY in
`scripts/commands.slp`, and an unclaimed command falls through to the
unknown-command pair. So fail-open now means "the command does not
exist": a buggy handler disables ITSELF, never the server (there is no
second implementation to fall back to). Only strict `true` claims:
`1`, `"yes"`, and `0` do not.

### Status claims (M32)

`on status()` fires from the STATUS state's packet handler on **every**
server-list status request — before the response is built. There is no
player parameter: a status connection is not a player (no name, no
entity id), and the event carries no arguments.

The claim is the response JSON:

- returning a **string** claims the status response — the bridge
  validates it as JSON and, when valid, sends it **verbatim** as the
  STATUS 0x00 response payload. The server list then shows exactly
  what the script returned: MOTD, version, player counts, favicon —
  everything;
- returning anything else — `nil`, a number, a boolean — or
  **erroring**, or having no `status` handler at all — claims nothing,
  and the built-in default JSON serves: byte-for-byte what M1..M31
  served.

All subscribed handlers run in **source order**; the **first** string
claim wins — a later handler's string never overwrites it (both still
run). An error after a claim leaves the claim standing; an error before
any claim fails open — the command event's semantics, exactly.

Fail-open, loudly: an invalid-JSON claim is **logged** ("invalid status
JSON") and the default serves — a script string bug never reaches a
client (the `chat_raw` precedent). A claim of `SLP_STATUS_CLAIM_CAP`
(16384) bytes or more is refused the same way: the engine's claim
buffer is that size, and a truncated JSON must never go on the wire.

The ping that follows the status response (STATUS 0x01, the nonce
echo) stays in C: mechanical, byte-exact, nothing a script can own.
The hook fires per status request, and globals persist across events —
a script can vary the response between requests.

Tests: `tests/test_m32_status.py` pins the default byte-exactly (no
script) and the claimed JSON verbatim on **both engines**, plus the
invalid-claim and non-string fall-open paths; `tests/test_script.c`
covers the claim machinery itself (first claim wins, errors, the cap).

## Values and types

| Type | Notes |
|---|---|
| `number` | one double. Prints without a decimal point when whole (`3`, not `3.0`), else 10 significant digits |
| `string` | NUL-terminated; `+` concatenates (numbers coerce, booleans/nil do not) |
| `true` / `false` | |
| `nil` | the absence of a value |
| `player` | a connection; see fields below. Read-only — you can't set fields |
| `list` | `players` (read-only, rebuilt per dispatch) plus the values `split()` and `items()` return — read-only, and they cannot be stored in globals |

**Truthiness is Lua-style: only `nil` and `false` are falsy.** `0` and
`""` are **truthy**.

Equality (`==`, `!=`) is same-type-only: `1 == "1"` is `false`,
`nil == false` is `false`. Players compare by identity.

## Variables and scope

- A function's **parameters are locals** — they shadow globals inside
  the function and die with the call.
- **Everything else is global**: assigning to a name no parameter
  shadows creates (or updates) a global that **persists across
  events**. Top-level statements run exactly once, at load — that's
  where scripts initialize state:

  ```
  greetings = 0
  on join(p) {
      greetings = greetings + 1
      say("join #" + greetings)
  }
  ```

- Builtins, function names, and `players` cannot be assigned to.
- Lists cannot be stored in globals (the only list dies with the
  dispatch; storing it would dangle).

## Operators

Precedence, loosest to tightest:

```
||  &&                 (short-circuit; result is a boolean)
==  !=  <  >  <=  >=
+   -
*   /   %
unary:  !  -
postfix:  f[x]  f.field  f(args)
```

- `< > <= >=` need numbers on both sides.
- `+` adds numbers or concatenates when either side is a string.
- `%` needs whole numbers (no floating modulo in v1).
- Division by zero is an error, not infinity.
- `!` is logical NOT (truthiness above).

## Control flow

```
if (cond) { ... } else if (cond) { ... } else { ... }
while (cond) { ... }     # break, continue
return expr              # or bare `return`
```

`break`/`continue` inside a function (not inside a loop in that
function) is an error.

## Functions

```
fn fib(n) {
    if (n < 2) { return n }
    return fib(n-1) + fib(n-2)
}
```

- Top level only (no nested `fn`).
- Forward references work: a function may call one defined later.
- Duplicate names, duplicate parameters, and redefining builtins are
  parse errors.
- Arity is strict: calling with the wrong number of arguments is an
  error.
- A function with no `return` (or a bare `return`) yields `nil`.
- Recursion is bounded at 1000 frames.

## Builtins

| Call | Result |
|---|---|
| `say(text)` | system chat (no `<name>` prefix) to **every** joined player |
| `msg(player, text)` | system chat to **one** player |
| `give(player, item, count)` | the give CORE (registry + placement + held-slot resync — the same code the script's `/give` rides); unknown items and counts outside 1-6400 are loud script errors |
| `gamemode(player, mode)` | the gamemode CORE (the captured vanilla wire: 0x34 abilities + world-wide 0x3a + 0x1f game_state_change + a second 0x34, NO success chat); mode is 0-3 or a name (`"creative"`, ...) |
| `teleport(player, x, y, z)` | move a player (0x3c + server-side position) |
| `teleport_face(player, x, y, z, yaw, pitch)` | move a player AND set its facing (0x3c carrying explicit yaw/pitch in degrees, + server-side position and facing). The one proven wire that re-orients a player's OWN client — a look packet only relays to others, so this is the script's handle on facing (M17). Target-only, like vanilla `/tp`: viewers learn the new facing from the player's next look packet |
| `entity(id)` | the player value for the live joined entity carrying this `entity_id` (the AddPlayer id), or **nil** when none does (M17). The registry IS the joined-player list — `entity(id)` and `players[i]` agree on who exists. It stays player-only in M17b v1: a spawned mob's id does not resolve through it (resolving spawned mobs is the follow-up) |
| `spawn(type, x, y, z)` | broadcast a spawn_entity (play 0x01) for a non-player entity of registry `type` at (x, y, z) to every joined player, and return the entity id the clients track it by (M17b). The wire is the capture-proven 1.20.1 shape `{entityId, UUID, type, x/y/z, pitch/yaw/headPitch, objectData, velocity}`; rotation/objectData/velocity go out zeroed in v1 (position + type only). `type` is a plain non-negative int in int32 range — the vanilla entity-registry id (the human label table is a follow-up) |
| `destroy(entity_id)` | remove a spawned mob (M23). `entity_id` is the id `spawn` returned. The mob is found in the server's mob registry (every `spawn` is recorded since M23); when found, RemoveEntities (play 0x3e: `{varint count, varint ids[]}`, one id per packet — the capture-proven mob-despawn wire) goes to every joined player and the mob is forgotten. Returns **true** when the mob was removed, **false** when no mob carries that id (a player id, an already-destroyed id, or a never-spawned id) — a plain false, not a loud error (the same "not found" convention as `entity()`/`load()`) |
| `declare_command(name, description)` | register a named command in the server's command tree (M18). Every joining player is sent a declare_commands (play 0x10) advertising it — a type-0 root plus one type-1 literal per command, each literal flagged `has_command` (the literal is the terminal executable node). `description` is **server-side metadata**: the 763 wire format carries no description field, so it is stored for the script's own help/logging and never goes on the wire. Per-command **behavior** stays in the M8 claim hook (`on command(p, c)` returning true claims) — registration is metadata-only. A duplicate name or an empty name aborts the load loudly (a duplicate literal would crash the client's brigadier tree). Call it at the top level (it runs at load); the engine wipes the tree on every load/reload, so a reload never stacks the old script's commands |
| `declare_shapeless(id, category, ingredients, result, count)` | register a shapeless crafting recipe (M19). `ingredients` is a whitespace-separated list of item **names** (the `/give`/`items()` vocabulary) — slp has no array literals, so a list is encoded as a string; each name resolves to its wire item id host-side, and an unknown name is a loud script error. `result` is one item name, `count` 1..64. The wire is the capture-proven shapeless layout `{group "", category, ingredients[count + one-slot-per-ingredient], result}`; v1 emits one slot per ingredient (the multi-slot "alternatives" form is a follow-up) and always `group ""`. Call it at the top level; the engine wipes the recipe registry on every load/reload |
| `declare_shaped(id, category, cells, width, height, result, count, showNotification)` | register a shaped crafting recipe (M19). `cells` is a whitespace-separated list of item names, **row-major** (row 0 = top, `width` cells per row), and must contain exactly `width*height` names — every cell filled in v1 (the capture head has no empty cells, so an empty-cell encoding is not yet ground-truth). `width`/`height` 1..3. The host transposes the row-major cells to the wire's **column-major** grid (`wire[col][row] = cells[row*width + col]`), the orientation decoded byte-exact from vanilla. `showNotification` is the wire's shaped `showNotification` bool. Same top-level/wipe lifecycle as the others |
| `declare_smelting(kind, id, category, ingredient, result, count, experience, cookTime)` | register a furnace recipe (M19). `kind` is `"smelting"`, `"blasting"`, `"smoking"`, or `"campfire_cooking"` — all four share the one capture-proven layout `{group "", category, ingredient, result, experience f32, cookTime varint}`; anything else is a loud script error. `ingredient`/`result` are single item names; `experience` ≥ 0 (a float), `cookTime` ≥ 0 (whole). Same top-level/wipe lifecycle |
| `declare_stonecutting(id, ingredient, result, count)` | register a stonecutting recipe (M19). `ingredient`/`result` are single item names, `count` 1..64. The wire is `{group "", ingredient, result}`. Same top-level/wipe lifecycle |
| `setblock(x, y, z, name)` | world edit by block **name** (`"stone"`, `"air"`, ... — the `/give` item vocabulary plus `"air"`); unknown names are logged and ignored |
| `getBlock(x, y, z)` | the block **name** the world shows at (x, y, z) — the overlay edit when there is one, the flat generator otherwise (M14). The same naming the `place`/`break` event args carry (`"stone"`, `"air"`, ... with a `block#<id>` fallback for states the registry doesn't name); **nil** when y is outside the world's vertical extent (the same bounds `setblock` refuses). Coordinates must be whole numbers fitting int32 |
| `save(key, value)` | persist `value` (string or number) under `key` in the SERVER-WIDE namespace (M15). The script owns serialization — pack with concat/tonumber, unpack on read. Every save flushes to disk immediately; a failed write is a loud script error |
| `load(key)` | the stored string under `key` (server-wide), or **nil** when the key is missing (M15) |
| `save_at(player, key, value)` | persist under `key` in that PLAYER's namespace (the dashed offline UUID — the same form `p.uuid` exposes). Per-player state never mixes between players, and neither mixes with the server-wide namespace (M15) |
| `load_at(player, key)` | the stored string in that player's namespace, or **nil** when missing (M15) |
| `kick(player, reason)` | graceful disconnect with a plain-text reason |
| `log(text)` | a server-log line (`[script]`-prefixed) |
| `reload()` | ask the server to re-read the script file at the next tick boundary (M12 — deferred, never mid-dispatch); returns true, so `return reload()` claims a command |
| `time()` | Unix time, seconds |
| `random(n)` | 0 ≤ r < n (n: 1 .. 2147483647) |
| `len(x)` | string length **or list length** |
| `contains(s, sub)` | substring test → boolean; with a **list** first argument, membership test (`contains(items(), name)`) |
| `substr(s, start, count)` | substring (clamped at the ends) |
| `abs(x)` `floor(x)` `ceil(x)` `min(a, b)` `max(a, b)` | numbers (floor/ceil are exact for the magnitudes scripts use; no libm in this repo) |

Text arguments accept strings and numbers (numbers format
themselves); booleans and nil are type errors. Text on the wire is
capped at 4096 characters.

### The command port's builtins (M8)

`scripts/commands.slp` — the M6 command table ported to slp — rides
on these. They exist because the command replies are byte-exact
captured wire shapes (translate keys, nested components, JSON strings
inside strings) that the text `say`/`msg` builtins can't express.

| Call | Result |
|---|---|
| `split(s)` | the command line tokenized: a list of `[word, start_offset]` pairs (offsets into `s`, for verbatim error underlines) |
| `esc(s)` | JSON-escape `s` for embedding inside a component (`"`, `\`, control chars; byte-identical to the host's escaper) |
| `tonumber(s)` | whole-token decimal integer (optional sign, ≥1 digits) as a number, **`nil`** when it isn't one or doesn't fit a double exactly (±2^53) — never an error |
| `items()` | the server's item registry names, in table order (the `/give` vocabulary — host-owned, so script and C can't drift) |
| `say_raw(component)` | a **verbatim JSON component** as system chat to every joined player |
| `msg_raw(player, component)` | a verbatim component to one player |
| `time_daytime()` `time_day()` `time_gametime()` | the world clock, in ticks (day = daytime / 24000, host-side, Java-truncated) |
| `set_time(ticks)` | set the world clock and broadcast the change (0x5e) immediately |
| `apply_gamemode(player, mode)` | the wire half of `/gamemode` (the captured vanilla wire: 0x34 abilities + world-wide 0x3a + 0x1f game_state_change + a second 0x34), **without** the success chat |
| `give_item(player, name, count)` | the wire half of `/give` (registry lookup + placement + slot/equipment sync), **without** parsing or the success message |
| `max_players()` | the configured player cap |

`say_raw`/`msg_raw` are the raw-component paths: the host **validates**
the component (strict JSON) and **drops + logs** anything invalid — a
script string bug costs a log line, never a connection (the 1.20.1
client kicks on invalid JSON; see the /give missing-brace incident).
They carry no length cap of their own — C's command paths send
same-shaped components uncapped too — so the practical bound is
scratch memory, freed at dispatch end.

### Test surface (verified 2026-12-21)

Every builtin above is exercised by the tests, and both engines share the one
`BUILTINS[]` table + `call_builtin` (`script_vm_impl.c` is `script.c` compiled
under `-DSLP_VM_BACKEND`), so coverage is inherently dual-engine:

- 41 of the 46 builtins carry dedicated assertions in `tests/test_script.c`
  (the same source runs as `tests/test_script_vm` on the bytecode engine — the
  A/B oracle), including error paths (62 error assertions: loud rejections for
  bad counts, types, and bounds).
- The remaining 5 — `destroy`, `save`, `load`, `save_at`, `load_at` — are
  covered by the wire tests: `destroy` in `tests/test_m23_mobs.py` (the 0x3e
  RemoveEntities round-trip), the four store builtins in
  `tests/test_m15_store.py` (save/load round-trips + namespaces).
- The `players` keyword (read-only list) and all five handlers (`on join` /
  `on leave` / `on chat` / `on command` / `on tick`) are exercised too.

No builtin is untested; the audit found no coverage gaps.

## Players

`players` is a read-only list of joined players, rebuilt per dispatch
(only fully-joined, live connections; see the `leave` quirk above).
Index out of range is an error.

Fields (read-only):

| Field | Type | Notes |
|---|---|---|
| `p.name` | string | |
| `p.x` `p.y` `p.z` | number | latest position the server knows |
| `p.yaw` `p.pitch` | number | latest facing the server knows, in degrees — what the client last reported via its look packet (M17). Readable and the basis `teleport_face` controls |
| `p.gamemode` | number | 0 survival, 1 creative, 2 adventure, 3 spectator |
| `p.id` | number | the entity id (Join Game's entityId) |
| `p.uuid` | string | the offline UUID, 8-4-4-4-12 hex |

Iterating:

```
i = 0
while (i < len(players)) {
    msg(players[i], "hi " + players[i].name)
    i = i + 1
}
```

## Memory and state

Three arenas, three lifetimes — scripts can observe this, so it's
documented:

- **Per dispatch**: locals, concatenations, the `players` list — all
  freed when the event finishes. A script cannot leak per-event memory,
  even when it errors.
- **Globals**: strings stored into globals are copied into a separate,
  never-reset pool capped at **1 MB**. A runaway `g = g + "x"` loop
  errors out (`global string pool exhausted`) instead of eating the
  machine.
- **Parse-time**: tokens and the AST live for the load — replaced
  wholesale by each (re)load (startup load or M12 reload).

## Safety nets

- **Operation limit**: 1,000,000 loop iterations + calls per dispatch
  → `operation limit exceeded (infinite loop?)`.
- **Call depth**: 1000 → `call stack too deep — runaway recursion?`.
- **Pool cap**: 1 MB of global strings (above).
- Every error is logged as `[script] <file>:<line>: <message>` and the
  dispatch aborts. The server never crashes on script behavior.

## Errors and debugging

Runtime errors carry the line number:

```
[script] scripts/example.slp:42: unknown variable 'zz'
```

The server log shows them as they happen; a parse error names the line
and refuses to boot. `log()` is your print statement.

## Hot reload (M12)

The script file can be re-read without restarting the server. Three
triggers, one transaction:

- **SIGHUP** — `kill -HUP <pid>` (the server used to die on SIGHUP;
  since M12 it reloads).
- **`/reload`** — a player command (c2s `0x04`). It lives in C
  (`run_command`) on purpose, so it answers even when the script is
  broken or absent; it acks with system chat `"Reload requested"`.
- **`reload()`** — the builtin above; a script can request its own
  reload (returns true, so it can claim a command).

The transaction is always **deferred to the next tick boundary** — a
reload that reset interpreter state mid-dispatch would corrupt the
dispatch it interrupted. The bridge (`script_engine.c`) holds a pending
flag; the tick wrapper applies it before dispatching tick handlers, so
the NEW script's handlers are the ones that fire.

Failure semantics — reload is soft, startup stays fatal:

- File vanished / unreadable: fails BEFORE any state reset — the old
  script keeps running untouched; logged.
- Parse error in the edited file: state is reset first (fresh-globals
  contract), then the last good source is restored with a second
  init — the old script keeps running; the parse error and the
  keep-previous outcome are both logged.
- Success logs `[script] reloaded <path>`.

Globals start fresh on every successful reload — script state is not
carried across (same contract as a restart; write durable state to the
world with `setblock`). The engine `.so` is NOT re-loaded or swapped:
reload re-reads the script file through the already-loaded engine.
ABI 2 carries `reload` in the api struct and `request_reload` in the
host table — that's what this ride bumped the ABI for.

## Two engines: tree-walker and bytecode VM (M13)

There are now **two builds of the same interpreter**, selected by the
`script_engine` config key:

- **`libslp.so`** — the tree-walking interpreter (the default). It
  lexes, parses, and walks the AST directly.
- **`libslpvm.so`** — the **bytecode VM**. The same `src/script.c`
  source, compiled with `-DSLP_VM_BACKEND`: a front-end (lexer →
  parser → the shared semantic helpers) plus a compiler that emits a
  **stack-machine bytecode**, and an interpreter that runs it.

Both export the identical `slp_api_v1` (same api struct, same host
table, same ABI — M14's `get_block` bump moved both builds to 3
together). The language, the builtins, the host callbacks, and the
observable behavior are exactly the same; only the execution strategy
differs. The parity criterion is byte-identical
behavior: the same unit checks and the same wire suites pass on both
engines (`tests/test_script` vs `tests/test_script_vm` — one source,
one flag, one expected outcome).

### How the VM works

The compiler turns each **unit** — every function body, every event
handler body, and the top-level block — into a flat instruction array.
An instruction is 9 bytes: `u8 op | u32 line | u32 arg` (the line is
carried so a runtime error reports the same `file:line` the
tree-walker does). Units live in a fixed order — the function list,
then handlers per event in registration order, then the top-level
block last — which is what lets the disk cache hand code back
positionally.

Execution is a stack machine: values push/pop on a scratch arena that
resets per dispatch (same arena discipline as the tree-walker). Frames
mirror the tree-walker's env/binding structures. AND/OR short-circuit
to a boolean via jumps; `break`/`continue` outside a loop is a runtime
error with the call-site line; op/depth ticks happen in the same two
places as the tree-walker, so the safety nets fire identically.

### The disk cache (`.slpbc`)

When the VM engine loads a script **from a file**, it also keeps a
compiled-bytecode cache next to it: `<script path>.slpbc`. A memory
load (`init_mem`, e.g. the unit tests) never touches the cache.

The file is stamped with a magic (`"SLPBC"`), a compiler version, a
**hash of the source text**, and a **stamp of the builtin table** (the
exact name/arity/order shape of the host's `BUILTINS[]` — bytecode
calls builtins by index, so a cache is only sound for the table shape
it was compiled against; a source-only stamp once let a pre-M19 cache
survive the table change and dispatch `len()` to
`declare_stonecutting`). The hash prefers the kernel's crypto engine
(AF_ALG sha256); when the kernel doesn't expose it, it falls back to
the repo's own MD5 — the stamp records which algorithm produced it, so
an algorithm change invalidates cleanly. On load the cache is valid
only when magic + version + algorithm + source hash + builtin-table
stamp all match; anything else (missing, stale, truncated, corrupt) is
a MISS and the script compiles from source. Writes are atomic (tmp +
rename).

The cache is **silent and best-effort by contract**: it never logs, and
script loading never depends on it — every cache failure (no crypto,
corrupt file, OOM) falls back to compiling. It exists purely to skip
recompiling an unchanged script across restarts.

## v1 limitations (documented, not forgotten)

- No engine hot swap — reload re-reads the script FILE; a new
  `script_engine` still needs a restart (the mapping is never
  dlclose'd).
- No lists of your own to build (the lists that exist — `players`,
  `split()`, `items()` — are host-provided and read-only), no maps, no
  string interpolation, no comparison of mixed types, no floating `%`.
- No player-field writes (`p.name = ...` is a parse error); the world
  is edited through `setblock`/`teleport`/`give`/`kick` only.
- `tick` fires at most once per second and is not a game-tick hook —
  it's a clock.
- Scripts run inside packet processing, synchronously: a handler that
  teleports or kicks acts on a live connection, and its effects are
  visible to later handlers of the same event.
- No AUTOMATIC persistence of script state across restarts — globals
  start fresh (volatile by design). M15's store (`save`/`load`/
  `save_at`/`load_at`) is the explicit durability layer: the script
  owns the serialization, the server owns the container. (World-block
  edits via `setblock` live in an in-memory overlay and do NOT survive
  a restart either — world persistence is still a gap, Track D.)

## The wire behind the hooks

Every hook and builtin above corresponds to a capture-verified 1.20.1
(protocol 763) wire shape. The packet families are documented in
`protocol/` — start at `protocol/README.md`. Modders extending the
framework should read the relevant doc before changing a hook's wire
behavior: the shapes are pinned byte-for-byte against the vanilla
reference server, and each doc ends with the pinning-test table that
byte-pins it on both engines.

| hook / builtin | wire | doc |
|---|---|---|
| `on join` / `on leave` / `players` / `entity(id)` | PlayerInfoUpdate 0x3a, AddPlayer 0x03, PlayerInfoRemove 0x39, RemoveEntities 0x3e | `protocol/1.20.1-chat-presence.md` |
| `on chat` / `say` / `msg` | chat_message 0x05 (c2s), SystemChat 0x64 | `protocol/1.20.1-chat-presence.md` |
| `on command` | chat_command 0x04 | `protocol/1.20.1-chat-presence.md` |
| `declare_command` | declare_commands 0x10 | `protocol/1.20.1-join-flow.md` |
| `on place` / `on break` / `setblock` | use_item_on 0x31, player_action 0x1d, block_update 0x0a | `protocol/1.20.1-interaction-packets.md` |
| `getBlock` | none — world read (overlay or generator), no wire packet | — |
| `give` | set_slot 0x14, set_equipment 0x55, ContainerSetContent 0x12 | `protocol/1.20.1-interaction-packets.md` |
| `gamemode` | abilities 0x34 + PlayerInfoUpdate 0x3a (mask 4) + game_state_change 0x1f + a second 0x34 | `protocol/1.20.1-chat-presence.md` |
| `teleport` / `teleport_face` | Position 0x3c | `protocol/1.20.1-chat-presence.md` |
| `kick` | play disconnect 0x1a | `protocol/1.20.1-chat-presence.md` |
| `spawn` | spawn_entity 0x01 | `protocol/1.20.1-entities.md` |
| `destroy` | RemoveEntities 0x3e | `protocol/1.20.1-entities.md` |
| `declare_shapeless` / `declare_shaped` / `declare_smelting` / `declare_stonecutting` | declare_recipes 0x6d | `protocol/1.20.1-join-flow.md` |
| `on chunk_load` | Chunk Data 0x24 | `protocol/1.20.1-chunk-data.md` |
| handshake / status / ping | framing + status JSON | `protocol/1.20.1-handshake-status.md` |
| `save` / `load` / `save_at` / `load_at` | none — server-side store (M15), no wire packet | — |

The wire is the ground truth: a hook's behavior changes only when its
doc's shape changes, and a doc's shape changes only with a capture or a
jar decode — never a guess.