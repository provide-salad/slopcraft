# The slp scripting language

Slopcraft can run a small event-driven script — **slp** — that controls
server logic: welcome messages, chat bots, command responders, world
edits. The interpreter (`src/script.c`) is pure C11 with no server
knowledge; every action a script can ask for goes through a callback
table (`slp_host`) implemented in `src/packets.c`. That split keeps the
language unit-testable (`tests/test_script.c`, 114 checks against a
mock host) and all wire knowledge in one place.

## Enabling it

Add a `script` key to `slopcraft.conf`:

```
script = scripts/example.slp
```

and restart. The path is relative to the server's working directory.
The file is loaded **once at startup**:

- a script that fails to parse, or a missing file, is a **fatal startup
  error** — the server exits non-zero and logs why (a silently disabled
  script is worse than a loud failure);
- there is **no hot reload** in v1 — edit the script, restart;
- with no `script` key, every hook is a no-op: zero behavior change.

`scripts/example.slp` is a commented tour of the language; the
integration suite (`tests/test_script.py`) runs
`tests/fixtures/script_test.slp` against a real server.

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
| `command(p, command)` | player, command text | a player ran `/command` (no leading slash; fires **after** the real command ran) |
| `place(p, x, y, z, block)` | player, coords, block name | a block was placed |
| `break(p, x, y, z, block)` | player, coords, `"air"` | a block was broken (the broken block is always air) |
| `tick()` | — | at most once per second (server clock) |

A handler that errors is logged (`[script] file:line: message`) and
**skipped** — the server, the connection, and the other handlers keep
running.

One quirk, documented rather than fixed: inside a `leave` handler the
leaving player is **still in `players`** (the hook runs from the
teardown path, before the connection is unlinked; whether it counts
depends on whether it is already marked dead). Filter by `p.name` if
that matters.

## Values and types

| Type | Notes |
|---|---|
| `number` | one double. Prints without a decimal point when whole (`3`, not `3.0`), else 10 significant digits |
| `string` | NUL-terminated; `+` concatenates (numbers coerce, booleans/nil do not) |
| `true` / `false` | |
| `nil` | the absence of a value |
| `player` | a connection; see fields below. Read-only — you can't set fields |
| `list` | only one list exists: `players` (read-only, rebuilt per dispatch) |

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
| `give(player, item, count)` | rides `/give` — same item table, same error messages |
| `gamemode(player, mode)` | rides `/gamemode`; mode is 0-3 or a name (`"creative"`, ...) |
| `teleport(player, x, y, z)` | move a player (0x3c + server-side position) |
| `setblock(x, y, z, name)` | world edit by block **name** (`"stone"`, `"air"`, ... — the `/give` item vocabulary plus `"air"`); unknown names are logged and ignored |
| `kick(player, reason)` | graceful disconnect with a plain-text reason |
| `log(text)` | a server-log line (`[script]`-prefixed) |
| `time()` | Unix time, seconds |
| `random(n)` | 0 ≤ r < n (n: 1 .. 2147483647) |
| `len(x)` | string length **or list length** |
| `contains(s, sub)` | substring test → boolean |
| `substr(s, start, count)` | substring (clamped at the ends) |
| `abs(x)` `floor(x)` `ceil(x)` `min(a, b)` `max(a, b)` | numbers (floor/ceil are exact for the magnitudes scripts use; no libm in this repo) |

Text arguments accept strings and numbers (numbers format
themselves); booleans and nil are type errors. Text on the wire is
capped at 4096 characters.

## Players

`players` is a read-only list of joined players, rebuilt per dispatch
(only fully-joined, live connections; see the `leave` quirk above).
Index out of range is an error.

Fields (read-only):

| Field | Type | Notes |
|---|---|---|
| `p.name` | string | |
| `p.x` `p.y` `p.z` | number | latest position the server knows |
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
- **Parse-time**: tokens and the AST live for the process lifetime (one
  load per server start).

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

## v1 limitations (documented, not forgotten)

- No hot reload — restart to pick up changes.
- No lists of your own (only `players`), no maps, no string
  interpolation, no comparison of mixed types, no floating `%`.
- No player-field writes (`p.name = ...` is a parse error); the world
  is edited through `setblock`/`teleport`/`give`/`kick` only.
- `tick` fires at most once per second and is not a game-tick hook —
  it's a clock.
- Scripts run inside packet processing, synchronously: a handler that
  teleports or kicks acts on a live connection, and its effects are
  visible to later handlers of the same event.
- No persistence of script state across restarts (globals start fresh;
  write them to the world with `setblock` if you need durability).