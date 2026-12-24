# Slopcraft roadmap — beyond M11 (planning, 2026-12-19)

M11 (zlib packet compression) was the last *planned* milestone. Everything
below is candidate next work, grouped into tracks. Each track lists: the
goal, the wire packets it needs (IDs from `protocol-763.json`, the
1.20.1 packet table already in the repo root), the ground-truth sources,
the test plan, the v1 scope cuts, and the risk. Effort is RELATIVE
(small / medium / large), not a promise of session count.

> **Delivered since this plan:** **M12** (script hot reload — Track F's
> first sub-item), **M13** (the bytecode VM engine + `.slpbc` disk
> cache — a standalone engine milestone, not a track), **M14** (the
> `getBlock` world-query host callback — Track F's second sub-item),
> **M15** (persistent storage — Track F), **M16** (the `chunk_load`
> event — Track F), **M17** (entity registry + player control — Track
> F), **M17b** (non-player entity spawning — Track F), **M18** (script
> command registration + declare_commands — Track F), **M19** (script
> recipe registration + declare_recipes — Track F), **M20**
> (feature_flags 0x6b — Track E's "server declares its surface" first
> sub-item, the vanilla registry advertisement), **Track A** (seeded
> world generation — the whole track, delivered as one unit:
> `world_type`/`world_seed` keys, the seeded generator, seeded
> heightmaps/light, terrain-aware spawn; flat stays the default and the
> byte-exact flat pins ride untouched), **M21** (Track D v1 — world-edit
> persistence via `world_save`, the SLPW overlay format) and **M22**
> (Track D2 — player-data persistence via `player_save`, the SLPP
> per-UUID records). Track F is complete; Track A and Track D are
> delivered. The tracks below are the open queue — B and C were blocked
> by the standing no-join rule, which the user lifted on 2026-12-21
> ("do whatever helps you build and test"); the ground-truth tool they
> needed (tools/capture_world.py, commit 2e18b38) is delivered, so fresh
> 25599 captures are possible. Track E's remaining sub-items are parked
> until their ground truth exists. See PLAN.md Status for all of them.

House rules apply to every track: byte-exact wire fidelity where the wire
is the contract, capture-proven ground truth before writing code,
loud-failure startup contracts, zero-warning builds, one thing at a time,
GPL-3.0-or-later SPDX, commits LOCAL ONLY (never pushed).

---

## Track A — Seeded world generation  ("the world stops being flat")

> **DELIVERED 2026-12-20** (commits a53be30 + fb53270 + cb75f9c — see
> PLAN.md Status). `world_type = flat|seeded` + `world_seed`; the seeded
> generator (fbm hills, caves, ore veins, trees, water/beaches), seeded
> heightmaps + light bands, terrain-aware spawn. Flat stays the DEFAULT
> and the byte-exact flat pins ride untouched (the test-plan rule below
> was honored). Tests: tests/test_worldgen.c (38 checks incl. the cave-
> connectivity sanity) + test_config. The acceptance server runs the
> seeded world (seed 42); the repo conf stays flat. The plan text below
> is kept as the delivered record's ground.

**Goal.** A config key `world_seed` (and optionally `world_type =
flat|seeded`) turns the fixed flat world into a generated one: hills,
caves, ore veins, trees, water at sea level, beaches. The chunk WIRE
format is already pinned and the serializer already handles arbitrary
palettes — only the *values* change. The dimensionCodec (39 KB, captured
byte-for-byte from vanilla) describes the dimension, not the terrain, so
it is untouched.

**Wire packets.** No new packets. Existing: chunk data `0x24` (used),
chunk_biomes `0x0d`, update_light `0x27`, block_change `0x0a` (used),
multi_block_change `0x43`, unload_chunk `0x1e`.

**Ground truth.** Vanilla 1.20.1 worldgen is a Java black box (carvers,
ore veins, structure placement) and the client does NOT care how the
world was made — it renders whatever chunks arrive. The goal is a
*plausible* Minecraft world, not byte-identical vanilla gen. Vanilla
captures (25599) can be used for structural sanity (layer ordering,
biome distribution, cave shapes), never for byte-exactness.

**Test plan.** Keep flat as the DEFAULT and the test world —
`test_m3_chunks.py` pins byte-exact flat chunks and must not change.
Add `tests/test_worldgen.c`: structural invariants on seeded output
(layer monotonicity bedrock→stone→dirt→grass, cave connectivity sanity,
ore distribution within expected ranges, determinism — same seed ⇒ same
bytes). Optionally pin a golden corpus of seeded chunks (deterministic
given the seed) the way the codec's golden fingerprints work.

**Scope cuts (v1).** No structures (villages, temples, mineshafts), no
biome diversity beyond a couple, no rivers/lakes carving, no world
border. Terrain is single-biome plains-ish unless biomes are added.

**Risk.** Generator quality is subjective (the hard part is "looks like
Minecraft," not "is correct"). Overlay interaction already works (edits
sit on top of generated values). Chunk streaming is unchanged. The big
cost is test surgery if flat ever stops being the default — avoided by
keeping flat default.

**Effort. LARGE. Impact. HIGHEST** — transforms the whole experience.

---

## Track B — Entities & mobs  ("the world feels alive")

> **UNBLOCKED (2026-12-21)** — the no-join rule was lifted by the user
> ("do whatever helps you build and test") and the capture harness
> (tools/capture_world.py, commit 2e18b38) joins 25599 and records every
> post-login packet. A first 60 s capture confirmed the mob-spawn bursts
> (spawn_entity 0x01 type-18 + entity_metadata 0x52 + update_attributes
> 0x6a) and the movement relays (0x2b/0x2c/0x2d) + head rotation (0x42),
> all decoding byte-exact against protocol/1.20.1-entities.md. (The
> spawn_entity wire shape itself is already proven — M17b's
> tests/test_m17b_spawn.py pins 0x01 — what's still open is the AI-cadence
> ground truth, which the jar's obfuscation makes hard.)

**Goal.** Passive mobs (pig, sheep, cow) wander by day; monsters
(zombie, skeleton, creeper, spider) spawn at night in survival. Simple
server-side AI: wander, chase, head rotation, sounds. Item entities
(dropped items) and XP orbs. Builds naturally on Track A (mobs need
terrain to roam; a flat world works but is less interesting).

**Wire packets.** spawn_entity `0x01`, spawn_entity_experience_orb
`0x02`, entity_metadata `0x52` (already used for players),
entity_move_look `0x2c`, rel_entity_move `0x2b`, entity_look `0x2d`,
entity_teleport `0x68`, entity_velocity `0x54`, entity_head_rotation
`0x42` (already used — the head fix), entity_status `0x1c`,
entity_sound_effect `0x61`, hurt_animation `0x21`, entity_destroy `0x3e`,
attach_entity `0x53`, named_entity_spawn `0x03` (players, already used).

**Ground truth.** Captures of vanilla mob spawns on 25599 (mobs enabled)
for the spawn_entity shape and the metadata the client needs to render a
mob. Jar decompile for the AI tick cadence (ServerEntity / how often
vanilla sends move packets per entity). Mob registry ids + sizes from
minecraft-data.

**Test plan.** `tests/test_m12_mobs.py` (synthetic clients): spawn
broadcast on join / at night, metadata shape byte-exact against a
vanilla capture, wander movement relayed, head rotation (0x42) rides
with it, mob destroy on death. A mob-render check via prismarine or a
real-client screenshot is the real acceptance.

**Scope cuts (v1).** No AI beyond wander/chase (no pathfinding around
obstacles), no breeding, no mob-cap logic beyond a simple density, no
item-entity pickup physics (drops spawn + despawn on a timer), no
bosses. Monsters are cosmetic-but-harmful unless Track C lands.

**Risk.** Entity tracking is O(nconn × nentities) — fine at toy scale.
Spawn density + light checks need the light arrays (already computed).
Real-client acceptance is the hard part (does the mob actually render?).

**Effort. LARGE. Impact. HIGH.**

---

## Track C — Survival depth  ("survival is a game")

> **DEATH + RESPAWN DELIVERED (M31, 2026-12-22)** — the death/respawn half of
> Track C, unblocked by a REAL vanilla death capture: /kill on 25599 produced
> the death + respawn batches, decoded byte-for-byte. The fall-death probes on
> vanilla_gm were anti-cheat-kicked ("moved too quickly!"), so the
> fall-death MESSAGE key (death.fell.accident.generic) is wiki-sourced, but
> the batch SHAPES are capture-pinned. Implementation: `conn.player_dead` +
> death_x/y/z (net.h); a fatal fall (floor(fall−3) ≥ 20) fires the six-packet
> death batch (damage_event 0x18 sourceTypeId 8, death_combat_event 0x38,
> system_chat 0x64, entity_status 0x1c status 3 [eid i32 BE], entity_metadata
> 0x52 health 0.0, update_health 0x57 health 0.0). client_command (play 0x07)
> actionId 0 (perform_respawn) — pulled OUT of the idle set (its 1-varint body
> was mis-parsing through the 0x1e fall-through) — fires the fifteen-packet
> respawn batch (abilities 0x34, respawn 0x41 [previousGamemode 255, server
> hashedSeed, death location], position 0x3c teleportId++, spawn_position 0x50
> ×2, difficulty 0x0c, experience 0x56 ×2, world_border 0x22, update_time 0x5e,
> entity_status 0x1c status 24, update_view_position 0x4e, FULL chunk
> re-stream, window_items 0x12 cleared [trailing carriedItem byte],
> entity_metadata 0x52 health 20.0, update_health 0x57). While dead,
> movement/damage/hunger/fall packets are parsed but IGNORED; the inventory is
> CLEARED (v1 has no item entities, so death drops items into the void). The
> death batch records the LANDING position (vanilla applies fall damage where
> the player lands). Wire-tested on BOTH engines
> (tests/test_m31_death_respawn.py: death batch + respawn batch byte-exact,
> player_dead gate, perform_respawn-while-alive ignored, request_stats dropped)
> and mineflayer-corroborated (tools/mf_death_respawn_slopcraft.js:
> pillar-jump + fatal fall -> 'death' -> auto-respawn -> alive at health 20).
> Mob damage still needs Track B; void damage is not packet-visible (same
> no-physics-re-simulation finding).
>
> **FALL DAMAGE DELIVERED (M30, 2026-12-21)** — the first Track C damage
> mutator. The synthetic capture harness was PROVEN unable to trigger damage
> (fall + void experiments against 25599 produced only the join-time 0x57 —
> no damage_event, no hurt_animation; the vanilla server does not re-simulate
> the reporting client's physics — protocol/1.20.1-survival-wire.md), but
> fall damage landed WITHOUT a new capture, from three converging sources:
> the wiki-pinned 1.20.1 rule `floor(fall_distance − 3)`, the capture-pinned
> damage_event shape + sourceTypeId 8 (fall), and a PRIOR real-client
> cross-check (9-block fall → type 8 → health 20→14 = 6 damage = floor(9−3)).
> Implementation: `conn.fall_distance` (net.h) accumulates the descent from
> the client's movement packets (0x14/0x15 carry Y; 0x16/0x17 carry
> on_ground but no Y), resolved on the landing transition; a landing emits
> damage_event (0x18) then update_health (0x57), hurt_animation (0x21)
> deliberately skipped (client-side on PC). No creative exemption (wiki:
> flying players are not immune). Health clamped [0,20]; a fatal fall floors
> health at 0 (death/respawn is M31). Wire-tested on BOTH engines
> (tests/test_m30_fall_damage.py: 10-block fall → 7 damage byte-exact, 3-block
> safe fall → no damage) and mineflayer-corroborated
> (tools/mf_fall_slopcraft.js: pillar-jump + free-fall → health 20→16/17,
> entityHurt fired).
>
> **Earlier foundation.** The health foundation is DELIVERED (M28,
> 2026-12-21): conn survival state + the byte-exact join-time 0x57 emission,
> wire-tested on both engines (tests/test_m28_health.py, placement
> post-burst). Basic hunger ticks are DELIVERED (M29, 2026-12-21, commit
> e5d9d8b): wiki-pinned exhaustion rates (sprint 0.1/m, jump 0.05,
> sprint-jump 0.2), the 4.0 threshold draining saturation then food, sprint
> via entity_action 0x1e actionId 3/4, creative exemption, and change-time
> 0x57 emissions on every consumption — mineflayer-verified (saturation
> 5->4->3->2 with one 0x57 per change). Remaining hunger follow-ups:
> swim/block-break/attack exhaustion, foodTickTimer regen, starvation damage
> (needs the damage/death path).
>
> **Still blocked / deferred.** Death/respawn is DELIVERED (M31, above — the
> /kill capture unblocked it). The mob-damage half additionally needs Track B.
> Void damage is not packet-visible (same no-physics-re-simulation finding).
> Starvation damage (food 0 -> 1 HP every 80 ticks) is a deferred hunger
> follow-up that now has the damage/death path (M31) to build on.

**Goal.** Health, hunger, damage (fall, mob, void, drown), death,
respawn. Survival on a flat world with break-times is currently a
sandbox with no stakes; this adds them. Food, healing, and mob damage
depend on Track B for the mob side.

**Wire packets.** update_health `0x57`, damage_event `0x18`,
death_combat_event `0x38`, entity_status `0x1c`, hurt_animation `0x21`,
experience `0x56`, respawn `0x41`, position `0x3c` (teleport, already
used), game_state_change `0x1f`, abilities `0x34` (already used).
**Hunger wire path is NOW confirmed** (M29, 2026-12-21): there is no
dedicated food packet — hunger rides update_health `0x57` at change time,
re-sent whenever food/saturation moves (verified against vanilla's single
join-time 0x57 and extended by M29's change-time emissions; see
protocol/1.20.1-survival-wire.md's hunger section). The wiki-pinned 1.20.1
exhaustion rates drive the tick math.

**Ground truth.** Jar (ServerPlayer.attack, PlayerList, how vanilla
sends health/damage). Captures of damage_event + death on 25599 (a real
client taking fall/mob damage). Health/death packet shapes pinned
byte-exact from captures before writing.

**Test plan.** `tests/test_m13_survival_depth.py`: fall damage from a
teleport-drop, mob damage (needs Track B), death → respawn → position
reset, health updates on the wire byte-exact. Real-client acceptance:
jump off a ledge and die.

**Scope cuts (v1).** No enchantments, no potions, no fire/lava damage
beyond a simple tick, no hunger-driven death (starvation damage — food 0
-> 1 HP every 80 ticks — is a deferred hunger follow-up that needs the
damage/death path), no XP beyond orbs. Basic hunger ticks themselves are
DELIVERED (M29).

**Risk.** Damage/death wire shapes are fiddly and the hunger path is
uncertain — the capture pass must happen before code. Death/respawn
touches the join flow (respawn = re-send join sequence).

**Effort. MEDIUM-LARGE. Impact. MEDIUM-HIGH.**

---

## Track D — Persistence  ("the server remembers")

> **DELIVERED 2026-12-20 in two units** (commits bf4399b + d517700 =
> M21, c4e7b32 = M22 — see PLAN.md Status). M21: `world_save` — the
> block-edit overlay survives restarts (SLPW format, atomic saves,
> 30 s periodic cadence, loud-failure loads). M22: `player_save` —
> per-UUID position + gamemode + 46-slot inventory survive restarts
> (SLPP format, same discipline). Own blob formats, NOT vanilla region
> files / player.dat (the scope cut below was honored). Tests:
> test_overlay_persist.c (39) + test_m21_persistence.py,
> test_player_store.c (55) + test_m22_playerdata.py. The plan text
> below is kept as the delivered record's ground; its test-plan file
> names (test_m14_persistence.py) were planning artifacts — the actual
> suites are the ones just named.

**Goal.** World + player data survive restarts. Today the overlay is
in-memory (edits lost on restart; `test_m4_blocks` pins persistence
across re-LOGIN but not across restart) and player inventory/position is
per-connection (gone on reconnect). This makes the server feel real.

**Wire packets.** None new — this is disk I/O, the lowest-protocol-risk
track.

**Ground truth.** Vanilla server world-save format (region files,
anvil) is a possible north star but NOT required — slopcraft can use its
own simple blob format (the repo already has an NBT encoder + reader).
Player data = inventory + position + health + gamemode, saved per UUID.

**Test plan.** `tests/test_m14_persistence.py`: place a block, restart
the server, re-login, the block is still there; reconnect, inventory +
position restored. Ops/whitelist files loaded at startup.

**Scope cuts (v1).** No region-file compatibility with vanilla worlds
(own format), no incremental saves (full save on shutdown + periodic),
no player-data migration.

**Risk.** Low protocol risk; the risk is format churn later (if vanilla
compat is ever wanted, the own-format choice bites). Save atomicity
(corrupt-save guards) matters for a "loud-failure" culture.

**Effort. MEDIUM. Impact. MEDIUM.**

---

## Track E — Protocol completeness & polish  ("fill the gaps")

**Goal.** Close the v1 cuts and add the protocol surface a real server
has. A grab-bag — pick sub-items, not the whole track.

**Sub-items (each its own milestone-ish unit):**
- **Permission levels (op system).** Gate /give, /gamemode, etc. at op
  level like vanilla; non-ops get the captured unknown-command shape
  (already captured in M6). ops.json exists in testserver. SMALL.
  (Correction, 2026-12-20, amended the same day after a re-check: the
  earlier "ops.json is NOT present" claim was WRONG — the file IS in
  testserver (vanilla created it at startup, mtime 2026-12-19
  13:41:37, proven to predate this note), it is just EMPTY (`[]`):
  zero op entries, so it pins no op levels. The substance stands: the
  captured unknown-command shape is only half the story — gating needs
  a command -> required-op-level map, which lives only in the jar's
  (obfuscated) command classes or fresh captures. See the
  Recommended-ordering note above: this is not SMALL until that ground
  truth exists.)
- **Crack animation.** block_break_animation `0x07` + acknowledge_player_digging
  `0x06` for survival digging (currently time-gated but no crack frames).
  MEDIUM. (Investigated 2026-12-21: the jar's server classes are fully
  obfuscated — 5460 single/double-letter names in
  versions/1.20.1/server-1.20.1.jar — and the break-animation logic has
  no non-obfuscated API anchor to hunt by, unlike the compression
  encoder that sc.class exposed via java.util.zip.Deflater + netty.
  javap stays a long shot; fresh captures are no longer blocked (the
  no-join rule was lifted 2026-12-21 and tools/capture_world.py
  delivers the harness), but a crack-animation ground truth still needs
  a digging client session to produce. Stays parked until that exists.)
- **Sounds.** sound_effect `0x62`, stop_sound `0x63`, entity_sound_effect
  `0x61` — footsteps, mob sounds, block break/place sounds. MEDIUM.
- **Tile entities.** tile_entity_data `0x08` for chests, furnaces,
  signs — unlocks containers/crafting UI surfaces. MEDIUM.
- **Server declares its surface.** declare_commands `0x10` (**delivered
  via M18** — the script command tree rides it; see Track F),
  declare_recipes `0x6d` (**delivered via M19** — the script recipe
  registry rides it; see Track F), difficulty `0x0c` (already sent at join),
  feature_flags `0x6b` (**delivered via M20** — vanilla parity: the single
  capture-proven "minecraft:vanilla" flag, sent UNCONDITIONALLY at join,
  right behind the strict batch), simulation_distance `0x5c` and
  update_view_distance `0x4f` (**NOT join packets in 1.20.1** — capture-
  proven absent from the 2231-packet vanilla join sequence, so sending
  them would DIVERGE from vanilla; out of scope). SMALL-MEDIUM.
- **Vanilla join-flow extras.** brand `0x17`, entity_status `0x1c`,
  unlock_recipes `0x3d`, server_data `0x45`, world border `0x22`,
  update_view_position `0x4e` — the six small server-state packets vanilla
  rides in its join burst. **DELIVERED (2026-12-21)**: byte-exact to the
  25599 capture, UNCONDITIONAL, after the join inventory and before the
  welcome/chunks; pinned on both engines by `tests/test_trackE_join_extras.py`
  (item #5: the brand's payload is now `"slopcraft"` — an intentional
  divergence from the capture's `"vanilla"`; the other five stay byte-exact)
  + real-client corroboration `tools/mf_join_extras_slopcraft.js`. `0x6e`
  (tags) remains DEFERRED — namespace order is not deterministic across
  captures, so no byte-exact parity target exists. SMALL.
- **Late-join parity: recipe unlock + experience.** the crafting_table
  recipe unlock (`0x3d` action 1) and the zero-XP experience sync (`0x56`)
  — the two small vanilla packets that ride post-burst in vanilla's join
  flow (unlock -> advancements -> health -> XP). **DELIVERED (2026-12-21)**:
  byte-exact to three 25599 captures (m20-cap, world, and a FRESH-player
  recapt proving the unlock is a join packet, not a runtime earn),
  UNCONDITIONAL, post-burst — unlock before the M28 health sync, XP after
  it, preserving vanilla's unlock < health < XP order; pinned on both
  engines by `tests/test_trackE_late_join.py` + real-client corroboration
  `tools/mf_late_join_slopcraft.js`. Its two companions are DEFERRED:
  `0x69` advancements (progressMapping carries a per-join timestamp —
  capturer 1797840901005 vs recapt 1797885936259, delta = the session gap —
  so no byte-exact parity target) and `0x1f` game_state_change (weather-state
  traffic, absent from two of three captures). SMALL.
- **Signed chat.** player_chat `0x35` + MessageSignature — needs ECDSA
  written from scratch in C (no-dep constraint). LARGE, defer.
- **Online-mode auth.** Mojang session server (HTTPS + auth token flow).
  MEDIUM, only if online mode is ever wanted (currently offline).

**Ground truth.** protocol-763.json shapes + jar decompile + captures
(25599) per sub-item. minecraft-data for recipe/command tables.

**Risk.** Each sub-item is independently shippable; signed chat is the
only genuinely hard one (crypto from scratch).

**Effort. MIXED (small→large per sub-item). Impact. MEDIUM.**

---

## Track F — Scripting depth  ("the plugin system grows")

**Goal.** More game logic lives in slp scripts without touching C.

**Sub-items:** ~~hot reload of scripts (M7 v1 cut)~~ **DONE (M12)** —
SIGHUP / `/reload` / `reload()` builtin, deferred to the tick boundary,
broken edits keep the old script (ABI 2: `reload` in the api struct,
`request_reload` in the host table); ~~world-query host callback~~
**DONE (M14)** — `get_block` in the host table (ABI 3) behind the
`getBlock(x, y, z)` builtin: edit-or-generator read, `block#<id>`
fallback naming, nil outside the world's vertical extent, int32-checked
coordinates, both engines (shared `BUILTINS` table);
~~script state persistence across restarts~~ **DONE (M15)** — the store
(five `store_*` host callbacks, ABI 4) behind `save`/`load`/`save_at`/
`load_at`; globals stay volatile, the script owns serialization;
~~chunk_load event~~ **DONE (M16)** — the `chunk_load` hook (ABI 5)
fires per first-streamed chunk column BEFORE `chunk_build`, so a
handler's setblock rides the chunk;
~~entity registry + player control~~ **DONE (M17)** — `entity_find` +
`teleport_face` in the host table (ABI 6) behind the `entity(id)`
builtin and the `teleport_face` builtin; the registry IS the
joined-player list, `teleport_face` is the rotation-explicit 0x3c (the
one proven wire that re-orients a player's own client), `p.yaw`/`p.pitch`
readable.
~~non-player entity spawning~~ **DONE (M17b)** — `spawn_entity` in the
host table (ABI 7) behind the `spawn(type, x, y, z)` builtin: the
capture-proven 0x01 spawn_entity broadcast to the joined audience, the
entity id allocated from the shared player/mob counter and returned;
rotation/objectData/velocity zeroed in v1, `entity(id)` stays the
player registry (spawned-mob tracking/destroy landed in M23).
~~script-defined commands~~ **DONE (M18)** — registration API +
declare_commands: `declare_command` + `cmd_tree_reset` in the host
table (ABI 8) behind the `declare_command(name, description)` builtin.
Scripts register named commands at load; every joining player is sent a
declare_commands (play 0x10) — a type-0 root plus one type-1 literal
per command, each literal flagged `has_command` (the capture-proven +
decompiled-vanilla shape; the literal is the terminal executable node).
`description` is server-side metadata (763 carries no description
field). Per-command behavior stays in the M8 claim hook. The engine
wipes the tree on every load/reload (`cmd_tree_reset`), so a reload
never stacks the old script's commands; a server with no script (or a
script that declares nothing) sends no 0x10.
~~script-defined recipes~~ **DONE (M19)** — registration API +
declare_recipes: `declare_shapeless`/`declare_shaped`/
`declare_smelting`/`declare_stonecutting` + `recipe_reset` in the host
table (ABI 9) behind the matching `declare_*` builtins. Scripts
register recipes at load; every joining player is sent a declare_recipes
(play 0x6d) — the capture-proven `{recipes:[count, recipe...]}` shape,
each recipe `{type, recipeId, data}`. v1 covers the four capture-proven
families (crafting_shapeless, crafting_shaped, the smelting family
smelting/blasting/smoking/campfire_cooking, stonecutting). Item names
resolve through the `/give` registry (SLP_ITEMS) host-side; an unknown
name is a loud script error, so a recipe can never carry an item clients
can't resolve. slp has no array literals, so ingredient/cell lists are
whitespace-separated name strings (shaped cells row-major; an empty-cell
sentinel is a follow-up); the host transposes shaped cells to the wire's
column-major grid. `group` is always `""` (v1). The engine wipes the
registry on every load/reload (`recipe_reset`), so a reload never stacks
the old script's recipes; a server with no script (or a script that
declares nothing) sends no 0x6d. v1 cuts: single-item ingredients (the
wire's multi-slot "alternatives" form is a follow-up), all shaped cells
filled, no NBT.
Remaining in Track F: none — the sub-item list is complete.

**Wire packets.** None — API surface only. (M12's `/reload` rides the
existing `0x04` and answers with an `0x64` ack; no new packet ids.)

**Ground truth.** The existing slp_host table (script.h) + docs/SCRIPTING.md.

**Risk.** Low. Hot reload needed care (interpreter state reset — the
deferred-to-tick-boundary design sidesteps mid-dispatch resets; the
existing re-init path already exists per M9/M10).

**Effort. MEDIUM. Impact. MEDIUM** — enables custom gameplay (events,
custom commands, world manipulation) without C rebuilds.

---

## Cross-cutting hygiene (do anytime, small)

- ~~**m2 flake fix**~~ **DONE (c56296f)** — serial happy-join in
  test_m2_login (option (a) from QUESTIONS, ~15 s cost, keeps the
  byte-exact spawn pin; spawn_done synchronization, three consecutive
  green runs recorded).
- ~~**Vanilla reference restart**~~ **DONE (2026-12-19, f76f669)** —
  25599 restarted at stock threshold=-1 (pid 9953; the old process held
  64 in memory). The restart surfaced the Set Compression DIVERGENCE,
  resolved by the 398666b vanilla-parity alignment.
- **Prismarine validation extension** — validate_prismarine.js proves
  chunks; extend to more packet shapes as they land. **(Delivered
  2026-12-21 — heightmap NBT parse + decode, full join-burst capture,
  M11 compression framing, registry-driven state ids, world-aware
  flat/seeded assertions with edit-tolerant heightmap cross-check;
  evidence in PLAN.md.)**
- ~~**Compression soak**~~ **DONE (2026-12-19, recorded PLAN.md Status;
  re-confirmed post-D2)** — test_m3_soak.py learned the compressed
  framing; full 300 s soak at compression_threshold = 0 green (max
  stress on the net.c scratch buffers): identical chunk/re-center counts
  to the raw soak (seed-deterministic walk), bounded RSS, exit 0.
- ~~**Wire-suite batch runner**~~ **DONE (2026-12-21, d9c0242)** —
  tests/run_wire.py + `make wire`: the fourteen self-spawning wire
  suites run sequentially (shared scratch ports demand it) with
  process-group timeout hygiene (SIGTERM → SIGKILL grace + port sweep,
  validated against cooperative and stubborn hangs). First full batch
  14/14 green, no orphans. The manual-server suites stay manual by
  design (conf juggling + ordering care).
- ~~**C-suite sanitizer audit**~~ **DONE (2026-12-21, 82f548e +
  8e6a8b1)** — ran all eleven C suites under AddressSanitizer +
  UBSan; three real findings, all fixed. script.c: the AST growable
  arrays (block stmts, call args, fn params) were bare `realloc`
  blocks attached to arena structs, so `arena_reset` orphaned them on
  every (re)load — 529 allocations / 205 KB per test process; they now
  live in the `g_load` arena via an `arena_grow` helper (+`cap` fields).
  `g_pool`'s head chunk was orphaned per reload by `arena_init`'s memset
  after `arena_reset` (3 chunks / 196 KB); the cap is now set directly,
  preserving the warm-up head. test_store: the corrupt-file test read
  past a 22-char literal (global-buffer-overflow). Sanitized set is now
  11/11 clean; full wire batch re-confirmed 14/14.
- ~~**Full-server sanitizer gate**~~ **DONE (2026-12-21, 88ca532)** —
  `make asan`: builds slopcraft with ASan+UBSan (-O1, zero-warning) and
  drives a two-logins + chat + leave session (tests/asan_session.py),
  then SIGTERMs for the clean-shutdown LeakSanitizer pass. Institutionalizes
  the manual full-server ASan integration pass as a one-command gate; the
  conf (tests/fixtures/asan-session.conf) is flat, scriptless (no dlopen),
  save-free and on scratch port 25597, so the gate leaves zero temp/state
  files. Proven RED on the reintroduced send_player_present wbuf_free
  ("Direct leak of 256 byte(s) in 2 object(s)" from wbuf_room — the exact
  256 B/join presence-leak class) then GREEN after restore; make test stays
  rc=0. A leak is invisible to a byte-identical wire suite, so the sanitizer
  is the detector and this is the regression net for that class.
- ~~**C-suite sanitizer gate**~~ **DONE (2026-12-21, 68857dc)** —
  `make asan-test`: the eleven unit suites rebuilt under ASan+UBSan with
  explicit per-suite rules (.asan outputs; the normal test binaries are
  untouched) and a runner that exits non-zero on any finding. Hardened
  ASAN_CFLAGS with -fno-sanitize-recover=undefined so UBSan aborts instead
  of print-and-continue — a gate that cannot fail is not a gate; the flag
  covers both gates. The hardened gate went RED on src/world.c:103:
  vnoise2/vnoise3 left-shifted a negative gx (UB), fixed with the
  algebraically identical low-k-bits remainder x & ((1<<k)-1) (worldgen
  output unchanged). Red->green proven; make test rc=0 (1081 PASS), make
  asan rc=0.
- ~~**Packet-reference consistency gate**~~ **DONE (2026-12-21, 222904b +
  d61fcc6 + 4bb794e + 109a79c + 2c595e1 + selftest)** — `make pktref`:
  tools/pktref_audit.py verifies every packet-name reference ("0xNN
  <name>", "<name> 0xNN", and the parenthesized "<name> (0xNN)" heading
  form) in docs/, protocol/, src/, tests/, scripts/, tools/
  (node_modules excluded) and PLAN.md against the authoritative
  protocol-763.json name->id table; any un-whitelisted mismatch exits 1.
  It is what caught the 0x52 / 0x6a / 0x00 mislabels in protocol/README.md
  + 1.20.1-join-flow.md (fixed in 88a203b); the six investigated-and-
  dismissed false-positive patterns (kick_disconnect shorthand,
  system_chat "success" content, login-state names, ability-bitmask
  bits, lock_difficulty shorthand) are whitelisted in the tool with
  reasoning, so the gate stays clean while any NEW mislabel trips it.
  Proven RED by planting a deliberately wrong name/id pair, GREEN after
  restore; `--selftest` now verifies the gate's own logic permanently
  (16 pinned name->id facts, synthetic scan refs, whitelist sanity,
  bare-id + docref + testref fixtures), and the tool excludes its own
  source from the scan (fixtures/examples are not doc claims). Four
  companion checks run alongside the name->id scan: WHITELIST RELEVANCE
  (informational stale-entry report — a whitelisted pair that no longer
  occurs is surfaced for cleanup, not an error); BARE-ID VALIDATION
  (every standalone 0xNN in docs/+protocol prose must be a valid packet
  id or a schema constant — 0xff metadata terminator / chunk-air fill,
  0x80 varint -128 — exit 1 otherwise; existence-only, so a varint
  length coinciding with a valid id passes); CROSS-REFERENCE INTEGRITY
  (every .md file reference in docs/+protocol must resolve to a file —
  exit 1 on a broken doc link; proven RED by planting a bogus ref, GREEN
  after restore); and PINNED-SUITE INTEGRITY (every tests/test_*.py ref
  in the protocol/ pinning tables must resolve to a tests/*.py file —
  exit 1 otherwise; proven RED by planting a bogus suite ref, GREEN
  after restore). The pinned-suite scope is protocol/ ONLY: docs/
  ROADMAP/SCRIPTING test refs are historical planning artifacts (e.g.
  test_m12_mobs.py -> delivered test_m23_mobs.py), not verification
  claims, so rewriting them would be guesswork + rewrite preserved
  planning history; their delivered-record refs all resolve today.
  Hyphenated names normalize to underscores;
  colloquial and CamelCase display names are a documented limitation
  (skipped, not guessed). Tree-wide: 120 files, 379 refs, 0 errors, 16
  whitelisted FPs, 0 stale whitelist entries, 805 bare tokens all
  valid-or-constant, 66 doc refs all resolvable, 81 pinned-suite refs all
  resolvable.

---

## Recommended ordering

(Ordering note, 2026-12-21: Tracks A and D are now DELIVERED — the
original ordering below is kept as the delivered record's ground.)

1. ~~**Track A (seeded world gen)**~~ — **DELIVERED** (a53be30 +
   fb53270 + cb75f9c): biggest experiential jump done.
2. **Track B (mobs)** — UNBLOCKED (2026-12-21): the no-join rule was
   lifted and tools/capture_world.py (2e18b38) delivers the ground-truth
   harness. The 60 s capture was decoded and the wire ground truth recorded
   (bc4237d — protocol/1.20.1-entities.md): spawn 0x01 + mob registry,
   companions 0x52/0x6a, movement cadence ~0.15 s, mob despawn 0x3e
   capture-proven, join-burst re-send; three mystery ids (0x00/0x18/0x55)
   flagged (no authoritative 1.20.1 id table locally). M23 (8322c64)
   delivered the first mob unit — spawn tracking + `destroy`
   (RemoveEntities 0x3e), byte-exact pinned on both engines
   (tests/test_m23_mobs.py, ABI 10). M24 (683268c) delivered wander
   movement — deterministic axis-aligned 0x2b move relays + paired 0x42
   head rotation on the ~150 ms cadence (heading from entity id, no
   rand; v1 cuts: onGround always true, no 0x54/0x68), byte-exact pinned
   on both engines (tests/test_m24_wander.py, ABI unchanged). M25
   (6c8ef89) delivered late-join re-send — bare 0x01 per registry mob to
   the joiner at its current position, byte-exact pinned on both engines
   (tests/test_m25_latejoin.py, ABI unchanged). M26 (a545295) delivered
   the spawn companion block — the 16 capture-proven mob types carry
   0x52 health + 0x6a movement_speed companions after the 0x01
   (byte-exact pinned on both engines, tests/test_m26_companions.py,
   ABI unchanged); horse (four variable attributes) / tropical fish
   (random variant key) / unknown types ride bare — not
   byte-pinnable deterministically — and v1 companions are bare (no
   0x00 bundle delimiters). M27 (2a6e873) delivered the late-join
   re-send companions — the capture proved vanilla's re-sends are NOT
   bare (all 166 bracketed, 121 ride the full 0x01 -> 0x52 -> 0x6a pair,
   values matching the live spawns), so a tabled mob's re-send 0x01 now
   carries the same companions a live spawn does (byte-exact pinned on
   both engines, tests/test_m27_resend_companions.py, ABI unchanged);
   horse / tropical fish / unknown re-sends stay bare. Track B's
   remaining open items: chase AI, mob sounds (0x61), item entities /
   XP orbs (0x02). 0x54/0x68 fidelity INVESTIGATED (2026-12-21,
   protocol/1.20.1-entities.md): wire ground truth recorded — passive LAND
   mobs (pig/chicken/sheep/cow/witch) move via 0x2b + 0x42 only (M24's
   mechanism, capture-confirmed for that class; 0x2c = 0), but bats are the
   exception — their movement is 0x2c-dominated (follow-up investigation,
   protocol/1.20.1-entities.md "0x2c entity_move_look" section), hostile/
   aquatic/physics entities additionally ride a 0x54 velocity stream + 0x2c
   whose scale + send-trigger semantics are UNRESOLVED
   (obfuscated jar; wiki unreachable) — building it is BLOCKED, same
   category as chase AI. GROUND-TRUTH NOTE
   (2026-12-21): the
   "no authoritative id table locally" flag is OVERTURNED —
   minecraft-data ships the 1.20.1/763 clientbound packet table locally
   (tools/node_modules/minecraft-data/.../data/pc/1.20/protocol.json),
   and the 25599 capture server is verified 1.20.1/763. Mystery ids
   resolved with decode-proven status (d0f8e38 —
   protocol/1.20.1-entities.md): 0x00 bundle_delimiter + 0x18 damage_event
   VERIFIED; 0x43 multi_block_change + 0x55 entity_equipment NAMED and
   now DECODE-PROVEN (2026-12-21, tools/decode_packet.js): the earlier
   "capture bodies don't decode cleanly" flag is OVERTURNED — bare protodef
   is missing datatypes that minecraft-data declares "native" but protodef
   itself does not ship (UUID, varlong, restBuffer, entityMetadataLoop,
   topBitSetTerminatedArray; nbt/optionalNbt come from prismarine-nbt's
   addTypesToInterpreter). With the canonical registrations in place
   (verbatim copy of node-minecraft-protocol's datatype set,
   tools/datatypes/minecraft.js, BSD-3 attributed) both bodies decode
   byte-exact (0x43 multi_block_change: 17/17 bytes; 0x55
   entity_equipment: full equipment list incl. NBT enchantment data), and
   the whole 30200-packet 25599 capture decodes 30199/30200 — the single
   failure is the known "capturer" ASCII artifact xp-orb packet, not a
   schema gap. The entity-metadata data-type table is fully
   resolved; 0x18 damage_event is Track C's damage ground truth, now
   nameable + fully pinned (trailing byte = sourcePosition option flag,
   resolved via a protodef byte-exact round-trip, 2026-12-21).
3. **Track C (survival depth)** — health foundation DELIVERED (M28,
   2026-12-21): conn survival state (health 20.0 / food 20 / saturation
   5.0) + the byte-exact join-time 0x57 emission after the chunk burst,
   wire-tested on both engines (tests/test_m28_health.py). Hunger ticks
   DELIVERED (M29). FALL DAMAGE DELIVERED (M30, 2026-12-21): the first
   damage mutator — `conn.fall_distance` tracked from movement packets,
   `floor(fall−3)` landing rule, damage_event (0x18) + update_health (0x57)
   wire face, no creative exemption — wire-tested on both engines
   (tests/test_m30_fall_damage.py) and mineflayer-corroborated
   (tools/mf_fall_slopcraft.js). Grounded WITHOUT a new capture (wiki rule
   + capture-pinned 0x18 shape + prior real-client cross-check). Death/
   respawn half (M31) BLOCKED on a real vanilla death capture; mob half
   needs Track B.
4. ~~**Track D (persistence)**~~ — **DELIVERED** in two units: M21
   world-edit persistence (bf4399b + d517700), M22 player-data
   persistence (c4e7b32).
5. **Track E / F** — F is COMPLETE; E's remaining sub-items (op system,
   crack animation, sounds, tile entities) are parked until their ground
   truth exists (see the sub-item notes + the 2026-12-20/21
   investigation records).

What's actually left that is unblocked: Track B (chase AI / mob sounds /
XP orbs still need ground truth; 0x54/0x68 fidelity investigated + recorded
2026-12-21, blocked on de-obfuscated scale/trigger semantics), hygiene /
tooling and doc records — Track C's health foundation (0x57 join-sync)
DELIVERED as M28 (2026-12-21, tests/test_m28_health.py). Track C's
damage/death half stays blocked on real-client ground truth — the synthetic
harness was proven unable to trigger damage (2026-12-21). Track E's
remaining sub-items stay parked until their ground truth exists.

Tooling note (2026-12-21): tools/decode_packet.js is the standing
ground-truth instrument for packet investigation — decode any 1.20.1 packet
id + body against minecraft-data's authoritative schemas with a byte-exact
re-encode check, list id tables, dump schemas, scan capture JSONL files,
and selftest against capture-derived constants (`make decode`). It is what
overturned the 0x43/0x55 decode flag above and is the tool to reach for
whenever a captured body needs to be named before anything is built on it.

Tooling note (2026-12-21): tools/pktref_audit.py (`make pktref`) is the
companion doc/code consistency gate — it verifies every adjacent "0xNN
<packet-name>" reference across docs/, protocol/, src/, tests/,
scripts/, tools/ (node_modules excluded) and PLAN.md against the
authoritative protocol-763.json name->id table and exits non-zero on
any un-whitelisted mismatch. It caught the 0x52 / 0x6a / 0x00 mislabels
in protocol/README.md + 1.20.1-join-flow.md (fixed in 88a203b); the six
investigated-and-dismissed false-positive patterns are whitelisted in
the tool with reasoning, so the gate stays clean while any new mislabel
trips it.

---

## Open planning questions (need the user's call)

1. ~~Which track is M12? (A / B / C / D / E-sub-item / F)~~ **Resolved:
   M12 = Track F's script hot reload** (delivered 2026-12-19 — see the
   "Delivered since this plan" note above).
2. ~~For Track A: keep flat as the DEFAULT test world, or make seeded the
   default and re-pin the chunk tests? (Recommend: flat stays default.)~~
   **Resolved by delivery: flat stays the DEFAULT** — Track A shipped
   `world_type = flat` as the default and the byte-exact flat pins
   (test_chunk.c / test_m3_chunks.py) ride untouched; the seeded world
   is opt-in per conf (the acceptance fixture opts in, seed 42).
3. ~~For Track C: is hunger in scope, or omit it if the wire path is
   unclear?~~ **Resolved by the user + delivery: hunger IS in scope,
   basic ticks delivered as M29 (2026-12-21, commit e5d9d8b).** The wire
   path is confirmed — 0x57 update_health carries food + foodSaturation and
   is re-sent at change time; the wiki-pinned exhaustion rates drive the
   tick. Starvation damage + regen remain deferred follow-ups (they need
   the damage/death path, still blocked on real-client ground truth — see
   protocol/1.20.1-survival-wire.md).
4. ~~Online mode: ever wanted, or stay offline forever?~~ **Resolved by
   the user: ADD it** (Mojang session auth + encryption). Not yet built —
   a substantial crypto unit queued after hunger; the protocol shape +
   online-mode=true vanilla behavior are testable without real credentials.
5. ~~Vanilla world-save compatibility: own blob format (simple) or chase
   region files (vanilla-compatible, much harder)?~~
   **Resolved by delivery: own blob format** — Track D shipped SLPW
   (world edits) + SLPP (player records), both slopcraft's own bounded
   binary formats, explicitly NOT vanilla region files / player.dat
   (the ROADMAP's own v1 scope cut, honored). Revisit only if vanilla
   compat is ever wanted.