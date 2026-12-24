# protocol/ — the 1.20.1 (protocol 763) wire reference

The packet-level reference for the slopcraft server. Every doc in this tree
is **capture-verified**: each wire shape was either decoded byte-for-byte
from a live vanilla 1.20.1 reference server (port 25599) or read out of the
jar's write methods and then pinned against a capture. Every citation names
its capture date and source. Each doc carries its honest divergence/gap
story — explicit lists in chat-presence, entities, interaction-packets, and
join-flow; chunk-data folds them into "Open questions"; handshake-status
records its traps under "Notes / gotchas". And every doc ends with a
pinning-test table mapping shapes to the wire suites that byte-pin them on
BOTH engines.

The single source of truth for the wire is `src/packets.c` — each encoder /
handler comment carries its own capture record and M-entry. These docs are
the readable map of that file, organized by packet family. Keep them in sync:
when a wire shape changes, the doc changes with it (and the PLAN.md protocol/
tree comment names every doc in the tree).

## The docs

| doc | family | covers |
|-----|--------|--------|
| `1.20.1-handshake-status.md` | handshake / status / ping | framing, the ping nonce gotcha (fixed 8-byte Long, NOT VarLong), status JSON + favicon, server-list parity |
| `1.20.1-chunk-data.md` | chunk streaming | the 0x24 Chunk Data packet to the last byte: paletted containers, 4-bit block floor, biome capacity, +64 heightmap bias, MC-131684 zero tail, light masks/arrays |
| `1.20.1-join-flow.md` | login -> play join burst | the full join sequence in vanilla capture order beside slopcraft's send order, per-packet wire formats, the known-gap list |
| `1.20.1-interaction-packets.md` | world edit | the four C->S interaction packets (dig / hotbar / swing / place), the S->C relays (block update, animate, set_slot, set_equipment), the join inventory sync + 46-slot window-0 layout, the two-registry warning |
| `1.20.1-chat-presence.md` | chat & presence | chat caps + SystemChat, the signed-chat gap, PlayerInfoUpdate masks, the AddPlayer companion pairing, movement relays, teleport + confirm, keep-alive, client_information |
| `1.20.1-entities.md` | entities | spawn_entity 0x01, entity ids, the two rotation quantizers + head-rotation 0x42 pairing, entity(id) registry, the no-despawn gap |

## protocol-763.json

The full protocol-763 packet schema dump (type defs + handshaking/status/
login/play C->S and S->C tables) — the FIELD SHAPES of every 1.20.1 packet.
CAVEAT: shapes only, no packet-ID table — the order of the "types" objects
is NOT packet-id order. Use it to corroborate field shapes, never to derive
ids; ids come from the jar and the captures.

## Capture tools

- `tools/capture_joingame.py` — records the full play-state join burst from
  a live vanilla server (the join-flow doc's ground truth).
- `tools/capture_chunks.py` — records FULL 0x24 chunk packets (capture_joingame
  only kept 48-byte heads) and parses each one field-by-field against
  `1.20.1-chunk-data.md`.

## Capture accounting (2026-12-21)

The 30200-packet world capture (vanilla 25599,
`/tmp/opencode/capture_world/world_stream.jsonl`) carries 41 distinct packet
ids. Every one is now accounted for — capture mining is exhausted, no unmined
multi-packet class remains:

- **Mined & documented** (28 — shape pinned in a protocol doc, most built/sent
  by slopcraft): 0x00 bundle_delimiter, 0x01 spawn_entity, 0x0a block_change,
  0x0c difficulty, 0x10 declare_commands, 0x12 window_items (join inventory),
  0x18 damage_event (shape), 0x23 keep-alive, 0x24 chunk_data, 0x28 join_game,
  0x2b/0x2c/0x2d/0x42 entity movement, 0x34 abilities, 0x3a player_info,
  0x3c position, 0x3e remove_entities, 0x43 multi_block_change, 0x4d carried
  item, 0x50 spawn position, 0x52 entity_metadata, 0x55 entity_equipment,
  0x57 update_health, 0x5e update_time, 0x6a update_attributes, 0x6b
  feature_flags, 0x6d declare_recipes.
- **Investigated, fidelity blocked on obfuscated ground truth** (2): 0x54
  entity_velocity (scale unresolved) and 0x68 entity_teleport (trigger
  unresolved) — see the entities doc's 0x54/0x68 + 0x2c sections.
- **Cosmetic vanilla-state traffic, byte-exact decoded** (9): the six
  join-flow extras 0x17 brand / 0x1c entity_status / 0x22 world_border /
  0x3d unlock_recipes / 0x45 server_data / 0x4e update_view_position (pinned
  in the join-flow doc; all six SENT, Track E 2026-12-21), plus the
  steady-state 0x56 experience (1× — zero XP bar/level/total at join; SENT
  post-burst as the Track E late-join unit, 2026-12-21 — and the 0x3d
  action-1 crafting_table unlock instance, also SENT), and the two DEFERRED
  ones: 0x1f game_state_change (weather-state traffic — three at join in the
  world capture but NONE in the m20-cap and recapt captures, so not a join
  packet) and 0x69 advancements (progressMapping carries a per-join timestamp
  — capturer 1797840901005 vs recapt 1797885936259, delta = the session gap —
  so no byte-exact parity target exists).
- **Artifact / registry dump** (2): 0x02 xp_orb — the lone capture packet is
  the "capturer" ASCII artifact (its body carries the literal `capturer`
  string), not a real XP orb; 0x6e is a one-time tags packet (byte-exact
  decoded 2026-12-21 — 12 tag namespaces: painting_variant, fluid, game_event,
  entity_type, cat_variant, banner_pattern, point_of_interest_type,
  worldgen/biome, item, instrument, damage_type, block; shape in the
  join-flow doc), not reproduced.

## Conventions

1. **Capture-proven or it doesn't ship.** A wire shape with no capture and
   no jar decode stays out (e.g. entity_destroy 0x3e, the signed-chat
   component framing) — recorded as a gap, not guessed.
2. **Divergences are honest.** Each doc lists what vanilla does that
   slopcraft doesn't (audience scoping, skipped packets, v1 cuts). Parity
   on divergence is the priority when a real client reports one.
3. **Every shape has a pinning test.** The tables at the end of each doc map
   shapes to the wire suites that byte-pin them on BOTH engines.
4. **Doc-only changes stay doc-only.** No code, no ABI bump, tests untouched
   — the commit says so.