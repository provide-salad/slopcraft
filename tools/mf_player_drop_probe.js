// SPDX-License-Identifier: GPL-3.0-or-later
//
// mf_player_drop_probe.js — settle, by capture (never guess), how the
// vanilla 1.20.1 reference server (25599) handles a PLAYER-initiated item
// drop.
//
// Context: the dig-loot path (mf_drop_capture.js) proved block drops ride
// on spawn_entity (0x01) + item_stack metadata (0x52). What is unsettled is
// the player-initiated drop: protocol 763 has NO dedicated C2S drop packet
// (verified against protocol-763.json — the serverbound table ends at 0x32
// use_item), so the trigger must ride on an existing packet. window_click
// (0x0b) is the inventory-click packet, and prismarine-windows documents
// mode 4 as "dropClick" (left button = drop one, right button = drop the
// whole stack). This probe gets the bot an item by digging, sends window_click
// mode 4, and records whether vanilla spawns an item entity + clears the
// slot — confirming (or refuting) mode 4 as the drop mechanism.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_player_drop_probe.js

const mineflayer = require("mineflayer");
const { Vec3 } = require("vec3");

const HOST = "127.0.0.1";
const PORT = 25599;                 // vanilla reference server (survival)

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stamp = () => new Date().toISOString().slice(11, 23);

const BAD = new Set(["air", "cave_air", "void_air", "water", "lava",
  "bedrock", "obsidian", "fire", "nether_portal", "end_portal",
  "moving_piston", "structure_void"]);

function nearbyDiggable(bot) {
  const p = bot.entity.position;
  const fx = Math.floor(p.x), fy = Math.floor(p.y), fz = Math.floor(p.z);
  const out = [];
  for (let dx = -2; dx <= 2; dx++)
    for (let dy = -1; dy <= 1; dy++)
      for (let dz = -2; dz <= 2; dz++) {
        if (dx === 0 && dy === 0 && dz === 0) continue;
        if (dx === 0 && dy === -1 && dz === 0) continue;  // never dig under self
        const pos = new Vec3(fx + dx, fy + dy, fz + dz);
        const b = bot.blockAt(pos);
        if (!b || BAD.has(b.name)) continue;
        let t; try { t = bot.digTime(b); } catch (e) { t = 0; }
        out.push({ pos, b, breakMs: t });
      }
  return out.sort((a, c) => a.breakMs - c.breakMs);
}

async function main() {
  const WATCH = new Set(["spawn_entity", "spawn_entity_experience_orb",
    "set_slot", "collect", "window_items", "entity_destroy"]);
  const s2c = [];
  let stateId = -1;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: "dropprobe", version: "1.20.1",
  });
  bot._client.on("packet", (data, metadata) => {
    if (metadata.name === "window_items" || metadata.name === "set_slot")
      stateId = data.stateId;
    if (WATCH.has(metadata.name)) s2c.push({ name: metadata.name, data, t: Date.now() });
  });
  bot.on("error", (e) => console.log("bot error:", e.message));
  bot.on("kicked", (r) => console.log("kicked:", JSON.stringify(r)));

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("bot never spawned (15s)")), 15000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });
  console.log(`[${stamp()}] spawned at ${bot.entity.position.floor().toString()}`);

  const Item = require("prismarine-item")(bot.registry);

  // Dig until an item is in the inventory (grass/dirt break fast bare-hand).
  let item = null;
  for (let attempt = 0; attempt < 6 && !item; attempt++) {
    const blocks = nearbyDiggable(bot);
    if (!blocks.length) { console.log("no diggable blocks nearby"); break; }
    const tgt = blocks[0];
    console.log(`[${stamp()}] digging ${tgt.b.name} at ${tgt.pos.toString()}`);
    try {
      await Promise.race([
        bot.dig(tgt.b),
        sleep(12000).then(() => { throw new Error("dig timeout"); }),
      ]);
    } catch (e) { console.log("  dig failed:", e.message); }
    await sleep(2000);              // let the drop spawn + be collected
    const items = bot.inventory.items();
    if (items.length) item = items[0];
  }
  if (!item) {
    console.log("could not acquire an item — aborting");
    try { bot.quit("done"); } catch (e) { /* gone */ }
    process.exit(1);
  }
  console.log(`[${stamp()}] have ${item.name} x${item.count} in slot ${item.slot}, stateId=${stateId}`);

  // window_click mode 4 (dropClick), right button = drop the whole stack.
  const before = s2c.length;
  bot._client.write("window_click", {
    windowId: 0,
    stateId,
    slot: item.slot,
    mouseButton: 1,
    mode: 4,
    changedSlots: [{ location: item.slot, item: Item.toNotch(null) }],
    cursorItem: Item.toNotch(null),
  });
  await sleep(2000);
  console.log(`[${stamp()}] after window_click mode 4 (right button, whole stack):`);
  const after = s2c.slice(before);
  for (const dp of after) console.log(`  S2C ${dp.name}: ${JSON.stringify(dp.data)}`);
  if (!after.length) console.log("  (no watched packets — vanilla did NOT drop on mode 4)");

  const inv = bot.inventory.items().map((i) => i.name + " x" + i.count).join(", ");
  console.log(`[${stamp()}] inventory after drop click: ${inv || "(empty)"}`);

  try { bot.quit("done"); } catch (e) { /* gone */ }
  process.exit(0);
}
main().catch((e) => { console.error("probe failed:", e.message); process.exit(1); });