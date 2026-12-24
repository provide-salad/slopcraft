// SPDX-License-Identifier: GPL-3.0-or-later
//
// mf_player_drop_probe2.js — fuller observation of the vanilla 1.20.1
// player-drop question: capture EVERY s2c packet with timing, poll the
// inventory every 0.5 s around the window_click, and run a no-click
// control window first so we can tell a click-caused spawn_entity from a
// dig-loot one.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_player_drop_probe2.js

const mineflayer = require("mineflayer");
const { Vec3 } = require("vec3");

const HOST = "127.0.0.1";
const PORT = 25599;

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
        if (dx === 0 && dy === -1 && dz === 0) continue;
        const pos = new Vec3(fx + dx, fy + dy, fz + dz);
        const b = bot.blockAt(pos);
        if (!b || BAD.has(b.name)) continue;
        let t; try { t = bot.digTime(b); } catch (e) { t = 0; }
        out.push({ pos, b, breakMs: t });
      }
  return out.sort((a, c) => a.breakMs - c.breakMs);
}

async function main() {
  const all = [];                 // every s2c packet: {name, t, data}
  let stateId = -1;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: "dropprobe2", version: "1.20.1",
  });
  bot._client.on("packet", (data, metadata) => {
    if (metadata.name === "window_items" || metadata.name === "set_slot")
      stateId = data.stateId;
    all.push({ name: metadata.name, t: Date.now(), data });
  });
  bot.on("error", (e) => console.log("bot error:", e.message));
  bot.on("kicked", (r) => console.log("kicked:", JSON.stringify(r)));

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("no spawn (15s)")), 15000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });
  console.log(`[${stamp()}] spawned at ${bot.entity.position.floor().toString()}`);

  const Item = require("prismarine-item")(bot.registry);

  let item = null;
  for (let attempt = 0; attempt < 6 && !item; attempt++) {
    const blocks = nearbyDiggable(bot);
    if (!blocks.length) { console.log("no diggable blocks nearby"); break; }
    const tgt = blocks[0];
    console.log(`[${stamp()}] digging ${tgt.b.name} at ${tgt.pos.toString()}`);
    try {
      await Promise.race([bot.dig(tgt.b), sleep(12000).then(() => { throw new Error("dig timeout"); })]);
    } catch (e) { console.log("  dig failed:", e.message); }
    await sleep(2000);
    const items = bot.inventory.items();
    if (items.length) item = items[0];
  }
  if (!item) { console.log("no item — abort"); bot.quit(); process.exit(1); }
  console.log(`[${stamp()}] have ${item.name} x${item.count} in slot ${item.slot}, stateId=${stateId}`);

  // ---- CONTROL: 4 s with NO click. Any spawn_entity here is NOT from us.
  const ctrlStart = all.length;
  console.log(`[${stamp()}] control window (no click) 4 s …`);
  await sleep(4000);
  const ctrlSpawns = all.slice(ctrlStart).filter((p) => p.name === "spawn_entity");
  console.log(`  control spawn_entity count: ${ctrlSpawns.length}`);
  for (const p of ctrlSpawns) console.log(`  CTRL spawn_entity: ${JSON.stringify(p.data)}`);

  // ---- THE CLICK, then poll inventory + capture for 6 s.
  const clickStart = all.length;
  const t0 = Date.now();
  console.log(`[${stamp()}] sending window_click mode 4 right-button on slot ${item.slot}`);
  bot._client.write("window_click", {
    windowId: 0, stateId, slot: item.slot, mouseButton: 1, mode: 4,
    changedSlots: [{ location: item.slot, item: Item.toNotch(null) }],
    cursorItem: Item.toNotch(null),
  });
  for (let i = 0; i < 12; i++) {
    await sleep(500);
    const inv = bot.inventory.items().map((x) => x.name + " x" + x.count).join(", ") || "(empty)";
    console.log(`  [t+${((Date.now() - t0) / 1000).toFixed(1)}s] inventory: ${inv}`);
  }

  console.log(`[${stamp()}] packets after the click:`);
  for (const p of all.slice(clickStart))
    console.log(`  t+${((p.t - t0) / 1000).toFixed(2)}s ${p.name}: ${JSON.stringify(p.data).slice(0, 220)}`);

  try { bot.quit("done"); } catch (e) { /* gone */ }
  process.exit(0);
}
main().catch((e) => { console.error("probe failed:", e.message); process.exit(1); });