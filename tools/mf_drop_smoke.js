// SPDX-License-Identifier: GPL-3.0-or-later
//
// mf_drop_smoke.js — real-client smoke test of M-item-4 (player drops)
// against the acceptance slopcraft server (25565, seeded world,
// creative). A real mineflayer 1.20.1 client joins with a fresh
// username; the join kit seeds dirt x64 in slot 38.
//
// WHAT IT PINS: the wire suite (test_item_drop.py) pins the server side
// byte-exact; this proves the bundle is CLIENT-compatible end to end —
// a real mineflayer client accepts the spawn/metadata/set_slot bundle
// and its inventory reflects the drop + the pickup-immunity window.
//
//   1. window_click mode 4 button 0 (Q) on the kit's dirt ->
//      spawn_entity (type 54) at the player's CURRENT feet + 1.32,
//      entity_metadata (item_stack dirt x1), set_slot dirt x63;
//      bot.inventory x63.
//   2. ~400 ms later the inventory is STILL x63 — the fresh drop was
//      not instantly re-collected (pickup immunity, 1000 ms).
//   3. past the window mineflayer's own position updates collect the
//      drop: inventory back to dirt x64.
//
// TIMING NOTES (why this is settle+poll, not fixed sleeps):
//   - The acceptance server generates/sends a large chunk burst (view
//     distance 12 -> radius 10 -> ~416 chunks) that blocks its main
//     loop for a few seconds, queueing incoming packets. SETTLE first.
//   - mineflayer's physics makes the bot settle (fall onto the ground)
//     and then sends position updates ~1/s. The drop's spawn rides at
//     the SERVER's py (the bot's real position), so the offset check
//     uses the bot's position captured AFTER physics settles — NOT the
//     spawn-time feet (the bot may have fallen since).
//
// Usage:  PATH="/home/.local/node/bin:$PATH" \
//         NODE_PATH=/home/slopcraft/tools/node_modules \
//         node tools/mf_drop_smoke.js

const mineflayer = require("mineflayer");

const HOST = "127.0.0.1";
const PORT = 25565;              // acceptance slopcraft
const NAME = "dropsmoke1";       // fresh: no residual inventory

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stamp = () => new Date().toISOString().slice(11, 23);

let failures = 0;
function check(cond, what, detail) {
  if (cond) console.log(`[${stamp()}] PASS ${what}`);
  else {
    failures++;
    console.log(`[${stamp()}] FAIL ${what} — ${detail}`);
  }
}

async function main() {
  let stateId = -1;
  const spawns = [];             // spawn_entity (type 54) packets
  const metas = [];              // entity_metadata packets
  const sets = [];               // set_slot packets
  const collects = [];           // collect packets
  let lastIn = Date.now();

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: NAME, version: "1.20.1",
  });
  bot._client.on("packet", (data, metadata) => {
    lastIn = Date.now();
    const n = metadata.name;
    if (n === "window_items" || n === "set_slot") stateId = data.stateId;
    if (n === "spawn_entity" && data.type === 54) spawns.push(data);
    else if (n === "entity_metadata") metas.push(data);
    else if (n === "set_slot") sets.push(data);
    else if (n === "collect") collects.push(data);
  });
  bot.on("error", (e) => console.log("bot error:", e.message));
  bot.on("kicked", (r) => console.log("kicked:", JSON.stringify(r)));

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("no spawn (15s)")), 15000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });

  // SETTLE: chunk burst finishes (server stream quiet for 3 s) AND the
  // bot's physics settles onto the ground. Poll until quiet; the bot's
  // position is captured AFTER this (it may have fallen).
  {
    const deadline = Date.now() + 25000;
    while (Date.now() < deadline) {
      if (Date.now() - lastIn > 3000) break;
      await sleep(200);
    }
  }
  await sleep(1500);             // let physics fully settle (bot on_ground)
  const here = bot.entity.position.clone();
  console.log(`[${stamp()}] settled; player at ` +
              `${here.x.toFixed(3)}, ${here.y.toFixed(3)}, ${here.z.toFixed(3)}`);

  const dirt = bot.inventory.items().find((x) => x.name === "dirt");
  check(dirt && dirt.count === 64, "kit: dirt x64 present",
        dirt ? `dirt x${dirt.count}` : "(no dirt)");
  if (!dirt) { bot.quit(); process.exit(1); }

  const Item = require("prismarine-item")(bot.registry);
  const EMPTY = Item.toNotch(null);

  // ---- 1. Q on the dirt stack: drop ONE ----
  const markS = spawns.length;
  const markM = metas.length;
  const markT = sets.length;
  const markC = collects.length;
  console.log(`[${stamp()}] BUTTON 0: drop one dirt x${dirt.count}@slot${dirt.slot}`);
  bot._client.write("window_click", {
    windowId: 0, stateId, slot: dirt.slot, mouseButton: 0, mode: 4,
    changedSlots: [{ location: dirt.slot, item: EMPTY }],
    cursorItem: EMPTY,
  });

  // poll for the spawn / metadata / set_slot bundle (server is settled,
  // so this is fast — keeps the immunity check below the 1000 ms window)
  const deadline = Date.now() + 6000;
  while (Date.now() < deadline &&
         !(spawns.length > markS && metas.length > markM && sets.length > markT)) {
    await sleep(50);
  }
  await sleep(150);              // let mineflayer process the set_slot

  // ---- 2. immunity: NOT instantly re-collected (inside the window) ----
  const invImm = bot.inventory.items().find((x) => x.name === "dirt");
  check(invImm && invImm.count === 63 && collects.length === markC,
        "immunity: drop not instantly re-collected (inventory x63, no collect)",
        `inv=${invImm ? invImm.count : "?"}, collects=${collects.length - markC}`);

  const sp = spawns[markS];      // the first spawn after the click
  const mt = metas[markM];       // the first metadata after the click
  const st = sets[markT];        // the first set_slot after the click

  // ---- bundle assertions ----
  check(!!sp, "drop-one: spawn_entity (type 54) arrived",
        spawns.length > markS ? "yes" : "none");
  if (sp) {
    check(sp.type === 54, "drop-one: spawn type 54", sp.type);
    check(Math.abs(sp.x - here.x) < 0.01 && Math.abs(sp.z - here.z) < 0.01,
          "drop-one: spawn x/z = player", `(${sp.x}, ${sp.z}) vs (${here.x}, ${here.z})`);
    check(Math.abs(sp.y - (here.y + 1.32)) < 0.05,
          "drop-one: spawn y = player feet + 1.32",
          `${sp.y} vs ${here.y + 1.32}`);
  }
  check(!!mt, "drop-one: entity_metadata arrived",
        metas.length > markM ? "yes" : "none");
  if (mt) {
    // mineflayer decodes entity_metadata into an array of entries; find
    // the item_stack one (key 8) whatever the exact shape.
    const entries = Array.isArray(mt) ? mt : (mt.metadata || []);
    const stack = entries.find((e) => e && (e.key === 8 || e.type === "item_stack"
                                            || (e.itemStack !== undefined)));
    check(stack, "drop-one: metadata has an item_stack entry",
          JSON.stringify(mt));
    if (stack) {
      const v = stack.value || stack.itemStack || stack;
      check(v.itemId === 15 && v.itemCount === 1,
            "drop-one: metadata item_stack dirt x1", JSON.stringify(stack));
    }
  }
  check(!!st, "drop-one: set_slot arrived", sets.length > markT ? "yes" : "none");
  if (st) {
    // mineflayer's set_slot item is {present, itemId, itemCount}.
    check(st.slot === dirt.slot && st.item && st.item.present &&
          st.item.itemId === 15 && st.item.itemCount === 63,
          "drop-one: set_slot dirt x63 (server slot decremented)",
          JSON.stringify({ slot: st.slot, item: st.item }));
  }

  // ---- 3. past the window: mineflayer's position updates collect it ----
  const deadline2 = Date.now() + 8000;
  while (Date.now() < deadline2) {
    const inv = bot.inventory.items().find((x) => x.name === "dirt");
    if (inv && inv.count === 64) break;
    await sleep(200);
  }
  const inv1 = bot.inventory.items().find((x) => x.name === "dirt");
  check(inv1 && inv1.count === 64,
        "collect-after-window: inventory back to dirt x64",
        inv1 ? `x${inv1.count}` : "(gone)");
  check(collects.length > markC, "collect-after-window: a collect packet arrived",
        `collects=${collects.length - markC}`);

  console.log(`\n[${stamp()}] ${failures === 0 ? "SMOKE PASS" : `SMOKE FAIL (${failures})`}`);
  try { bot.quit("done"); } catch (e) { /* gone */ }
  process.exit(failures === 0 ? 0 : 1);
}
main().catch((e) => { console.error("smoke failed:", e.message); process.exit(1); });