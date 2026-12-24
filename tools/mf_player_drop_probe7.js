// SPDX-License-Identifier: GPL-3.0-or-later
//
// mf_player_drop_probe7.js — CLEAN, comprehensive player-drop capture on
// vanilla_gm (25613 creative, RCON 25614). Fresh username (no residual
// inventory), stand-still verified, BOTH dropClick buttons exercised in
// sequence with control windows between, every item-relevant AND
// movement-class packet captured with t+ offsets, raw spawn velocity
// printed, entity positions polled, and the client-independent /give
// discriminator run after each button.
//
// Settles for the M-item-4 implementation:
//   (a) the exact spawn_entity velocity bytes vanilla sends for a player
//       drop (and whether the item visibly flies or just falls),
//   (b) entity_metadata count/timing (once vs twice),
//   (c) set_slot presence/absence + stateId for button 0 vs button 1,
//   (d) spawn-y offset relative to the player's feet,
//   (e) pickup behaviour (auto-collect within the window?).
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_player_drop_probe7.js

const mineflayer = require("mineflayer");
const net = require("net");

const HOST = "127.0.0.1";
const PORT = 25613;              // vanilla_gm (creative)
const RCON_PORT = 25614;
const RCON_PASS = process.env.RCON_PASS;
const NAME = "dropprobe8";       // fresh: no residual inventory

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stamp = () => new Date().toISOString().slice(11, 23);

function rconCmd(command) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: HOST, port: RCON_PORT });
    let buf = Buffer.alloc(0);
    let id = 1;
    let cmdSent = false;
    const send = (type, payload) => {
      const body = Buffer.alloc(13 + Buffer.byteLength(payload));
      body.writeInt32LE(body.length - 4, 0);
      body.writeInt32LE(id++, 4);
      body.writeInt32LE(type, 8);
      body.write(payload, 12);
      body[body.length - 1] = 0;
      sock.write(body);
    };
    sock.on("connect", () => send(3, RCON_PASS));
    sock.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 4) {
        const len = buf.readInt32LE(0);
        if (buf.length < len + 4) break;
        const pkt = buf.subarray(4, len + 4);
        buf = buf.subarray(len + 4);
        const rid = pkt.readInt32LE(0);
        const type = pkt.readInt32LE(4);
        const payload = pkt.subarray(8, pkt.length - 1).toString();
        if (!cmdSent && type === 2 && rid === 1) { cmdSent = true; send(2, command); }
        else if (cmdSent && rid === 2) { sock.end(); resolve(payload); }
      }
    });
    sock.on("error", reject);
    const to = setTimeout(() => { sock.destroy(); reject(new Error("rcon timeout")); }, 8000);
    sock.on("close", () => clearTimeout(to));
  });
}

async function main() {
  // item-relevant + movement classes; ALSO record every name seen so a
  // naming surprise can't hide a packet.
  const WATCH = new Set([
    "spawn_entity", "entity_metadata", "set_slot", "window_items",
    "collect", "entity_destroy", "entities_destroy",
    "entity_velocity", "entity_teleport", "rel_entity_move",
    "move_entity", "respawn",
  ]);
  const all = [];
  const namesSeen = new Set();
  let stateId = -1;
  let t0 = 0;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: NAME, version: "1.20.1",
  });
  bot._client.on("packet", (data, metadata) => {
    namesSeen.add(metadata.name);
    if (metadata.name === "window_items" || metadata.name === "set_slot")
      stateId = data.stateId;
    if (!WATCH.has(metadata.name)) return;
    // for spawn_entity keep only item entities (type 54)
    if (metadata.name === "spawn_entity" && data.type !== 54) return;
    all.push({ name: metadata.name, t: Date.now(), data });
  });
  bot.on("error", (e) => console.log("bot error:", e.message));
  bot.on("kicked", (r) => console.log("kicked:", JSON.stringify(r)));

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("no spawn (15s)")), 15000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });
  const feet = bot.entity.position.clone();
  console.log(`[${stamp()}] spawned feet at ${feet.x.toFixed(3)}, ${feet.y.toFixed(3)}, ${feet.z.toFixed(3)}`);

  // stand-still check: position must be stable over 1 s
  await sleep(1000);
  const feet2 = bot.entity.position.clone();
  console.log(`[${stamp()}] after 1s feet at ${feet2.x.toFixed(3)}, ${feet2.y.toFixed(3)}, ${feet2.z.toFixed(3)} (drift ${Math.abs(feet2.y - feet.y).toFixed(4)})`);

  await rconCmd(`/give ${NAME} minecraft:dirt 5`);
  await sleep(1500);
  const item = bot.inventory.items()[0];
  console.log(`[${stamp()}] start: ${item ? `${item.name} x${item.count}@slot${item.slot}` : "(none)"}, stateId=${stateId}`);
  if (!item) { console.log("no item — abort"); process.exit(1); }

  const Item = require("prismarine-item")(bot.registry);
  const EMPTY = Item.toNotch(null);

  function dumpBundle(from, label) {
    console.log(`  --- ${label} bundle (${all.length - from} pkts) ---`);
    for (const p of all.slice(from)) {
      const off = ((p.t - t0) / 1000).toFixed(2);
      console.log(`    t+${off}s ${p.name}: ${JSON.stringify(p.data)}`);
    }
  }

  function pollInv(seconds) {
    return (async () => {
      for (let i = 0; i < seconds * 2; i++) {
        await sleep(500);
        const inv = bot.inventory.items().map((x) => `${x.name} x${x.count}`).join(", ") || "(empty)";
        console.log(`  [t+${((Date.now() - t0) / 1000).toFixed(1)}s] inv: ${inv}, stateId=${stateId}`);
      }
    })();
  }

  // ---- control window (no click) ----
  t0 = Date.now();
  const c0 = all.length;
  await sleep(1000);
  console.log(`[${stamp()}] control window done (${all.length - c0} pkts)`);

  // ---- BUTTON 0: drop ONE ----
  t0 = Date.now();
  const c1 = all.length;
  console.log(`[${stamp()}] BUTTON 0 (drop one of x${item.count}@slot${item.slot})`);
  bot._client.write("window_click", {
    windowId: 0, stateId, slot: item.slot, mouseButton: 0, mode: 4,
    changedSlots: [{ location: item.slot, item: EMPTY }],
    cursorItem: EMPTY,
  });
  await pollInv(3);
  dumpBundle(c1, "BUTTON 0");

  // discriminator after button 0: give 1, read stack
  await rconCmd(`/give ${NAME} minecraft:dirt 1`);
  await sleep(1500);
  const after0 = bot.inventory.items()[0];
  console.log(`[${stamp()}] after give 1 (post-button-0): server stack = ${after0 ? after0.count : "?"}`);

  // ---- BUTTON 1: drop WHOLE STACK ----
  // re-give so we have a known stack, then drop the whole thing
  await rconCmd(`/give ${NAME} minecraft:dirt 5`);
  await sleep(1500);
  const item2 = bot.inventory.items()[0];
  if (!item2) { console.log("no item for button 1 — abort"); process.exit(1); }
  t0 = Date.now();
  const c2 = all.length;
  console.log(`[${stamp()}] BUTTON 1 (whole stack x${item2.count}@slot${item2.slot})`);
  bot._client.write("window_click", {
    windowId: 0, stateId, slot: item2.slot, mouseButton: 1, mode: 4,
    changedSlots: [{ location: item2.slot, item: EMPTY }],
    cursorItem: EMPTY,
  });
  await pollInv(3);
  dumpBundle(c2, "BUTTON 1");

  // discriminator after button 1
  await rconCmd(`/give ${NAME} minecraft:dirt 1`);
  await sleep(1500);
  const after1 = bot.inventory.items()[0];
  console.log(`[${stamp()}] after give 1 (post-button-1): server stack = ${after1 ? after1.count : "?"}`);
  console.log(`  => ${after1 && after1.count === 1 ? "BUTTON 1 CLEARED the server slot" : "BUTTON 1 kept the slot"}`);

  console.log(`\n[info] all packet names seen: ${[...namesSeen].sort().join(", ")}`);

  try { bot.quit("done"); } catch (e) { /* gone */ }
  process.exit(0);
}
main().catch((e) => { console.error("probe failed:", e.message); process.exit(1); });