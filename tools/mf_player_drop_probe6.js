// SPDX-License-Identifier: GPL-3.0-or-later
//
// mf_player_drop_probe6.js — isolate the BUTTON 1 (whole-stack) drop on a
// FRESH bot (no prior dropped entities to confound merges), capture every
// item-relevant packet (spawn_entity, entity_metadata, set_slot,
// window_items, collect, entity_destroy) with eid tracking, poll the
// inventory every 0.5 s for 6 s, then run the client-independent /give
// discriminator to prove the server-side slot state.
//
// Settles: (a) does vanilla send a slot-update packet for button 1,
// (b) is the server slot cleared, (c) does the dropped entity merge.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_player_drop_probe6.js

const mineflayer = require("mineflayer");
const net = require("net");

const HOST = "127.0.0.1";
const PORT = 25613;
const RCON_PORT = 25614;
const RCON_PASS = process.env.RCON_PASS;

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
  const WATCH = new Set(["spawn_entity", "entity_metadata", "set_slot",
    "window_items", "collect", "entity_destroy"]);
  const all = [];
  let stateId = -1;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: "dropprobe7", version: "1.20.1",
  });
  bot._client.on("packet", (data, metadata) => {
    if (metadata.name === "window_items" || metadata.name === "set_slot")
      stateId = data.stateId;
    if (!WATCH.has(metadata.name)) return;
    if (metadata.name === "spawn_entity" && data.type !== 54) return;
    all.push({ name: metadata.name, t: Date.now(), data });
  });
  bot.on("error", (e) => console.log("bot error:", e.message));
  bot.on("kicked", (r) => console.log("kicked:", JSON.stringify(r)));

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("no spawn (15s)")), 15000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });
  console.log(`[${stamp()}] spawned at ${bot.entity.position.floor().toString()}`);

  await rconCmd("/give dropprobe7 minecraft:dirt 10");
  await sleep(2000);
  const item = bot.inventory.items()[0];
  console.log(`[${stamp()}] start: ${item ? `${item.name} x${item.count}@${item.slot}` : "(none)"}, stateId=${stateId}`);
  if (!item) { console.log("no item — abort"); process.exit(1); }

  const Item = require("prismarine-item")(bot.registry);
  const EMPTY = Item.toNotch(null);

  const c = all.length;
  const t0 = Date.now();
  console.log(`[${stamp()}] BUTTON 1 (whole stack x${item.count}) on slot ${item.slot}`);
  bot._client.write("window_click", {
    windowId: 0, stateId, slot: item.slot, mouseButton: 1, mode: 4,
    changedSlots: [{ location: item.slot, item: EMPTY }],
    cursorItem: EMPTY,
  });
  for (let i = 0; i < 12; i++) {
    await sleep(500);
    const inv = bot.inventory.items().map((x) => `${x.name} x${x.count}`).join(", ") || "(empty)";
    console.log(`  [t+${((Date.now() - t0) / 1000).toFixed(1)}s] inv: ${inv}, stateId=${stateId}`);
  }
  console.log("  FULL BUNDLE:");
  for (const p of all.slice(c))
    console.log(`    t+${((p.t - t0) / 1000).toFixed(2)}s ${p.name}: ${JSON.stringify(p.data ?? {})}`);

  // client-independent discriminator: give 1, read stack
  await rconCmd("/give dropprobe7 minecraft:dirt 1");
  await sleep(2000);
  const after = bot.inventory.items()[0];
  console.log(`  after give 1: server stack = ${after ? after.count : "?"}`);
  console.log(`  => ${after && after.count === 1 ? "BUTTON 1 CLEARED the server slot" : "BUTTON 1 kept the slot (stack " + (after ? after.count : "?") + ")"}`);

  try { bot.quit("done"); } catch (e) { /* gone */ }
  process.exit(0);
}
main().catch((e) => { console.error("probe failed:", e.message); process.exit(1); });