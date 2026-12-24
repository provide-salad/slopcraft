// SPDX-License-Identifier: GPL-3.0-or-later
//
// mf_player_drop_probe4.js — DECISIVE button-0 vs button-1 drop test with a
// client-independent server-state discriminator.
//
// The ambiguity in probe3: mode 4 button 1 (whole stack) spawned an item
// entity at the player but the CLIENT inventory polling still showed the
// old stack (no set_slot/window_items captured). Either vanilla cleared the
// server slot without notifying the client, or it ignored button 1.
//
// Discriminator (independent of client packet tracking): after each click,
// /give dirt 1 and read the stack. vanilla's Inventory.add STACKS onto an
// existing same-item stack:
//   server slot still xN  -> give 1 -> x(N+1)
//   server slot cleared   -> give 1 -> x1
// That tells us the true server-side state regardless of what the client
// received.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_player_drop_probe4.js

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
  const WATCH = new Set(["spawn_entity", "set_slot", "collect", "window_items", "entity_destroy"]);
  const all = [];
  let stateId = -1;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: "dropprobe5", version: "1.20.1",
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

  // fresh stack of 5
  await rconCmd("/give dropprobe5 minecraft:dirt 5");
  await sleep(2000);
  let item = bot.inventory.items()[0];
  console.log(`[${stamp()}] start: ${item ? `${item.name} x${item.count}@${item.slot}` : "(none)"}, stateId=${stateId}`);
  if (!item) { console.log("no item — abort"); process.exit(1); }

  const Item = require("prismarine-item")(bot.registry);
  const EMPTY = Item.toNotch(null);   // {present:false} — protodef slot shape

  // ---- CLICK 1: mode 4 button 0 (drop 1). Expect server slot 5 -> 4.
  const c1 = all.length;
  const t1 = Date.now();
  console.log(`[${stamp()}] CLICK 1: mode 4 button 0 (drop 1) on slot ${item.slot}`);
  bot._client.write("window_click", {
    windowId: 0, stateId, slot: item.slot, mouseButton: 0, mode: 4,
    changedSlots: [{ location: item.slot, item: EMPTY }],
    cursorItem: EMPTY,
  });
  await sleep(2500);
  console.log(`  client inv now: ${bot.inventory.items().map((x) => `${x.name} x${x.count}`).join(", ") || "(empty)"}, stateId=${stateId}`);
  for (const p of all.slice(c1))
    if (p.name !== "entity_destroy")
      console.log(`    t+${((p.t - t1) / 1000).toFixed(2)}s ${p.name}: ${JSON.stringify(p.data ?? {}).slice(0, 200)}`);

  // server-state discriminator: give 1, read stack
  await rconCmd("/give dropprobe5 minecraft:dirt 1");
  await sleep(2000);
  item = bot.inventory.items()[0];
  console.log(`  after give 1: server stack = ${item ? item.count : "?"}`);
  // drop 1 -> server 4, give 1 -> 5.  If button0 ignored -> 5, give 1 -> 6.
  console.log(`  DISCRIMINATOR: stack=${item ? item.count : "?"} => ${item && item.count === 6 ? "button0 IGNORED (5+1=6)" : "button0 DROPPED 1 (4+1=5)"}`);

  // ---- CLICK 2: mode 4 button 1 (whole stack). Expect server slot cleared.
  const c2 = all.length;
  const t2 = Date.now();
  console.log(`[${stamp()}] CLICK 2: mode 4 button 1 (whole stack) on slot ${item.slot}`);
  bot._client.write("window_click", {
    windowId: 0, stateId, slot: item.slot, mouseButton: 1, mode: 4,
    changedSlots: [{ location: item.slot, item: EMPTY }],
    cursorItem: EMPTY,
  });
  await sleep(2500);
  console.log(`  client inv now: ${bot.inventory.items().map((x) => `${x.name} x${x.count}`).join(", ") || "(empty)"}, stateId=${stateId}`);
  for (const p of all.slice(c2))
    if (p.name !== "entity_destroy")
      console.log(`    t+${((p.t - t2) / 1000).toFixed(2)}s ${p.name}: ${JSON.stringify(p.data ?? {}).slice(0, 200)}`);

  // server-state discriminator: give 1, read stack
  await rconCmd("/give dropprobe5 minecraft:dirt 1");
  await sleep(2000);
  item = bot.inventory.items()[0];
  console.log(`  after give 1: server stack = ${item ? item.count : "?"}`);
  // whole-stack drop -> slot cleared -> give 1 -> stack 1.
  // if button1 ignored -> stack was 5, give 1 -> 6.
  console.log(`  DISCRIMINATOR: stack=${item ? item.count : "?"} => ${item && item.count === 1 ? "button1 DROPPED WHOLE STACK (slot cleared)" : "button1 IGNORED (5+1=6)"}`);

  try { bot.quit("done"); } catch (e) { /* gone */ }
  process.exit(0);
}
main().catch((e) => { console.error("probe failed:", e.message); process.exit(1); });