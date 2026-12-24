// SPDX-License-Identifier: GPL-3.0-or-later
//
// mf_player_drop_probe5.js — capture the FULL vanilla wire bundle for a
// player drop (spawn_entity 0x01 + entity_metadata 0x52 item_stack + the
// slot-update packet), for both dropClick buttons, with entityId tracking
// and fine-grained inventory polling.
//
// Settles: (a) does the 0x52 item_stack metadata ride the drop spawn,
// (b) the exact slot-update packet + stateId for button 1 (whole stack),
// which probe4 left ambiguous (client showed stale stack).
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_player_drop_probe5.js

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
    "window_items", "collect"]);
  const all = [];
  let stateId = -1;
  let lastItemEid = -1;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: "dropprobe6", version: "1.20.1",
  });
  bot._client.on("packet", (data, metadata) => {
    if (metadata.name === "window_items" || metadata.name === "set_slot")
      stateId = data.stateId;
    if (!WATCH.has(metadata.name)) return;
    if (metadata.name === "spawn_entity") {
      if (data.type !== 54) return;
      lastItemEid = data.entityId;
    }
    // entity_metadata only for the just-spawned item entity
    if (metadata.name === "entity_metadata" && data.entityId !== lastItemEid)
      return;
    all.push({ name: metadata.name, t: Date.now(), data });
  });
  bot.on("error", (e) => console.log("bot error:", e.message));
  bot.on("kicked", (r) => console.log("kicked:", JSON.stringify(r)));

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("no spawn (15s)")), 15000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });
  console.log(`[${stamp()}] spawned at ${bot.entity.position.floor().toString()}`);

  await rconCmd("/give dropprobe6 minecraft:dirt 3");
  await sleep(2000);
  const item = bot.inventory.items()[0];
  console.log(`[${stamp()}] start: ${item ? `${item.name} x${item.count}@${item.slot}` : "(none)"}, stateId=${stateId}`);
  if (!item) { console.log("no item — abort"); process.exit(1); }

  const Item = require("prismarine-item")(bot.registry);
  const EMPTY = Item.toNotch(null);

  async function runClick(label, button) {
    const c = all.length;
    const t0 = Date.now();
    console.log(`[${stamp()}] ${label} (button ${button})`);
    bot._client.write("window_click", {
      windowId: 0, stateId, slot: item.slot, mouseButton: button, mode: 4,
      changedSlots: [{ location: item.slot, item: EMPTY }],
      cursorItem: EMPTY,
    });
    for (let i = 0; i < 8; i++) {
      await sleep(500);
      const inv = bot.inventory.items().map((x) => `${x.name} x${x.count}`).join(", ") || "(empty)";
      console.log(`  [t+${((Date.now() - t0) / 1000).toFixed(1)}s] inv: ${inv}, stateId=${stateId}`);
    }
    console.log("  FULL BUNDLE:");
    for (const p of all.slice(c))
      console.log(`    t+${((p.t - t0) / 1000).toFixed(2)}s ${p.name}: ${JSON.stringify(p.data ?? {})}`);
  }

  await runClick("BUTTON 0 (drop 1)", 0);

  await rconCmd("/give dropprobe6 minecraft:dirt 3");
  await sleep(2000);
  const item2 = bot.inventory.items()[0];
  console.log(`[${stamp()}] re-gave: ${item2 ? `${item2.name} x${item2.count}@${item2.slot}` : "(none)"}, stateId=${stateId}`);
  item.slot = item2 ? item2.slot : item.slot;

  await runClick("BUTTON 1 (whole stack)", 1);

  try { bot.quit("done"); } catch (e) { /* gone */ }
  process.exit(0);
}
main().catch((e) => { console.error("probe failed:", e.message); process.exit(1); });