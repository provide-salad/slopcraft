// SPDX-License-Identifier: GPL-3.0-or-later
//
// mf_player_drop_probe3.js — settle, by capture (never guess), the vanilla
// 1.20.1 PLAYER-initiated drop mechanism, deterministically.
//
// Why vanilla_gm (25613, creative, RCON 25614) and not the survival ref:
// probe 1/2 on 25599 died on dig luck (spawn surrounded by oak leaves, 5%
// sapling drops). vanilla_gm has RCON enabled, so /give makes acquisition
// deterministic. The server-side drop code path is game-mode independent,
// and the acceptance server is creative anyway — creative reference is the
// right ground truth here.
//
// Protocol ground (protocol-763.json, captured):
//   window_click 0x0b = {windowId u8, stateId varint, slot i16,
//                        mouseButton i8, mode varint, changedSlots[],
//                        cursorItem slot}
//   spawn_entity 0x01 velocity = i16 x/y/z (probe 1 saw non-zero on a
//   vanilla player drop: {1719,-770,-624}).
// prismarine-windows drop model:
//   mode 4 = dropClick: button 0 -> drop 1, button 1 -> drop whole stack
//   mode 0 + slot -999 = dropSelectedItem: button 0 -> untilEmpty,
//                        button 1 -> decrement by 1
//
// The probe runs a CONTROL window (no click) first so any spawn_entity can
// be attributed, then exercises four variants and dumps every s2c packet
// with t+ offsets plus inventory polls.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_player_drop_probe3.js

const mineflayer = require("mineflayer");
const net = require("net");

const HOST = "127.0.0.1";
const PORT = 25613;              // vanilla_gm (creative)
const RCON_PORT = 25614;
const RCON_PASS = process.env.RCON_PASS;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stamp = () => new Date().toISOString().slice(11, 23);

// ---- minimal raw-socket RCON client (VANILLA protocol, capture-proven) ----
// Vanilla RCON is NOT Source RCON: login request = type 3, command request
// = type 2; auth-success response echoes the login id with type 2; the
// command response arrives with type 0. Verified against amb.class
// (lookupswitch {2,3}) and live against 25614 on 2026-12-23.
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
    sock.on("connect", () => send(3, RCON_PASS));       // login = type 3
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
        if (!cmdSent && type === 2 && rid === 1) {      // auth ok -> command
          cmdSent = true;
          send(2, command);                             // command = type 2
        } else if (cmdSent && rid === 2) {              // command response (type 0)
          sock.end();
          resolve(payload);
        }
      }
    });
    sock.on("error", reject);
    const to = setTimeout(() => { sock.destroy(); reject(new Error("rcon timeout")); }, 8000);
    sock.on("close", () => clearTimeout(to));
  });
}

async function main() {
  const WATCH = new Set(["spawn_entity", "spawn_entity_experience_orb",
    "set_slot", "collect", "window_items", "entity_destroy", "window_close"]);
  const all = [];                 // filtered s2c packets {name, t, data}
  let stateId = -1;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: "dropprobe3", version: "1.20.1",
  });
  bot._client.on("packet", (data, metadata) => {
    if (metadata.name === "window_items" || metadata.name === "set_slot")
      stateId = data.stateId;
    // keep only item-relevant packets; spawn_entity only when it's an item (type 54)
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
  console.log(`[${stamp()}] spawned (creative) at ${bot.entity.position.floor().toString()}`);

  const Item = require("prismarine-item")(bot.registry);

  // deterministic acquisition via RCON
  const give = await rconCmd("/give dropprobe3 minecraft:dirt 10");
  console.log(`[${stamp()}] rcon give: ${JSON.stringify(give)}`);
  await sleep(2000);
  const items = bot.inventory.items();
  if (!items.length) { console.log("give did not land in inventory — abort"); process.exit(1); }
  const item = items[0];
  console.log(`[${stamp()}] have ${item.name} x${item.count} in slot ${item.slot}, stateId=${stateId}`);

  // ---- CONTROL: 4 s, NO click. Any spawn_entity here is NOT from us.
  const ctrlStart = all.length;
  console.log(`[${stamp()}] CONTROL window (no click) 4 s …`);
  await sleep(4000);
  const ctrlSpawns = all.slice(ctrlStart).filter((p) => p.name === "spawn_entity");
  console.log(`  control spawn_entity count: ${ctrlSpawns.length}`);

  // ---- helper: run one click variant, capture + poll
  async function clickVariant(label, click, pollSec = 5) {
    const start = all.length;
    const t0 = Date.now();
    console.log(`[${stamp()}] ${label}`);
    bot._client.write("window_click", click);
    for (let i = 0; i < pollSec * 2; i++) {
      await sleep(500);
      const inv = bot.inventory.items().map((x) => `${x.name} x${x.count}@${x.slot}`).join(", ") || "(empty)";
      console.log(`  [t+${((Date.now() - t0) / 1000).toFixed(1)}s] inv: ${inv}`);
    }
    const pkts = all.slice(start);
    console.log(`  item-relevant packets after click (${pkts.length}):`);
    for (const p of pkts)
      console.log(`    t+${((p.t - t0) / 1000).toFixed(2)}s ${p.name}: ${JSON.stringify(p.data ?? {}).slice(0, 240)}`);
    return pkts;
  }

  // ---- VARIANT A: mode 4, right button (drop whole stack)
  await clickVariant("A: window_click mode 4 button 1 (dropClick, whole stack) on dirt slot", {
    windowId: 0, stateId, slot: item.slot, mouseButton: 1, mode: 4,
    changedSlots: [{ location: item.slot, item: Item.toNotch(null) }],
    cursorItem: Item.toNotch(null),
  });

  // ---- re-give for the next variants
  await rconCmd("/give dropprobe3 minecraft:dirt 10");
  await sleep(2000);
  const dirt2 = bot.inventory.items()[0];
  console.log(`[${stamp()}] re-gave: ${dirt2 ? `${dirt2.name} x${dirt2.count}@${dirt2.slot}` : "(none)"}, stateId=${stateId}`);

  // ---- VARIANT B: mode 4, left button (drop 1)
  if (dirt2) {
    await clickVariant("B: window_click mode 4 button 0 (dropClick, drop 1) on dirt slot", {
      windowId: 0, stateId, slot: dirt2.slot, mouseButton: 0, mode: 4,
      changedSlots: [{ location: dirt2.slot, item: Item.toNotch(null) }],
      cursorItem: Item.toNotch(null),
    });
  }

  // ---- VARIANT C: mode 0, slot -999, button 0 (dropSelectedItem)
  await rconCmd("/give dropprobe3 minecraft:dirt 5");
  await sleep(2000);
  const dirt3 = bot.inventory.items()[0];
  console.log(`[${stamp()}] re-gave: ${dirt3 ? `${dirt3.name} x${dirt3.count}@${dirt3.slot}` : "(none)"}, stateId=${stateId}`);
  if (dirt3) {
    await clickVariant("C: window_click mode 0 slot -999 button 0 (dropSelectedItem)", {
      windowId: 0, stateId, slot: -999, mouseButton: 0, mode: 0,
      changedSlots: [],
      cursorItem: Item.toNotch(null),
    });
  }

  // ---- VARIANT D: mode 0, slot -999, button 1
  await rconCmd("/give dropprobe3 minecraft:dirt 5");
  await sleep(2000);
  const dirt4 = bot.inventory.items()[0];
  if (dirt4) {
    await clickVariant("D: window_click mode 0 slot -999 button 1 (dropSelectedItem)", {
      windowId: 0, stateId, slot: -999, mouseButton: 1, mode: 0,
      changedSlots: [],
      cursorItem: Item.toNotch(null),
    });
  }

  try { bot.quit("done"); } catch (e) { /* gone */ }
  process.exit(0);
}
main().catch((e) => { console.error("probe failed:", e.message); process.exit(1); });