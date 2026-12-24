// SPDX-License-Identifier: GPL-3.0-or-later
// mf_cross_test.js — Roadmap item #3: differential mineflayer cross-test.
//
// Runs the SAME client-observable scenario against the vanilla reference
// (25599) and slopcraft (25565) and compares the results, to make sure the
// wire suites / probes are correct: if mineflayer sees the same behavior on
// both servers, slopcraft is faithful to vanilla on the reliable surface and
// the capture-derived test expectations hold.
//
// GATED (reliable on both, map onto the wire suites' join-flow expectations):
//   1. spawn          — join flow processed
//   2. health === 20  — update_health 0x57 at join
//   3. food  === 20   — food level synced at join
//   4. chatEcho       — a 0x64 broadcast echo comes back to the sender
//   5. terrainLoaded  — solid terrain exists near spawn (chunk streaming at
//                       join loaded the chunks). Gamemode-robust: a scan of
//                       the spawn column + a small ring for any solid block,
//                       so it holds whether the bot stands on the ground
//                       (vanilla survival) or hovers above it (slopcraft
//                       creative, where the block directly below is air).
//
// INFORMATIONAL (reported, NOT gated — fragile / intentional / environmental):
//   - moved + chunk packets during a short walk: vanilla spawn/terrain is
//     random per spawn, so a fixed forward walk is flaky on vanilla (a bot
//     can face a wall and not move); and slopcraft's radius-10 join burst
//     already covers a wide area, so a short walk streams no NEW chunks.
//     Movement/chunk-streaming-while-moving fidelity is verified separately
//     by the chunkdiff probe + the slopcraft mineflayer walk probes.
//   - inventory: vanilla gives no join kit (0 items); slopcraft gives one.
//   - mob count (environmental), kick status.
//
// Grounding (probe-verified against the live reference): vanilla tolerates
// mineflayer natural walking (a 22-block walk crossed a chunk boundary and
// streamed 25 map_chunk packets with no kick — anti-cheat rejects raw fast
// position packets, not natural movement). Vanilla has RCON disabled and an
// empty ops.json, so a vanilla death (/kill) is NOT triggerable here —
// death/respawn fidelity is verified separately by
// tests/test_m31_death_respawn.py (byte-exact vs the /kill capture) and
// tools/mf_death_respawn_slopcraft.js (real client).
//
// Usage:  PATH="/home/.local/node/bin:$PATH" NODE_PATH=tools/node_modules \
//         node tools/mf_cross_test.js [vanillaHost vanillaPort slopcraftHost slopcraftPort]
// Exit:   0 if both servers pass every gate and agree; 1 otherwise.
const mineflayer = require("mineflayer");
const { Vec3 } = require("vec3");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const VANILLA = { host: process.argv[2] || "127.0.0.1", port: parseInt(process.argv[3] || "25599", 10), label: "vanilla", user: "CrossVanilla" };
const SLOPCRAFT = { host: process.argv[4] || "127.0.0.1", port: parseInt(process.argv[5] || "25565", 10), label: "slopcraft", user: "CrossSlopcraft" };

const CHAT_MARKER = "cross-hello-123";

// Wait until the bot's position stops changing (walking momentum, or a fall
// landing). Returns the settled position.
async function settle(bot, maxMs = 3000) {
  const t0 = Date.now();
  let last = bot.entity.position.clone();
  let stable = 0;
  while (Date.now() - t0 < maxMs) {
    await sleep(150);
    const cur = bot.entity.position;
    if (cur.distanceTo(last) < 0.03) { if (++stable >= 3) return cur.clone(); }
    else stable = 0;
    last = cur.clone();
  }
  return bot.entity.position.clone();
}

// Gamemode-robust chunk-streaming check: is there solid terrain near the
// spawn? Scans the spawn column plus a radius-2 ring, from 2 blocks above
// the bot down to 16 below. Returns the first solid block found (or null).
// An unloaded chunk yields undefined from blockAt (not air), so this is true
// only when the join-time chunk burst actually loaded terrain.
function terrainNearSpawn(bot) {
  const p = bot.entity.position;
  const fx = Math.floor(p.x), fy = Math.floor(p.y), fz = Math.floor(p.z);
  for (let dx = -2; dx <= 2; dx++) {
    for (let dz = -2; dz <= 2; dz++) {
      for (let dy = 2; dy >= -16; dy--) {
        const b = bot.blockAt(new Vec3(fx + dx, fy + dy, fz + dz));
        if (b && b.name !== "air") return { block: b.name, dy };
      }
    }
  }
  return null;
}

// Run the scenario against one server. Returns { gates: {...}, info: {...} }.
async function runScenario(server) {
  const gates = {};
  const info = {};
  let kicked = null;

  const bot = mineflayer.createBot({
    host: server.host, port: server.port,
    username: server.user, version: "1.20.1",
  });

  // count map_chunk packets (chunk streaming indicator, informational)
  let chunkPkts = 0;
  bot._client.on("packet", (data, metadata) => {
    if (metadata.name === "map_chunk") chunkPkts++;
  });
  bot.on("kicked", (r) => { kicked = r; });

  // gate 1: spawn / join flow. Fail FAST on a kick (e.g. an invalid
  // username — servers reject >16-char names) instead of waiting the full
  // 20s spawn timeout.
  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("bot never spawned (20s)")), 20000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
    bot.once("kicked", (r) => { clearTimeout(to); reject(new Error(`kicked at login: ${JSON.stringify(r)}`)); });
  });
  gates.spawn = true;
  info.spawnPos = bot.entity.position.floor().toString();
  info.gameMode = bot.game.gameMode;

  // The join sequence is still in flight at 'spawn': the chunk burst and
  // health (0x57) ride AFTER the spawn packet. Poll until health is processed.
  const readyT0 = Date.now();
  while (bot.health === undefined && Date.now() - readyT0 < 15000) await sleep(100);
  await sleep(500);

  // gate 2: health
  gates.health = bot.health === 20;
  info.health = bot.health;

  // gate 3: food
  gates.food = bot.food === 20;
  info.food = bot.food;

  // gate 4: chat round-trip (0x64 broadcast echo to the sender)
  let chatEcho = false;
  bot.on("messagestr", (msg) => { if (msg.includes(CHAT_MARKER)) chatEcho = true; });
  bot.chat(CHAT_MARKER);
  const chatT0 = Date.now();
  while (!chatEcho && Date.now() - chatT0 < 10000) await sleep(100);
  gates.chatEcho = chatEcho;
  info.chatEchoSecs = chatEcho ? ((Date.now() - chatT0) / 1000).toFixed(1) : "none";

  // gate 5: chunk streaming at join (solid terrain near spawn)
  const terrain = terrainNearSpawn(bot);
  gates.terrainLoaded = terrain !== null;
  info.terrainBlock = terrain ? `${terrain.block} (dy=${terrain.dy})` : "none";

  // informational: inventory (vanilla = no join kit; slopcraft = join kit)
  const items = bot.inventory.slots.filter((s) => s);
  info.inventoryItems = items.length;

  // informational: movement + chunk packets during a short walk (flaky on
  // vanilla — random spawn/terrain; slopcraft's burst already covers the area)
  try {
    const before = bot.entity.position.clone();
    const pktsBefore = chunkPkts;
    const startChunk = { x: Math.floor(before.x / 16), z: Math.floor(before.z / 16) };
    bot.setControlState("forward", true);
    await sleep(4000);
    bot.setControlState("forward", false);
    const settled = await settle(bot);
    const moved = before.distanceTo(settled);
    const endChunk = { x: Math.floor(settled.x / 16), z: Math.floor(settled.z / 16) };
    info.movedBlocks = moved.toFixed(2);
    info.chunkCrossed = (startChunk.x !== endChunk.x || startChunk.z !== endChunk.z);
    info.chunkPktsDuringMove = chunkPkts - pktsBefore;
    info.settledPos = settled.floor().toString();
  } catch (e) {
    info.movedBlocks = "err";
    info.moveErr = e.message;
  }

  // informational: mob count (environmental)
  await sleep(1500);
  info.mobCount = Object.values(bot.entities).filter((e) => e !== bot.entity).length;

  info.kicked = kicked ? JSON.stringify(kicked) : null;

  try { bot.quit("done"); } catch (e) { /* already gone */ }
  await sleep(300);
  return { gates, info };
}

async function main() {
  console.log(`=== mineflayer cross-test: ${VANILLA.label} (${VANILLA.host}:${VANILLA.port}) vs ${SLOPCRAFT.label} (${SLOPCRAFT.host}:${SLOPCRAFT.port}) ===`);

  let vanilla, slopcraft;
  try {
    vanilla = await runScenario(VANILLA);
  } catch (e) {
    console.log(`FAIL  vanilla scenario error: ${e.message}`);
    process.exit(1);
  }
  try {
    slopcraft = await runScenario(SLOPCRAFT);
  } catch (e) {
    console.log(`FAIL  slopcraft scenario error: ${e.message}`);
    process.exit(1);
  }

  const gateNames = ["spawn", "health", "food", "chatEcho", "terrainLoaded"];

  console.log("\n--- per-server gates ---");
  let allPass = true;
  for (const g of gateNames) {
    const v = vanilla.gates[g], s = slopcraft.gates[g];
    const ok = v && s;
    if (!ok) allPass = false;
    console.log(`${ok ? "PASS" : "FAIL"}  ${g.padEnd(14)} vanilla=${v}  slopcraft=${s}`);
  }

  console.log("\n--- informational (not gated) ---");
  console.log(`  game mode:           vanilla=${vanilla.info.gameMode}  slopcraft=${slopcraft.info.gameMode}`);
  console.log(`  terrain near spawn:  vanilla=${vanilla.info.terrainBlock}  slopcraft=${slopcraft.info.terrainBlock}`);
  console.log(`  inventory items:     vanilla=${vanilla.info.inventoryItems}  slopcraft=${slopcraft.info.inventoryItems}  (vanilla has no join kit — intentional)`);
  console.log(`  moved (info):        vanilla=${vanilla.info.movedBlocks}  slopcraft=${slopcraft.info.movedBlocks}  (vanilla spawn/terrain random — flaky)`);
  console.log(`  chunk crossed:       vanilla=${vanilla.info.chunkCrossed}  slopcraft=${slopcraft.info.chunkCrossed}`);
  console.log(`  chunk pkts moving:   vanilla=${vanilla.info.chunkPktsDuringMove}  slopcraft=${slopcraft.info.chunkPktsDuringMove}`);
  console.log(`  mobs:                vanilla=${vanilla.info.mobCount}  slopcraft=${slopcraft.info.mobCount}  (environmental)`);
  console.log(`  kicked:              vanilla=${vanilla.info.kicked}  slopcraft=${slopcraft.info.kicked}`);
  console.log(`  spawn pos:           vanilla=${vanilla.info.spawnPos}  slopcraft=${slopcraft.info.spawnPos}`);

  console.log(`\n=== verdict: ${allPass ? "MATCH — both servers pass every gate; wire-test expectations hold against vanilla" : "MISMATCH — see FAIL gates above"} ===`);
  process.exit(allPass ? 0 : 1);
}

main().catch((e) => { console.log("cross-test failed:", e.message); process.exit(1); });