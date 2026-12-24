// SPDX-License-Identifier: GPL-3.0-or-later
//
// mf_drop_capture.js — ground the ITEM-DROP wire face on the vanilla 1.20.1
// reference (25599). Two observers of one dig session:
//
//   1. tools/capture_world.py joins as a passive second player and records
//      EVERY s2c packet as raw {t, id, len, hex} jsonl — the byte-level
//      source for the spawn_entity (0x01) / experience-orb (0x02) packets an
//      item drop rides on.
//   2. a mineflayer bot digs diggable blocks near spawn and logs the decoded
//      s2c spawn/collect packets it receives, so we correlate WHICH block
//      produced WHICH drop.
//
// The point is to settle, by capture (never by guess): how a 1.20.1 item
// entity spawn carries the dropped item stack (objectData? a companion?),
// what the item entity type id is, and what an experience orb spawn looks
// like. Artifacts: /tmp/opencode/capture_drop/*.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_drop_capture.js
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");
const { Vec3 } = require("vec3");

const REPO = path.dirname(path.dirname(__filename));
const HOST = "127.0.0.1";
const PORT = 25599;                 // vanilla reference server
const OUTDIR = "/tmp/opencode/capture_drop";
const OBS_SECONDS = 45;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stamp = () => new Date().toISOString().slice(11, 23);

const BAD = new Set(["air", "cave_air", "void_air", "water", "lava",
  "bedrock", "obsidian", "fire", "nether_portal", "end_portal",
  "moving_piston", "structure_void"]);

function nearbyBlocks(bot) {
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
  return out;
}

async function main() {
  fs.mkdirSync(OUTDIR, { recursive: true });
  const jsonl = path.join(OUTDIR, "world_stream.jsonl");
  for (const f of [jsonl, path.join(OUTDIR, "world_stream.txt")]) {
    try { fs.unlinkSync(f); } catch (e) { /* absent */ }
  }

  // ---- 1. passive raw observer ------------------------------------------
  const obs = spawn("python3", [
    path.join(REPO, "tools/capture_world.py"),
    HOST, String(PORT), "dropobs_" + process.pid,
    "--seconds", String(OBS_SECONDS), "--outdir", OUTDIR,
  ], { stdio: ["ignore", "pipe", "pipe"] });
  let obsErr = "", obsOut = "";
  obs.stderr.on("data", (d) => { obsErr += d; });
  obs.stdout.on("data", (d) => { obsOut += d; });
  const loginDeadline = Date.now() + 20000;
  while (Date.now() < loginDeadline) {
    if (obsOut.includes("S->C")) break;
    if (obs.exitCode !== null) throw new Error("observer exited early: " + obsErr);
    await sleep(200);
  }
  if (!obsOut.includes("S->C")) throw new Error("observer never logged in: " + obsErr);
  const OBS_START = Date.now();
  await sleep(2000);
  console.log(`[${stamp()}] observer recording (pid ${obs.pid})`);

  // ---- 2. the digging bot ----------------------------------------------
  const WATCH = new Set(["spawn_entity", "spawn_entity_experience_orb",
    "named_entity_spawn", "collect", "entity_destroy", "block_change",
    "block_action", "remove_entity_meta"]);
  const s2c = [];
  let kicked = null, botErr = null;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: "dropbot_" + process.pid, version: "1.20.1",
  });
  bot._client.on("packet", (data, metadata) => {
    if (WATCH.has(metadata.name)) s2c.push({ name: metadata.name, data, t: Date.now() });
  });
  bot.on("kicked", (r) => { kicked = r; });
  bot.on("error", (e) => { if (!botErr) botErr = e.message; });

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("bot never spawned (15s)")), 15000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });
  console.log(`[${stamp()}] bot spawned at ${bot.entity.position.floor().toString()}`);

  // dig up to 4 diggable blocks, spacing so drops are distinguishable
  const blocks = nearbyBlocks(bot).sort((a, c) => a.breakMs - c.breakMs);
  const targets = blocks.slice(0, 4);
  for (const tgt of targets) {
    console.log(`[${stamp()}] digging ${tgt.b.name} at ${tgt.pos.toString()}`);
    const before = s2c.length;
    try {
      await Promise.race([
        bot.dig(tgt.b),
        sleep(12000).then(() => { throw new Error("dig timeout"); }),
      ]);
    } catch (e) { console.log(`  dig failed: ${e.message}`); }
    await sleep(1200);
    const inv = bot.inventory.items().map((i) => i.name + " x" + i.count).join(", ");
    console.log(`  inventory after dig: ${inv || "(empty)"}`);
    const after = s2c.slice(before);
    for (const dp of after) {
      if (dp.name === "spawn_entity" || dp.name === "spawn_entity_experience_orb") {
        console.log(`  S2C ${dp.name}: ${JSON.stringify(dp.data)}`);
      } else {
        console.log(`  S2C ${dp.name}: ${JSON.stringify(dp.data).slice(0, 200)}`);
      }
    }
    if (after.length === 0) console.log("  (no watched packets after dig)");
  }

  try { bot.quit("done"); } catch (e) { /* gone */ }

  // ---- 3. wait for observer, then dump raw spawn/orb packets ------------
  await new Promise((resolve) => {
    const to = setTimeout(resolve, OBS_SECONDS * 1000 + 5000);
    obs.on("exit", () => { clearTimeout(to); resolve(); });
  });
  try { obs.kill("SIGTERM"); } catch (e) { /* gone */ }

  console.log(`\n[${stamp()}] raw observer spawn/orb packets (id 0x01 / 0x02):`);
  try {
    const lines = fs.readFileSync(jsonl, "utf8").split("\n").filter(Boolean);
    for (const line of lines) {
      const rec = JSON.parse(line);
      if (rec.id === 1 || rec.id === 2) {
        console.log(`  t=${rec.t.toFixed(2)} id=0x${rec.id.toString(16)} len=${rec.len} hex=${rec.hex}`);
      }
    }
  } catch (e) { console.log("observer jsonl unreadable:", e.message); }

  console.log(`\n[${stamp()}] kicked=${JSON.stringify(kicked)} botErr=${JSON.stringify(botErr)}`);
  console.log(`DONE — analyze ${jsonl}`);
  process.exit(0);
}

main().catch((e) => { console.log("harness failed:", e.message); process.exit(1); });