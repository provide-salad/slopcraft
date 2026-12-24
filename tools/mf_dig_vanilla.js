// SPDX-License-Identifier: GPL-3.0-or-later
//
// Dig-capture harness v2: grounds the SURVIVAL DIG wire face on the vanilla
// 1.20.1 reference (25599) for the parked crack-animation item
// (block_break_animation 0x07 + acknowledge_player_digging 0x06 — ROADMAP
// Track E). Two observers of one dig session:
//
//   1. tools/capture_world.py joins as a passive second player and records
//      EVERY s2c packet as raw {t, id, len, hex} jsonl — the byte-level
//      source for BROADCAST traffic (0x07 crack frames, 0x0a block_change).
//   2. a mineflayer bot digs in place (no movement — vanilla anti-cheat kicks
//      FORWARD MOVEMENT, not digging) and logs:
//        - its own c2s block_dig WRITES (status/face/sequence + timestamp)
//          so we know exactly what the client sent and when,
//        - the DECODED s2c dig-relevant packets it receives (miner-only
//          traffic like 0x06 acknowledge_player_digging).
//
// Phases (each with its own dig window so observer frames can be correlated):
//   A. bot.dig() on the FASTEST nearby block -> a clean, completed dig cycle
//      (primary ground truth: frame cadence, stage progression, ack, break).
//   B. RAW controlled dig: manual block_dig status 0, wait, status 2, with
//      timing we choose -> probes vanilla's server-side elapsed validation
//      (late status 2 should break; early status 2 should be rejected).
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_dig_vanilla.js
// Artifacts: /tmp/opencode/capture_dig/world_stream.jsonl (+ .txt).
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");
const { Vec3 } = require("vec3");

const REPO = path.dirname(path.dirname(__filename));
const HOST = "127.0.0.1";
const PORT = 25599;                 // vanilla reference server (pid 1916)
const OUTDIR = "/tmp/opencode/capture_dig";
const OBS_SECONDS = 60;             // observer window — covers all phases

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stamp = () => new Date().toISOString().slice(11, 23); // HH:MM:SS.mmm

const BAD = new Set(["air", "cave_air", "void_air", "water", "lava",
  "bedrock", "obsidian", "fire", "nether_portal", "end_portal",
  "moving_piston", "structure_void"]);

// nearby diggable blocks. Radius 2, dy in [-1,1]. EXCLUDE the block directly
// under the bot (0,-1,0) — digging it makes the bot fall (entity-movement
// noise). Diagonal-below and horizontal/side blocks are safe (they don't
// support the bot). A wider radius survives open spawn points.
function nearbyBlocks(bot) {
  const p = bot.entity.position;
  const fx = Math.floor(p.x), fy = Math.floor(p.y), fz = Math.floor(p.z);
  const out = [];
  for (let dx = -2; dx <= 2; dx++)
    for (let dy = -1; dy <= 1; dy++)
      for (let dz = -2; dz <= 2; dz++) {
        if (dx === 0 && dy === 0 && dz === 0) continue;   // the bot itself
        if (dx === 0 && dy === -1 && dz === 0) continue;  // floor under feet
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
    HOST, String(PORT), "digobs_" + process.pid,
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
  const OBS_START = Date.now();       // align observer t with local time
  await sleep(2500);
  console.log(`[${stamp()}] observer recording (pid ${obs.pid}); OBS_START=${OBS_START}`);
  const obsT = (localMs) => (localMs - OBS_START) / 1000;

  // ---- 2. the digging bot ----------------------------------------------
  const DIG_PACKETS = new Set(["acknowledge_player_digging",
    "block_break_animation", "block_action", "block_change",
    "multi_block_change", "collect", "spawn_entity", "entity_destroy"]);
  const c2s = [];   // {name, data, t}
  const s2cDig = []; // {name, data, t}
  const phases = []; // {label, start, end, c2s:[...], s2c:[...]}
  let kicked = null, botErr = null;
  let curPhase = null;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: "digbot_" + process.pid, version: "1.20.1",
  });
  // log c2s block_dig writes (wrap the underlying client write)
  const origWrite = bot._client.write.bind(bot._client);
  bot._client.write = (name, data) => {
    if (name === "block_dig") c2s.push({ name, data, t: Date.now(), phase: curPhase });
    return origWrite(name, data);
  };
  bot._client.on("packet", (data, metadata) => {
    if (DIG_PACKETS.has(metadata.name)) {
      s2cDig.push({ name: metadata.name, data, t: Date.now(), phase: curPhase });
    }
  });
  bot.on("kicked", (r) => { kicked = r; });
  bot.on("error", (e) => { if (!botErr) botErr = e.message; });

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("bot never spawned (15s)")), 15000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });
  console.log(`[${stamp()}] bot spawned at ${bot.entity.position.floor().toString()} ` +
    `(entity id ${bot.entity.id})`);

  function beginPhase(label) {
    curPhase = { label, start: Date.now(), end: null };
    phases.push(curPhase);
    console.log(`[${stamp()}] === PHASE ${label} start (obsT=${obsT(curPhase.start).toFixed(2)}) ===`);
  }
  function endPhase() {
    if (curPhase) { curPhase.end = Date.now(); curPhase = null; }
  }

  // ---- PHASE A: clean fast dig via bot.dig() ----------------------------
  const blocks = nearbyBlocks(bot);
  if (blocks.length === 0) {
    console.log("no diggable block near spawn — aborting");
    obs.kill("SIGTERM"); bot.quit("done"); process.exit(1);
  }
  blocks.sort((a, c) => a.breakMs - c.breakMs);
  const fast = blocks[0];
  beginPhase("A-fast-dig");
  console.log(`[${stamp()}] A: digging ${fast.b.name} at ${fast.pos.toString()} ` +
    `(est. break ${fast.breakMs}ms)`);
  let aResult = "completed";
  try {
    await Promise.race([
      bot.dig(fast.b),
      sleep(15000).then(() => { throw new Error("A timed out (15s)"); }),
    ]);
  } catch (e) { aResult = "failed: " + e.message; }
  endPhase();
  console.log(`[${stamp()}] A: ${aResult}`);
  await sleep(1500);

  // ---- PHASE B: raw controlled dig (late status 2) ----------------------
  // pick a SLOW block so stage progression is visible; re-scan (A may have
  // removed the fast one).
  const blocksB = nearbyBlocks(bot).filter((x) => x.breakMs >= 1500);
  if (blocksB.length > 0) {
    const slow = blocksB.sort((a, c) => c.breakMs - a.breakMs)[0];
    beginPhase("B-raw-late");
    console.log(`[${stamp()}] B: raw dig ${slow.b.name} at ${slow.pos.toString()} ` +
      `(est. break ${slow.breakMs}ms); status0, wait 1.4x, status2`);
    await bot.lookAt(slow.pos.offset(0.5, 0.5, 0.5), false);
    bot._client.write("block_dig", { status: 0, location: slow.pos, face: 1 });
    await sleep(Math.round(slow.breakMs * 1.4));
    bot._client.write("block_dig", { status: 2, location: slow.pos, face: 1 });
    await sleep(2500);
    endPhase();
    console.log(`[${stamp()}] B: done`);
  } else {
    console.log(`[${stamp()}] B: no slow block available — skipping`);
  }
  await sleep(1500);

  // ---- PHASE C: raw controlled dig (early status 2 -> rejection probe) ---
  const blocksC = nearbyBlocks(bot).filter((x) => x.breakMs >= 800);
  if (blocksC.length > 0) {
    const mid = blocksC.sort((a, c) => a.breakMs - c.breakMs)[0];
    beginPhase("C-raw-early");
    console.log(`[${stamp()}] C: raw dig ${mid.b.name} at ${mid.pos.toString()} ` +
      `(est. break ${mid.breakMs}ms); status0, wait 0.3x, status2 (EARLY)`);
    await bot.lookAt(mid.pos.offset(0.5, 0.5, 0.5), false);
    bot._client.write("block_dig", { status: 0, location: mid.pos, face: 1 });
    await sleep(Math.round(mid.breakMs * 0.3));
    bot._client.write("block_dig", { status: 2, location: mid.pos, face: 1 });
    await sleep(2500);
    endPhase();
    console.log(`[${stamp()}] C: done`);
  } else {
    console.log(`[${stamp()}] C: no mid block available — skipping`);
  }

  try { bot.quit("done"); } catch (e) { /* already gone */ }

  // ---- 3. wait for the observer, then report ----------------------------
  await new Promise((resolve) => {
    const to = setTimeout(resolve, OBS_SECONDS * 1000 + 5000);
    obs.on("exit", () => { clearTimeout(to); resolve(); });
  });
  try { obs.kill("SIGTERM"); } catch (e) { /* gone */ }

  // ---- report: per-phase c2s + decoded s2c ------------------------------
  for (const ph of phases) {
    console.log(`\n[${stamp()}] PHASE ${ph.label} (obsT ${obsT(ph.start).toFixed(2)}..` +
      `${obsT(ph.end).toFixed(2)}):`);
    const pc = c2s.filter((w) => w.phase === ph);
    for (const w of pc) {
      console.log(`  C2S ${w.name} @obsT=${obsT(w.t).toFixed(2)}: ` +
        `status=${w.data.status} face=${w.data.face} seq=${w.data.sequence} ` +
        `loc=${w.data.location ? w.data.location.toString() : "?"}`);
    }
    const ps = s2cDig.filter((dp) => dp.phase === ph);
    // collapse consecutive identical frames into a stage list for readability
    let i = 0;
    while (i < ps.length) {
      const dp = ps[i];
      if (dp.name === "block_break_animation") {
        const stages = [];
        let j = i;
        while (j < ps.length && ps[j].name === "block_break_animation" &&
          ps[j].data.entityId === dp.data.entityId &&
          ps[j].data.location.x === dp.data.location.x &&
          ps[j].data.location.y === dp.data.location.y &&
          ps[j].data.location.z === dp.data.location.z) {
          stages.push(ps[j].data.destroyStage); j++;
        }
        console.log(`  S2C block_break_animation @obsT=${obsT(dp.t).toFixed(2)} ` +
          `entity=${dp.data.entityId} loc=(${dp.data.location.x},${dp.data.location.y},${dp.data.location.z}) ` +
          `stages=[${stages.join(",")}] (${stages.length} frames)`);
        i = j;
      } else {
        console.log(`  S2C ${dp.name} @obsT=${obsT(dp.t).toFixed(2)}: ${JSON.stringify(dp.data)}`);
        i++;
      }
    }
  }

  // observer id counts
  let counts = {};
  try {
    const lines = fs.readFileSync(jsonl, "utf8").split("\n").filter(Boolean);
    for (const line of lines) {
      const rec = JSON.parse(line);
      counts[rec.id] = (counts[rec.id] || 0) + 1;
    }
    console.log(`\n[${stamp()}] observer recorded ${lines.length} packets; dig-relevant ids:`);
    for (const id of [6, 7, 9, 10, 18, 67]) {
      console.log(`  0x${id.toString(16).padStart(2, "0")}: ${counts[id] || 0}`);
    }
  } catch (e) {
    console.log("observer jsonl unreadable:", e.message);
  }

  console.log(`\n[${stamp()}] kicked=${JSON.stringify(kicked)} botErr=${JSON.stringify(botErr)}`);
  console.log(`DONE — analyze ${jsonl} for the survival-dig wire face`);
  process.exit(0);
}

main().catch((e) => { console.log("harness failed:", e.message); process.exit(1); });