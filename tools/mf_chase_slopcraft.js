// M40 living-entity-AI (chase) real-client corroboration: a mineflayer bot
// against a scratch FLAT slopcraft server. A script's /chase command spawns
// a zombie (type 118); the zombie chases the nearest player within the
// 16-block radius, riding the capture-confirmed MoveEntity$Pos (play 0x2b)
// + Entity Head Rotation (play 0x42) wire — the SAME mechanism M24's wander
// uses, capture-proven for the hostile-land class. This harness proves a
// REAL minecraft-protocol client decodes the chase wire without error/kick
// and that the zombie entity converges toward the bot. The byte-exact gate
// is tests/test_m40_chase.py (synthetic wire, both engines); this is the
// real-client tolerance check.
//
// The zombie spawns 6 blocks +Z from the bot's spawn point (8.0/65.0/8.0,
// spawn slot 0) — inside the 16-block chase radius, outside the 1-block
// stop ball — so the bot needs NO movement: the zombie chases the bot at
// its spawn point and converges toward it.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_chase_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const net = require("net");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25633;               // M40 e2e scratch port (wire suite: 25632)

// The zombie: 6 blocks +Z from the bot's spawn point (inside the chase
// radius, outside the stop ball). The bot stays at its spawn point.
const BOT_SPAWN = { x: 8.0, y: 65.0, z: 8.0 };
const ZOMBIE = { x: 8.0, y: 65.0, z: 14.0 };

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------- scratch server ----------------
const tmp = os.tmpdir();
const script = path.join(tmp, `slopcraft-chase-mf-${process.pid}.slp`);
const conf = path.join(tmp, `slopcraft-chase-mf-${process.pid}.conf`);
const log = path.join(tmp, `slopcraft-chase-mf-${process.pid}.log`);
fs.writeFileSync(script,
  `on command(p, cmd) {\n  if (cmd == "chase") {\n` +
  `    spawn(118, ${ZOMBIE.x}, ${ZOMBIE.y}, ${ZOMBIE.z})\n  }\n}\n`);
fs.writeFileSync(conf,
  "gamemode = survival\nport = " + PORT + "\nscript = " + script + "\n");

const srv = spawn(path.join(REPO, "slopcraft"), ["-c", conf, String(PORT)], {
  cwd: REPO,
  stdio: ["ignore", fs.openSync(log, "w"), fs.openSync(log, "a")],
});

async function waitUp() {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (srv.exitCode !== null) throw new Error("scratch server exited early");
    try {
      await new Promise((res, rej) => {
        const s = net.createConnection(PORT, "127.0.0.1", () => { s.end(); res(); });
        s.on("error", rej);
      });
      return;
    } catch (e) {
      await sleep(150);
    }
  }
  throw new Error("scratch server never came up on " + PORT);
}

function serverLogMarkers() {
  let txt = "";
  try { txt = fs.readFileSync(log, "utf8"); } catch (e) { return null; }
  return { spawned: /spawned entity \d+ \(type 118\)/.test(txt) };
}

let finished = false;
function cleanup(code) {
  if (finished) return;
  finished = true;
  try { srv.kill("SIGTERM"); } catch (e) { /* already gone */ }
  setTimeout(() => {
    try { srv.kill("SIGKILL"); } catch (e) { /* already gone */ }
    for (const f of [script, script + ".slpbc", conf, log]) {
      try { fs.unlinkSync(f); } catch (e) { /* best effort */ }
    }
    process.exit(code);
  }, 400);
}

async function main() {
  await waitUp();

  const packetNames = [];        // every s2c packet minecraft-protocol decoded
  const clientErrors = [];       // deserialization / protocol errors
  const movePackets = [];        // rel_entity_move (0x2b) payloads
  const headPackets = [];        // entity_head_rotation (0x42) payloads
  const spawnPackets = [];       // spawn_entity (0x01) payloads
  let zombieEid = null;
  let zombieSpawned = false;
  let kicked = null;
  let fatal = null;
  const zombiePosSamples = [];   // bot.entities[zombieEid].position over time

  const bot = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: "ChaseBot", version: "1.20.1",
  });

  bot._client.on("packet", (_data, metadata) => {
    packetNames.push(metadata.name);
    if (metadata.name === "rel_entity_move") movePackets.push(_data);
    if (metadata.name === "entity_head_rotation") headPackets.push(_data);
    if (metadata.name === "spawn_entity") spawnPackets.push(_data);
  });
  bot._client.on("error", (e) => { clientErrors.push(e.message); });

  // mineflayer's entities plugin creates the zombie from the spawn packet
  // and emits 'entitySpawn'.
  bot.on("entitySpawn", (ent) => {
    if (ent.type === "zombie" || ent.id === zombieEid) {
      zombieEid = ent.id;
      zombieSpawned = true;
    }
  });

  bot.on("spawn", () => { /* bot spawned */ });
  bot.on("kicked", (r) => { kicked = r; });
  bot.on("error", (e) => { if (!fatal) fatal = e.message; });

  // 1. let the join burst settle
  await new Promise((resolve) => {
    const tick = setInterval(() => {
      if (bot.entity && bot.entity.position) { clearInterval(tick); setTimeout(resolve, 1500); }
    }, 100);
    setTimeout(() => { clearInterval(tick); resolve(); }, 12000);
  });

  // 2. trigger the zombie spawn through the script command
  bot.chat("/chase");
  await sleep(800);
  if (spawnPackets.length >= 1) {
    const sp = spawnPackets[spawnPackets.length - 1];
    zombieEid = sp.entityId;
    zombieSpawned = true;
  }

  // 3. sample the zombie's tracked position over ~4 s (the chase converges)
  const sampleEnd = Date.now() + 4000;
  while (Date.now() < sampleEnd) {
    const ent = zombieEid != null ? bot.entities[zombieEid] : null;
    if (ent) zombiePosSamples.push({ t: Date.now(), x: ent.position.x, y: ent.position.y, z: ent.position.z });
    await sleep(250);
  }

  try { bot.quit("done"); } catch (e) { /* already gone */ }

  const markers = serverLogMarkers();
  console.log("--- diagnostic: packet names seen ---");
  console.log(JSON.stringify([...new Set(packetNames)]));
  console.log("--- zombie spawn ---");
  console.log(spawnPackets.length ? JSON.stringify(spawnPackets[spawnPackets.length - 1]) : "(none)");
  console.log("--- rel_entity_move (0x2b) count:", movePackets.length);
  console.log(JSON.stringify(movePackets.slice(0, 6)));
  console.log("--- entity_head_rotation (0x42) count:", headPackets.length);
  console.log(JSON.stringify(headPackets.slice(0, 4)));
  console.log("--- zombie position samples ---");
  console.log(JSON.stringify(zombiePosSamples));
  console.log("--- bot spawn pos ---");
  console.log(bot.entity ? JSON.stringify(bot.entity.position) : "(none)");
  console.log("--- server-log markers ---");
  console.log(markers ? JSON.stringify(markers) : "(server log unreadable)");
  if (clientErrors.length) console.log("client errors:", JSON.stringify(clientErrors));
  if (fatal) console.log("fatal:", fatal);

  // --- assertions ----------------------------------------------------
  const zMoves = movePackets.filter((m) => m.entityId === zombieEid);
  const zHeads = headPackets.filter((h) => h.entityId === zombieEid);
  // the chase moves the zombie -Z toward the bot (bot at z=8, zombie at z=14)
  const movingTowardBot = zMoves.length > 0 &&
    zMoves.every((m) => m.dZ < 0 && m.dX === 0);
  const firstSample = zombiePosSamples[0];
  const lastSample = zombiePosSamples[zombiePosSamples.length - 1];
  const converged = firstSample && lastSample &&
    lastSample.z < firstSample.z &&                 // moved toward the bot (-Z)
    Math.abs(lastSample.z - BOT_SPAWN.z) < 2.0;     // ended near the bot (stop ball)
  const checks = [
    [zombieSpawned && zombieEid != null,
      `the zombie entity spawned (eid ${zombieEid})`],
    [markers && markers.spawned,
      "server log records the zombie spawn"],
    [zMoves.length >= 3,
      `rel_entity_move relays for the zombie arrived (${zMoves.length})`],
    [movingTowardBot,
      "every zombie move relay steps -Z toward the bot (dX 0, dZ < 0)"],
    [zHeads.length >= 1,
      `entity_head_rotation for the zombie arrived (${zHeads.length})`],
    [converged,
      "the zombie's tracked position converges toward the bot (stop ball)"],
    [!kicked && clientErrors.length === 0 && !fatal,
      "real client: no kick, no protocol errors"],
  ];
  const ok = checks.every(([c]) => c);
  for (const [c, label] of checks) console.log(`${c ? "OK " : "BAD"} ${label}`);
  console.log(ok ? "CHASE WIRE CORROBORATED BY REAL CLIENT"
                 : "CHASE WIRE NOT CORROBORATED");
  cleanup(ok ? 0 : 1);
}

main().catch((e) => { console.log("setup failed:", e.message); cleanup(1); });