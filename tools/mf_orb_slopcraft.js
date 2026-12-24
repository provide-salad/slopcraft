// M39 XP-orb real-client corroboration: a mineflayer bot against a
// scratch FLAT slopcraft server. A script's spawn_orb builtin broadcasts
// the capture-proven spawn_entity_experience_orb (play 0x02: {entityId
// varint, x/y/z f64, count i16}); a position update within the pickup
// radius collects it — entity_destroy (0x3e) FIRST, then the collector's
// experience (0x56: {f32 bar, varint level, varint total}), the capture's
// order. This harness proves a REAL minecraft-protocol client decodes all
// three packets without error/kick, mineflayer tracks the orb entity and
// its XP (bot.experience), and the server log records spawn + collection.
// The byte-exact gate is tests/test_m39_orbs.py (synthetic wire, both
// engines); this is the real-client tolerance check.
//
// The orb spawns 4.5 blocks from the bot's spawn point (8.0/65.0/8.0,
// spawn slot 0) — OUTSIDE the 2.0-block pickup radius — so nothing is
// auto-collected; the harness then drives the bot onto the orb with one
// position update to make the collection deliberate.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_orb_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const net = require("net");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25631;               // M39 e2e scratch port (wire suite: 25630)

// The orb: 4.5 blocks from the spawn point (outside the 2.0 pickup
// radius), 3 XP — total 3 = level 0, bar 3/7.
const ORB = { x: 12.5, y: 64.5, z: 8.5, amount: 3 };

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------- scratch server ----------------
const tmp = os.tmpdir();
const script = path.join(tmp, `slopcraft-orb-mf-${process.pid}.slp`);
const conf = path.join(tmp, `slopcraft-orb-mf-${process.pid}.conf`);
const log = path.join(tmp, `slopcraft-orb-mf-${process.pid}.log`);
fs.writeFileSync(script,
  `on command(p, cmd) {\n  if (cmd == "orb") {\n` +
  `    spawn_orb(${ORB.x}, ${ORB.y}, ${ORB.z}, ${ORB.amount})\n  }\n}\n`);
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
  return {
    spawned: /spawned xp orb \d+ \(3 xp\)/.test(txt),
    collected: /collected xp orb \d+ \(\+3 xp, total 3\)/.test(txt),
  };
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

  const packetNames = [];      // every s2c packet minecraft-protocol decoded
  const clientErrors = [];     // deserialization / protocol errors
  const orbPackets = [];      // spawn_entity_experience_orb payloads
  const destroyPackets = [];  // entity_destroy payloads
  const xpPackets = [];       // experience payloads
  let orbEntitySeen = false;  // mineflayer's entities plugin tracked the orb
  let spawned = false;
  let kicked = null;
  let fatal = null;

  const bot = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: "OrbBot", version: "1.20.1",
  });

  bot._client.on("packet", (_data, metadata) => {
    packetNames.push(metadata.name);
    if (metadata.name === "spawn_entity_experience_orb") orbPackets.push(_data);
    if (metadata.name === "entity_destroy") destroyPackets.push(_data);
    if (metadata.name === "experience") xpPackets.push(_data);
  });
  bot._client.on("error", (e) => { clientErrors.push(e.message); });

  // mineflayer's entities plugin creates the orb entity from the spawn
  // packet and emits 'entitySpawn' — capture it at event time (timing-
  // independent: the orb may be collected moments later).
  bot.on("entitySpawn", (ent) => {
    if (ent.type === "orb") orbEntitySeen = true;
  });

  bot.on("spawn", () => { spawned = true; });
  bot.on("kicked", (r) => { kicked = r; });
  bot.on("error", (e) => { if (!fatal) fatal = e.message; });

  // 1. let the join burst settle
  await new Promise((resolve) => {
    const tick = setInterval(() => {
      if (spawned) { clearInterval(tick); setTimeout(resolve, 1500); }
    }, 100);
    setTimeout(() => { clearInterval(tick); resolve(); }, 12000);
  });
  if (!spawned) throw new Error("bot never spawned");

  // 2. trigger the orb spawn through the script command
  bot.chat("/orb");
  await sleep(1200);
  if (orbPackets.length !== 1)
    throw new Error("expected exactly one spawn_entity_experience_orb, got " +
                    orbPackets.length);
  const orb = orbPackets[0];
  const orbEid = orb.entityId;

  // 3. drive the bot onto the orb (one position update — the server's
  //    pickup check rides the movement handlers)
  bot._client.write("position",
    { x: ORB.x, y: ORB.y, z: ORB.z, onGround: true });
  await sleep(1500);

  try { bot.quit("done"); } catch (e) { /* already gone */ }

  const markers = serverLogMarkers();
  console.log("--- decoded orb wire ---");
  console.log("spawn: eid=%s pos=(%s,%s,%s) count=%s",
    orb.entityId, orb.x, orb.y, orb.z, orb.count);
  console.log("destroy:", JSON.stringify(destroyPackets));
  console.log("experience:", JSON.stringify(xpPackets));
  console.log("bot.experience:", JSON.stringify(bot.experience));
  console.log("--- server-log markers ---");
  console.log(markers ? JSON.stringify(markers) : "(server log unreadable)");
  if (clientErrors.length) console.log("client errors:", JSON.stringify(clientErrors));
  if (fatal) console.log("fatal:", fatal);

  // --- assertions ----------------------------------------------------
  const lastXp = xpPackets[xpPackets.length - 1];   // the join sync is first
  const checks = [
    [orb.x === ORB.x && orb.y === ORB.y && orb.z === ORB.z,
      `orb spawn position is the script's (${ORB.x}, ${ORB.y}, ${ORB.z})`],
    [orb.count === ORB.amount,
      `orb spawn count is ${ORB.amount} (the XP the orb carries)`],
    [orbEntitySeen,
      "mineflayer's entities plugin tracked the orb entity (entitySpawn)"],
    [destroyPackets.length >= 1 &&
      destroyPackets.some((d) => d.entityIds.includes(orbEid)),
      "entity_destroy carries the orb's entityId"],
    [!(bot.entities[orbEid]),
      "mineflayer removed the orb entity on destroy"],
    [xpPackets.length >= 2,
      "experience packets: the join zero-sync + the collection"],
    [lastXp && lastXp.totalExperience === ORB.amount &&
      lastXp.level === 0 &&
      Math.abs(lastXp.experienceBar - 3 / 7) < 1e-6,
      "collection 0x56: total 3, level 0, bar 3/7 (capture anchors)"],
    [bot.experience.points === ORB.amount && bot.experience.level === 0,
      "mineflayer's bot.experience tracks the collection (points 3)"],
    [packetNames.indexOf("entity_destroy") <
      packetNames.lastIndexOf("experience"),
      "collection order: entity_destroy BEFORE experience (capture order)"],
    [markers && markers.spawned && markers.collected,
      "server log records the spawn + the collection"],
    [!kicked && clientErrors.length === 0 && !fatal,
      "real client: no kick, no protocol errors"],
  ];
  const ok = checks.every(([c]) => c);
  for (const [c, label] of checks) console.log(`${c ? "OK " : "BAD"} ${label}`);
  console.log(ok ? "XP-ORB WIRE CORROBORATED BY REAL CLIENT"
                 : "XP-ORB WIRE NOT CORROBORATED");
  cleanup(ok ? 0 : 1);
}

main().catch((e) => { console.log("setup failed:", e.message); cleanup(1); });