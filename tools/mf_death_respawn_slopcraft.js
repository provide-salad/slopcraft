// M31 death + respawn real-client harness: a mineflayer bot against a
// scratch FLAT slopcraft SURVIVAL server, verifying the full
// death -> respawn lifecycle from a real minecraft-protocol client's
// perspective.
//
//   The bot pillar-jumps ~30 blocks with the join-kit stone, then walks off
//   and free-falls. A fall of >= 23 blocks deals floor(fall - 3) >= 20
//   damage — more than the bot's 20 HP — so the fall is FATAL: slopcraft
//   floors health at 0 and fires the M31 death batch (damage_event,
//   death_combat_event, system_chat, entity_status dead, entity_metadata
//   health 0, update_health 0). mineflayer surfaces the drop as a health
//   DROP and emits 'death' (health.js: update_health <= 0 -> emit death).
//   mineflayer's respawn option defaults to true (loader.js:
//   options.respawn ?? true), so it AUTO-respawns: bot.respawn() writes
//   client_command {actionId: 0} (763 has no payload field). slopcraft
//   answers with the capture-pinned respawn batch; mineflayer emits
//   'respawn' (on 0x41) then 'spawn' (on the health-20 update_health).
//
// WHY THIS RUNS AGAINST slopcraft, NOT vanilla 25599: vanilla's anti-cheat
// kicks mineflayer forward movement (invalid_player_movement), so a
// movement-based fall capture on vanilla is not achievable. slopcraft has
// NO anti-cheat, so the bot's physics-driven fall is accepted and tracked.
// The rigorous byte-exact gate is tests/test_m31_death_respawn.py (synthetic
// wire, both engines); this harness is the real-client corroboration that a
// real client dies AND respawns cleanly.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_death_respawn_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");
const vec3 = require("vec3");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25576;               // m31 mineflayer scratch port (free; the
                                  // wire suites own 25571/25572, 25584-25609)
const TARGET_HEIGHT = 30;         // pillar ~30 blocks -> actual fall ~27+,
                                  // floor(27-3)=24 > 20 HP -> FATAL (M30's
                                  // height-8 pillar yielded ~6-7 actual fall,
                                  // so ~30 keeps a safe fatal margin)
const SPAWN = { x: 8, y: 65, z: 8 }; // spawn-slot 0 position (flat world)

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------- one death + respawn run ----------------
async function runDeathRespawn() {
  const conf = path.join(os.tmpdir(), `slopcraft-m31-mf-${process.pid}.conf`);
  const log = path.join(os.tmpdir(), `slopcraft-m31-mf-${process.pid}.log`);
  fs.writeFileSync(conf, `gamemode = survival\nport = ${PORT}\n`);

  const srv = spawn(path.join(REPO, "slopcraft"), ["-c", conf, String(PORT)], {
    cwd: REPO,
    stdio: ["ignore", fs.openSync(log, "w"), fs.openSync(log, "a")],
  });

  async function waitUp() {
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      if (srv.exitCode !== null) throw new Error("scratch server exited early");
      try {
        const net = require("net");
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

  // Health is tracked purely from the update_health stream. The death batch's
  // final update_health carries health 0; the respawn batch's carries 20.
  let startHealth = null;
  let lastHealth = null;
  let healthDrops = [];
  let deathSeen = false;
  let respawnSeen = false;
  let respawnedHealth = null;
  let kicked = null;

  const bot = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: "DeathBot", version: "1.20.1",
    respawn: true,   // auto-respawn on death (also the loader default)
  });

  bot._client.on("update_health", (p) => {
    if (lastHealth === null) {
      startHealth = p.health;          // the join-time baseline
    }
    if (lastHealth !== null && p.health < lastHealth) {
      healthDrops.push({ from: lastHealth, to: p.health });
    }
    if (lastHealth === null || p.health !== lastHealth) {
      console.log(`  0x57 health=${p.health} food=${p.food} sat=${p.foodSaturation}`);
    }
    lastHealth = p.health;
  });

  bot.on("death", () => {
    deathSeen = true;
    console.log("  death: mineflayer emitted 'death' (health <= 0)");
  });

  bot.on("respawn", () => {
    respawnSeen = true;
    console.log("  respawn: mineflayer emitted 'respawn' (0x41 respawn packet)");
  });

  bot.on("spawn", () => {
    // fires at join AND again after the respawn batch's health-20 sync
    if (respawnSeen) {
      respawnedHealth = bot.health;
      console.log(`  spawn-after-respawn: health=${bot.health} isAlive=${bot.isAlive}`);
    }
  });

  const result = await new Promise((resolve, reject) => {
    bot.on("error", (e) => reject(new Error(e.message)));
    bot.on("kicked", (r) => { kicked = JSON.stringify(r); reject(new Error("kicked " + kicked)); });

    bot.on("spawn", async () => {
      try {
        const p = bot.entity.position;
        console.log(`  spawn (${p.x.toFixed(1)},${p.y.toFixed(1)},${p.z.toFixed(1)})`);
        console.log(`  --- pillar-jumping ${TARGET_HEIGHT} blocks with join-kit stone ---`);
        try {
          await pillarJump(bot, TARGET_HEIGHT);
        } catch (e) {
          console.log("  pillar-jump error:", e.message);
        }
        const top = bot.entity.position;
        console.log(`  pillar top (${top.x.toFixed(1)},${top.y.toFixed(1)},${top.z.toFixed(1)})`);

        // step off the pillar -> free fall (fatal: >= 23 blocks)
        console.log("  --- jumping off / walking off the pillar (FATAL fall) ---");
        bot.setControlState("jump", true);
        await sleep(200);
        bot.setControlState("jump", false);
        bot.setControlState("forward", true);   // walk off the edge
        await sleep(2500);
        bot.setControlState("forward", false);

        // let the death batch + auto-respawn + respawn batch resolve
        await sleep(4000);

        const pos = bot.entity.position;
        console.log(`  === final: health=${bot.health} isAlive=${bot.isAlive} ` +
          `pos=(${pos.x.toFixed(1)},${pos.y.toFixed(1)},${pos.z.toFixed(1)}) ` +
          `deathSeen=${deathSeen} respawnSeen=${respawnSeen} drops=${JSON.stringify(healthDrops)} ===`);

        // Real-client corroboration. The exact damage amount is
        // physics-dependent, so the death side asserts death occurred
        // (health reached 0), and the respawn side asserts the bot came back
        // alive at health 20 near the spawn position. The pinned wire shapes
        // are tests/test_m31_death_respawn.py's gate.
        const drop = healthDrops.length ? healthDrops[0].from - healthDrops[0].to : 0;
        const nearSpawn = Math.abs(pos.x - SPAWN.x) <= 4 &&
                          Math.abs(pos.z - SPAWN.z) <= 4 &&
                          Math.abs(pos.y - SPAWN.y) <= 4;
        const ok = deathSeen && respawnSeen &&
          bot.isAlive === true && bot.health === 20 && nearSpawn;
        resolve({ ok, drop, deathSeen, respawnSeen, nearSpawn,
                  health: bot.health, isAlive: bot.isAlive });
      } catch (e) {
        reject(e);
      }
    });
  });

  // cleanup: bot, server, temp files
  try { bot.quit("done"); } catch (e) { /* already gone */ }
  try { srv.kill("SIGTERM"); } catch (e) { /* already gone */ }
  await sleep(400);
  try { srv.kill("SIGKILL"); } catch (e) { /* already gone */ }
  for (const f of [conf, log]) {
    try { fs.unlinkSync(f); } catch (e) { /* best effort */ }
  }
  return result;
}

async function pillarJump(bot, blocks) {
  // The default held stack is stone (hotbar slot 0, selected at join via
  // SetCarriedItem). Repeatedly jump and place a stone block at the feet
  // level just below the airborne bot, climbing one block per cycle.
  for (let i = 0; i < blocks; i++) {
    const feetY = Math.floor(bot.entity.position.y);
    const x = Math.round(bot.entity.position.x);
    const z = Math.round(bot.entity.position.z);

    bot.setControlState("jump", true);
    await sleep(320);                    // become airborne

    // place stone on the top face of the block one below the feet level
    const ref = bot.blockAt(vec3(x, feetY - 1, z));
    if (ref) {
      try {
        await bot.placeBlock(ref, vec3(0, 1, 0));
      } catch (e) {
        // placement can fail mid-air; keep climbing on the next cycle
      }
    }
    bot.setControlState("jump", false);
    await sleep(320);                    // land on the new block
  }
}

async function main() {
  console.log("=== death + respawn run: EXPECT fatal fall -> death -> auto-respawn ===");
  const r = await runDeathRespawn();
  console.log(r.ok
    ? `PASS  death->respawn: death=${r.deathSeen} respawn=${r.respawnSeen} ` +
      `health=${r.health} isAlive=${r.isAlive} nearSpawn=${r.nearSpawn} (drop=${r.drop})`
    : `FAIL  death->respawn: death=${r.deathSeen} respawn=${r.respawnSeen} ` +
      `health=${r.health} isAlive=${r.isAlive} nearSpawn=${r.nearSpawn}`);
  process.exit(r.ok ? 0 : 1);
}

main().catch((e) => {
  console.log("harness error:", e.message);
  process.exit(1);
});