// M30 fall-damage real-client harness v2: a mineflayer bot against scratch
// FLAT slopcraft servers, verifying the GAMEMODE GATE from a real
// minecraft-protocol client's perspective. TWO sequential runs:
//
//   survival — the bot pillar-jumps with the join-kit stone (hotbar slot 0,
//     the default held stack), then walks off the pillar and free-falls.
//     slopcraft tracks fall distance from the bot's own movement packets and
//     emits a damage_event + update_health re-sync; mineflayer surfaces the
//     drop as a health DROP and an entityHurt event. EXPECT: damage.
//   creative — the same pillar-jump + fall. Vanilla creative players are
//     INVULNERABLE (abilities byte invulnerable bit, creative 0x0d;
//     minecraft.wiki "Spectator": "cannot take damage"), so slopcraft's
//     fall-damage gate exempts them. EXPECT: NO damage — this is the
//     regression pin for the reported bug (fall damage in creative).
//
// WHY THIS RUNS AGAINST slopcraft, NOT vanilla 25599: the vanilla reference's
// anti-cheat kicks mineflayer forward movement (invalid_player_movement), so
// a movement-based fall capture on vanilla is not achievable (the
// survival-wire doc's capture-pass finding). slopcraft has NO anti-cheat, so
// the bot's physics-driven fall is accepted and tracked. The rigorous
// byte-exact gate is tests/test_m30_fall_damage.py (synthetic wire, both
// engines, all four gamemodes); this harness is the real-client corroboration
// of the survival-damage / creative-exemption pair.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_fall_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");
const vec3 = require("vec3");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25575;               // m30 mineflayer scratch port (free; the
                                  // wire suites own 25605/25606)
const TARGET_HEIGHT = 8;          // pillar ~8 blocks -> fall damage floor(8-3)=5 (approx)

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------- one fall run ----------------
// Returns { ok, detail } — ok=true means the observed behavior matched the
// gamemode's vanilla rule (damage in survival, none in creative).
async function runFall(gamemode, expectDamage) {
  const conf = path.join(os.tmpdir(), `slopcraft-m30-mf-${gamemode}-${process.pid}.conf`);
  const log = path.join(os.tmpdir(), `slopcraft-m30-mf-${gamemode}-${process.pid}.log`);
  fs.writeFileSync(conf, `gamemode = ${gamemode}\nport = ${PORT}\n`);

  const srv = spawn(path.join(REPO, "slopcraft"), ["-c", conf, String(PORT)], {
    cwd: REPO,
    stdio: ["ignore", fs.openSync(log, "w"), fs.openSync(log, "a")],
  });

  let serverUp = false;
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
        serverUp = true;
        return;
      } catch (e) {
        await sleep(150);
      }
    }
    throw new Error("scratch server never came up on " + PORT);
  }

  // Health is tracked purely from the update_health stream: the first packet
  // is the join-time sync (health 20), any later DROP is fall damage.
  // bot.health is unreliable at the spawn event (undefined until the first
  // sync lands), so it is NOT used as the baseline.
  let startHealth = null;
  let hurtSeen = false;
  let lastHealth = null;
  let healthDrops = [];

  const bot = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: "FallBot", version: "1.20.1",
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

  bot.on("entityHurt", (entity) => {
    if (entity === bot.entity) {
      hurtSeen = true;
      console.log("  entityHurt: bot took damage (damage_event handled by mineflayer)");
    }
  });

  const result = await new Promise((resolve, reject) => {
    bot.on("error", (e) => reject(new Error(e.message)));
    bot.on("kicked", (r) => reject(new Error("kicked " + JSON.stringify(r))));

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

        // step off the pillar -> free fall
        console.log("  --- jumping off / walking off the pillar ---");
        bot.setControlState("jump", true);
        await sleep(200);
        bot.setControlState("jump", false);
        bot.setControlState("forward", true);   // walk off the edge
        await sleep(1500);
        bot.setControlState("forward", false);

        // let the fall resolve + health sync arrive
        await sleep(2500);

        const pos = bot.entity.position;
        const drop = healthDrops.length ? healthDrops[0].from - healthDrops[0].to : 0;
        console.log(`  === final: health=${lastHealth} pos.y=${pos.y.toFixed(1)} ` +
          `hurtSeen=${hurtSeen} drops=${JSON.stringify(healthDrops)} ===`);

        // Real-client corroboration. The exact damage amount is
        // physics-dependent (where the bot leaves the pillar), so the
        // survival side asserts the drop happened, not a pinned value — the
        // pinned floor(fall-3) formula is tests/test_m30_fall_damage.py's
        // gate. The creative side asserts NO damage at all (the exemption).
        let ok;
        if (expectDamage) {
          ok = hurtSeen && healthDrops.length > 0 && drop > 0 &&
            lastHealth !== null && startHealth !== null && lastHealth < startHealth;
        } else {
          ok = !hurtSeen && healthDrops.length === 0 &&
            lastHealth !== null && startHealth !== null && lastHealth === startHealth;
        }
        resolve({ ok, drop });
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
  console.log("=== survival run: EXPECT fall damage ===");
  const surv = await runFall("survival", true);
  console.log(surv.ok
    ? `PASS  survival: fall damage observed (drop=${surv.drop})`
    : `FAIL  survival: expected fall damage, none observed`);

  console.log("=== creative run: EXPECT NO fall damage (invulnerable) ===");
  const crea = await runFall("creative", false);
  console.log(crea.ok
    ? "PASS  creative: NO fall damage (invulnerable exemption)"
    : "FAIL  creative: expected NO damage, but damage was observed");

  const allOk = surv.ok && crea.ok;
  console.log(allOk ? "FALL-DAMAGE GAMEMODE GATE VERIFIED" : "GATE NOT VERIFIED");
  process.exit(allOk ? 0 : 1);
}

main().catch((e) => {
  console.log("harness error:", e.message);
  process.exit(1);
});