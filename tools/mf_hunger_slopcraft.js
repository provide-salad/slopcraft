// M29 hunger ground-truth harness: mineflayer bot against a scratch
// SURVIVAL slopcraft server (25604). Verifies the basic hunger ticks:
// sprint exhaustion (0.1/m) + jump exhaustion (0.05/jump, sprint-jump
// 0.2/jump) accumulate, the 4.0 threshold consumes saturation then
// food, and update_health (0x57) re-sends on every change.
const mineflayer = require("mineflayer");

const bot = mineflayer.createBot({
  host: "127.0.0.1", port: 25604, username: "HungerBot", version: "1.20.1",
});

const t0 = Date.now();
const now = () => (Date.now() - t0) / 1000;
let lastFood = null, lastSat = null, lastHp = null;
let changes = 0;
let startPos = null;

bot._client.on("update_health", (p) => {
  const changed =
    lastFood === null ||
    p.food !== lastFood ||
    p.foodSaturation !== lastSat ||
    p.health !== lastHp;
  if (changed) {
    changes++;
    console.log(
      `t=${now().toFixed(1)} 0x57 health=${p.health} food=${p.food} sat=${p.foodSaturation.toFixed(2)}`
    );
  }
  lastFood = p.food;
  lastSat = p.foodSaturation;
  lastHp = p.health;
});

bot.on("spawn", () => {
  const p = bot.entity.position;
  startPos = p.clone();
  console.log(
    `spawn (${p.x.toFixed(1)},${p.y.toFixed(1)},${p.z.toFixed(1)}) health=${bot.health} food=${bot.food} sat=${bot.foodSaturation}`
  );
  console.log("--- sprinting forward + sprint-jumping for 60s ---");
  bot.setControlState("forward", true);
  bot.setControlState("sprint", true);

  let j = false;
  const jt = setInterval(() => {
    j = !j;
    bot.setControlState("jump", j);
  }, 2000);

  const pt = setInterval(() => {
    const q = bot.entity.position;
    const dist = startPos.distanceTo(q);
    console.log(
      `t=${now().toFixed(1)} pos=(${q.x.toFixed(1)},${q.y.toFixed(1)},${q.z.toFixed(1)}) moved=${dist.toFixed(1)} food=${bot.food} sat=${(bot.foodSaturation || 0).toFixed(2)}`
    );
  }, 5000);

  setTimeout(() => {
    clearInterval(jt);
    clearInterval(pt);
    bot.setControlState("forward", false);
    bot.setControlState("sprint", false);
    bot.setControlState("jump", false);
    finish();
  }, 60000);
});

function finish() {
  const q = bot.entity.position;
  const dist = startPos ? startPos.distanceTo(q) : 0;
  console.log(
    `=== final: health=${bot.health} food=${bot.food} sat=${bot.foodSaturation} 0x57-changes=${changes} total-moved=${dist.toFixed(1)}m ===`
  );
  bot.quit("done");
  process.exit(0);
}

bot.on("kicked", (r) => {
  console.log("kicked", JSON.stringify(r));
  process.exit(1);
});
bot.on("error", (e) => {
  console.log("error", e.message);
  process.exit(1);
});
bot.on("end", () => process.exit(0));