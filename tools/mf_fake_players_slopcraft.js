// M36 fake-player real-client corroboration: mineflayer bots against a
// scratch slopcraft server running a fake-player script. A "SpawnerBot"
// joins and its join handler spawns a fake player "FakeBot" (the
// capture-proven PRESENCE path — PlayerInfoUpdate 0x3a + AddPlayer 0x03 +
// the companion trio — NOT spawn_entity 0x01, proven by the 2026-12-22
// two-client capture). An "ObserverBot" joins AFTER, so its handler spawns
// nothing; it must still see FakeBot in bot.players via the late-join
// re-send (fake_players_resend_to). This proves a REAL minecraft-protocol
// client renders script-owned players and tolerates their presence wire.
//
// The byte-exact gate is tests/test_m36_fake_players.py (synthetic wire,
// both engines); this harness is the real-client tolerance check, in the
// same spirit as tools/mf_late_join_slopcraft.js.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" NODE_PATH=/home/slopcraft/tools/node_modules \
//         node tools/mf_fake_players_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const net = require("net");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25624;               // M36 fake-player mineflayer scratch port

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The script: only SpawnerBot's join spawns FakeBot (and fills its hand).
// Any other joiner (the Observer) spawns nothing, so the Observer sees the
// fake player purely via the late-join re-send.
const script = [
  "on join(p) {",
  "  if (p.name == \"SpawnerBot\") {",
  "    eid = spawn_fake_player(\"FakeBot\", 12.5, 70, -18.25, 0, 0)",
  "    fake_player_set_hand(eid, \"stone\", 1)",
  "  }",
  "}",
].join("\n");

const scriptPath = path.join(os.tmpdir(), `slopcraft-fp-mf-${process.pid}.slp`);
const conf = path.join(os.tmpdir(), `slopcraft-fp-mf-${process.pid}.conf`);
const log = path.join(os.tmpdir(), `slopcraft-fp-mf-${process.pid}.log`);
fs.writeFileSync(scriptPath, script);
fs.writeFileSync(conf, "gamemode = creative\nport = " + PORT +
                    "\nscript = " + scriptPath + "\n");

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

let finished = false;
function cleanup(code) {
  if (finished) return;
  finished = true;
  try { srv.kill("SIGTERM"); } catch (e) { /* already gone */ }
  setTimeout(() => {
    try { srv.kill("SIGKILL"); } catch (e) { /* already gone */ }
    for (const f of [scriptPath, conf, log]) {
      try { fs.unlinkSync(f); } catch (e) { /* best effort */ }
    }
    process.exit(code);
  }, 400);
}

// Quit a bot and wait for its socket to fully close, so cleanup's server
// kill never races a live read (the ECONNRESET teardown noise otherwise).
async function quitBot(bot) {
  try { bot.quit("done"); } catch (e) { /* already gone */ }
  await new Promise((resolve) => {
    const sock = bot._client && bot._client.socket;
    if (!sock) return resolve();
    const done = () => resolve();
    sock.once("close", done);
    sock.once("error", done);
    setTimeout(done, 1500);
  });
}

// Wait for a bot's 'spawn' event (its join burst settled).
function waitForSpawn(bot, timeoutMs = 12000) {
  return new Promise((resolve) => {
    let settled = false;
    bot.on("spawn", () => { if (!settled) { settled = true; resolve(true); } });
    bot.on("kicked", () => { if (!settled) { settled = true; resolve(false); } });
    setTimeout(() => { if (!settled) { settled = true; resolve(false); } }, timeoutMs);
  });
}

async function main() {
  await waitUp();

  const results = [];
  function check(name, ok, detail) {
    results.push({ name, ok, detail });
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`);
  }

  // ---- SpawnerBot: joins, its handler spawns FakeBot ----
  const spawner = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: "SpawnerBot", version: "1.20.1",
  });
  const spawnerErrors = [];
  spawner._client.on("error", (e) => spawnerErrors.push(e.message));
  spawner.on("kicked", (r) => spawnerErrors.push("kicked: " + JSON.stringify(r)));
  const spawnerSpawned = await waitForSpawn(spawner);
  check("SpawnerBot spawned (not kicked)", spawnerSpawned);
  // Give the spawn broadcast time to ride out to any future joiner.
  await sleep(1500);

  // ---- ObserverBot: joins AFTER; sees FakeBot via the late-join re-send ----
  const observer = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: "ObserverBot", version: "1.20.1",
  });
  const observerErrors = [];
  observer._client.on("error", (e) => observerErrors.push(e.message));
  observer.on("kicked", (r) => observerErrors.push("kicked: " + JSON.stringify(r)));
  const observerSpawned = await waitForSpawn(observer);
  check("ObserverBot spawned (not kicked)", observerSpawned);

  // Wait for the late-join re-send to populate bot.players.
  let fake = null;
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    fake = observer.players["FakeBot"] || null;
    if (fake) break;
    await sleep(200);
  }

  check("Observer sees FakeBot in bot.players", !!fake,
        fake ? "uuid=" + fake.uuid : "absent");
  if (fake) {
    check("FakeBot username is FakeBot", fake.username === "FakeBot", fake.username);
    const p = fake.entity ? fake.entity.position : null;
    check("FakeBot has a position near the spawn point",
          !!p && Math.abs(p.x - 12.5) < 2 && Math.abs(p.z - (-18.25)) < 2,
          p ? `${p.x.toFixed(1)},${p.y.toFixed(1)},${p.z.toFixed(1)}` : "no entity");
    // The fake player is a real player entity in the client's registry.
    check("FakeBot is tracked as a player (has uuid + entity)",
          !!fake.uuid && !!fake.entity);
  }

  check("no client errors on SpawnerBot", spawnerErrors.length === 0,
        spawnerErrors.join("; ") || "clean");
  check("no client errors on ObserverBot", observerErrors.length === 0,
        observerErrors.join("; ") || "clean");

  // Server log: confirm the fake-player operations were logged.
  let logTxt = "";
  try { logTxt = fs.readFileSync(log, "utf8"); } catch (e) { /* unreadable */ }
  check("server log shows the fake-player spawn", /fake player|spawn_fake_player|FakeBot/i.test(logTxt),
        logTxt.includes("FakeBot") ? "logged" : "not found");

  const ok = results.every((r) => r.ok);
  console.log(`=== ${results.filter((r) => r.ok).length}/${results.length} checks passed ===`);
  console.log(ok ? "FAKE-PLAYERS RENDERED BY REAL CLIENT" : "FAKE-PLAYERS NOT CORROBORATED");

  await quitBot(spawner);
  await quitBot(observer);
  cleanup(ok ? 0 : 1);
}

main().catch((e) => { console.log("setup failed:", e.message); cleanup(1); });