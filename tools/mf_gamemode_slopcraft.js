// Gamemode-wire real-client corroboration: a mineflayer bot against a
// scratch seeded slopcraft server that loads scripts/commands.slp. The
// FULL captured vanilla 1.20.1 /gamemode wire now rides slopcraft
// (2026-12-21 two-bot capture, ground truth tools/mf_gamemode_vanilla.js):
//
//   0x34 abilities            -> the actor
//   0x3a player_info mask 4   -> EVERYONE joined
//   0x1f game_state_change    -> the actor (reason 3, f32 mode id)
//   0x34 abilities (again)    -> the actor (byte-identical)
//   0x64 success chat         -> the actor (script sends it after)
//
// This harness proves a REAL minecraft-protocol client sees that exact
// packet sequence, that bot.players[username].gamemode flips with the
// mode (the observable client-state change — inventory / health bar
// follow on a real client), and that a NO-OP (/gamemode of the current
// mode) is SILENT (vanilla sends nothing). The byte-exact gate is
// tests/test_m6_commands.py (synthetic wire, both engines); this is the
// real-client tolerance check.
//
// NOTE (library quirk, NOT a wire issue): bot.game.gameMode does NOT
// flip in mineflayer 4.25.0 — minecraft-protocol decodes the
// game_state_change `reason` mapper to the enum STRING
// "change_game_mode" while the game plugin checks `reason === 3`
// (numeric). The vanilla reference capture shows the same decoded
// string, so this is universal; the real client acts on the wire
// bytes, which are byte-exact. The observable flip here is via the
// player_info (0x3a) path: bot.players[username].gamemode.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_gamemode_slopcraft.js
//         (spawns its own scratch server on port 25617; no external
//         server needed — the acceptance server on 25565 is untouched)
const fs = require("fs");
const os = require("os");
const path = require("path");
const net = require("net");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25617;               // gamemode-wire mineflayer scratch port
const USERNAME = "gmProbeBot";
const SETTLE_MS = 8000;           // join chunk burst takes ~6s on the seeded world
const WINDOW_MS = 3000;           // capture window per /gamemode command

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stamp = () => new Date().toISOString().slice(11, 23);

// ---------------- scratch server ----------------
// Mirrors tests/fixtures/scripted-dev.conf minus world_save (the
// acceptance server owns world-overlay.bin): the script is loaded so
// /gamemode exists, gamemode = creative so every round is a REAL
// change, seeded world, NO persistence.
const conf = path.join(os.tmpdir(), `slopcraft-gm-mf-${process.pid}.conf`);
const log = path.join(os.tmpdir(), `slopcraft-gm-mf-${process.pid}.log`);
fs.writeFileSync(conf, [
  "motd = Slopcraft — a vibe-coded Minecraft server",
  "max_players = 20",
  "port = " + PORT,
  "gamemode = creative",
  "welcome_message = Welcome to Slopcraft! A generated world awaits.",
  "server_full_message = The server is full, come back later!",
  "script = scripts/commands.slp",
  "world_type = seeded",
  "world_seed = 42",
].join("\n") + "\n");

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
    for (const f of [conf, log]) {
      try { fs.unlinkSync(f); } catch (e) { /* best effort */ }
    }
    process.exit(code);
  }, 400);
}

// game-mode wire packet names (0x64 success = "system_chat" in
// minecraft-protocol). update_time / keep_alive are noise, excluded.
const GM_PACKETS = new Set(["abilities", "player_info", "game_state_change",
  "system_chat"]);

async function runPhase(bot, label, command, expectSilent, expectGamemode) {
  const seen = [];
  const onPacket = (data, metadata) => {
    if (GM_PACKETS.has(metadata.name)) seen.push(metadata.name);
  };
  bot._client.on("packet", onPacket);
  bot.chat(command);
  await sleep(WINDOW_MS);
  bot._client.removeListener("packet", onPacket);

  const gm = bot.players[USERNAME] ? bot.players[USERNAME].gamemode : null;
  console.log(`[${stamp()}] ${label}: ${command} -> players.gamemode=${gm}`);
  console.log(`    gm-packets: ${JSON.stringify(seen)}`);

  if (expectSilent) {
    const ok = seen.length === 0 && gm === expectGamemode;
    console.log(`    ${ok ? "OK (silent, gamemode unchanged)" : "FAIL"}`);
    return ok;
  }
  // captured order: abilities, player_info, game_state_change,
  // abilities, system_chat
  const want = ["abilities", "player_info", "game_state_change", "abilities",
    "system_chat"];
  const orderOk = JSON.stringify(seen) === JSON.stringify(want);
  const gmOk = gm === expectGamemode;
  console.log(`    ${orderOk && gmOk ? "OK (captured order + gamemode)" : "FAIL"}`);
  return orderOk && gmOk;
}

async function main() {
  await waitUp();

  const bot = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: USERNAME, version: "1.20.1",
  });
  let kicked = null, botErr = null;
  bot.on("kicked", (r) => { kicked = r; });
  bot.on("error", (e) => { if (!botErr) botErr = e.message; });

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("bot never spawned (20s)")), 20000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });
  const initial = bot.players[USERNAME] ? bot.players[USERNAME].gamemode : null;
  console.log(`[${stamp()}] bot spawned; players.gamemode=${initial} (expect 1=creative)`);
  if (initial !== 1) {
    console.log("FAIL: scratch conf should start creative (gamemode 1), got " + initial);
    cleanup(1);
    return;
  }
  console.log(`[${stamp()}] settling ${SETTLE_MS}ms for the join chunk burst...`);
  await sleep(SETTLE_MS);

  let allOk = true;
  // real change: creative(1) -> survival(0)
  allOk &= await runPhase(bot, "gm-survival", "/gamemode survival", false, 0);
  // no-op: survival(0) -> survival(0), must be SILENT (vanilla sends nothing)
  allOk &= await runPhase(bot, "gm-noop", "/gamemode survival", true, 0);
  // real change: survival(0) -> spectator(3)
  allOk &= await runPhase(bot, "gm-spectator", "/gamemode spectator", false, 3);

  console.log(`[${stamp()}] (informational) bot.game.gameMode=${bot.game.gameMode}`);
  console.log("    NOTE: the game plugin does not flip gameMode — minecraft-protocol");
  console.log("    decodes reason as enum string \"change_game_mode\", the plugin checks");
  console.log("    === 3. Universal quirk (vanilla capture shows the same). The wire");
  console.log("    is byte-exact; the real client acts on the wire, not this plugin.");

  try { bot.quit("done"); } catch (e) { /* already gone */ }
  await sleep(300);
  console.log(`[${stamp()}] kicked=${JSON.stringify(kicked)} botErr=${JSON.stringify(botErr)}`);
  console.log(allOk ? "PROBE OK" : "PROBE FAIL");
  cleanup(allOk ? 0 : 1);
}

main().catch((e) => { console.log("probe failed:", e.message); cleanup(1); });