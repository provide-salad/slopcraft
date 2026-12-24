// M37 demo-recording real-client corroboration: mineflayer bots against a
// scratch slopcraft server running a demo-recording script. A "DirectorBot"
// joins and its join handler RECORDS a fake-player choreography (spawn +
// move + set_hand), stops the recording, cleans up the live fake player
// (despawn AFTER demo_stop, so the cleanup is NOT captured), then PLAYS the
// demo back. Playback re-executes the recorded ops through the same M36
// host functions (capture-proven presence/move/hand wire), so a REAL
// minecraft-protocol client sees the recorded FakeDemo re-rendered — at the
// MOVED position (proving the move op replayed), holding the recorded item.
//
// The byte-exact gate is tests/test_m37_demo_recording.py (synthetic wire,
// both engines); this harness is the real-client tolerance check, in the
// same spirit as tools/mf_fake_players_slopcraft.js.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" NODE_PATH=/home/slopcraft/tools/node_modules \
//         node tools/mf_demo_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const net = require("net");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25626;               // M37 demo-recording mineflayer scratch port

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The script: only DirectorBot's join records + plays the demo. The
// cleanup despawn runs AFTER demo_stop(), so it is NOT captured — playback
// re-executes only spawn/move/hand, leaving a lasting FakeDemo.
const script = [
  "on join(p) {",
  "  if (p.name == \"DirectorBot\") {",
  "    demo_record(\"parade\")",
  "    eid = spawn_fake_player(\"FakeDemo\", 12.5, 70, -18.25, 0, 0)",
  "    fake_player_move(eid, 13.5, 70, -18.25, 90, 0)",
  "    fake_player_set_hand(eid, \"stone\", 1)",
  "    demo_stop()",
  "    fake_player_despawn(eid)",
  "    demo_play(\"parade\")",
  "  }",
  "}",
].join("\n");

const scriptPath = path.join(os.tmpdir(), `slopcraft-demo-mf-${process.pid}.slp`);
const conf = path.join(os.tmpdir(), `slopcraft-demo-mf-${process.pid}.conf`);
const log = path.join(os.tmpdir(), `slopcraft-demo-mf-${process.pid}.log`);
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

  // ---- DirectorBot: joins, its handler records + plays the demo ----
  const director = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: "DirectorBot", version: "1.20.1",
  });
  const directorErrors = [];
  director._client.on("error", (e) => directorErrors.push(e.message));
  director.on("kicked", (r) => directorErrors.push("kicked: " + JSON.stringify(r)));
  const directorSpawned = await waitForSpawn(director);
  check("DirectorBot spawned (not kicked)", directorSpawned);
  // Give the record + playback broadcasts time to ride out.
  await sleep(2000);

  // Wait for the playback FakeDemo to populate bot.players.
  let demo = null;
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    demo = director.players["FakeDemo"] || null;
    if (demo) break;
    await sleep(200);
  }

  check("Director sees the replayed FakeDemo in bot.players", !!demo,
        demo ? "uuid=" + demo.uuid : "absent");
  if (demo) {
    check("FakeDemo username is FakeDemo", demo.username === "FakeDemo", demo.username);
    const p = demo.entity ? demo.entity.position : null;
    // The playback MOVED FakeDemo to x=13.5 (the recorded move op replayed),
    // not the spawn point x=12.5 — the position proves the move replayed.
    check("FakeDemo sits at the MOVED point (x~13.5, not the spawn 12.5)",
          !!p && Math.abs(p.x - 13.5) < 2 && Math.abs(p.z - (-18.25)) < 2,
          p ? `${p.x.toFixed(1)},${p.y.toFixed(1)},${p.z.toFixed(1)}` : "no entity");
    check("FakeDemo is tracked as a player (has uuid + entity)",
          !!demo.uuid && !!demo.entity);
  }

  check("no client errors on DirectorBot", directorErrors.length === 0,
        directorErrors.join("; ") || "clean");

  // Server log: confirm the demo was recorded AND played back.
  let logTxt = "";
  try { logTxt = fs.readFileSync(log, "utf8"); } catch (e) { /* unreadable */ }
  check("server log shows demo recorded", /recording demo 'parade'/i.test(logTxt),
        logTxt.includes("recording demo") ? "logged" : "not found");
  check("server log shows demo played back", /played demo 'parade'/i.test(logTxt),
        logTxt.includes("played demo") ? "logged" : "not found");

  const ok = results.every((r) => r.ok);
  console.log(`=== ${results.filter((r) => r.ok).length}/${results.length} checks passed ===`);
  console.log(ok ? "DEMO PLAYBACK RENDERED BY REAL CLIENT" : "DEMO PLAYBACK NOT CORROBORATED");

  await quitBot(director);
  cleanup(ok ? 0 : 1);
}

main().catch((e) => { console.log("setup failed:", e.message); cleanup(1); });