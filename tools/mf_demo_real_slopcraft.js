// M42 real-recording demo + ghost playback: mineflayer real-client
// corroboration against a scratch slopcraft server running the REAL
// scripts/commands.slp (the /record /stop /playdemo chat commands).
//
// A "RecorderBot" joins, /record demo1, WALKS (its physics movement is
// sampled into the demo as a real per-player path), /stop, then quits. A
// "ViewerBot" then /playdemo demo1: the server spawns a GHOST fake player
// carrying the RecorderBot's NAME but a ghost UUID (md5(name + "*"),
// version-3/variant bits) that re-walks the recorded path at the recorded
// cadence over the capture-proven M36 fake-player wire. ViewerBot sees the
// ghost render as a player entity at the recorded position.
//
// The recorder quits before playback so the ghost is the only "RecorderBot"
// in ViewerBot's bot.players (mineflayer keys players by username, so a
// same-name ghost would collide with an online recorder there — the
// uuid-distinct coexistence is pinned by tests/test_m42_demo_cmds.py's
// synthetic wire, not by this harness).
//
// The byte-exact gate is tests/test_m42_demo_cmds.py (synthetic wire, both
// engines); this harness is the real-client tolerance check, in the same
// spirit as tools/mf_demo_slopcraft.js.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" NODE_PATH=/home/slopcraft/tools/node_modules \
//         node tools/mf_demo_real_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const net = require("net");
const crypto = require("crypto");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25643;               // M42 real-demo mineflayer scratch port

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// md5.c's ghost_uuid, in Node: md5(name + "*") with the version-3 +
// RFC-4122-variant bits patched. Returned as 32 lowercase hex chars.
function ghostUuid(name) {
  const d = crypto.createHash("md5").update(name + "*", "utf8").digest();
  const b = Buffer.from(d);
  b[6] = (b[6] & 0x0F) | 0x30;
  b[8] = (b[8] & 0x3F) | 0x80;
  return b.toString("hex");
}

const conf = path.join(os.tmpdir(), `slopcraft-demo-real-mf-${process.pid}.conf`);
const log = path.join(os.tmpdir(), `slopcraft-demo-real-mf-${process.pid}.log`);
fs.writeFileSync(conf, "gamemode = creative\nport = " + PORT +
                     "\nscript = scripts/commands.slp\n");

const srv = spawn(path.join(REPO, "slopcraft"), ["-c", conf, String(PORT)], {
  cwd: REPO,
  stdio: ["ignore", fs.openSync(log, "w"), fs.openSync(log, "a"),
  ],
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

function waitForSpawn(bot, timeoutMs = 12000) {
  return new Promise((resolve) => {
    let settled = false;
    bot.on("spawn", () => { if (!settled) { settled = true; resolve(true); } });
    bot.on("kicked", () => { if (!settled) { settled = true; resolve(false); } });
    setTimeout(() => { if (!settled) { settled = true; resolve(false); } }, timeoutMs);
  });
}

// Normalize a uuid string to 32 lowercase hex chars (mineflayer may store
// it dashed or undashed; compare on the raw hex bytes).
function normUuid(u) {
  if (!u) return "";
  return String(u).replace(/-/g, "").toLowerCase();
}

async function main() {
  await waitUp();

  const results = [];
  function check(name, ok, detail) {
    results.push({ name, ok, detail });
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`);
  }

  // ---- RecorderBot: joins, records its REAL movement, stops, quits ----
  const REC = "RecorderBot";
  const recorder = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: REC, version: "1.20.1",
  });
  const recErrors = [];
  recorder._client.on("error", (e) => recErrors.push(e.message));
  recorder.on("kicked", (r) => recErrors.push("kicked: " + JSON.stringify(r)));
  const recSpawned = await waitForSpawn(recorder);
  check("RecorderBot spawned (not kicked)", recSpawned);
  if (!recSpawned) { await quitBot(recorder); cleanup(1); return; }

  // /record demo1 — start capturing REAL player movement.
  recorder.chat("/record demo1");
  await sleep(800);

  // Walk: forward control flags for ~2.5 s. The bot's physics movement is
  // sampled into the demo as a real per-player path (position + rotation).
  const posBefore = recorder.entity ? recorder.entity.position.clone() : null;
  recorder.setControlState("forward", true);
  await sleep(2500);
  recorder.clearControlStates();
  await sleep(300);
  const posAfter = recorder.entity ? recorder.entity.position.clone() : null;
  const moved = posBefore && posAfter
    ? Math.hypot(posAfter.x - posBefore.x, posAfter.z - posBefore.z) : 0;
  check("RecorderBot actually moved (path has real motion)", moved > 0.5,
        `moved ${moved.toFixed(2)} blocks`);

  // /stop — the demo keeps its captured movement.
  recorder.chat("/stop");
  await sleep(800);

  // Quit so the ghost is the only "RecorderBot" the viewer sees.
  await quitBot(recorder);
  await sleep(600);

  // ---- ViewerBot: joins, plays the demo, watches the ghost render ----
  const viewer = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: "ViewerBot", version: "1.20.1",
  });
  const viewErrors = [];
  viewer._client.on("error", (e) => viewErrors.push(e.message));
  viewer.on("kicked", (r) => viewErrors.push("kicked: " + JSON.stringify(r)));
  const viewSpawned = await waitForSpawn(viewer);
  check("ViewerBot spawned (not kicked)", viewSpawned);
  if (!viewSpawned) { await quitBot(viewer); cleanup(1); return; }
  await sleep(1500); // let the viewer's join burst settle

  // /playdemo demo1 — spawn the ghosts re-walking the recorded path.
  viewer.chat("/playdemo demo1");

  // Poll for the ghost in bot.players (keyed by username = the recorded
  // name). The ghost walks for the recorded duration, so poll generously.
  let ghost = null;
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    ghost = viewer.players[REC] || null;
    if (ghost && ghost.entity) break;
    await sleep(200);
  }

  const wantUuid = ghostUuid(REC);
  check("ViewerBot sees the ghost in bot.players", !!ghost,
        ghost ? "uuid=" + ghost.uuid : "absent");
  if (ghost) {
    check("ghost username is the recorded name", ghost.username === REC,
          ghost.username);
    check("ghost uuid is ghost_uuid(name) (md5 name+*, v3/variant)",
          normUuid(ghost.uuid) === wantUuid,
          `${normUuid(ghost.uuid)} vs ${wantUuid}`);
    const p = ghost.entity ? ghost.entity.position : null;
    check("ghost is tracked as a player entity (has uuid + entity)",
          !!ghost.uuid && !!ghost.entity,
          p ? `${p.x.toFixed(1)},${p.y.toFixed(1)},${p.z.toFixed(1)}` : "no entity");
    // The ghost spawned at the FIRST recorded sample — near where the
    // recorder started walking (spawn area), not somewhere arbitrary.
    if (posBefore) {
      check("ghost spawns near the recorded start position",
            !!p && Math.hypot(p.x - posBefore.x, p.z - posBefore.z) < 8,
            p ? `${p.x.toFixed(1)},${p.z.toFixed(1)} vs start ${posBefore.x.toFixed(1)},${posBefore.z.toFixed(1)}` : "no entity");
    }
  }

  check("no client errors on RecorderBot", recErrors.length === 0,
        recErrors.join("; ") || "clean");
  check("no client errors on ViewerBot", viewErrors.length === 0,
        viewErrors.join("; ") || "clean");

  // Server log: confirm the real recording + ghost playback happened.
  let logTxt = "";
  try { logTxt = fs.readFileSync(log, "utf8"); } catch (e) { /* unreadable */ }
  check("server log shows real recording started",
        /recording demo 'demo1' \(real player movement\)/i.test(logTxt),
        logTxt.includes("recording demo") ? "logged" : "not found");
  check("server log shows samples captured",
        /samples captured/i.test(logTxt),
        logTxt.includes("samples captured") ? "logged" : "not found");
  check("server log shows ghost playback",
        /playing demo 'demo1' as \d+ ghost/i.test(logTxt),
        logTxt.includes("playing demo") ? "logged" : "not found");

  const ok = results.every((r) => r.ok);
  console.log(`=== ${results.filter((r) => r.ok).length}/${results.length} checks passed ===`);
  console.log(ok ? "REAL-DEMO GHOST RENDERED BY REAL CLIENT" : "REAL-DEMO GHOST NOT CORROBORATED");

  await quitBot(viewer);
  cleanup(ok ? 0 : 1);
}

main().catch((e) => { console.log("setup failed:", e.message); cleanup(1); });