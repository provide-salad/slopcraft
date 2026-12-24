// Track E late-join real-client corroboration: a mineflayer bot against a
// scratch FLAT slopcraft server. Two more vanilla join-flow packets now ride
// the post-burst join flow: the crafting_table recipe unlock (0x3d action 1)
// and the zero-XP experience sync (0x56). This harness proves a REAL
// minecraft-protocol client joins slopcraft with them on the wire, in
// vanilla's relative order (unlock < health < XP), and is not kicked / does
// not crash — the byte-exact gate is tests/test_trackE_late_join.py
// (synthetic wire, both engines); this is the real-client tolerance check.
//
// It also records, from the SERVER log, that slopcraft emitted the unlock and
// the XP packet (send_recipe_unlock / send_experience log "fd N -> <name>"),
// and from the CLIENT, every packet minecraft-protocol decoded in the burst.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_late_join_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const net = require("net");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25611;               // Track E late-join mineflayer scratch port

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------- scratch server ----------------
const conf = path.join(os.tmpdir(), `slopcraft-lj-mf-${process.pid}.conf`);
const log = path.join(os.tmpdir(), `slopcraft-lj-mf-${process.pid}.log`);
fs.writeFileSync(conf, "gamemode = creative\nport = " + PORT + "\n");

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

function serverLogSent() {
  // send_recipe_unlock / send_experience log one line each; confirm both rode.
  let txt = "";
  try { txt = fs.readFileSync(log, "utf8"); } catch (e) { return null; }
  const markers = [
    ["recipe_unlock (0x3d action 1)", /recipe_unlock \(0x3d action 1\)/],
    ["experience (0x56)", /experience \(0x56\)/],
  ];
  return markers.filter(([, re]) => re.test(txt)).map(([n]) => n);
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

async function main() {
  await waitUp();

  const packetNames = [];      // every s2c packet minecraft-protocol decoded
  const clientErrors = [];     // deserialization / protocol errors
  let spawned = false;
  let kicked = null;
  let fatal = null;

  const bot = mineflayer.createBot({
    host: "127.0.0.1", port: PORT, username: "LateJoinBot", version: "1.20.1",
  });

  // Generic packet hook: record the decoded name of every packet in the burst.
  bot._client.on("packet", (_data, metadata) => {
    packetNames.push(metadata.name);
  });
  bot._client.on("error", (e) => { clientErrors.push(e.message); });

  bot.on("spawn", () => {
    spawned = true;
    const p = bot.entity.position;
    console.log(`spawn (${p.x.toFixed(1)},${p.y.toFixed(1)},${p.z.toFixed(1)})`);
  });
  bot.on("kicked", (r) => { kicked = r; });
  bot.on("error", (e) => { if (!fatal) fatal = e.message; });
  bot.on("end", () => { /* connection closed; finish handles reporting */ });

  // Drive completion from spawn (let the burst settle), with a hard timeout.
  const done = new Promise((resolve) => {
    const tick = setInterval(() => {
      if (spawned) { clearInterval(tick); setTimeout(resolve, 1500); }
    }, 100);
    setTimeout(() => { clearInterval(tick); resolve(); }, 12000);
  });
  await done;

  try { bot.quit("done"); } catch (e) { /* already gone */ }

  const sent = serverLogSent();
  console.log("--- packets minecraft-protocol decoded in the burst ---");
  console.log(packetNames.join(", ") || "(none)");
  if (clientErrors.length) console.log("client errors:", JSON.stringify(clientErrors));
  console.log("--- server-log late-join packets emitted ---");
  console.log(sent ? sent.join(", ") : "(server log unreadable)");

  // --- order + presence assertions on the decoded stream ----------------
  const idxUnlock = [];
  packetNames.forEach((n, i) => { if (n === "unlock_recipes") idxUnlock.push(i); });
  const iHealth = packetNames.indexOf("update_health");
  const iXp = packetNames.indexOf("experience");

  const checks = [
    [idxUnlock.length === 2, `two unlock_recipes decoded (got ${idxUnlock.length})`],
    [iHealth >= 0, "update_health decoded"],
    [iXp >= 0, "experience decoded"],
    [idxUnlock.length === 2 && idxUnlock[1] < iHealth,
      "action-1 unlock rides BEFORE update_health (vanilla unlock < health)"],
    [iHealth >= 0 && iXp > iHealth,
      "experience rides AFTER update_health (vanilla health < XP)"],
  ];
  const orderOk = checks.every(([ok]) => ok);
  for (const [ok, label] of checks) console.log(`${ok ? "OK " : "BAD"} ${label}`);

  const serverSentAll = Array.isArray(sent) && sent.length === 2;
  const ok = spawned && !kicked && serverSentAll && orderOk && clientErrors.length === 0;
  console.log(
    `=== spawn=${spawned} kicked=${JSON.stringify(kicked)} ` +
    `serverSent=${sent ? sent.length : "?"}/2 errors=${clientErrors.length} ` +
    `order=${orderOk} ===`
  );
  console.log(ok ? "LATE-Join PACKETS TOLERATED BY REAL CLIENT" : "LATE-Join PACKETS NOT CORROBORATED");
  cleanup(ok ? 0 : 1);
}

main().catch((e) => { console.log("setup failed:", e.message); cleanup(1); });