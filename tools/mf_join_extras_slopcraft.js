// Track E join-extras real-client corroboration: a mineflayer bot against a
// scratch FLAT slopcraft server. The six vanilla join-flow extras (0x17 brand,
// 0x1c entity_status, 0x3d unlock_recipes, 0x45 server_data, 0x22 world border,
// 0x4e update_view_position) ride the join burst unconditionally. This harness
// proves a REAL minecraft-protocol client joins slopcraft with them on the wire
// and is not kicked / does not crash — the byte-exact gate is
// tests/test_trackE_join_extras.py (synthetic wire, both engines); this is the
// real-client tolerance check the user asked for.
//
// Item #5: the brand payload is "slopcraft", NOT vanilla's "vanilla" — the ONE
// join extra that intentionally diverges from the 25599 capture. This harness
// also captures the decoded brand value client-side (minecraft-protocol
// surfaces the brand channel as {channel, data}) and asserts "slopcraft", so
// the real client corroborates the VALUE, not just the tolerance.
//
// It also records, from the SERVER log, that slopcraft actually emitted each
// extra (send_vanilla_join_extras logs "fd N -> <name> (<pid>)"), and from the
// CLIENT, every packet minecraft-protocol decoded during the join burst.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_join_extras_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const net = require("net");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.dirname(path.dirname(__filename));
const PORT = 25610;               // Track E mineflayer scratch port (not a wire-suite port)

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------- scratch server ----------------
const conf = path.join(os.tmpdir(), `slopcraft-je-mf-${process.pid}.conf`);
const log = path.join(os.tmpdir(), `slopcraft-je-mf-${process.pid}.log`);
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
  // send_vanilla_join_extras logs one line per extra; confirm all six rode out.
  let txt = "";
  try { txt = fs.readFileSync(log, "utf8"); } catch (e) { return null; }
  const markers = [
    ["brand (0x17)", /brand \(0x17\)/],
    ["entity_status (0x1c)", /entity_status \(0x1c\)/],
    ["unlock_recipes (0x3d)", /unlock_recipes \(0x3d\)/],
    ["server_data (0x45)", /server_data \(0x45\)/],
    ["world_border (0x22)", /world_border \(0x22\)/],
    ["update_view_position (0x4e)", /update_view_position \(0x4e\)/],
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
    host: "127.0.0.1", port: PORT, username: "ExtrasBot", version: "1.20.1",
  });

  // Generic packet hook: record the decoded name of every packet in the burst,
  // and capture the s2c brand payload (item #5). Ground truth (field-level
  // dump, 2026-12-22): minecraft-protocol decodes the brand channel as
  // {channel: "minecraft:brand", data: <payload>} where the payload is
  // EITHER the plain string OR the raw wire bytes with a varint length
  // prefix (0x09 + "slopcraft") — handle both, never guess.
  let brandValue = null;
  function brandText(v) {
    if (typeof v === "string") return v;
    if (Buffer.isBuffer(v)) {
      // strip the leading varint length, then take exactly that many bytes
      let off = 0, len = 0, shift = 0;
      while (off < v.length) {
        const b = v[off]; off++;
        len |= (b & 0x7f) << shift; shift += 7;
        if (!(b & 0x80)) break;
      }
      return v.subarray(off, off + len).toString("utf8");
    }
    return null;
  }
  bot._client.on("packet", (data, metadata) => {
    packetNames.push(metadata.name);
    if (metadata.name === "custom_payload" &&
        data && data.channel === "minecraft:brand") {
      brandValue = brandText(data.data);
    }
  });
  // minecraft-protocol emits 'error' on deserialization problems; record but do
  // not necessarily fail — a client that still spawns tolerates the stream.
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
  console.log("--- server-log extras emitted ---");
  console.log(sent ? sent.join(", ") : "(server log unreadable)");
  console.log(`brand value seen by client: ${JSON.stringify(brandValue)}`);

  const serverSentAll = Array.isArray(sent) && sent.length === 6;
  const brandOk = brandValue === "slopcraft";   // item #5: the server brands itself
  const ok = spawned && !kicked && serverSentAll && brandOk;
  console.log(
    `=== spawn=${spawned} kicked=${JSON.stringify(kicked)} ` +
    `serverSent=${sent ? sent.length : "?"}/6 errors=${clientErrors.length} ` +
    `brand=${JSON.stringify(brandValue)} ===`
  );
  console.log(ok ? "JOIN EXTRAS TOLERATED BY REAL CLIENT (brand = slopcraft)"
                 : "JOIN EXTRAS NOT CORROBORATED");
  cleanup(ok ? 0 : 1);
}

main().catch((e) => { console.log("setup failed:", e.message); cleanup(1); });