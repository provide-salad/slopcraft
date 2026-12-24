// Gamemode-capture harness: grounds the FULL vanilla 1.20.1 /gamemode wire
// stream on the reference server, so slopcraft's host_gamemode_apply has
// byte-level ground truth for the "client-side survival state" fix
// (ROADMAP /gamemode track).
//
// The mineflayer bot is the EXECUTOR (opped via RCON) and records EVERY s2c
// packet it receives — decoded (name + params) AND raw bytes (buffer /
// fullBuffer) — across one /gamemode command per game mode. minecraft-protocol
// emits the fully decoded packet (chat.js only *consumes* the chat-session
// bits, it does not truncate decoding), so player_info's action bitmask and
// per-entry gameMode field are visible here.
//
// Phases: /gamemode 0 (survival), 1 (creative), 2 (adventure), 3 (spectator).
// Each phase sends the command, marks the window, and captures the stream.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_gamemode_vanilla.js [host] [port]
// Artifacts: /tmp/opencode/capture_gm/gm_stream.jsonl (+ .txt).
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.dirname(path.dirname(__filename));
const HOST = process.argv[2] || "127.0.0.1";
const PORT = parseInt(process.argv[3] || "25613", 10);
const OUTDIR = "/tmp/opencode/capture_gm";
const RCON_PASSWORD = process.env.RCON_PASS;
const RCON_PORT = 25614;
const WINDOW_MS = 4000;          // capture window per command
// vanilla 1.20.1 /gamemode accepts the mode NAME — the bare numeric form
// (0/1/2/3) is rejected with argument.gamemode.invalid (probe-verified on the
// reference server). Use names so the command is actually accepted.
const MODES = ['survival', 'creative', 'adventure', 'spectator'];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stamp = () => new Date().toISOString().slice(11, 23);

function rcon(command) {
  const r = spawnSync("python3", [
    path.join(REPO, "tools", "rcon_cmd.py"),
    HOST, String(RCON_PORT), RCON_PASSWORD, command,
  ], { encoding: "utf8", timeout: 15000 });
  return (r.stdout || "") + (r.stderr || "");
}

async function main() {
  fs.mkdirSync(OUTDIR, { recursive: true });
  const jsonl = path.join(OUTDIR, "gm_stream.jsonl");
  const txt = path.join(OUTDIR, "gm_stream.txt");
  for (const f of [jsonl, txt]) { try { fs.unlinkSync(f); } catch (e) { /* absent */ } }

  // ---- capture state -----------------------------------------------------
  const packets = [];        // {t, name, data, bufHex, fullHex, phase}
  const phases = [];         // {label, mode, start, end}
  let curPhase = null;
  let kicked = null, botErr = null;

  const bot = mineflayer.createBot({
    host: HOST, port: PORT, username: "gmCaptureBot", version: "1.20.1",
  });
  bot._client.on("packet", (data, metadata, buffer, fullBuffer) => {
    packets.push({
      t: Date.now(),
      name: metadata.name,
      data,
      bufHex: buffer ? buffer.toString("hex") : null,
      fullHex: fullBuffer ? fullBuffer.toString("hex") : null,
      phase: curPhase ? curPhase.label : "bg",
    });
  });
  bot.on("kicked", (r) => { kicked = r; });
  bot.on("error", (e) => { if (!botErr) botErr = e.message; });

  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("bot never spawned (20s)")), 20000);
    bot.once("spawn", () => { clearTimeout(to); resolve(); });
  });
  console.log(`[${stamp()}] bot spawned at ${bot.entity.position.floor().toString()} ` +
    `(entity id ${bot.entity.id}); login gameMode=${bot.game.gameMode}`);

  // The executor is pre-opped via ops.json (offline UUID
  // 899f6406-9cc0-3b52-94e9-b812588bfcec, level 2), so no console op is
  // needed. The scratch server's RCON auth closes the connection on login,
  // so RCON op is intentionally NOT used here — ops.json is the reliable path.
  await sleep(400);

  // ---- phases: one /gamemode per mode -----------------------------------
  for (const mode of MODES) {
    curPhase = { label: `gm${mode}`, mode, start: Date.now(), end: null };
    phases.push(curPhase);
    console.log(`[${stamp()}] === PHASE gm${mode} (/gamemode ${mode}) ===`);
    bot.chat(`/gamemode ${mode}`);
    await sleep(WINDOW_MS);
    curPhase.end = Date.now();
    curPhase = null;
    console.log(`[${stamp()}] gm${mode} done; bot.game.gameMode=${bot.game.gameMode}`);
    await sleep(600);
  }

  try { bot.quit("done"); } catch (e) { /* already gone */ }
  await sleep(500);

  // ---- artifacts ---------------------------------------------------------
  const t0 = packets.length ? packets[0].t : Date.now();
  const rel = (t) => (t - t0) / 1000;

  fs.writeFileSync(jsonl, packets.map((p) => JSON.stringify({
    t: rel(p.t), name: p.name, phase: p.phase,
    data: p.data, bufHex: p.bufHex, fullHex: p.fullHex,
  })).join("\n") + "\n");

  // human-readable: per-phase packet list + a global id/name census
  const lines = [];
  for (const ph of phases) {
    lines.push(`\nPHASE ${ph.label} (/gamemode ${ph.mode})  t=${rel(ph.start).toFixed(2)}..${rel(ph.end).toFixed(2)}`);
    const ps = packets.filter((p) => p.phase === ph.label);
    for (const p of ps) {
      lines.push(`  t=${rel(p.t).toFixed(3)}  ${p.name.padEnd(28)}  data=${JSON.stringify(p.data)}`);
      if (p.fullHex) lines.push(`      full=${p.fullHex}`);
    }
  }
  // census of every packet name seen (across all phases + bg)
  const census = {};
  for (const p of packets) census[p.name] = (census[p.name] || 0) + 1;
  lines.push("\n=== packet-name census (all received) ===");
  for (const [name, n] of Object.entries(census).sort((a, b) => b[1] - a[1])) {
    lines.push(`  ${String(n).padStart(4)}  ${name}`);
  }
  fs.writeFileSync(txt, lines.join("\n") + "\n");

  console.log(`\n[${stamp()}] captured ${packets.length} packets -> ${jsonl}, ${txt}`);
  console.log(`[${stamp()}] kicked=${JSON.stringify(kicked)} botErr=${JSON.stringify(botErr)}`);
  process.exit(0);
}

main().catch((e) => { console.log("harness failed:", e.message); process.exit(1); });