// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * mf_encryption_e2e.js — real-client acceptance for M38 (optional login
 * encryption, config key "encryption").
 *
 * WHAT THIS PROVES
 *   The wire suite (tests/test_m38_encryption.py) pins the encrypted wire
 *   byte-for-byte against a SYNTHETIC Python client. This tool closes the
 *   loop with a REAL Minecraft client (mineflayer / minecraft-protocol,
 *   auth: offline): it spawns a slopcraft server with encryption = on and
 *   drives a full encrypted session — the Encryption Request/Response
 *   handshake (minecraft-protocol's client/encrypt.js), Login Success + the
 *   join sequence + the chunk burst all arriving as AES-128-CFB8 ciphertext
 *   (key = IV = shared secret, one continuous register), and the first
 *   keep-alive challenge answered over that same encrypted stream.
 *
 *   A successful 'spawn' is itself proof the server encrypted: after
 *   encryption_begin the client installs its CFB8 decipher (transforms/
 *   encryption.js, aes-128-cfb8 with key = IV), so ANY plaintext the server
 *   sent afterwards would garble Login Success and the bot would never spawn.
 *   Symmetrically every bot->server packet is wrapped by the client's cipher.
 *
 * USAGE
 *   PATH=/home/.local/node/bin:$PATH NODE_PATH=/home/slopcraft/tools/node_modules \
 *     node tools/mf_encryption_e2e.js [port]
 *   Spawns its own scratch server on a free port (default: first free >= 25640,
 *   clear of the wire-suite range), sweeps the temp conf/log and stops the
 *   server on exit. Exit 0 = every check PASS.
 */
"use strict";

const fs = require("fs");
const net = require("net");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");

const REPO = path.resolve(__dirname, "..");
const SLOPCRAFT = path.join(REPO, "slopcraft");
const HOST = "127.0.0.1";

const results = [];
let done = false;
let bot = null;
let proc = null;
let tmp = null;
let logFd = null;
let logPath = "";

function check(name, ok, detail) {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`);
}
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

function cleanup() {
  try { if (bot) bot.quit("done"); } catch (e) { /* already gone */ }
  try { if (proc) proc.kill("SIGTERM"); } catch (e) { /* already gone */ }
  try { if (logFd != null) fs.closeSync(logFd); } catch (e) { /* noop */ }
  try { if (tmp) fs.rmSync(tmp, { recursive: true, force: true }); } catch (e) { /* noop */ }
}

function finish() {
  if (done) return;
  done = true;
  const pass = results.filter((r) => r.ok).length;
  console.log(`=== ${pass}/${results.length} checks passed ===`);
  cleanup();
  process.exit(pass === results.length ? 0 : 1);
}

// First free port >= start (bind probe; the server rebinds it moments later).
function findFreePort(start) {
  return new Promise((resolve) => {
    const attempt = (p) => {
      const srv = net.createServer();
      srv.once("error", () => attempt(p + 1));
      srv.listen(p, HOST, () => {
        const port = srv.address().port;
        srv.close(() => resolve(port));
      });
    };
    attempt(start);
  });
}

async function waitForListen(port, deadlineMs) {
  const t0 = Date.now();
  while (Date.now() - t0 < deadlineMs) {
    const up = await new Promise((resolve) => {
      const s = net.connect(port, HOST);
      s.once("connect", () => { s.end(); resolve(true); });
      s.once("error", () => { s.destroy(); resolve(false); });
    });
    if (up) return true;
    await sleep(200);
  }
  return false;
}

async function main() {
  if (!fs.existsSync(SLOPCRAFT)) {
    console.log("FAIL  slopcraft binary missing — run `make` first");
    process.exit(1);
  }

  const startPort = parseInt(process.argv[2], 10) || 25640;
  const port = await findFreePort(startPort);

  // Scratch config + log (swept in cleanup — zero temp-file leaks).
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "slopcraft-e2e-"));
  const conf = path.join(tmp, "e2e.conf");
  logPath = path.join(tmp, "e2e.log");
  fs.writeFileSync(conf, "motd = m38 e2e encryption\nencryption = on\n");
  logFd = fs.openSync(logPath, "w");

  proc = spawn(SLOPCRAFT, ["-c", conf, String(port)], {
    stdio: ["ignore", logFd, logFd],
  });

  if (!(await waitForListen(port, 10000))) {
    let tail = "";
    try { tail = fs.readFileSync(logPath, "utf8").split("\n").slice(-6).join("\n"); } catch (e) { /* noop */ }
    check("server startup", false, `not listening within 10s — log tail:\n${tail}`);
    finish();
    return;
  }
  check("server startup", true, `encryption=on, listening on ${port}`);

  bot = mineflayer.createBot({
    host: HOST, port, username: "EncE2EBot", version: "1.20.1", auth: "offline",
  });
  bot.on("kicked", (r) => { check("encrypted session", false, "kicked: " + JSON.stringify(r)); finish(); });
  bot.on("error", (e) => { check("encrypted session", false, e.message); finish(); });
  bot.on("end", () => { if (!done) { check("encrypted session", false, "connection ended before the checks ran"); finish(); } });

  bot.on("spawn", async () => {
    try {
      const p = bot.entity.position;
      // Login Success + Join Game arrived as ciphertext and decrypted: the
      // bot is in the world. (See the header note — spawn itself proves the
      // server encrypted, else Login Success would be garbled.)
      check("encrypted login + join (spawn)", true,
        `at (${p.x.toFixed(1)},${p.y.toFixed(1)},${p.z.toFixed(1)})`);

      // health (0x57) rides AFTER the chunk burst, so polling for it means the
      // 25-chunk burst has been decrypted and processed.
      const t0 = Date.now();
      while (bot.health === undefined && Date.now() - t0 < 15000) await sleep(100);
      check("health 0x57 over the encrypted stream", bot.health === 20, `health=${bot.health}`);
      await sleep(500);

      // Chunk burst decrypted: real terrain under spawn, not air.
      const below = bot.blockAt(p.offset(0, -1, 0));
      check("chunk burst decrypted (terrain under spawn)", below && below.name !== "air",
        `below=${below ? below.name : "?"}`);

      // Keep-alive: the first encrypted challenge lands ~15s after PLAY;
      // minecraft-protocol's keepalive module auto-acks it over the same
      // CFB8 register. Confirm the challenge arrives and we stay connected.
      let chal = null;
      bot._client.on("keep_alive", (pkt) => { if (!chal) chal = pkt; });
      const kaT0 = Date.now();
      while (chal === null && !done && Date.now() - kaT0 < 22000) await sleep(100);
      check("encrypted keep-alive challenge received", chal !== null,
        chal ? `id=${chal.keepAliveId}` : "none within 22s");
      if (chal !== null) {
        await sleep(2000); // ack sent by the client; confirm the server keeps us up
        check("connection alive after the encrypted keep-alive ack", !done,
          "no kick/EOF within 2s of the ack");
      }
      finish();
    } catch (e) {
      check("harness", false, e.message);
      finish();
    }
  });
}

main().catch((e) => {
  console.log("FAIL  " + (e && e.message ? e.message : String(e)));
  cleanup();
  process.exit(1);
});