// Edit-gate real-client harness: a mineflayer bot against scratch FLAT
// slopcraft servers, corroborating the gamemode world-edit gate from a real
// minecraft-protocol client's perspective. THREE sequential runs:
//
//   adventure — the bot attempts to place its join-kit stone. Vanilla
//     adventure players cannot "place any blocks" (minecraft.wiki
//     "Adventure"), so slopcraft ignores the placement: NO block_change
//     reaches the client. EXPECT: no block update.
//   spectator — the same attempt. Spectators observe "without interacting
//     with it in any way". EXPECT: no block update.
//   survival  — the control. Survival MAY place, so the placement
//     broadcasts a block_change and mineflayer emits blockUpdate with the
//     new stone. EXPECT: a stone block update at the target.
//
// Block-dig gating (adventure/spectator cannot break either) is covered
// byte-exactly by tests/test_gamemode_edit_gate.py on both engines; this
// harness corroborates the PLACEMENT half — the user-reported bug — with a
// real client. The rigorous gate is the wire suite; this is corroboration.
//
// Usage:  PATH="/home/.local/node/bin:$PATH" node tools/mf_editgate_slopcraft.js
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");
const mineflayer = require("mineflayer");
const vec3 = require("vec3");

const REPO = path.dirname(path.dirname(__filename));
// Scratch ports (all free — the wire suites own 25571/25572 + 25584-25608).
const PORTS = { adventure: 25573, spectator: 25574, survival: 25576 };
const TARGET = vec3(9, 65, 8);       // where the placed stone should land
const REF_BLOCK = vec3(9, 64, 8);    // the grass top face we click

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// One edit-gate run. Returns { ok, detail }.
async function runGate(gamemode, expectBlock) {
  const port = PORTS[gamemode];
  const conf = path.join(os.tmpdir(), `slopcraft-editgate-${gamemode}-${process.pid}.conf`);
  const log = path.join(os.tmpdir(), `slopcraft-editgate-${gamemode}-${process.pid}.log`);
  fs.writeFileSync(conf, `gamemode = ${gamemode}\nport = ${port}\n`);

  const srv = spawn(path.join(REPO, "slopcraft"), ["-c", conf, String(port)], {
    cwd: REPO,
    stdio: ["ignore", fs.openSync(log, "w"), fs.openSync(log, "a")],
  });

  async function waitUp() {
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      if (srv.exitCode !== null) throw new Error("scratch server exited early");
      try {
        const net = require("net");
        await new Promise((res, rej) => {
          const s = net.createConnection(port, "127.0.0.1", () => { s.end(); res(); });
          s.on("error", rej);
        });
        return;
      } catch (e) {
        await sleep(150);
      }
    }
    throw new Error("scratch server never came up on " + port);
  }

  const bot = mineflayer.createBot({
    host: "127.0.0.1", port, username: "EditGateBot", version: "1.20.1",
  });

  // Track every block_change the server broadcasts after we attempt the
  // placement. blockUpdate fires per 0x0a block_change packet.
  let updates = [];
  bot.on("blockUpdate", (oldBlock, newBlock) => {
    if (newBlock && newBlock.position) {
      updates.push({ pos: newBlock.position.clone(), name: newBlock.name });
    }
  });

  const result = await new Promise((resolve, reject) => {
    bot.on("error", (e) => reject(new Error(e.message)));
    bot.on("kicked", (r) => reject(new Error("kicked " + JSON.stringify(r))));

    bot.on("spawn", async () => {
      try {
        // let the join chunk burst settle so the placement is the only
        // thing that can produce a block update
        await sleep(2500);
        const ref = bot.blockAt(REF_BLOCK);
        if (!ref) throw new Error("reference block " + REF_BLOCK + " not loaded");

        // Attempt the placement. mineflayer sends block_place regardless of
        // gamemode; the SERVER decides whether to honor it. placeBlock
        // resolves on send — we then watch for the server's block_change.
        try {
          await bot.placeBlock(ref, vec3(0, 1, 0));
          console.log("  placeBlock sent");
        } catch (e) {
          console.log("  placeBlock error:", e.message);
        }

        // observation window
        await sleep(3000);

        const hit = updates.find((u) => u.pos.equals(TARGET) && u.name === "stone");
        let ok;
        if (expectBlock) {
          ok = !!hit;
          console.log(`  === updates=${JSON.stringify(updates.map((u) => u.pos.toString() + ":" + u.name))} ===`);
        } else {
          ok = updates.length === 0;
          console.log(`  === block updates seen: ${updates.length} ===`);
        }
        resolve({ ok, updates });
      } catch (e) {
        reject(e);
      }
    });
  });

  try { bot.quit("done"); } catch (e) { /* already gone */ }
  try { srv.kill("SIGTERM"); } catch (e) { /* already gone */ }
  await sleep(400);
  try { srv.kill("SIGKILL"); } catch (e) { /* already gone */ }
  for (const f of [conf, log]) {
    try { fs.unlinkSync(f); } catch (e) { /* best effort */ }
  }
  return result;
}

async function main() {
  const cases = [
    ["adventure", false, "adventure: placement ignored (no block update)"],
    ["spectator", false, "spectator: placement ignored (no block update)"],
    ["survival", true, "survival: placement broadcasts stone (gate open)"],
  ];
  let allOk = true;
  for (const [gm, expectBlock, label] of cases) {
    console.log(`=== ${gm} run ===`);
    const r = await runGate(gm, expectBlock);
    console.log(r.ok ? `PASS  ${label}` : `FAIL  ${label}`);
    if (!r.ok) allOk = false;
  }
  console.log(allOk ? "EDIT-GATE VERIFIED (real client)" : "EDIT-GATE NOT VERIFIED");
  process.exit(allOk ? 0 : 1);
}

main().catch((e) => {
  console.log("harness error:", e.message);
  process.exit(1);
});