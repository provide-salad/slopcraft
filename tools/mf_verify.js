// Correctness harness: mineflayer bot against slopcraft (25565, acceptance
// fixture: creative, seeded world). Verifies the feature set that earlier
// milestones marked "Real-client acceptance pending": join flow, chunk
// streaming, movement, dig/place, chat, health (0x57), mobs (Track B,
// informational), inventory (join kit). Reports each check PASS/FAIL.
const mineflayer = require("mineflayer");
const { Vec3 } = require("vec3");

const HOST = "127.0.0.1", PORT = 25565;
const results = [];
function check(name, ok, detail) {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`);
}

const bot = mineflayer.createBot({ host: HOST, port: PORT, username: "VerifyBot", version: "1.20.1" });

// mineflayer's 'chat' event (the deprecated LEGACY_VANILLA_CHAT pattern in
// lib/plugins/chat.js) emits the USERNAME as its first argument, not the
// message text — so listen on 'messagestr', which carries the full rendered
// string. slopcraft's 0x64 broadcast goes to every joined conn INCLUDING the
// sender, so the echo is what we match on.
const CHAT_MARKER = "verify-hello-123";
let chatEcho = false;
bot.on("messagestr", (msg) => { if (msg.includes(CHAT_MARKER)) chatEcho = true; });

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

// Wait until the bot's position stops changing (walking momentum, or a fall
// landing after stepping off an edge). Returns the settled position.
async function settle(maxMs = 3000) {
  const t0 = Date.now();
  let last = bot.entity.position.clone();
  let stable = 0;
  while (Date.now() - t0 < maxMs) {
    await sleep(150);
    const cur = bot.entity.position;
    if (cur.distanceTo(last) < 0.03) { if (++stable >= 3) return cur.clone(); }
    else stable = 0;
    last = cur.clone();
  }
  return bot.entity.position.clone();
}

// First solid block in the layer below the bot's feet, near its column.
// Excludes the block directly under the bot (digging it would drop the bot).
// Tries radius 1, then 2. With needAirAbove, also requires the cell above to
// be air (so a placement there is a real change, not an already-occupied cell).
function findSolidNear(pos, needAirAbove = false) {
  const fx = Math.floor(pos.x), fy = Math.floor(pos.y), fz = Math.floor(pos.z);
  for (const r of [1, 2]) {
    for (let dz = -r; dz <= r; dz++) {
      for (let dx = -r; dx <= r; dx++) {
        if (dx === 0 && dz === 0) continue;
        const b = bot.blockAt(new Vec3(fx + dx, fy - 1, fz + dz));
        if (!b || b.name === "air") continue;
        if (needAirAbove) {
          const above = bot.blockAt(new Vec3(fx + dx, fy, fz + dz));
          if (above && above.name !== "air") continue;
        }
        return b;
      }
    }
  }
  return null;
}

bot.on("spawn", async () => {
  try {
    const p = bot.entity.position;
    check("spawn / join flow", true, `at (${p.x.toFixed(1)},${p.y.toFixed(1)},${p.z.toFixed(1)})`);

    // The join sequence is still in flight at 'spawn': the chunk burst and
    // health (0x57) ride AFTER the spawn packet, so an immediate blockAt /
    // health read sees air + undefined. Poll until health is processed (it is
    // sent after the chunks, so the chunks are loaded by then), then settle.
    const readyT0 = Date.now();
    while (bot.health === undefined && Date.now() - readyT0 < 15000) await sleep(100);
    await sleep(500);

    // Health (0x57 update_health sent at join).
    check("health 0x57", bot.health === 20, `health=${bot.health}`);

    // Inventory (join kit: SetCarriedItem + ContainerSetContent).
    const items = bot.inventory.slots.filter((s) => s);
    check("join inventory", items.length > 0, `${items.length} items, held=${bot.heldItem ? bot.heldItem.name : "none"}`);

    // Chunk streaming: blockAt near spawn should be real terrain, not all air.
    const below = bot.blockAt(p.offset(0, -1, 0));
    const here = bot.blockAt(p.offset(0, 0, 0));
    check("chunk streaming", below && below.name !== "air", `below=${below ? below.name : "?"} here=${here ? here.name : "?"}`);

    // Chat round-trip (slopcraft broadcasts 0x64 to every joined conn, the
    // sender included — the echo comes back on 'messagestr'). NOTE: the
    // join-time delta chunk burst (~9.6 MB, radius 10) is built SYNCHRONOUSLY
    // and blocks the server's event loop for ~5-6 s, so a chat sent early sits
    // in the socket buffer and the echo lands ~2-5 s after send. Poll for it
    // instead of a fixed sleep.
    bot.chat(CHAT_MARKER);
    const chatT0 = Date.now();
    while (!chatEcho && Date.now() - chatT0 < 10000) await sleep(100);
    check("chat round-trip", chatEcho,
      chatEcho ? `echo seen (+${((Date.now() - chatT0) / 1000).toFixed(1)}s)` : "no echo in 10s");

    // Movement: walk forward, position should change, chunks stream. Settle
    // first so momentum (and any fall off an edge) lands before we read.
    const before = bot.entity.position.clone();
    bot.setControlState("forward", true);
    await sleep(2500);
    bot.setControlState("forward", false);
    const settled = await settle();
    const moved = before.distanceTo(settled) > 0.5;
    check("movement + chunk stream", moved,
      `moved ${before.distanceTo(settled).toFixed(2)} blocks, settled at ` +
      `${settled.x.toFixed(1)},${settled.y.toFixed(1)},${settled.z.toFixed(1)}`);

    // Dig (creative = instant). Pick the nearest solid block beside the bot
    // (never the one it stands on). bot.dig sends START_DESTROY_BLOCK; the
    // server breaks instantly and broadcasts 0x0a air, which resolves the dig.
    const digTarget = findSolidNear(settled);
    if (digTarget) {
      try {
        await Promise.race([
          bot.dig(digTarget),
          sleep(6000).then(() => { throw new Error("dig timed out (no air update)"); }),
        ]);
        await sleep(400);
        const now = bot.blockAt(digTarget.position);
        check("dig block", now && now.name === "air",
          `dug ${digTarget.name} at ${digTarget.position} -> ${now ? now.name : "?"}`);
      } catch (e) { check("dig block", false, e.message); }
    } else { check("dig block", false, "no solid block near settled position"); }

    // Place a block (creative, held item) on top of a solid neighbour whose
    // top is air (re-scanned: the dug block is now air, and needAirAbove
    // guarantees the target cell is empty so the placement is a real change).
    if (bot.heldItem) {
      const ref = findSolidNear(bot.entity.position, true);
      if (ref) {
        try {
          await bot.placeBlock(ref, new Vec3(0, 1, 0));
          await sleep(400);
          const placed = bot.blockAt(ref.position.offset(0, 1, 0));
          check("place block", placed && placed.name !== "air",
            `placed ${placed ? placed.name : "?"} above ${ref.name} at ${ref.position}`);
        } catch (e) { check("place block", false, e.message); }
      } else { check("place block", false, "no reference block with air above"); }
    } else { check("place block", false, "no held item"); }

    // Mobs (Track B): non-player entities. ENVIRONMENTAL — a freshly seeded
    // world may have no mobs near spawn, so this is reported, not gated; the
    // wire suites (test_m23/m24/m25/m26) gate mob wire fidelity rigorously.
    await sleep(2000);
    const mobCount = Object.values(bot.entities).filter((e) => e !== bot.entity).length;
    console.log(`INFO  mobs (Track B): ${mobCount} non-player entities (environmental, not a gate)`);

    finish();
  } catch (e) {
    check("harness", false, e.message);
    finish();
  }
});

function finish() {
  const pass = results.filter((r) => r.ok).length;
  console.log(`=== ${pass}/${results.length} checks passed ===`);
  bot.quit("done");
  process.exit(pass === results.length ? 0 : 1);
}

bot.on("kicked", (r) => { console.log("kicked", JSON.stringify(r)); process.exit(1); });
bot.on("error", (e) => { console.log("error", e.message); process.exit(1); });
bot.on("end", () => { console.log("connection ended"); finish(); });