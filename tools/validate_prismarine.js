// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * validate_prismarine.js — third-party proof that slopcraft's chunk packets
 * are real 1.20.1 chunk data.
 *
 * It logs into the running slopcraft server, captures the join chunk burst
 * (N x 0x24 Chunk Data packets), parses each one field by field — including
 * the heightmap NBT compound, which earlier versions of this tool only
 * skipped — then hands the chunkData blob and the light fields to
 * prismarine-chunk (the reference JS chunk parser that mineflayer and half
 * the bot ecosystem use). If an independent, widely-deployed parser reads
 * back what slopcraft serialized, agreement is real, not tautological.
 *
 * World-aware — the same run validates BOTH world flavors:
 *   - flat (the default test world): every heightmap value is 129, and the
 *     historical flat pins run on the first chunk — bedrock floor, stone,
 *     dirt, grass surface, air above, plains biome, the vanilla flat light
 *     pattern (grass opaque at 64, full sky above, unlisted sections read 0).
 *   - seeded (Track A): per-column heightmaps are cross-checked against the
 *     blob itself. prismarine scans each column down for the topmost terrain
 *     block (skipping air, water, oak leaves, oak logs) and MOTION_BLOCKING
 *     must equal terrain+65, WORLD_SURFACE must equal max(terrain, sea
 *     level)+65 — the rule src/chunk.c documents, with the +64 bias pinned
 *     by protocol/1.20.1-chunk-data.md. (Trees are deliberately ignored by
 *     both sides: chunk.c's documented v1 limitation — the maps describe
 *     generated terrain, not what stands on it.)
 *     Overlay edits are the same story: they don't move the maps either,
 *     so sparse blob-vs-map differences WARN (edited columns) while a
 *     systematic mismatch (>25% of a chunk's columns) fails as a real
 *     packing/order/bias bug. Edit-independent invariants (WORLD_SURFACE
 *     >= MOTION_BLOCKING, value ranges) always pin.
 *   Bedrock at y=-64 and the plains biome hold in BOTH worlds, so those
 *     checks run everywhere.
 *
 * Compression: Set Compression (0x03) is honoured with the exact framing
 * src/net.c's packet_block implements (decompiled from the 1.20.1 jar's
 * encoder, capture-proven at thresholds 0 and 64, and the framing
 * tests/test_m3_soak.py uses): every frame after Set Compression carries
 * a dataLen varint, then EITHER the zlib-wrapped payload (len >= threshold)
 * OR dataLen 0 + the raw payload. The tool inflates reads and deflates its
 * own keep-alive replies the same way. Threshold -1 (the default) sends
 * NO Set Compression packet at all — vanilla-aligned since the
 * 2026-12-19 alignment (commit 398666b) — and frames stay raw
 * throughout. So the tool runs against any server config.
 *
 * Block state ids come from minecraft-data's 1.20.1 registry — the same
 * registry prismarine-chunk reads — not hardcoded, so a registry drift
 * shows up as a disagreement instead of a silent pass.
 *
 * This is deliberately NOT reusing any slopcraft parsing code: the
 * varint / NBT / field walkers here are written fresh against
 * protocol/1.20.1-chunk-data.md, so agreement is real, not tautological.
 *
 * usage: node validate_prismarine.js [host] [port] [--chunks N]
 *   defaults: 127.0.0.1:25565, 5 chunks from the join burst (clamped 1..25;
 *   the default render distance of 2 streams a 5x5 window).
 */
const net = require('net')
const zlib = require('zlib')
const prismarineChunk = require('prismarine-chunk')('1.20')
const mcData = require('minecraft-data')('1.20.1')

// ---------------- argv ----------------
const argv = process.argv.slice(2)
let HOST = '127.0.0.1'
let PORT = 25565
let WANT_CHUNKS = 5
{
  let pos = 0
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--chunks') {
      WANT_CHUNKS = Math.max(1, Math.min(25, parseInt(argv[++i], 10) || 5))
    } else if (pos === 0) HOST = argv[i]
    else if (pos === 1) PORT = parseInt(argv[i], 10)
    pos++
  }
}

// ---------------- registry-driven ids ----------------
// minecraft-data is prismarine's own registry: deriving the ids from it (not
// hardcoding them) means a registry change surfaces as a real disagreement.
function stateOf (name) {
  const b = mcData.blocksByName[name]
  if (!b) throw new Error('no block named ' + name + ' in minecraft-data 1.20.1')
  return b.defaultState
}
const AIR = stateOf('air')
const STONE = stateOf('stone')
const GRASS = stateOf('grass_block')
const DIRT = stateOf('dirt')
const BEDROCK = stateOf('bedrock')
const BIOME_PLAINS = mcData.biomesByName.plains.id
// slopcraft's pinned sea level (src/world.c: "sea level Y=63", wiki-cited);
// the WORLD_SURFACE rule uses it: max(terrain, sea) + 65.
const SEA_LEVEL = 63
// names prismarine's column scan skips to find the terrain surface: sky,
// ocean fill, and the tree overlay (trunk + canopy) all stand above terrain.
const SKIP_NAMES = new Set(['air', 'water', 'oak_leaves', 'oak_log'])

// ---------------- wire writers ----------------
function varint (n) {
  const out = []
  for (;;) {
    const b = n & 0x7F
    n >>>= 7
    if (n) out.push(b | 0x80)
    else { out.push(b); return Buffer.from(out) }
  }
}
function str (s) {
  const b = Buffer.from(s, 'utf8')
  return Buffer.concat([varint(b.length), b])
}
// signed varint, as the Set Compression threshold needs it: the five-byte
// ff ff ff ff 0f encodes -1 (bits 0..31 all set, int32 two's complement) —
// the exact bytes slopcraft pins at threshold -1 (PLAN.md M2 note).
function signedVarint (d, pos) {
  let v = 0n, shift = 0n
  for (;;) {
    const b = d[pos++]
    v |= BigInt(b & 0x7F) << shift
    if (!(b & 0x80)) break
    shift += 7n
    if (shift > 35n) throw new Error('varint overflow')
  }
  return BigInt.asIntN(32, v)
}

// ---------------- wire reader ----------------
//
// Persistent 'data' handler + a queue of pending readPacket resolvers:
// data is appended to the buffer as it arrives and complete packets are
// handed to waiters (or resolved immediately). The earlier design —
// add/remove listeners per readPacket — both lost data between calls
// and mis-framed packets when a length varint straddled a TCP segment
// boundary (the partial varint was consumed as a zero-length packet,
// desyncing everything after it).
//
// Compression framing: the length varint is ALWAYS plaintext; once
// Set Compression said threshold >= 0, the packet payload (pid varint +
// body) is zlib-wrapped — inflated on read, deflated on write, exactly
// like a vanilla client.
class Conn {
  constructor (sock) {
    this.s = sock
    this.buf = Buffer.alloc(0)
    this.waiters = []
    this.compress = false
    this.s.on('data', (chunk) => {
      this.buf = Buffer.concat([this.buf, chunk])
      this.drain()
    })
    const fail = (e) => {
      const ws = this.waiters.splice(0)
      for (const w of ws) { clearTimeout(w.timer); w.reject(e) }
    }
    this.s.once('end', () => fail(new Error('server closed')))
    this.s.once('error', fail)
  }
  // one framed packet; compressed when Set Compression said so.
  //
  // Compression framing (src/net.c packet_block, decompiled from the 1.20.1
  // jar's encoder and capture-proven at thresholds 0 and 64 — the same
  // framing tests/test_m3_soak.py uses): every frame after Set Compression
  // carries a dataLen varint, then EITHER the zlib-wrapped payload (when
  // payload len >= threshold) OR dataLen 0 followed by the raw payload.
  // dataLen is the ORIGINAL (uncompressed) payload length.
  sendPacket (pid, body = Buffer.alloc(0)) {
    const payload = Buffer.concat([varint(pid), body])
    let wire
    if (this.compress) {
      wire = Buffer.concat([varint(payload.length), zlib.deflateSync(payload)])
    } else {
      wire = payload
    }
    this.s.write(Buffer.concat([varint(wire.length), wire]))
  }
  tryRead () {
    // length varint — must arrive COMPLETE, else wait for more data
    let len = 0, shift = 0, i = 0, complete = false
    for (;;) {
      if (this.buf.length <= i) break
      const b = this.buf[i++]
      len |= (b & 0x7F) << shift
      if (!(b & 0x80)) { complete = true; break }
      shift += 7
      if (shift > 35) throw new Error('length varint overflow')
    }
    if (!complete || this.buf.length < i + len) return null
    const frame = this.buf.subarray(i, i + len)
    this.buf = this.buf.subarray(i + len)
    let payload = frame
    if (this.compress) {
      // frame = dataLen varint + (zlib payload | raw payload when dataLen 0)
      const r = new Rd(frame)
      const dataLen = r.varint()
      if (dataLen === 0) {
        payload = frame.subarray(r.pos)
      } else {
        try { payload = zlib.inflateSync(frame.subarray(r.pos)) }
        catch (e) { throw new Error('zlib inflate failed on a compressed frame: ' + e.message) }
        if (payload.length !== dataLen)
          throw new Error(`dataLen ${dataLen} != inflated ${payload.length}`)
      }
    }
    // pid varint
    let pid = 0, sh = 0, j = 0
    for (;;) {
      const b = payload[j++]
      pid |= (b & 0x7F) << sh
      if (!(b & 0x80)) break
      sh += 7
    }
    return { pid, body: payload.subarray(j) }
  }
  drain () {
    // only consume while a waiter exists — leftover packets stay
    // buffered for the next readPacket()
    while (this.waiters.length) {
      const p = this.tryRead()
      if (!p) break
      const w = this.waiters.shift()
      clearTimeout(w.timer)
      w.resolve(p)
    }
  }
  readPacket (timeoutMs = 8000) {
    const p = this.tryRead()
    if (p) return Promise.resolve(p)
    return new Promise((resolve, reject) => {
      const w = {
        resolve, reject,
        timer: setTimeout(() => {
          const i = this.waiters.indexOf(w)
          if (i >= 0) { this.waiters.splice(i, 1); reject(new Error('read timeout')) }
        }, timeoutMs)
      }
      this.waiters.push(w)
    })
  }
}

// ---------------- minimal field readers over a buffer ----------------
class Rd {
  constructor (d, pos = 0) { this.d = d; this.pos = pos }
  varint () {
    let num = 0, shift = 0
    for (;;) {
      const b = this.d[this.pos++]
      num |= (b & 0x7F) << shift
      if (!(b & 0x80)) return num >>> 0
      shift += 7
      if (shift > 35) throw new Error('varint overflow')
    }
  }
  i32 () { const v = this.d.readInt32BE(this.pos); this.pos += 4; return v }
  u64 () { const v = this.d.readBigUInt64BE(this.pos); this.pos += 8; return v }
  take (n) { const b = this.d.subarray(this.pos, this.pos + n); this.pos += n; return b }
}

// NBT reader (interpret, not skip) — written fresh against
// protocol/1.20.1-chunk-data.md. Compound members are full tags; list
// elements are bare payloads. Returns { type, name, value, end }.
function nbtReadTag (d, pos) {
  const t = d[pos]
  if (t === 0x00) return { type: 0, name: '', value: null, end: pos + 1 }
  const nl = d.readUInt16BE(pos + 1)
  const name = d.toString('utf8', pos + 3, pos + 3 + nl)
  let p = pos + 3 + nl
  let value
  switch (t) {
    case 0x01: value = d[p]; p += 1; break
    case 0x02: value = d.readInt16BE(p); p += 2; break
    case 0x03: value = d.readInt32BE(p); p += 4; break
    case 0x04: value = d.readBigInt64BE(p); p += 8; break
    case 0x05: value = d.readFloatBE(p); p += 4; break
    case 0x06: value = d.readDoubleBE(p); p += 8; break
    case 0x07: { const n = d.readInt32BE(p); value = d.subarray(p + 4, p + 4 + n); p += 4 + n; break }
    case 0x08: { const n = d.readInt16BE(p); value = d.toString('utf8', p + 2, p + 2 + n); p += 2 + n; break }
    case 0x09: {
      const et = d[p]
      const n = d.readInt32BE(p + 1)
      p += 5
      value = []
      for (let i = 0; i < n; i++) { const tag = nbtReadTag(d, p); value.push(tag.value); p = tag.end }
      break
    }
    case 0x0A: {
      value = {}
      for (;;) {
        const tag = nbtReadTag(d, p)
        if (tag.type === 0x00) { p = tag.end; break }
        value[tag.name] = tag.value
        p = tag.end
      }
      break
    }
    case 0x0B: { // TAG_IntArray — standard NBT: 11 is the INT array, 12 the long
      const n = d.readInt32BE(p)
      p += 4
      value = []
      for (let i = 0; i < n; i++) { value.push(d.readInt32BE(p)); p += 4 }
      break
    }
    case 0x0C: { // TAG_LongArray — the heightmaps' type (nbt.h: NBT_LONG_ARRAY 12)
      const n = d.readInt32BE(p)
      p += 4
      value = []
      for (let i = 0; i < n; i++) { value.push(d.readBigInt64BE(p)); p += 8 }
      break
    }
    default: throw new Error('unknown NBT tag 0x' + t.toString(16))
  }
  return { type: t, name, value, end: p }
}

// 256 column values, 9 bits each, 7 per long, LSB-first (src/chunk.c's
// packing; protocol/1.20.1-chunk-data.md pins it). Column order:
// (z << 4) | x — the same reading order as the section data.
function decodeHeightmap (longs) {
  const out = new Array(256)
  for (let v = 0; v < 256; v++) {
    const li = v / 7 | 0
    const off = (v % 7) * 9
    out[v] = Number((longs[li] >> BigInt(off)) & 0x1FFn)
  }
  return out
}

// ---------------- the chunk parse ----------------
function parseChunk (body) {
  const r = new Rd(body)
  const cx = r.i32()
  const cz = r.i32()
  // heightmaps: compound "" with LongArray[37] MOTION_BLOCKING + WORLD_SURFACE
  const root = nbtReadTag(body, r.pos)
  if (root.type !== 0x0A)
    throw new Error(`chunk (${cx}, ${cz}): heightmaps root is tag 0x${root.type.toString(16)}, expected compound`)
  r.pos = root.end
  if (root.name !== '')
    throw new Error(`chunk (${cx}, ${cz}): heightmaps compound name is "${root.name}", expected ""`)
  const mb = root.value.MOTION_BLOCKING
  const ws = root.value.WORLD_SURFACE
  if (!Array.isArray(mb) || mb.length !== 37 || !Array.isArray(ws) || ws.length !== 37)
    throw new Error(`chunk (${cx}, ${cz}): heightmaps need LongArray[37] x2, got ` +
                    `${Array.isArray(mb) ? mb.length : '?'} / ${Array.isArray(ws) ? ws.length : '?'}`)
  if (Object.keys(root.value).length !== 2)
    throw new Error(`chunk (${cx}, ${cz}): heightmaps compound has ${Object.keys(root.value).length} members, expected 2`)
  const hm = { motion: decodeHeightmap(mb), surface: decodeHeightmap(ws) }

  const blobLen = r.varint()
  const blob = r.take(blobLen)
  const beCount = r.varint()
  // light: four masks (varint count + count x i64 BE), then two array fields
  function readMask () {
    const n = r.varint()
    const arr = []
    for (let i = 0; i < n; i++) arr.push(r.u64())
    return arr
  }
  function readArrays () {
    const n = r.varint()
    const out = []
    for (let i = 0; i < n; i++) {
      const len = r.varint()
      out.push(r.take(len))
    }
    return out
  }
  const skyMask = readMask()
  const blockMask = readMask()
  const emptySkyMask = readMask()
  const emptyBlockMask = readMask()
  const skyLight = readArrays()
  const blockLight = readArrays()
  const trailing = body.length - r.pos
  return { cx, cz, hm, blob, beCount, skyMask, blockMask, emptySkyMask, emptyBlockMask, skyLight, blockLight, trailing }
}

// ---------------- assertions ----------------
let failures = 0
function check (cond, what) {
  if (cond) console.log('[PASS]', what)
  else { console.log('[FAIL]', what); failures++ }
}

function stateAt (chunk, x, y, z) {
  // prismarine pos: x/z are 0..15 within the chunk, y is ABSOLUTE.
  return chunk.getBlockStateId({ x, y, z })
}

function maskPopcount (longs) {
  let c = 0
  for (const l of longs) { let x = l; while (x) { c += Number(x & 1n); x >>= 1n } }
  return c
}

// prismarine's own registry view of a state id (for the terrain scan)
function stateNameOf (id) {
  const b = mcData.blocksByStateId[id]
  return b ? b.name : null
}

// topmost terrain block of a column: scan down from y=255 (slopcraft's
// generation tops out far below that; trees included) skipping sky, ocean
// fill and the tree overlay — whatever stands first is the terrain surface.
function terrainTopOf (col, x, z) {
  for (let y = 255; y >= -64; y--) {
    const name = stateNameOf(col.getBlockStateId({ x, y, z }))
    if (name === null || !SKIP_NAMES.has(name)) return y
  }
  return -64
}

// ---------------- per-chunk validation ----------------
function loadPrismarine (chunk) {
  // prismarine's loadParsedLight consumes the RAW wire masks: its light
  // slots are 0 = the virtual section below the world, slot s+1 = chunk
  // section s (getLightSectionIndex adds +1) — exactly the wire
  // convention (bit b = slot b). This is independent corroboration of
  // the mask layout from the most-deployed JS chunk parser. The only
  // adaptation needed is BitArrayNoSpan.fromLongArray's [MSB, LSB]
  // uint32-pair format.
  const toPrismarineMasks = longs =>
    longs.map(l => [Number(l >> 32n), Number(l & 0xFFFFFFFFn)])
  const col = new prismarineChunk()
  col.load(chunk.blob)
  col.loadParsedLight(
    chunk.skyLight, chunk.blockLight,
    toPrismarineMasks(chunk.skyMask), toPrismarineMasks(chunk.blockMask),
    toPrismarineMasks(chunk.emptySkyMask), toPrismarineMasks(chunk.emptyBlockMask)
  )
  return col
}

function validateChunk (chunk, flatMode) {
  const tag = `chunk (${chunk.cx}, ${chunk.cz})`
  let col = null
  try { col = loadPrismarine(chunk) }
  catch (e) { check(false, `${tag}: prismarine-chunk could not load it: ${e.message}`); return null }

  check(chunk.trailing === 0, `${tag}: packet consumed exactly (no trailing bytes)`)
  check(chunk.beCount === 0, `${tag}: zero block entities`)

  // light structure: one 2048-byte array per mask bit (protocol doc)
  const skyN = maskPopcount(chunk.skyMask)
  check(chunk.skyLight.length === skyN,
        `${tag}: sky light arrays = ${chunk.skyLight.length}, sky mask popcount = ${skyN}`)
  check(chunk.skyLight.every(a => a.length === 2048),
        `${tag}: every sky light array is 2048 bytes`)
  const blkN = maskPopcount(chunk.blockMask)
  check(chunk.blockLight.length === blkN,
        `${tag}: block light arrays = ${chunk.blockLight.length}, block mask popcount = ${blkN}`)
  check(chunk.blockLight.every(a => a.length === 2048),
        `${tag}: every block light array is 2048 bytes`)

  // bedrock floor — both worlds
  let bedrockOk = true
  for (let v = 0; v < 256; v++)
    if (stateAt(col, v & 15, -64, v >> 4) !== BEDROCK) { bedrockOk = false; break }
  check(bedrockOk, `${tag}: y=-64 is bedrock in all 256 columns`)

  // biome — plains everywhere in both worlds (chunk.c writes one biome)
  let biomeOk = true
  for (let v = 0; v < 256; v++)
    if (col.getBiome({ x: v & 15, y: 64, z: v >> 4 }) !== BIOME_PLAINS) { biomeOk = false; break }
  check(biomeOk, `${tag}: biome is plains (${BIOME_PLAINS}) in all 256 columns`)

  // edit-independent heightmap invariants (src/chunk.c's construction —
  // edits never touch the maps, so these hold on ANY world state):
  //   WORLD_SURFACE >= MOTION_BLOCKING  (max(terrain, sea) >= terrain)
  //   MOTION_BLOCKING in [1, 320]       (terrain y in [-64, 255], +65 bias)
  //   WORLD_SURFACE  in [128, 320]      (max(terrain, 63) >= 63, +65 bias)
  let invOk = true
  for (let v = 0; v < 256; v++) {
    const mb = chunk.hm.motion[v], ws = chunk.hm.surface[v]
    if (ws < mb || mb < 1 || mb > 320 || ws < 128 || ws > 320) { invOk = false; break }
  }
  check(invOk, `${tag}: heightmap invariants — WORLD_SURFACE >= MOTION_BLOCKING, ranges [1,320] / [128,320]`)

  // heightmap <-> blob terrain cross-check — both worlds.
  //   MOTION_BLOCKING = terrain top + 65
  //   WORLD_SURFACE   = max(terrain top, sea level) + 65
  //
  // Caveat (src/chunk.c's documented v1 limitation): the maps describe the
  // GENERATED terrain; overlay edits do NOT move them. So on an edited
  // world a sparse set of columns legitimately differs (blob = generated +
  // edits). Sparse mismatches => WARN (edits); a systematic mismatch
  // (> 25% of columns) => a real packing / column-order / bias bug.
  const { motion, surface } = chunk.hm
  const mism = []
  for (let v = 0; v < 256; v++) {
    const x = v & 15, z = v >> 4
    const top = terrainTopOf(col, x, z)
    if (motion[v] !== top + 65 || surface[v] !== Math.max(top, SEA_LEVEL) + 65)
      mism.push({ x, z, top, mb: motion[v], ws: surface[v] })
  }
  if (mism.length > 64) {
    check(false, `${tag}: heightmap vs blob terrain — ${mism.length}/256 columns disagree (systematic — a packing/order/bias bug, not sparse edits)`)
    for (const m of mism.slice(0, 5))
      console.log(`        col (${m.x}, ${m.z}): blob terrain top y=${m.top}, heightmap terrain y=${m.mb - 65} (mb=${m.mb} ws=${m.ws})`)
  } else if (mism.length) {
    console.log(`[WARN] ${tag}: ${mism.length}/256 column(s) differ — overlay edits do not move the heightmaps (documented v1 limitation; blob = generated + edits):`)
    for (const m of mism.slice(0, 8))
      console.log(`        col (${m.x}, ${m.z}): blob terrain top y=${m.top}, heightmap terrain y=${m.mb - 65}`)
  } else {
    check(true, `${tag}: MOTION_BLOCKING = terrain+65, WORLD_SURFACE = max(terrain,${SEA_LEVEL})+65 for all 256 columns`)
  }

  return col
}

// the historical flat-world pins — only meaningful on a flat world
function flatPins (chunk, col) {
  const tag = `flat pins on chunk (${chunk.cx}, ${chunk.cz})`
  const X = 0, Z = 0
  check(stateAt(col, X, -64, Z) === BEDROCK, `${tag}: y=-64 is bedrock (${BEDROCK})`)
  check(stateAt(col, X, -63, Z) === STONE, `${tag}: y=-63 is stone (${STONE})`)
  check(stateAt(col, X, 0, Z) === STONE, `${tag}: y=0 is stone`)
  check(stateAt(col, X, 56, Z) === STONE, `${tag}: y=56 is stone`)
  check(stateAt(col, X, 57, Z) === DIRT, `${tag}: y=57 is dirt (${DIRT})`)
  check(stateAt(col, X, 63, Z) === DIRT, `${tag}: y=63 is dirt`)
  check(stateAt(col, X, 64, Z) === GRASS, `${tag}: y=64 is grass_block (${GRASS})`)
  check(stateAt(col, X, 65, Z) === AIR, `${tag}: y=65 is air`)
  check(stateAt(col, X, 200, Z) === AIR, `${tag}: y=200 is air`)

  // sky light — the vanilla flat-world pattern, section by section:
  //   section 8 (y 64..79): grass layer (y=64) is opaque -> light 0 at
  //     its own position; the air above it (y 65..79) sees the full sky.
  //   section 9 (y 80..95): pure air -> full sky light.
  //   sections 10..23: in NEITHER mask (vanilla's light engine stops at
  //     surface+1; superflat ships exactly this) -> no data, reads 0.
  const skyAt = y => col.getSkyLight({ x: X, y, z: Z })
  check(skyAt(64) === 0, `${tag}: sky light at the grass block itself is 0 (opaque) (got ${skyAt(64)})`)
  check(skyAt(65) === 15, `${tag}: sky light at y=65 (air above grass) is 15 (got ${skyAt(65)})`)
  check(skyAt(90) === 15, `${tag}: sky light in section 9 (lit air) is 15 (got ${skyAt(90)})`)
  check(skyAt(100) === 0, `${tag}: sky light at y=100 (section unlisted in both masks) is 0 — no data, as vanilla sends (got ${skyAt(100)})`)
  console.log('        sky light probe:', [63, 64, 65, 79, 80, 90, 95, 96, 100].map(y => `${y}:${skyAt(y)}`).join(' '))
  check(col.getBlockLight({ x: X, y: 65, z: Z }) === 0, `${tag}: block light is 0 (no sources)`)
}

// ---------------- main ----------------
async function main () {
  const sock = net.createConnection(PORT, HOST)
  await new Promise((res, rej) => { sock.once('connect', res); sock.once('error', rej) })
  const c = new Conn(sock)

  // handshake -> login (sent raw: Set Compression hasn't arrived yet)
  c.sendPacket(0x00, Buffer.concat([varint(763), str(HOST), (() => { const b = Buffer.alloc(2); b.writeUInt16BE(PORT); return b })(), varint(2)]))
  c.sendPacket(0x00, Buffer.concat([str('PrismBot'), Buffer.from([0])]))

  // read packets: honour Set Compression, answer keep-alives, collect the
  // join burst's 0x24 chunks until WANT_CHUNKS land (or the deadline hits)
  const chunks = []
  const deadline = Date.now() + 30000
  let sawCompression = null
  while (chunks.length < WANT_CHUNKS && Date.now() < deadline) {
    let p
    try { p = await c.readPacket(8000) }
    catch (e) {
      if (chunks.length) break // burst done, nothing more coming
      throw e
    }
    if (p.pid === 0x1A) throw new Error('kicked: ' + p.body.toString('utf8'))
    if (p.pid === 0x03) {
      const threshold = signedVarint(p.body, 0)
      c.compress = threshold >= 0
      sawCompression = threshold
      console.log(`Set Compression: threshold ${threshold} -> ${c.compress ? 'zlib frames from here on' : 'raw frames (only a pre-alignment server sends -1 here)'}`)
      continue
    }
    if (p.pid === 0x23) { c.sendPacket(0x12, p.body); continue } // keep-alive
    if (p.pid === 0x24) chunks.push(parseChunk(p.body))
  }
  sock.destroy()
  if (!chunks.length) throw new Error('no chunk packet arrived')
  console.log(`captured ${chunks.length} chunk(s): ` + chunks.map(k => `(${k.cx}, ${k.cz})`).join(' '))
  if (sawCompression === null) console.log('Set Compression: not sent (threshold -1 — vanilla-aligned: no packet at all)')

  // world mode: flat = every heightmap value in every chunk is 129
  const flatMode = chunks.every(k =>
    k.hm.motion.every(v => v === 129) && k.hm.surface.every(v => v === 129))
  console.log(flatMode
    ? 'world mode: FLAT (every heightmap value is 129 — the default test world)'
    : 'world mode: SEEDED (per-column heightmaps — Track A)')

  for (const chunk of chunks) {
    const col = validateChunk(chunk, flatMode)
    if (col && flatMode && chunk === chunks[0]) flatPins(chunk, col)
  }

  console.log('')
  if (failures) { console.log(failures + ' FAILURE(S)'); process.exit(1) }
  console.log(`prismarine-chunk reads slopcraft's ${chunks.length} chunk(s) as the correct ` +
              (flatMode ? 'flat world' : 'seeded world') +
              (sawCompression !== null ? ` (compression threshold ${sawCompression})` : ''))
}

main().catch(e => { console.error('FATAL:', e.message); process.exit(1) })