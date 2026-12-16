// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * validate_prismarine.js — third-party proof that slopcraft's chunk packets
 * are real 1.20.1 chunk data.
 *
 * It logs into the running slopcraft server, captures one 0x24 Chunk Data
 * packet, parses it field by field, then hands the chunkData blob and the
 * light fields to prismarine-chunk (the reference JS chunk parser that
 * mineflayer and half the bot ecosystem use). If prismarine reads back the
 * flat world — bedrock floor, stone, dirt, grass surface, air above, plains
 * biome, correct sky light — then an independent, widely-deployed parser
 * agrees with our serializer byte-for-byte in meaning.
 *
 * This is deliberately NOT reusing any slopcraft parsing code: the varint /
 * NBT-extent / field walkers here are written fresh against
 * protocol/1.20.1-chunk-data.md, so agreement is real, not tautological.
 *
 * usage: node validate_prismarine.js [host] [port]
 */
const net = require('net')
const prismarineChunk = require('prismarine-chunk')('1.20')

const HOST = process.argv[2] || '127.0.0.1'
const PORT = parseInt(process.argv[3] || '25565', 10)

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
function packet (pid, body = Buffer.alloc(0)) {
  const payload = Buffer.concat([varint(pid), body])
  return Buffer.concat([varint(payload.length), payload])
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
class Conn {
  constructor (sock) {
    this.s = sock
    this.buf = Buffer.alloc(0)
    this.waiters = []
    this.s.on('data', (chunk) => {
      this.buf = Buffer.concat([this.buf, chunk])
      this.drain()
    })
    const fail = (e) => {
      const ws = this.waiters.splice(0)
      for (const w of ws) w.reject(e)
    }
    this.s.once('end', () => fail(new Error('server closed')))
    this.s.once('error', fail)
  }
  send (d) { this.s.write(d) }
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
    const payload = this.buf.subarray(i, i + len)
    this.buf = this.buf.subarray(i + len)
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
      this.waiters.shift().resolve(p)
    }
  }
  readPacket () {
    const p = this.tryRead()
    if (p) return Promise.resolve(p)
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject })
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

// NBT extent walker (only needs to SKIP, not interpret) — same discipline as
// the capture tools: list elements are bare payloads, compound members are
// full tags. Written fresh here.
function nbtSkip (d, pos, t) {
  switch (t) {
    case 0x01: return pos + 1
    case 0x02: return pos + 2
    case 0x03: return pos + 4
    case 0x04: return pos + 8
    case 0x05: return pos + 4
    case 0x06: return pos + 8
    case 0x07: { const n = d.readInt32BE(pos); return pos + 4 + n }
    case 0x08: { const n = d.readInt16BE(pos); return pos + 2 + n }
    case 0x09: {
      const et = d[pos]
      const n = d.readInt32BE(pos + 1)
      let p = pos + 5
      for (let i = 0; i < n; i++) p = nbtSkip(d, p, et)
      return p
    }
    case 0x0a: {
      let p = pos
      for (;;) {
        const ft = d[p]
        p = nbtTag(d, p)
        if (ft === 0x00) break
      }
      return p
    }
    case 0x0b: { const n = d.readInt32BE(pos); return pos + 4 + 4 * n }
    case 0x0c: { const n = d.readInt32BE(pos); return pos + 4 + 8 * n }
    default: throw new Error('unknown NBT tag 0x' + t.toString(16))
  }
}
function nbtTag (d, pos) {
  const t = d[pos]
  if (t === 0x00) return pos + 1
  const n = d.readUInt16BE(pos + 1)
  return nbtSkip(d, pos + 3 + n, t)
}

// ---------------- the chunk parse ----------------
function parseChunk (body) {
  const r = new Rd(body)
  const cx = r.i32()
  const cz = r.i32()
  const hmEnd = nbtTag(body, r.pos) // skip heightmaps NBT
  r.pos = hmEnd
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
  return { cx, cz, blob, beCount, skyMask, blockMask, emptySkyMask, emptyBlockMask, skyLight, blockLight, trailing }
}

// ---------------- assertions ----------------
let failures = 0
function check (cond, what) {
  if (cond) console.log('[PASS]', what)
  else { console.log('[FAIL]', what); failures++ }
}

// Block state ids (global 1.20.1) — same constants the C side uses, but the
// POINT is prismarine resolving them, not us.
const AIR = 0, STONE = 1, GRASS = 9, DIRT = 10, BEDROCK = 79
const BIOME_PLAINS = 39

function stateAt (chunk, x, y, z) {
  // prismarine pos: x/z are 0..15 within the chunk, y is ABSOLUTE.
  return chunk.getBlockStateId({ x, y, z })
}

async function main () {
  const sock = net.createConnection(PORT, HOST)
  await new Promise((res, rej) => { sock.once('connect', res); sock.once('error', rej) })
  const c = new Conn(sock)

  // handshake -> login
  c.send(packet(0x00, Buffer.concat([varint(763), str(HOST), (() => { const b = Buffer.alloc(2); b.writeUInt16BE(PORT); return b })(), varint(2)])))
  c.send(packet(0x00, Buffer.concat([str('PrismBot'), Buffer.from([0])])))

  // read up to Join Game, then hunt for a 0x24 chunk
  let chunk = null
  const deadline = Date.now() + 20000
  while (!chunk && Date.now() < deadline) {
    const { pid, body } = await c.readPacket()
    if (pid === 0x23) { c.send(packet(0x12, body)); continue } // keep-alive
    if (pid === 0x1A) throw new Error('kicked: ' + body.toString())
    if (pid === 0x24) chunk = parseChunk(body)
  }
  sock.destroy()
  if (!chunk) throw new Error('no chunk packet arrived')

  console.log(`captured chunk (${chunk.cx}, ${chunk.cz}): blob=${chunk.blob.length}B be=${chunk.beCount} trailing=${chunk.trailing}`)
  check(chunk.trailing === 0, 'chunk packet consumed exactly (no trailing bytes)')
  check(chunk.beCount === 0, 'zero block entities')

  // ---- hand it to prismarine ----
  //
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

  // The captured chunk is one column of the flat world; every column is
  // identical, so any (x, z) in 0..15 must show the same layer stack.
  const X = 0, Z = 0
  check(stateAt(col, X, -64, Z) === BEDROCK, 'y=-64 is bedrock (79)')
  check(stateAt(col, X, -63, Z) === STONE, 'y=-63 is stone (1)')
  check(stateAt(col, X, 0, Z) === STONE, 'y=0 is stone')
  check(stateAt(col, X, 56, Z) === STONE, 'y=56 is stone')
  check(stateAt(col, X, 57, Z) === DIRT, 'y=57 is dirt (10)')
  check(stateAt(col, X, 63, Z) === DIRT, 'y=63 is dirt')
  check(stateAt(col, X, 64, Z) === GRASS, 'y=64 is grass_block (9)')
  check(stateAt(col, X, 65, Z) === AIR, 'y=65 is air')
  check(stateAt(col, X, 200, Z) === AIR, 'y=200 is air')

  // biome
  check(col.getBiome({ x: X, y: 64, z: Z }) === BIOME_PLAINS, 'biome at surface is plains (39)')

  // sky light — the vanilla flat-world pattern, section by section:
  //   section 8 (y 64..79): grass layer (y=64) is opaque -> light 0 at
  //     its own position; the air above it (y 65..79) sees the full sky.
  //   section 9 (y 80..95): pure air -> full sky light.
  //   sections 10..23: in NEITHER mask (vanilla's light engine stops at
  //     surface+1; superflat ships exactly this) -> no data, reads 0.
  const skyAt = y => col.getSkyLight({ x: X, y, z: Z })
  check(skyAt(64) === 0, `sky light at the grass block itself is 0 (opaque) (got ${skyAt(64)})`)
  check(skyAt(65) === 15, `sky light at y=65 (air above grass) is 15 (got ${skyAt(65)})`)
  check(skyAt(90) === 15, `sky light in section 9 (lit air) is 15 (got ${skyAt(90)})`)
  check(skyAt(100) === 0, `sky light at y=100 (section unlisted in both masks) is 0 — no data, as vanilla sends (got ${skyAt(100)})`)
  // probe the whole lit band + boundaries, for the log
  console.log('sky light probe:', [63, 64, 65, 79, 80, 90, 95, 96, 100].map(y => `${y}:${skyAt(y)}`).join(' '))
  // no block light sources anywhere
  check(col.getBlockLight({ x: X, y: 65, z: Z }) === 0, 'block light is 0 (no sources)')

  console.log('')
  if (failures) { console.log(failures + ' FAILURE(S)'); process.exit(1) }
  console.log('prismarine-chunk reads slopcraft\'s chunk as the correct flat world')
}

main().catch(e => { console.error('FATAL:', e.message); process.exit(1) })