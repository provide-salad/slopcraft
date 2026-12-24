// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * decode_packet.js — decode raw Minecraft 1.20.1 packet bytes into named
 * fields using minecraft-data's authoritative protocol.json schemas, with
 * a byte-exact re-encode check.
 *
 * This is the tool that settled the 0x18 damage_event trailing-byte
 * question (the sourcePosition? option flag) and is the standing ground-
 * truth instrument for every future packet investigation: give it a packet
 * id and body bytes (from a capture, from slopcraft's own wire output, or
 * from a synthetic experiment) and it tells you what the 1.20.1 protocol
 * says those bytes mean — and whether the schema consumes them exactly.
 *
 * Decoding stack (all canonical, no hand-rolled protocol code):
 *   - schemas:   minecraft-data 1.20 protocol.json (protocol 763 = 1.20.1)
 *   - engine:    protodef (ProtoDef, addProtocol)
 *   - natives:   tools/datatypes/minecraft.js (copy of node-minecraft-protocol's
 *                datatype registrations) + prismarine-nbt addTypesToInterpreter
 *
 * Registration order matters and mirrors node-minecraft-protocol's
 * serializer.js: datatypes first, then the protocol, then the NBT types —
 * protodef resolves top-level type references at registration time and
 * field references lazily at read time.
 *
 * Usage:
 *   node tools/decode_packet.js decode  <state> <direction> <packetId> <bodyHex>
 *   node tools/decode_packet.js list    <state> <direction>
 *   node tools/decode_packet.js schema  <state> <direction> <packetId>
 *   node tools/decode_packet.js capture <state> <direction> <file.jsonl> [--verbose]
 *   node tools/decode_packet.js selftest
 *
 *   state:      handshaking | login | status | play
 *   direction:  toClient | toServer
 *   packetId:   0x57 or 87 (hex or decimal); resolved against the stream's
 *               packet id mapper — ids are never guessed.
 *   bodyHex:    packet body bytes WITHOUT the leading id varint.
 *
 * capture mode reads the JSONL capture format {t, id, hex} where hex
 * INCLUDES the leading id varint (the capture files' format); the id is
 * decoded as a varint, then the remainder is decoded as the packet body.
 *
 * Exit codes: 0 = everything decoded / selftest passed, 1 = failure.
 */

'use strict'

const { ProtoDef } = require('protodef')
const nbt = require('prismarine-nbt')
const minecraftData = require('minecraft-data')
const minecraftTypes = require('./datatypes/minecraft')

const VERSION = '1.20.1'
const STATES = ['handshaking', 'login', 'status', 'play']
const DIRECTIONS = ['toClient', 'toServer']

// ---------------------------------------------------------------- protocol

const protocolData = minecraftData(VERSION).protocol
if (!protocolData) {
  console.error('fatal: minecraft-data has no protocol for ' + VERSION)
  process.exit(1)
}

const pdCache = new Map()

function protoDef (state, direction) {
  const key = state + ';' + direction
  if (pdCache.has(key)) { return pdCache.get(key) }
  const pd = new ProtoDef(false)
  pd.addTypes(minecraftTypes)
  pd.addProtocol(protocolData, [state, direction])
  nbt.addTypesToInterpreter('big', pd)
  pdCache.set(key, pd)
  return pd
}

function streamTypes (state, direction) {
  const stream = protocolData[state]
  if (!stream) { throw new Error('unknown state: ' + state + ' (valid: ' + STATES.join(', ') + ')') }
  const dir = stream[direction]
  if (!dir) { throw new Error('unknown direction: ' + direction + ' (valid: ' + DIRECTIONS.join(', ') + ')') }
  return dir.types
}

function idKey (id) {
  return '0x' + id.toString(16).padStart(2, '0')
}

function nameForId (state, direction, id) {
  const types = streamTypes(state, direction)
  const mappings = types.packet[1][0].type[1].mappings
  const name = mappings[idKey(id)]
  if (!name) { throw new Error('no packet id ' + idKey(id) + ' in ' + state + '.' + direction) }
  return name
}

// Authoritative name -> schema resolution: the packet container's params
// switch maps each packet name to its schema type name (e.g.
// 'packet_spawn_entity', or 'void' for bodyless packets like
// bundle_delimiter). Not a 'packet_' prefix convention — the switch is the
// protocol's own mapping.
function schemaNameFor (state, direction, name) {
  const types = streamTypes(state, direction)
  const paramsField = types.packet[1].find(f => f.name === 'params')
  if (!paramsField) { throw new Error('packet container has no params field in ' + state + '.' + direction) }
  const schemaName = paramsField.type[1].fields[name]
  if (schemaName === undefined) { throw new Error('packet ' + name + ' has no schema in ' + state + '.' + direction) }
  return schemaName
}

function schemaFor (state, direction, name) {
  return streamTypes(state, direction)[schemaNameFor(state, direction, name)]
}

// ---------------------------------------------------------------- helpers

// JSON-safe rendering: Buffers -> hex (truncated past 160 chars with an
// explicit marker — 39 KB chunk blobs would otherwise flood the terminal;
// chunk internals belong to validate_prismarine.js / the nbt tools),
// BigInt -> decimal string. NOTE: Buffer.toJSON() runs BEFORE any JSON
// replacer, so sanitizing must happen up-front, not in a replacer.
const HEX_TRUNCATE = 160

function sanitize (v) {
  if (Buffer.isBuffer(v)) {
    const hex = v.toString('hex')
    if (hex.length > HEX_TRUNCATE) {
      return '0x' + hex.slice(0, HEX_TRUNCATE) + '...(' + v.length + ' bytes, truncated)'
    }
    return '0x' + hex
  }
  if (typeof v === 'bigint') { return v.toString() }
  if (Array.isArray(v)) { return v.map(sanitize) }
  if (v !== null && typeof v === 'object') {
    const out = {}
    for (const [k, val] of Object.entries(v)) { out[k] = sanitize(val) }
    return out
  }
  return v
}

function jsonOut (value) {
  return JSON.stringify(sanitize(value), null, 2)
}

function parseId (raw) {
  const id = raw.startsWith('0x') || raw.startsWith('0X') ? parseInt(raw, 16) : parseInt(raw, 10)
  if (!Number.isInteger(id) || id < 0) { throw new Error('bad packet id: ' + raw) }
  return id
}

// decode one body; returns { name, value, consumed, bodyLen, roundTripHex, roundTripExact }
function decodeBody (state, direction, id, body) {
  const name = nameForId(state, direction, id)
  const schemaName = schemaNameFor(state, direction, name)
  const pd = protoDef(state, direction)
  const res = pd.read(body, 0, schemaName)
  const consumed = res.size
  const out = Buffer.alloc(body.length)
  const end = pd.write(res.value, out, 0, schemaName)
  const roundTripHex = out.subarray(0, end).toString('hex')
  const roundTripExact = end === body.length && roundTripHex === body.toString('hex')
  return { name, value: res.value, consumed, bodyLen: body.length, roundTripHex, roundTripExact }
}

// ---------------------------------------------------------------- commands

function cmdDecode (state, direction, idRaw, bodyHex) {
  const id = parseId(idRaw)
  const body = Buffer.from(bodyHex, 'hex')
  let result
  try {
    result = decodeBody(state, direction, id, body)
  } catch (e) {
    console.error('decode 0x' + id.toString(16) + ' (' + state + ' ' + direction + '): ' + (e && e.message ? e.message : String(e)))
    return 1
  }
  console.log('packet   : ' + idKey(id) + ' ' + result.name + '  (' + state + ' ' + direction + ')')
  console.log('body     : ' + bodyHex + '  (' + body.length + ' bytes)')
  console.log('decoded  :')
  console.log(jsonOut(result.value))
  console.log('consumed : ' + result.consumed + '/' + result.bodyLen + ' bytes' + (result.consumed === result.bodyLen ? ' (exact)' : ' (TRUNCATED/PARTIAL — schema does not consume the whole body)'))
  console.log('round-trip: ' + result.roundTripHex)
  console.log(result.roundTripExact ? 'round-trip: BYTE-EXACT' : 'round-trip: MISMATCH')
  return result.roundTripExact ? 0 : 1
}

function cmdList (state, direction) {
  const types = streamTypes(state, direction)
  const mappings = types.packet[1][0].type[1].mappings
  const entries = Object.entries(mappings).sort((a, b) => parseInt(a[0], 16) - parseInt(b[0], 16))
  console.log(state + ' ' + direction + ' — ' + entries.length + ' packet ids')
  for (const [id, name] of entries) {
    console.log('  ' + id.padEnd(6) + name)
  }
  return 0
}

function cmdSchema (state, direction, idRaw) {
  const id = parseId(idRaw)
  const name = nameForId(state, direction, id)
  const schemaName = schemaNameFor(state, direction, name)
  console.log(idKey(id) + ' ' + name + '  (' + state + ' ' + direction + ')')
  if (schemaName === 'void') {
    console.log('void — packet has no body')
    return 0
  }
  console.log(jsonOut(streamTypes(state, direction)[schemaName]))
  return 0
}

function cmdCapture (state, direction, file, verbose) {
  const fs = require('fs')
  const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean)
  const pd = protoDef(state, direction)
  let ok = 0
  const fails = new Map() // name -> { count, msg, sample }
  for (const line of lines) {
    let entry
    try {
      entry = JSON.parse(line)
    } catch (e) {
      console.error('capture: unparseable line: ' + line.slice(0, 80))
      return 1
    }
    const full = Buffer.from(entry.hex, 'hex')
    let id
    let idSize
    try {
      const idRead = pd.read(full, 0, 'varint')
      id = idRead.value
      idSize = idRead.size
    } catch (e) {
      console.error('capture: cannot decode packet id varint: ' + (e && e.message ? e.message : String(e)))
      return 1
    }
    let name
    try {
      name = nameForId(state, direction, id)
    } catch (e) {
      name = 'UNKNOWN_0x' + id.toString(16)
    }
    try {
      const schemaName = schemaNameFor(state, direction, name)
      const body = full.subarray(idSize)
      const res = pd.read(body, 0, schemaName)
      if (res.size !== body.length) {
        throw new Error('partial read: consumed ' + res.size + ' of ' + body.length + ' body bytes')
      }
      ok++
      if (verbose) {
        console.log('t=' + entry.t + ' ' + idKey(id) + ' ' + name + ': ' + jsonOut(res.value))
      }
    } catch (e) {
      const msg = (e && e.message) ? e.message : String(e)
      const rec = fails.get(name) || { count: 0, msg, sample: entry.hex }
      rec.count++
      fails.set(name, rec)
      if (verbose) {
        console.log('FAIL t=' + entry.t + ' ' + idKey(id) + ' ' + name + ': ' + msg + '  hex=' + entry.hex.slice(0, 40))
      }
    }
  }
  console.log('capture ' + file + ' (' + state + ' ' + direction + '): ' + ok + '/' + lines.length + ' packets decoded')
  if (fails.size > 0) {
    console.log('failures by packet:')
    for (const [name, rec] of [...fails.entries()].sort((a, b) => b[1].count - a[1].count)) {
      console.log('  ' + name.padEnd(30) + String(rec.count).padStart(6) + '  ' + rec.msg)
      console.log('    first sample: ' + rec.sample.slice(0, 60))
    }
    return 1
  }
  return 0
}

function cmdSelftest () {
  let pass = 0
  let fail = 0
  function check (label, fn) {
    try {
      fn()
      console.log('PASS  ' + label)
      pass++
    } catch (e) {
      console.log('FAIL  ' + label + ': ' + (e && e.message ? e.message : String(e)))
      fail++
    }
  }
  function assertExact (state, direction, id, bodyHex, expected) {
    const body = Buffer.from(bodyHex, 'hex')
    const r = decodeBody(state, direction, id, body)
    if (JSON.stringify(r.value) !== JSON.stringify(expected)) {
      throw new Error('decoded value ' + JSON.stringify(r.value) + ' != expected ' + JSON.stringify(expected))
    }
    if (r.consumed !== body.length) {
      throw new Error('consumed ' + r.consumed + ' of ' + body.length)
    }
    if (!r.roundTripExact) {
      throw new Error('round-trip mismatch: ' + r.roundTripHex + ' != ' + bodyHex)
    }
  }

  // capture-derived constants (protocol/1.20.1-survival-wire.md)
  check('0x57 update_health join body (health 20 / food 20 / saturation 5)', () =>
    assertExact('play', 'toClient', 0x57, '41a000001440a00000', { health: 20, food: 20, foodSaturation: 5 }))
  check('0x18 damage_event capture body (option flag absent)', () =>
    assertExact('play', 'toClient', 0x18, 'd10208000000', { entityId: 337, sourceTypeId: 8, sourceCauseId: 0, sourceDirectId: 0 }))

  // c2s position synthetic round-trip
  check('0x14 position (toServer) synthetic write->read round-trip', () => {
    const pd = protoDef('play', 'toServer')
    const schema = schemaFor('play', 'toServer', 'position')
    const value = { x: 0.5, y: 79.0, z: -2.5, onGround: true }
    const buf = Buffer.alloc(25) // 3 x f64 + bool
    const end = pd.write(value, buf, 0, schema)
    if (end !== 25) { throw new Error('wrote ' + end + ' of 25 bytes') }
    const back = pd.read(buf, 0, schema)
    if (JSON.stringify(back.value) !== JSON.stringify(value)) {
      throw new Error('read back ' + JSON.stringify(back.value) + ' != ' + JSON.stringify(value))
    }
    if (back.size !== 25) { throw new Error('read ' + back.size + ' of 25 bytes') }
  })

  // bodyless packet: bundle_delimiter decodes to void, consumes 0 bytes
  check('0x00 bundle_delimiter (void, no body)', () => {
    const r = decodeBody('play', 'toClient', 0x00, Buffer.alloc(0))
    if (r.name !== 'bundle_delimiter') { throw new Error('name ' + r.name) }
    if (r.consumed !== 0) { throw new Error('consumed ' + r.consumed) }
    if (!r.roundTripExact) { throw new Error('round-trip mismatch') }
  })

  // UUID datatype round-trip
  check('UUID datatype write->read round-trip', () => {
    const pd = protoDef('play', 'toClient')
    const uuid = 'd1f6e8a0-3b2c-4c1d-9e0f-a1b2c3d4e5f6'
    const buf = Buffer.alloc(16)
    const end = pd.write(uuid, buf, 0, 'UUID')
    if (end !== 16) { throw new Error('wrote ' + end + ' of 16 bytes') }
    const back = pd.read(buf, 0, 'UUID')
    if (back.value !== uuid) { throw new Error('read back ' + back.value + ' != ' + uuid) }
  })

  console.log('selftest: ' + pass + ' passed, ' + fail + ' failed')
  return fail === 0 ? 0 : 1
}

// ---------------------------------------------------------------- main

function usage () {
  console.error('usage:')
  console.error('  node tools/decode_packet.js decode  <state> <direction> <packetId> <bodyHex>')
  console.error('  node tools/decode_packet.js list    <state> <direction>')
  console.error('  node tools/decode_packet.js schema  <state> <direction> <packetId>')
  console.error('  node tools/decode_packet.js capture <state> <direction> <file.jsonl> [--verbose]')
  console.error('  node tools/decode_packet.js selftest')
  console.error('states: ' + STATES.join(' | ') + '   directions: ' + DIRECTIONS.join(' | '))
  process.exit(1)
}

function main () {
  const args = process.argv.slice(2)
  if (args.length < 1) { usage() }
  const cmd = args[0]
  try {
    switch (cmd) {
      case 'decode':
        if (args.length !== 5) { usage() }
        return cmdDecode(args[1], args[2], args[3], args[4])
      case 'list':
        if (args.length !== 3) { usage() }
        return cmdList(args[1], args[2])
      case 'schema':
        if (args.length !== 4) { usage() }
        return cmdSchema(args[1], args[2], args[3])
      case 'capture': {
        if (args.length !== 4 && args.length !== 5) { usage() }
        const verbose = args[4] === '--verbose'
        return cmdCapture(args[1], args[2], args[3], verbose)
      }
      case 'selftest':
        if (args.length !== 1) { usage() }
        return cmdSelftest()
      default:
        usage()
    }
  } catch (e) {
    console.error('error: ' + (e && e.message ? e.message : String(e)))
    return 1
  }
}

process.exit(main())