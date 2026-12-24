#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""Track A wire test: the terrain-aware spawn over the wire (seeded worlds).

The seeded generator's spawn is NOT the flat SPAWN_X/Y/Z constants — it is
the first dry, tree-free column found by seeded_spawn_find() (packets.c),
one block above the terrain surface, searched outward in expanding squares
(radius 0..24) from the player's spawn-slot column. Until now that path was
only smoke-observed; this suite pins it end-to-end on the wire.

Ground truth (captured 2026-12-21 with throwaway C probes linked against
src/world.c — world_configure(true, <seed>), the same wiring main.c:146
uses; a 20000-seed scan also profiled the search behavior):

  seed 42, slot 0, base column (8, 8):
      terrain_height = 71, tree-free  ->  spawn (8, 72, 8), found at r = 0
      column: y=71 grass (9), y=68..70 dirt (10), y=72+ air (0)
      packed blockpos (0x50) = 0x0000020000008048
  seed 42, slot 1, base column (14, 8):
      terrain_height = 69, tree-free  ->  spawn (14, 70, 8), found at r = 0
      column: y=69 grass (9), y=70 air (0); the nearest trunk (14, 6) has
      its canopy at y >= 75, far above the spawn cell
  seed 0, base column (8, 8) — the ring case:
      terrain_height = 62 (UNDERWATER; water at y=63), tree-free
      ->  spawn (7, 64, 8), found at r = 1 (one block off the base)
      spawn column (7, 8): terrain_height = 63 (beach), y=63 sand (112),
      y=64 air (0); heightmap col 135 == 128 == spawn_y + 64
  search profile (seeds 0..19999): r=0 hits 15990, r>0 hits 4010,
      SWIM 0 — the ring is common (~20% of seeds), the swim never.

Every spawn sits in chunk (0, 0), so the join burst (radius 2 around the
player's own spawn chunk) carries the spawn column in all scenarios.

Two wire observables, both decoded here:
  - 0x3c teleport (in the join batch): {f64 x,y,z, f32 yaw, f32 pitch,
    i8 flags, varint teleportId} — the PLAYER's spawn position.
  - 0x50 Set Default Spawn Position (after the batch): {u64 packed
    blockpos, f32 angle} — the WORLD spawn, always searched from the
    classic base column (8, 8) regardless of the joiner's slot. Packing:
    x in bits 38..63, z in bits 12..37, y (12 bits, sign-extended) in
    bits 0..11 — the same layout pinned by the /setworldspawn captures
    in packets.c's comment.

Invariants pinned per joiner:
  - 0x3c coords == the probe's spawn (exact, seed 42).
  - 0x50 packed blockpos == (8, 72, 8) for BOTH joiners (world spawn is
    slot-independent); for slot 0 it equals the 0x3c coords (same base
    column -> same search), for slot 1 it does NOT (per-player 0x3c vs
    world 0x50).
  - burst chunk (0, 0) decodes seeded: air at the spawn cell, solid
    terrain one block below (sand on the beach band at sea level, grass
    above it), and BOTH heightmaps at the spawn column == spawn_y + 64
    (the +64-biased "first empty y above the surface" == terrain + 65).
  - log lines: "spawn slot N at x/y/z" and "default spawn position
    (0x50, spawn x y z)".

Scenarios (self-spawned scratch server, seeded — seed 42 for the spawn
+ restart scenarios, seed 0 for the ring — scriptless,
world_save/player_save OFF — a spawn test needs no persistence, and the
restart below wants a fresh in-memory world):

  seeded_spawn — ONE server, TWO concurrent joiners: A takes slot 0 and
     is fully verified (coords, 0x50, chunk decode, heightmaps, log); B
     joins while A is still live (so B gets slot 1) and is verified the
     same way, plus the cross-checks (B's 0x50 == A's 0x50 == world
     spawn; B's 0x3c differs from it).

  spawn_ring — ONE server, seed 0: the base column (8, 8) is UNDERWATER
     (terrain h=62 < sea level), so the search moves OUTWARD; 0x3c ==
     0x50 == (7, 64, 8) at r=1 (one block off the base), the base column
     decodes as WATER (why the ring fired), and the spawn column's beach
     sand + heightmaps are pinned. Exercises the r > 0 search ring. Also
     pins the item-12 water-skylight model: the water surface cell (8,
     63, 8) carries light 15, and every water cell in the chunk follows
     the depth formula max(0, 15 - (63 - y)) — the regression pin for
     the "light level = 0 in the entire section" water-band bug.

  restart_determinism — ONE server: A joins and its 0x3c is pinned, A
     closes, the server is SIGTERMed and restarted (world_save OFF -> a
     fresh world, same seed), A2 rejoins: the 0x3c is IDENTICAL. This is
     the determinism contract ("same seed => same value") observed on
     the wire across a process boundary.

Documented gaps (honest):
  - The outward search ring (r > 0) IS exercised — scenario_spawn_ring
    uses seed 0, where the base column (8, 8) is underwater (terrain
    h=62 < sea level 63), so the search lands one block off the base at
    (7, 64, 8), r=1. The seed-42 scenarios pin the r=0 common case.
  - The swim fallback (no dry, tree-free land within r=24) is NOT
    exercised and is unreachable with the v1 generator: 0 of 20000
    scanned seeds (0..19999) produce it — terrain base 67 sits well
    above sea level 63, so a radius-24 (49x49) underwater basin cannot
    form. It is defensive code; the "no land near spawn" log line rides
    it.
  - The engine dimension does not apply: the conf is scriptless, so
    libslp.so vs libslpvm.so is never loaded and the wire is identical.
  - The water-lighting pin exercises the SURFACE value (light 15 at
    y=63) and the depth formula over whatever water the chunk carries.
    v1 basins are shallow (terrain base ~62-71 vs sea level 63), so the
    full 15-block 15->0 decay gradient is not exercised on the wire — a
    deep basin would need a seed the v1 generator does not plausibly
    produce. The formula pin still catches any regression of the model
    (old code: water ships 0 everywhere).

Usage:  python3 tests/test_trackA_spawn.py   (spawns its own server)
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_blocks as t  # noqa: E402  (wire helpers + Conn + decoder)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH_PORT = 25595  # free across the suites (m19 25593, m20 25594)

check = t.check
Fail = t.Fail
uvarint = t.uvarint
AIR, GRASS = t.AIR, t.GRASS
# state ids + sea level from src/world.h (the wire vocabulary the chunk
# serializer emits); test_m4_blocks pins only AIR/STONE/GRASS/DIRT/BEDROCK.
SAND, WATER = 112, 80
SEA_LEVEL = 63

# The helpers read the module-level PORT at call time; point them at the
# scratch server (never 25565 — that is the acceptance server).
t.PORT = SCRATCH_PORT

SEED = 42
# probe-captured ground truth (seed 42):
SPAWN_SLOT0 = (8, 72, 8)   # 0x3c for the first joiner (slot 0)
SPAWN_SLOT1 = (14, 70, 8)  # 0x3c for the second joiner (slot 1)
SPAWN_WORLD = (8, 72, 8)   # 0x50 world spawn, from base column (8, 8)

RING_SEED = 0
# probe-captured ground truth (seed 0): the base column (8, 8) is
# UNDERWATER (terrain h=62 < sea level 63, water at y=63), so the search
# moves OUTWARD and lands one block off the base at r=1:
RING_SPAWN = (7, 64, 8)    # 0x3c AND 0x50 (slot 0, same base column)
RING_BASE_WATER = (8, 63, 8)  # block 80 (WATER) — why the ring fired


class SpawnServer:
    """A scratch slopcraft with a seeded world; restartable, stoppable by
    SIGTERM. Scriptless, no persistence keys."""

    def __init__(self, seed=SEED):
        fd, self.conf = tempfile.mkstemp(prefix="slopcraft-trackA-",
                                         suffix=".conf")
        with os.fdopen(fd, "w") as f:
            f.write("port = %d\n"
                    "world_type = seeded\n"
                    "world_seed = %d\n"
                    "gamemode = creative\n" % (SCRATCH_PORT, seed))
        self.log_path = self.conf + ".log"
        try:
            self._spawn()
        except Exception:
            # The server never came up (early exit, port in use, ...):
            # kill any live proc and drop the conf/log this __init__
            # created so a failed start leaks neither a process nor
            # temp files. Without this, the scenario's finally never
            # runs (srv is unbound when __init__ raises).
            proc = getattr(self, "proc", None)
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    pass
            self._drop_files()
            raise

    def _drop_files(self):
        try:
            self.log.close()
        except Exception:
            pass
        for p in (self.conf, self.log_path):
            try:
                os.unlink(p)
            except OSError:
                pass

    def _spawn(self):
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [os.path.join(REPO, "slopcraft"), "-c", self.conf,
             str(SCRATCH_PORT)],
            cwd=REPO, stdout=self.log, stderr=subprocess.STDOUT)
        self._wait_up()

    def _wait_up(self):
        # Key off OUR log's "listening" line, not just a connectable
        # port: a stale server on the port would make a plain connect
        # succeed while this process dies on "Address already in use".
        deadline = time.monotonic() + 10
        marker = "listening on 0.0.0.0:%d" % SCRATCH_PORT
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise Fail("scratch server exited early (code %s) — log:\n%s"
                            % (self.proc.returncode, self.log_text()))
            if marker in self.log_text():
                return
            time.sleep(0.1)
        raise Fail("scratch server never came up on %d — log:\n%s"
                    % (SCRATCH_PORT, self.log_text()))

    def log_text(self):
        try:
            with open(self.log_path, "rb") as f:
                return f.read().decode("utf-8", "replace")
        except OSError:
            return "(no log)"

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.log.close()

    def restart(self):
        self._spawn()

    def cleanup(self):
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self._drop_files()


# ---------------- seeded structural chunk decoder ----------------
# Format-strict, content-permissive — the flat decoder in test_m4_blocks
# pins the heightmaps to all-129 and the light masks to fixed values,
# which a seeded world violates (per-column heightmaps, varying masks).
# Everything structural is reused; the seeded-valued parts are read
# without pinning.

def parse_heightmaps_seeded(d, pos):
    """Seed heightmaps: structural parse returning the two 256-value
    column maps (wire values, +64-biased). No all-129 pin."""
    check(d[pos] == 0x0A, "heightmaps root is TAG_Compound")
    pos += 1
    nlen = int.from_bytes(d[pos:pos + 2], "big")
    pos += 2
    check(nlen == 0, "heightmaps root has an empty name")
    maps = {}
    order = []
    while True:
        tag = d[pos]
        pos += 1
        if tag == 0x00:
            break
        check(tag == 0x0C, "heightmap member is TAG_LongArray")
        nlen = int.from_bytes(d[pos:pos + 2], "big")
        pos += 2
        name = d[pos:pos + nlen].decode("utf-8")
        pos += nlen
        cnt = int.from_bytes(d[pos:pos + 4], "big", signed=True)
        pos += 4
        check(cnt == 37, "heightmap LongArray has 37 longs")
        longs = [int.from_bytes(d[pos + 8 * i:pos + 8 * i + 8], "big",
                                signed=True) for i in range(37)]
        pos += 8 * 37
        vals = []
        for i, v in enumerate(longs):
            slots = 4 if i == 36 else 7
            for k in range(slots):
                vals.append((v >> (9 * k)) & 0x1FF)
            if i == 36:
                check((v >> 36) == 0, "last heightmap long: padding clear")
        check(len(vals) == 256, "heightmap unpacks to 256 columns")
        maps[name] = vals
        order.append(name)
    check(order == ["MOTION_BLOCKING", "WORLD_SURFACE"],
          "heightmap members in order (got %s)" % order)
    return maps["MOTION_BLOCKING"], maps["WORLD_SURFACE"], pos


def parse_light_seeded(d, pos):
    """Seeded light: masks + arrays read STRUCTURALLY, values not pinned
    globally (seeded masks/arrays vary per chunk). Returns (pos, light),
    where light(x, y, z) is the sky-light nibble (0..15) for a chunk-local
    cell (x, z in 0..15, world y) — enough for a caller to pin the few
    cells whose value the light model fixes (e.g. water skylight)."""
    # sky light mask: n sections carry arrays
    n, pos = uvarint(d, pos)
    check(n == 1, "seeded sky mask present (one mask long)")
    sky_mask = int.from_bytes(d[pos:pos + 8], "big")
    pos += 8
    # block light mask: none
    n, pos = uvarint(d, pos)
    check(n == 0, "no block-light mask")
    # empty sky
    n, pos = uvarint(d, pos)
    check(n == 1, "empty-sky mask present")
    pos += 8
    # empty block
    n, pos = uvarint(d, pos)
    check(n == 1, "empty-block mask present")
    pos += 8
    # sky arrays: one per sky-mask bit, each 2048 bytes
    n, pos = uvarint(d, pos)
    check(n > 0, "seeded sky arrays present (%d)" % n)
    arrays = []
    for i in range(n):
        alen, pos = uvarint(d, pos)
        check(alen == 2048, "sky array %d is 2048 bytes" % i)
        arrays.append(d[pos:pos + alen])
        pos += alen
    # block-light arrays: none
    n, pos = uvarint(d, pos)
    check(n == 0, "no block-light arrays")

    # Bit convention (src/chunk.c chunk_write_light_seeded + section_mask):
    # bit (s + 1) set in the sky mask <=> section s carries an array; the
    # arrays follow in ascending section order. A section whose bit is
    # clear is empty-sky: light 0.
    set_bits = [s for s in range(64) if (sky_mask >> (s + 1)) & 1]
    check(len(set_bits) == len(arrays),
          "sky mask bits (%d) match the array count (%d)"
          % (len(set_bits), len(arrays)))

    def light(x, y, z):
        sec = (y + 64) // 16
        if not (0 <= sec < 64) or not ((sky_mask >> (sec + 1)) & 1):
            return 0  # empty-sky section: no array, light 0
        arr = arrays[set_bits.index(sec)]
        j = ((y & 15) << 8) | ((z & 15) << 4) | (x & 15)
        return (arr[j >> 1] >> (4 * (j & 1))) & 0xF

    return pos, light


def decode_chunk_seeded(body):
    """Structural parse of a seeded 0x24 body -> (cx, cz, get, motion,
    surface, light). Every byte must parse and the packet consumed
    exactly. get(x, y, z) is the block id; light(x, y, z) the sky-light
    nibble (both chunk-local x/z, world y)."""
    cx, cz = struct.unpack_from(">ii", body, 0)
    pos = 8
    motion, surface, pos = parse_heightmaps_seeded(body, pos)

    blob_len, pos = uvarint(body, pos)
    blob_end = pos + blob_len
    secs = {}
    for sec in range(24):
        solid = struct.unpack_from(">h", body, pos)[0]
        pos += 2
        form, bits, pal, data, pos = t.parse_container(body, pos)
        vals = t.unpack_section(bits, pal, data) if form == "indirect" else None
        secs[sec] = (solid, form, bits, pal, vals)
        bio = t.parse_container(body, pos)
        check(bio[0] == "single" and bio[2] == [39],
              "section %d biome is single-value plains (got %s)" % (sec, bio[:3]))
        pos = bio[4]
    check(pos == blob_end, "chunkData blob consumed exactly (%d/%d)"
          % (pos, blob_end))

    be, pos = uvarint(body, pos)
    check(be == 0, "zero block entities")

    pos, light = parse_light_seeded(body, pos)
    check(pos == len(body), "packet consumed exactly (%d/%d)"
          % (pos, len(body)))

    def get(x, y, z):
        sec = (y + 64) // 16
        check(0 <= sec < 24, "y %d outside the world" % y)
        floor_cx = x // 16 if x >= 0 else -((-x - 1) // 16) - 1
        floor_cz = z // 16 if z >= 0 else -((-z - 1) // 16) - 1
        check((floor_cx, floor_cz) == (cx, cz),
              "block (%d, %d, %d) not in chunk (%d, %d)" % (x, y, z, cx, cz))
        solid, form, bits, pal, vals = secs[sec]
        idx = ((y & 15) << 8) | ((z & 15) << 4) | (x & 15)
        return pal[0] if form == "single" else vals[idx]

    return cx, cz, get, motion, surface, light


# ---------------- spawn packet readers ----------------

def read_teleport(c):
    """The join batch's 0x3c teleport -> (x, y, z, teleport_id)."""
    pid, body = t.read_until(c, lambda p, b: p == 0x3c, timeout=15,
                             what="0x3c teleport")
    x, y, z = struct.unpack_from(">ddd", body, 0)
    yaw, pitch = struct.unpack_from(">ff", body, 24)
    flags = body[32]
    tid, _ = t.uvarint(body, 33)
    check(yaw == 0.0 and pitch == 0.0, "teleport yaw/pitch are 0 (%r/%r)"
          % (yaw, pitch))
    check(flags == 0, "teleport flags are 0 (got %d)" % flags)
    check(tid == 1, "teleport id is 1 (got %d)" % tid)
    return x, y, z


def read_world_spawn(c):
    """The 0x50 Set Default Spawn Position -> (x, y, z, angle)."""
    pid, body = t.read_until(c, lambda p, b: p == 0x50, timeout=15,
                             what="0x50 default spawn position")
    packed = struct.unpack_from(">Q", body, 0)[0]
    angle = struct.unpack_from(">f", body, 8)[0]
    check(angle == 0.0, "spawn angle is 0.0 (got %r)" % angle)
    y = packed & 0xFFF
    if y >= 2048:            # 12-bit sign extension
        y -= 4096
    z = (packed >> 12) & 0x3FFFFFF
    x = packed >> 38
    return x, y, z


def verify_spawn_chunk(c, spawn, label):
    """Decode the burst, find the spawn column's chunk, pin air-at-spawn /
    solid-terrain-below / heightmap == spawn_y + 64. Returns (get, light):
    the block getter for extra cell pins (e.g. the ring scenario's
    underwater base column) and the sky-light nibble getter for the
    water-lighting pin."""
    x, y, z = spawn
    chunks = t.collect_burst(c, want=25, timeout=30)
    cx = x // 16 if x >= 0 else -((-x - 1) // 16) - 1
    cz = z // 16 if z >= 0 else -((-z - 1) // 16) - 1
    body = t.find_chunk(chunks, cx, cz, "%s burst" % label)
    _dcx, _dcz, get, motion, surface, light = decode_chunk_seeded(body)
    check(get(x, y, z) == AIR,
          "%s: spawn cell (%d,%d,%d) is air (got %d)" % (label, x, y, z,
                                                         get(x, y, z)))
    below = get(x, y - 1, z)
    # the surface material follows the world's beach rule (src/world.c):
    # a dry spawn column has terrain h >= sea level; h == sea level is the
    # sand beach band, h > sea level is grass. Here h == y - 1 (the player
    # stands one block above the surface).
    want_below = SAND if (y - 1) == SEA_LEVEL else GRASS
    check(below == want_below,
          "%s: block under spawn (%d,%d,%d) is %s (got %d)"
          % (label, x, y - 1, z,
             "sand" if want_below == SAND else "grass", below))
    # heightmap cross-check: both maps at the spawn column == spawn_y + 64
    lx, lz = x & 15, z & 15
    v = (lz << 4) | lx
    want = y + 64
    check(motion[v] == want,
          "%s: MOTION_BLOCKING at column (%d,%d) == %d (got %d)"
          % (label, x, z, want, motion[v]))
    check(surface[v] == want,
          "%s: WORLD_SURFACE at column (%d,%d) == %d (got %d)"
          % (label, x, z, want, surface[v]))
    return get, light


# ---------------- scenarios ----------------

def scenario_seeded_spawn():
    """One server, two concurrent joiners: slot 0 fully pinned, slot 1
    pinned + the world-spawn cross-checks."""
    srv = SpawnServer()
    a = b = None
    try:
        # --- joiner A: slot 0 ---
        a = t.Conn()
        t.login_to_play(a, "SpawnA")
        x, y, z = read_teleport(a)
        check((x, y, z) == tuple(float(v) for v in SPAWN_SLOT0),
              "slot 0 teleport == probe spawn %s (got %r)"
              % (SPAWN_SLOT0, (x, y, z)))
        wx, wy, wz = read_world_spawn(a)
        check((wx, wy, wz) == SPAWN_WORLD,
              "slot 0 world spawn (0x50) == %s (got %r)"
              % (SPAWN_WORLD, (wx, wy, wz)))
        check((x, y, z) == (wx, wy, wz),
              "slot 0: 0x3c == 0x50 (same base column -> same search)")
        verify_spawn_chunk(a, SPAWN_SLOT0, "slot 0")

        # --- joiner B: slot 1 (A still live, so B takes the next slot) ---
        b = t.Conn()
        t.login_to_play(b, "SpawnB")
        x, y, z = read_teleport(b)
        check((x, y, z) == tuple(float(v) for v in SPAWN_SLOT1),
              "slot 1 teleport == probe spawn %s (got %r)"
              % (SPAWN_SLOT1, (x, y, z)))
        wx, wy, wz = read_world_spawn(b)
        check((wx, wy, wz) == SPAWN_WORLD,
              "slot 1 world spawn (0x50) == %s (got %r, slot-independent)"
              % (SPAWN_WORLD, (wx, wy, wz)))
        check((x, y, z) != (wx, wy, wz),
              "slot 1: 0x3c (per-player) != 0x50 (world spawn)")
        verify_spawn_chunk(b, SPAWN_SLOT1, "slot 1")

        # --- log pins ---
        log = srv.log_text()
        check("spawn slot 0 at 8.0/72.0/8.0" in log,
              "log pins slot 0 spawn coords", log[-400:])
        check("spawn slot 1 at 14.0/70.0/8.0" in log,
              "log pins slot 1 spawn coords", log[-400:])
        check("default spawn position (0x50, spawn 8 72 8)" in log,
              "log pins the world spawn", log[-400:])
        print("[PASS] seeded_spawn: slot 0 + slot 1 terrain-aware spawns, "
              "world spawn, chunk decode, heightmaps, log")
    finally:
        if a is not None:
            a.close()
        if b is not None:
            b.close()
        srv.cleanup()


def scenario_restart_determinism():
    """SIGTERM + restart (world_save OFF -> fresh world, same seed): the
    spawn is IDENTICAL across the process boundary."""
    srv = SpawnServer()
    a = a2 = None
    try:
        a = t.Conn()
        t.login_to_play(a, "DetA")
        first = read_teleport(a)
        check(first == tuple(float(v) for v in SPAWN_SLOT0),
              "first join teleport == %s (got %r)" % (SPAWN_SLOT0, first))
        a.close()
        a = None

        srv.stop()
        srv.restart()

        a2 = t.Conn()
        t.login_to_play(a2, "DetA")
        second = read_teleport(a2)
        check(second == first,
              "spawn identical across restart (%r vs %r) — determinism"
              % (second, first))
        print("[PASS] restart_determinism: spawn survives a restart unchanged")
    finally:
        if a is not None:
            a.close()
        if a2 is not None:
            a2.close()
        srv.cleanup()


def scenario_spawn_ring():
    """Seed 0: the base column (8, 8) is UNDERWATER (terrain h=62 < sea
    level 63, water at y=63), so seeded_spawn_find searches OUTWARD and
    lands one block off the base at (7, 64, 8) — r=1. This exercises the
    search ring (r > 0), which the seed-42 scenarios (dry base, r=0) do
    not. The swim fallback (no land within r=24) is unreachable with the
    v1 generator: 0 of 20000 scanned seeds produce it."""
    srv = SpawnServer(seed=RING_SEED)
    a = None
    try:
        a = t.Conn()
        t.login_to_play(a, "RingA")
        x, y, z = read_teleport(a)
        check((x, y, z) == tuple(float(v) for v in RING_SPAWN),
              "seed 0 ring spawn == %s (got %r)" % (RING_SPAWN, (x, y, z)))
        # ring evidence: the spawn moved OFF the base column (8, 8)
        check((int(x), int(z)) != (8, 8),
              "seed 0: spawn moved off the base column — ring exercised")
        wx, wy, wz = read_world_spawn(a)
        check((wx, wy, wz) == RING_SPAWN,
              "seed 0 world spawn (0x50) == %s (got %r, same base -> same "
              "search)" % (RING_SPAWN, (wx, wy, wz)))
        get, light = verify_spawn_chunk(a, RING_SPAWN, "ring")
        # WHY the ring fired: the base column (8, 8) is underwater
        check(get(*RING_BASE_WATER) == WATER,
              "seed 0: base column %s is water (got %d) — the ring fired"
              % (RING_BASE_WATER, get(*RING_BASE_WATER)))
        # --- item-12 regression pin: WATER skylight ---
        # src/chunk.c dims water skylight one step per block of depth
        # below sea level (63), so the water band shades 15 (surface) ->
        # 0 (deep) instead of shipping one all-zero, pitch-black section
        # array — the reported "light level = 0 in the entire section"
        # bug (an ocean/underwater chunk's water band used to emit
        # entirely 0). The ring chunk's base-column basin is water at
        # y=63: the surface cell, full skylight 15. Before the fix this
        # cell — and the whole band — read 0.
        check(light(*RING_BASE_WATER) == 15,
              "seed 0: water surface %s carries skylight 15 (got %d) — "
              "the water band no longer ships all-zero"
              % (RING_BASE_WATER, light(*RING_BASE_WATER)))
        # depth formula over EVERY water cell the chunk carries:
        # light == max(0, 15 - (63 - y)). v1 terrain never dips below
        # y=0 (base ~62-71 vs sea level 63), so scanning y 0..63 covers
        # every water cell that can exist; the shallow basin pins the
        # surface value, and the scan pins the rule for whatever depth
        # the chunk actually carries.
        water_checked = 0
        for y in range(0, SEA_LEVEL + 1):
            for z in range(16):
                for x in range(16):
                    if get(x, y, z) == WATER:
                        want = max(0, 15 - (SEA_LEVEL - y))
                        got = light(x, y, z)
                        check(got == want,
                              "seed 0: water cell (%d,%d,%d) skylight == "
                              "%d (got %d)" % (x, y, z, want, got))
                        water_checked += 1
        check(water_checked > 0,
              "seed 0: chunk (0,0) carries water cells to pin (%d)"
              % water_checked)
        # --- log pins ---
        log = srv.log_text()
        check("spawn slot 0 at 7.0/64.0/8.0" in log,
              "log pins the ring spawn coords", log[-400:])
        check("default spawn position (0x50, spawn 7 64 8)" in log,
              "log pins the ring world spawn", log[-400:])
        print("[PASS] spawn_ring: seed 0 outward search (r=1), base column "
              "underwater, spawn one block off base, water skylight 15 at "
              "the surface (item-12 pin)")
    finally:
        if a is not None:
            a.close()
        srv.cleanup()


def main():
    scenarios = [scenario_seeded_spawn, scenario_spawn_ring,
                 scenario_restart_determinism]
    failed = 0
    for sc in scenarios:
        try:
            sc()
        except Fail as e:
            failed += 1
            print("[FAIL] %s: %s" % (sc.__name__, e))
        except Exception as e:
            failed += 1
            print("[ERROR] %s: %r" % (sc.__name__, e))
    if failed:
        print("\n%d scenario(s) FAILED" % failed)
        sys.exit(1)
    print("\nAll scenarios passed.")
    sys.exit(0)


if __name__ == "__main__":
    main()