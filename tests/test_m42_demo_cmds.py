# SPDX-License-Identifier: GPL-3.0-or-later

"""M42 demo-command test: over the wire.

Every scenario spawns its own scratch server (port 25637) running the
REAL scripts/commands.slp; the client is a synthetic vanilla 1.20.1
that logs in. M42 adds five chat commands — /record <name>, /stop,
/playdemo <name>, /deletedemo <name>, /lsdemo — over the demo builtins.

WHAT THIS PINS
    M42 changed the recording SEMANTICS: /record now captures REAL
    player movement (the server samples each joined player's tracked
    position/rotation/ground state from the movement handlers into a
    per-player path), and /playdemo spawns ghost fake players that
    re-walk those recorded paths at the recorded cadence (tick-driven,
    NOT M37's synchronous fast-forward). This suite pins BOTH layers:

      * the COMMAND SURFACE — parsing, reply shapes, the declare tree,
        privacy (what M42 owns);
      * the REAL-ACTION LOOP — a recorded movement replays as a visible
        ghost over the capture-proven M36 fake-player wire, byte-exact:
        presence (PlayerInfoUpdate 0x3a with the GHOST uuid + AddPlayer
        0x03 + the companion trio), the timed move relay (MoveEntity
        PosRot 0x2c with the VecDeltaCodec deltas + paired head
        rotation 0x42 on a yaw change), the recorded ground state
        carried, and the leave pair (PlayerInfoRemove 0x39 +
        RemoveEntities 0x3e) when the path ends.

    Ghost identity: the ghost carries the RECORDED player's SAME name
    but a DIFFERENT uuid — ghost_uuid(name) = md5(name + "*") with the
    version-3/variant bits patched (md5.c), distinct from the joiner's
    offline_uuid(name) = md5("OfflinePlayer:" + name). Two entities
    sharing one uuid collapse on the client; distinct uuids let a ghost
    coexist with the recorded player still online — pinned here.

    The five demo commands are slopcraft's OWN (no vanilla capture —
    vanilla has no /record), so their reply shapes are DESIGNED: plain
    ASCII text components private to the asker. Every string below was
    captured from the running server and pinned byte-exactly.

Scenarios:

  declare      — login: exactly one 0x10; rootIndex 0, 12 nodes (root +
                 11 literals), root flags 0x00 children [1..11], each
                 literal flags 0x05 with the right name, body 109 bytes.
  lifecycle    — /record demo1 -> success; /lsdemo -> "Demos (1): demo1";
                 /stop -> success; /playdemo demo1 (NOTHING recorded) ->
                 red + NO fake-player packets; /deletedemo demo1 ->
                 success; /lsdemo -> empty line; /playdemo demo1 -> red.
  ghost        — record a real walk (four 0x15 samples), /stop,
                 /playdemo: the ghost's presence + timed walk + leave are
                 byte-exact, the ghost uuid is ghost_uuid(name) (NOT the
                 joiner's offline_uuid), playback is TIMED (the last move
                 lands well after playdemo, not instant), and the ghost
                 coexists with the still-online recorder.
  events       — M43: record a real player's chat + off-hand swing +
                 held-item switch + block-op (dig) swing alongside
                 movement; /playdemo replays them as ghost events — chat
                 as SystemChat 0x64 "<ghost> msg", swing / block-op swing
                 as Animate 0x04 (off hand 3 / main hand 0), held-item as
                 SetEquipment 0x55 (cobblestone x64) — all byte-exact and
                 TIMED, and the ghost despawns only after BOTH its
                 movement AND its events are done.
  event-only   — M43: a player who NEVER moved (chat only). The ghost
                 spawns at the path's position anchor, re-says the chat,
                 and despawns with NO movement walk (no 0x2c) —
                 event-only playback works end to end.
  errors       — /record /playdemo /deletedemo bare -> the captured
                 incomplete pair; /record a b /stop x /lsdemo x -> the
                 captured unknown.argument pair; /record while recording
                 /stop idle /playdemo missing /deletedemo missing -> red.
  privacy      — A issues the lifecycle; B (joined, drained) hears NO
                 0x64 — the replies are private to the asker.
  vm-lifecycle / vm-ghost / vm-events / vm-event-only — the lifecycle +
                 ghost + event loops against libslpvm.so (the bytecode
                 engine), byte-identical to the tree-walker.

Usage:  python3 tests/test_m42_demo_cmds.py   (spawns its own servers)
"""
import hashlib
import math
import os
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t            # noqa: E402  Conn, login, _pump, check
import test_m6_survival as m6s      # noqa: E402  ScratchServer, REPO
import test_m18_declare as m18      # noqa: E402  parse_declare, collect
import test_m3_chunks as m3         # noqa: E402  uvarint
import test_m4_presence as m4p      # noqa: E402  readers, move senders
import test_m36_fake_players as m36 # noqa: E402  offline_uuid, body parsers

check = t.check
Fail = t.Fail

PORT = 25637   # fresh: above every wire-suite port (m41 uses 25636)

FAILURES = 0

# The eleven declared command names, in registration order (alphabetical
# — the tree order is registration order).
CMDS = ["deletedemo", "gamemode", "give", "help", "list", "lsdemo",
        "playdemo", "record", "say", "stop", "time"]

# The M36 fake-player wire packet ids (presence 0x3a+0x03, companion
# 0x52/0x6a/0x2b, move 0x2c/0x2d, head 0x42, hand 0x55, leave 0x39+0x3e).
FAKE_IDS = {0x3A, 0x03, 0x52, 0x6A, 0x2B, 0x2C, 0x2D, 0x42, 0x55, 0x39, 0x3E}

# ---- the exact reply components (captured from the running server) ----
REC_OK    = "{\"text\":\"Recording demo 'demo1' - player movement is captured; /stop ends it\"}"
LSD_1     = "{\"text\":\"Demos (1): demo1\"}"
LSD_EMPTY = "{\"text\":\"No demos recorded - /record <name> to start one\"}"
REC_DUP   = "{\"color\":\"red\",\"text\":\"Could not record demo 'demo1' - a recording is already active, the name already exists, or it is empty/over 32 chars\"}"
STOP_OK   = "{\"text\":\"Recording stopped - the demo keeps its captured movement; /playdemo replays it as ghosts\"}"
STOP_IDLE = "{\"color\":\"red\",\"text\":\"No demo is being recorded\"}"
PLAY_OK   = "{\"text\":\"Playing demo 'demo1' - ghosts re-walk the recorded path\"}"
PLAY_MISS = "{\"color\":\"red\",\"text\":\"Could not play demo 'demo1' - no such demo, a recording is active, it is already playing, or nothing was recorded\"}"
DEL_OK    = "{\"text\":\"Deleted demo 'demo1'\"}"
DEL_MISS  = "{\"color\":\"red\",\"text\":\"No demo named 'demo1'\"}"

# The captured error-pair first messages + the demo-specific second-message
# content (suggest value + prefix/bad). The wrapper structure is M6-proven
# (err_incomplete / err_bad_pair_second); these pin the demo-specific parts.
UNK_CMD   = "{\"color\":\"red\",\"extra\":[{\"translate\":\"command.unknown.command\"}],\"text\":\"\"}"
UNK_ARG   = "{\"color\":\"red\",\"extra\":[{\"translate\":\"command.unknown.argument\"}],\"text\":\"\"}"


def passed(what):
    print("[PASS] %s" % what)


# ---------------- ghost identity + wire codecs (mirrors of md5.c / ServerEntity) ----

def ghost_uuid(name):
    """md5.c's ghost_uuid, in Python: md5(name + "*") with the version-3
    (MD5 name-based) + RFC-4122-variant bits patched — the same recipe
    offline_uuid uses on "OfflinePlayer:"+name. Byte order verified
    against test_md5.c's vectors."""
    d = bytearray(hashlib.md5((name + "*").encode("utf-8")).digest())
    d[6] = (d[6] & 0x0F) | 0x30   # version 3 (name-based MD5)
    d[8] = (d[8] & 0x3F) | 0x80   # RFC 4122 variant
    return bytes(d)


def jround(v):
    """Java's Math.round (floor(x + 0.5)) — VecDeltaCodec quantizes with
    it; Python's round() is banker's rounding, so mirror Java exactly."""
    return int(math.floor(v + 0.5))


def delta_q(last_sent, cur):
    """move_delta_q: quantize each coordinate INDEPENDENTLY with
    round(v * 4096), subtract in long space, clamp to [-32768, 32767]."""
    q = jround(cur * 4096.0) - jround(last_sent * 4096.0)
    if q > 32767:
        q = 32767
    if q < -32768:
        q = -32768
    return q


def rot_move(deg):
    """rot_quant_move: (byte) floor(deg * 256 / 360), wrapped to int8.
    For the integer yaws this test uses (0, 90) the f32 product is exact,
    so double arithmetic matches the jar."""
    q = math.floor(deg * 256.0 / 360.0)
    return ((q + 128) % 256) - 128   # two's-complement int8 wrap


# The recorded walk: four 0x15 samples, 400 ms apart. s0 anchors the
# ghost spawn; s1 a plain x-step; s2 an x-step WITH a yaw change (pins
# the paired head rotation); s3 an x-step carrying on_ground = 0 (pins
# the ghost adopting the recorded ground state). Coordinates are
# multiples of 0.5 so v*4096 is an exact integer (no rounding ambiguity).
GHOST_NAME = "GhostRec"
WALK = [
    (0.5, 65.0, 0.5, 0.0, 0.0, 1),   # s0 — ghost spawn anchor
    (1.5, 65.0, 0.5, 0.0, 0.0, 1),   # s1 — dx 4096, no yaw change
    (2.5, 65.0, 0.5, 90.0, 0.0, 1),  # s2 — dx 4096, yawQ 64 -> 0x42
    (3.5, 65.0, 0.5, 90.0, 0.0, 0),  # s3 — dx 4096, onGround 0
]
CADENCE_MS = 400


# ---------------- provisioning ----------------

def new_server(engine=None):
    """A scratch server running the REAL scripts/commands.slp; `engine`
    adds the script_engine key (the VM conf). The script path is
    repo-relative and ScratchServer runs with cwd=REPO."""
    conf = "gamemode = creative\nscript = scripts/commands.slp\n"
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv


def ensure_engines():
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=m6s.REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout, r.stderr))


# ---------------- chat helpers ----------------

def chat_components(body):
    """A 0x64 body = {string}: varint length + JSON bytes -> the JSON."""
    n, i = m3.uvarint(body, 0)
    return body[i:i + n].decode("utf-8")


def drain_chats(c, seconds, what):
    """Every 0x64 component in the window (keep-alives answered)."""
    objs = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = t._pump(c, what)
        if got is None:
            continue
        pid, body = got
        if pid == 0x64:
            objs.append(chat_components(body))
    return objs


def send(c, cmd, settle=0.5, window=1.4, what=""):
    """Send a command, let it settle, collect the reply components."""
    c.chat_command(cmd)
    time.sleep(settle)
    return drain_chats(c, window, what or cmd)


def drain_join(c, seconds=2.0):
    """Let the join burst settle (chunks, presence, declare, time)."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = t._pump(c, "join")
        if got is None:
            continue


def read_ts(c, pred, what):
    """read_until + the arrival timestamp (for the TIMED-playback pin)."""
    pid, body = m4p.read_until(c, pred, what=what)
    return pid, body, time.monotonic()


# ---------------- M43: recorded-event replay helpers ----------------

EVENT_NAME = "EventRec"       # recorder for the chat/swing/hand/dig scenario
EVENTONLY_NAME = "EventOnly"  # recorder for the never-moved scenario

# Hotbar slot 1 (wire 37) holds cobblestone in the join kit — the
# held-item event records the item by NAME; playback re-resolves it
# through SLP_ITEMS (like give / set_hand).
HELD_SLOT = 1
HELD_ITEM_ID = 22   # cobblestone (SLP_ITEMS registry id)
HELD_COUNT = 64

# A dig target in open air above the flat terrain: creative dedupes the
# break (no block_change rides back), but the START_DESTROY_BLOCK still
# records a block-op swing for the ghost.
DIG_POS = (12, 70, 8)


def blockpos(x, y, z):
    """The packed-long BlockPos the 0x1d location field carries."""
    v = ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)
    return struct.pack(">Q", v)


def parse_animate(body):
    """0x04 ClientboundAnimate: {varint eid, u8 animation}."""
    eid, off = m4p.read_varint_at(body, 0)
    return eid, body[off]


def parse_equipment(body):
    """0x55 SetEquipment: {varint eid, varint slot, u8 present,
    [varint itemId, u8 count, varint nbtLen]}; present 0 has no tail."""
    eid, off = m4p.read_varint_at(body, 0)
    slot, off = m4p.read_varint_at(body, off)
    present = body[off]
    off += 1
    if not present:
        return eid, slot, 0, None, None, None
    item, off = m4p.read_varint_at(body, off)
    count = body[off]
    off += 1
    nbtlen, off = m4p.read_varint_at(body, off)
    return eid, slot, present, item, count, nbtlen


def send_swing(c, hand):
    """c2s 0x2f swing {varint hand} (0 main, 1 off)."""
    c.send(t.packet(0x2F, t.varint(hand)))


def send_held_slot(c, slot):
    """c2s 0x28 set_carried_item {i16 slot, big-endian}."""
    c.send(t.packet(0x28, struct.pack(">h", slot)))


def send_dig_start(c, x, y, z):
    """c2s 0x1d player_action START_DESTROY_BLOCK {varint status,
    packed-long pos, u8 face, varint sequence}."""
    c.send(t.packet(0x1D, t.varint(0) + blockpos(x, y, z)
                    + bytes([1]) + t.varint(0)))


# ---------------- scenarios ----------------

def sc_declare(engine=None, prefix=""):
    srv = new_server(engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M42Declare")
        declares = m18.collect(a)

        check(len(declares) == 1, prefix + "declare: exactly one 0x10",
              "%d" % len(declares))
        body = declares[0]
        nodes, root_index, consumed = m18.parse_declare(body)

        check(len(nodes) == 12, prefix + "declare: 12 nodes (root + 11 "
              "literals)", "%d" % len(nodes))

        root = nodes[0]
        check(root["type"] == 0 and root["flags"] == 0x00,
              prefix + "declare: root is type 0, flags 0x00",
              "type %d flags 0x%02x" % (root["type"], root["flags"]))
        check(root["children"] == list(range(1, 12)),
              prefix + "declare: root children are [1..11]",
              root["children"])
        check(root["name"] is None and root["redirect"] is None,
              prefix + "declare: root has no extra/redirect", "")

        for k, name in enumerate(CMDS, start=1):
            n = nodes[k]
            check(n["type"] == 1 and n["flags"] == 0x05,
                  prefix + "declare: literal '%s' is type 1, flags 0x05"
                  % name, "type %d flags 0x%02x" % (n["type"], n["flags"]))
            check(n["children"] == [] and n["redirect"] is None,
                  prefix + "declare: literal '%s' has no children/redirect"
                  % name, "")
            check(n["name"] == name,
                  prefix + "declare: literal %d name is '%s'" % (k, name),
                  n["name"])

        check(root_index == 0, prefix + "declare: rootIndex is 0",
              root_index)
        check(consumed == len(body), prefix + "declare: body fully consumed",
              "%d of %d" % (consumed, len(body)))
        # ncount(1) + root(1+1+11) + 11 literals (3 + len(name) each)
        # + rootIndex(1) = 1 + 13 + (33 + 61) + 1 = 109
        check(len(body) == 109, prefix + "declare: body is exactly 109 "
              "bytes", "%d bytes" % len(body))

        passed(prefix + "declare: 0x10 byte-exact (rootIndex 0, root flags "
               "0x00 children [1..11], 11 literals flags 0x05, 109 bytes)")
    finally:
        srv.stop()


def sc_lifecycle(engine=None, prefix=""):
    srv = new_server(engine)
    try:
        a = t.Conn()
        t.login_to_play(a, "M42Life")
        drain_join(a)

        # /record demo1 -> success (a real recording; the player will NOT
        # move, so it captures an EMPTY path).
        r = send(a, "record demo1", what=prefix + "record")
        check(r == [REC_OK], prefix + "record: success one-liner", r)

        # /lsdemo -> one demo
        r = send(a, "lsdemo", what=prefix + "lsdemo")
        check(r == [LSD_1], prefix + "lsdemo: lists demo1", r)

        # /record demo2 while recording -> red (recording active)
        r = send(a, "record demo2", what=prefix + "record-dup")
        check(r == [REC_DUP.replace("demo1", "demo2")],
              prefix + "record dup: red failure", r)

        # /stop -> success
        r = send(a, "stop", what=prefix + "stop")
        check(r == [STOP_OK], prefix + "stop: success one-liner", r)

        # /playdemo demo1 (NOTHING recorded) -> RED + NO fake-player pkts.
        # M42 changed M37's silent-success: a real demo with no captured
        # movement is refused ("nothing was recorded"), never replayed.
        a.chat_command("playdemo demo1")
        time.sleep(0.5)
        ids = []
        comps = []
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            got = t._pump(a, prefix + "playdemo-window")
            if got is None:
                continue
            pid, body = got
            ids.append(pid)
            if pid == 0x64:
                comps.append(chat_components(body))
        check(comps == [PLAY_MISS],
              prefix + "playdemo (empty): red failure", comps)
        leaked = [i for i in ids if i in FAKE_IDS]
        check(not leaked, prefix + "playdemo (empty): emits NO "
              "fake-player packets", "leaked ids %s" % leaked)

        # /deletedemo demo1 -> success
        r = send(a, "deletedemo demo1", what=prefix + "deletedemo")
        check(r == [DEL_OK], prefix + "deletedemo: success one-liner", r)

        # /lsdemo -> empty again
        r = send(a, "lsdemo", what=prefix + "lsdemo-empty")
        check(r == [LSD_EMPTY], prefix + "lsdemo: empty registry line", r)

        # /playdemo demo1 (gone) -> red
        r = send(a, "playdemo demo1", what=prefix + "playdemo-gone")
        check(r == [PLAY_MISS], prefix + "playdemo missing: red failure", r)

        passed(prefix + "lifecycle: record -> lsdemo -> stop -> playdemo "
               "(empty -> red, silent) -> deletedemo -> lsdemo empty -> "
               "playdemo missing, all byte-exact")
    finally:
        srv.stop()


def sc_ghost(engine=None, prefix=""):
    """The M42 core: record a REAL walk, replay it as a timed ghost over
    the capture-proven M36 wire, byte-exact."""
    srv = new_server(engine)
    try:
        a = t.Conn()
        t.login_to_play(a, GHOST_NAME)
        # Drain the join burst (chunks, the joiner's own 0x3a, declare,
        # time) so the ghost observation starts on a clean stream. The
        # joiner never receives its OWN AddPlayer 0x03 (the world audience
        # excludes the sender), so the recorder's uuid is pinned by the
        # ghost-vs-offline comparison below, not by a self-read.
        drain_join(a)
        want_self = m36.offline_uuid(GHOST_NAME)

        # /record demo1 -> start capturing REAL movement.
        r = send(a, "record demo1", what=prefix + "record")
        check(r == [REC_OK], prefix + "record: success", r)

        # Walk: four 0x15 samples, CADENCE_MS apart. The server samples
        # each into the demo as a per-player path.
        for i, (x, y, z, yaw, pitch, og) in enumerate(WALK):
            m4p.move_posrot_pkt(a, x, y, z, yaw, pitch, og)
            if i < len(WALK) - 1:
                time.sleep(CADENCE_MS / 1000.0)

        # /stop -> the demo keeps its captured movement.
        r = send(a, "stop", what=prefix + "stop")
        check(r == [STOP_OK], prefix + "stop: success", r)

        # /playdemo demo1 -> the ghost walk begins. Capture playdemo_ts
        # for the TIMED-playback pin; observe IMMEDIATELY (no pre-drain —
        # the ghost presence rides behind the command reply).
        playdemo_ts = time.monotonic()
        a.chat_command("playdemo demo1")

        # The ghost's presence, filtered by the GHOST uuid (the recorder's
        # own uuid never matches it).
        want_ghost = ghost_uuid(GHOST_NAME)
        pid, pi, _ = read_ts(a, lambda p, b: p == 0x3A and
                             m4p.pi_update_uuid(b) == want_ghost,
                             what=prefix + "ghost PlayerInfoUpdate")
        action, count, guuid, gname, gm, listed = m36.parse_player_info(pi)
        check(action == 63, prefix + "ghost: player_info action 63 "
              "(all fields)", action)
        check(count == 1, prefix + "ghost: player_info carries one entry",
              count)
        check(guuid == want_ghost,
              prefix + "ghost: uuid is ghost_uuid(name), NOT offline_uuid",
              guuid.hex())
        check(guuid != want_self,
              prefix + "ghost: uuid differs from the recorder's "
              "(coexistence)", guuid.hex())
        check(gname == GHOST_NAME,
              prefix + "ghost: SAME name as the recorder", gname)
        check(gm == 1, prefix + "ghost: gamemode creative (1)", gm)
        check(listed == 1, prefix + "ghost: listed", listed)

        # AddPlayer: the ghost's OWN eid (a fresh entity — the recorder
        # took the first id, so the ghost's is >= 2; one uuid would
        # collapse two entities on the client, hence the distinct uuid),
        # the spawn position (s0), zero rotation bytes (yaw/pitch 0).
        pid, ap, _ = read_ts(a, lambda p, b: p == 0x03 and
                             m4p.add_player(b)[1] == want_ghost,
                             what=prefix + "ghost AddPlayer")
        eid_g, uuid_g, pos_g, rot_g = m4p.add_player(ap)
        check(eid_g >= 2,
              prefix + "ghost: AddPlayer eid %d is a fresh entity (the "
              "recorder took id 1)" % eid_g, eid_g)
        check(uuid_g == want_ghost, prefix + "ghost: AddPlayer uuid "
              "matches", uuid_g.hex())
        check(pos_g == WALK[0][:3],
              prefix + "ghost: AddPlayer position is the first sample",
              pos_g)
        check(rot_g == (0, 0),
              prefix + "ghost: AddPlayer rotation bytes are zero", rot_g)

        # The companion trio (metadata / attributes / initial move).
        pid, md, _ = read_ts(a, lambda p, b: p == 0x52 and
                             m4p.read_varint_at(b, 0)[0] == eid_g,
                             what=prefix + "ghost metadata")
        eid_md, entry_md, end_md = m36.parse_metadata(md)
        check(eid_md == eid_g and entry_md == (9, 3, 20.0) and end_md == 0xFF,
              prefix + "ghost: metadata (index 9, type 3, 20.0, 0xff)",
              (eid_md, entry_md, end_md))

        pid, at, _ = read_ts(a, lambda p, b: p == 0x6A and
                             m4p.read_varint_at(b, 0)[0] == eid_g,
                             what=prefix + "ghost attributes")
        eid_at, cnt_at, aname, base, mod = m36.parse_attributes(at)
        check(eid_at == eid_g and cnt_at == 1 and
              aname == "minecraft:generic.movement_speed" and mod == 0,
              prefix + "ghost: attributes = movement_speed x1, no mods",
              (eid_at, cnt_at, aname, mod))

        pid, mv, _ = read_ts(a, lambda p, b: p == 0x2B and
                             m4p.move_pos(b)[0] == eid_g,
                             what=prefix + "ghost initial move")
        eid_mv, delta_mv, og_mv = m4p.move_pos(mv)
        check(eid_mv == eid_g and delta_mv == (0, 0, 0) and og_mv == 1,
              prefix + "ghost: initial MoveEntity zero deltas + onGround",
              (eid_mv, delta_mv, og_mv))

        # The /playdemo success reply rides behind the ghost presence
        # (demo_play spawns the ghosts BEFORE the handler replies), so it
        # is the next 0x64 on the stream.
        pid, pr64, _ = read_ts(a, lambda p, b: p == 0x64,
                               what=prefix + "playdemo reply")
        check(chat_components(pr64) == PLAY_OK,
              prefix + "playdemo: success one-liner", chat_components(pr64))

        # The TIMED walk, read in TRUE wire order: move s1, move s2, the
        # head rotation paired with s2's yaw change (it rides BETWEEN move
        # s2 and move s3), then move s3. Each PosRot carries the
        # VecDeltaCodec delta, the yawQ/pitchQ bytes, and the recorded
        # ground state.
        moves = []

        def read_move(i):
            x_prev = WALK[i - 1][0]
            x_cur = WALK[i][0]
            yq = rot_move(WALK[i][3])
            pid, pr, ts = read_ts(a, lambda p, b: p == 0x2C and
                                  m4p.move_posrot(b)[0] == eid_g,
                                  what=prefix + "ghost move s%d" % i)
            eid_m, delta_m, rot_m, og_m = m4p.move_posrot(pr)
            want_delta = (delta_q(x_prev, x_cur), 0, 0)
            check(eid_m == eid_g, prefix + "ghost move s%d: eid" % i, eid_m)
            check(delta_m == want_delta,
                  prefix + "ghost move s%d: delta %s (x4096 codec)"
                  % (i, want_delta), delta_m)
            check(rot_m == (yq, 0),
                  prefix + "ghost move s%d: yawQ %d, pitchQ 0" % (i, yq),
                  rot_m)
            check(og_m == WALK[i][5],
                  prefix + "ghost move s%d: onGround carried (%d)"
                  % (i, WALK[i][5]), og_m)
            return ts

        moves.append(read_move(1))
        moves.append(read_move(2))

        # The yaw change on s2 pairs an Entity Head Rotation (yawQ 64) —
        # it rides between move s2 and move s3 on the wire.
        pid, hr, _ = read_ts(a, lambda p, b: p == 0x42 and
                             m4p.read_varint_at(b, 0)[0] == eid_g,
                             what=prefix + "ghost head rotation")
        eid_h, off = m4p.read_varint_at(hr, 0)
        yq_h = struct.unpack_from(">b", hr, off)[0]
        check(eid_h == eid_g and yq_h == rot_move(90.0),
              prefix + "ghost: head rotation eid + yawQ 64", (eid_h, yq_h))

        moves.append(read_move(3))

        # TIMED, not synchronous: the last move lands well after playdemo
        # (an instant fast-forward would finish all moves in one tick).
        check(moves[0] - playdemo_ts >= 0.25,
              prefix + "ghost: first move is TIMED (>= 0.25 s after "
              "playdemo, not instant)",
              "%.3f" % (moves[0] - playdemo_ts))
        check(moves[2] - playdemo_ts >= 0.6,
              prefix + "ghost: last move follows the recorded cadence "
              "(>= 0.6 s after playdemo)",
              "%.3f" % (moves[2] - playdemo_ts))

        # The leave pair when the path ends: PlayerInfoRemove (ghost uuid)
        # + RemoveEntities (ghost eid), landing at/after the last move.
        pid, pi2, ts39 = read_ts(a, lambda p, b: p == 0x39,
                                 what=prefix + "ghost PlayerInfoRemove")
        uuids = m4p.info_remove_uuids(pi2)
        check(uuids == [want_ghost],
              prefix + "ghost: 0x39 carries the ghost uuid",
              [u.hex() for u in uuids])
        pid, re_, ts3e = read_ts(a, lambda p, b: p == 0x3E,
                                 what=prefix + "ghost RemoveEntities")
        ids = m4p.remove_entities_ids(re_)
        check(ids == [eid_g], prefix + "ghost: 0x3e carries the ghost eid",
              ids)
        check(ts39 >= moves[2] - 0.1 and ts3e - playdemo_ts <= 5.0,
              prefix + "ghost: despawn lands at/after the last move, "
              "within the playback window",
              "t39=%.3f last=%.3f" % (ts39 - playdemo_ts,
                                      moves[2] - playdemo_ts))

        # Coexistence: the recorder is STILL online and functional after
        # the ghost walk (the ghost never shared its uuid / kicked it).
        r = send(a, "lsdemo", what=prefix + "post-play")
        check(r == [LSD_1],
              prefix + "ghost: recorder still online after playback "
              "(coexists with the ghost)", r)

        passed(prefix + "ghost: presence (ghost_uuid + name + eid), timed "
               "walk (deltas/yawQ/ground/0x42), leave pair, coexistence — "
               "byte-exact on the M36 wire")
    finally:
        srv.stop()


def sc_events(engine=None, prefix=""):
    """M43: record a real player's chat + off-hand swing + held-item
    switch + block-op (dig) swing alongside movement, then replay them as
    ghost events over the capture-proven wire — chat as SystemChat 0x64
    "<ghost> msg", swing / block-op swing as Animate 0x04 (off hand 3 /
    main hand 0), held-item as SetEquipment 0x55 (cobblestone x64). The
    ghost despawns only after BOTH its movement and its events are done.
    """
    srv = new_server(engine)
    try:
        a = t.Conn()
        t.login_to_play(a, EVENT_NAME)
        drain_join(a)

        r = send(a, "record demo1", what=prefix + "record")
        check(r == [REC_OK], prefix + "events record: success", r)

        # Movement anchor sample (recorded at ~0 ms): the ghost spawn.
        m4p.move_posrot_pkt(a, 0.5, 65.0, 0.5, 0.0, 0.0, 1)
        time.sleep(0.5)

        # Chat (~500 ms). The recording-phase broadcast rides back to the
        # recorder (broadcast_chat includes the sender), so drain it to
        # keep the /stop reply window clean — and pin that it broadcasts.
        a.chat("hello ghost")
        time.sleep(0.2)
        heard = drain_chats(a, 0.4, prefix + "record-chat")
        check(heard == ['{"text":"<%s> hello ghost"}' % EVENT_NAME],
              prefix + "events: recording-phase chat broadcasts to the "
              "recorder", heard)

        # Off-hand swing (~1100 ms). The Animate relay excludes the
        # sender, so no packet rides back; only the EVENT is recorded.
        send_swing(a, 1)
        time.sleep(0.5)

        # Held-item switch to hotbar slot 1 (cobblestone) (~1600 ms).
        # broadcast_equipment excludes the sender, so no packet rides
        # back; the event records the item by NAME + count.
        send_held_slot(a, HELD_SLOT)
        time.sleep(0.5)

        # Block-op swing: dig START at open air (~2100 ms). Creative
        # dedupes the break (no block_change), but the START records the
        # block-op swing.
        send_dig_start(a, *DIG_POS)
        time.sleep(0.5)

        # Second movement sample (~2600 ms): the ghost's timed walk.
        m4p.move_posrot_pkt(a, 1.5, 65.0, 0.5, 0.0, 0.0, 1)

        r = send(a, "stop", what=prefix + "stop")
        check(r == [STOP_OK], prefix + "events stop: success", r)

        # /playdemo — the ghost replays movement AND events.
        playdemo_ts = time.monotonic()
        a.chat_command("playdemo demo1")

        want_ghost = ghost_uuid(EVENT_NAME)

        # Ghost presence (the same builders as the M42 ghost scenario).
        pid, pi, _ = read_ts(a, lambda p, b: p == 0x3A and
                             m4p.pi_update_uuid(b) == want_ghost,
                             what=prefix + "events ghost player_info")
        action, count, guuid, gname, gm, listed = m36.parse_player_info(pi)
        check(guuid == want_ghost and gname == EVENT_NAME,
              prefix + "events ghost: ghost_uuid + recorded name",
              (guuid.hex(), gname))

        pid, ap, _ = read_ts(a, lambda p, b: p == 0x03 and
                             m4p.add_player(b)[1] == want_ghost,
                             what=prefix + "events ghost AddPlayer")
        eid_g, uuid_g, pos_g, rot_g = m4p.add_player(ap)
        check(pos_g == (0.5, 65.0, 0.5),
              prefix + "events ghost: spawns at the anchor sample", pos_g)

        # The /playdemo success reply rides behind the ghost presence.
        pid, pr64, _ = read_ts(a, lambda p, b: p == 0x64 and
                               chat_components(b) == PLAY_OK,
                               what=prefix + "events playdemo reply")
        check(chat_components(pr64) == PLAY_OK,
              prefix + "events playdemo: success one-liner",
              chat_components(pr64))

        # Ghost chat at the recorded cadence — 0x64 {"text":"<EventRec>
        # hello ghost"}, TIMED (>= 0.25 s after playdemo, not a
        # fast-forward).
        pid, gc, ts_chat = read_ts(a, lambda p, b: p == 0x64 and
                                   chat_components(b) ==
                                   '{"text":"<%s> hello ghost"}'
                                   % EVENT_NAME,
                                   what=prefix + "events ghost chat")
        check(ts_chat - playdemo_ts >= 0.25,
              prefix + "events: ghost chat is TIMED (recorded cadence)",
              "%.3f" % (ts_chat - playdemo_ts))

        # Off-hand swing -> Animate 0x04 {eid, 3} (off hand = 3).
        pid, sw, _ = read_ts(a, lambda p, b: p == 0x04 and
                             parse_animate(b)[0] == eid_g,
                             what=prefix + "events ghost swing")
        eid_sw, anim_sw = parse_animate(sw)
        check(eid_sw == eid_g and anim_sw == 3,
              prefix + "events ghost swing: Animate off-hand (anim 3)",
              (eid_sw, anim_sw))

        # Held-item switch -> SetEquipment 0x55 {eid, slot 0, present 1,
        # cobblestone 22, count 64, nbtLen 0} — the capture-proven shape.
        pid, eq, _ = read_ts(a, lambda p, b: p == 0x55 and
                             m4p.read_varint_at(b, 0)[0] == eid_g,
                             what=prefix + "events ghost equipment")
        got_eq = parse_equipment(eq)
        check(got_eq == (eid_g, 0, 1, HELD_ITEM_ID, HELD_COUNT, 0),
              prefix + "events ghost equipment: cobblestone x64 main hand",
              got_eq)

        # Block-op (dig) swing -> Animate 0x04 {eid, 0} (main hand).
        pid, bs, _ = read_ts(a, lambda p, b: p == 0x04 and
                             parse_animate(b)[0] == eid_g,
                             what=prefix + "events ghost block-op swing")
        eid_bs, anim_bs = parse_animate(bs)
        check(eid_bs == eid_g and anim_bs == 0,
              prefix + "events ghost block-op swing: Animate main hand",
              (eid_bs, anim_bs))

        # The timed walk to s1: MoveEntity PosRot 0x2c, dx 4096 (x4096
        # codec), zero rotation bytes, recorded onGround.
        pid, mv, ts_mv = read_ts(a, lambda p, b: p == 0x2C and
                                 m4p.move_posrot(b)[0] == eid_g,
                                 what=prefix + "events ghost move")
        eid_m, delta_m, rot_m, og_m = m4p.move_posrot(mv)
        check(delta_m == (4096, 0, 0) and rot_m == (0, 0) and og_m == 1,
              prefix + "events ghost move: delta / yawQ / onGround",
              (delta_m, rot_m, og_m))
        check(ts_mv - playdemo_ts >= 2.0,
              prefix + "events: ghost move follows the recorded cadence",
              "%.3f" % (ts_mv - playdemo_ts))

        # The ghost despawns only after movement AND events are done:
        # the leave pair (0x39 ghost uuid + 0x3e ghost eid) lands after
        # the last move.
        pid, pi2, ts39 = read_ts(a, lambda p, b: p == 0x39,
                                 what=prefix + "events ghost PlayerInfoRemove")
        check(m4p.info_remove_uuids(pi2) == [want_ghost],
              prefix + "events ghost: 0x39 carries the ghost uuid", "")
        pid, re_, ts3e = read_ts(a, lambda p, b: p == 0x3E,
                                 what=prefix + "events ghost RemoveEntities")
        check(m4p.remove_entities_ids(re_) == [eid_g],
              prefix + "events ghost: 0x3e carries the ghost eid", "")
        check(ts39 >= ts_mv - 0.1,
              prefix + "events: despawn lands at/after the last move "
              "(movement AND events done)",
              "t39=%.3f last=%.3f" % (ts39 - playdemo_ts,
                                      ts_mv - playdemo_ts))

        passed(prefix + "events: chat (0x64) + swing (0x04 hand 3) + "
               "held-item (0x55 cobblestone x64) + block-op swing "
               "(0x04 hand 0) + timed walk + leave — byte-exact; the "
               "ghost despawns only after movement AND events")
    finally:
        srv.stop()


def sc_event_only(engine=None, prefix=""):
    """M43: a player who NEVER moved — record only a chat. The ghost
    spawns at the path's position anchor (the player's join state),
    re-says the chat, and despawns; there is NO movement walk (no
    MoveEntity PosRot 0x2c). Event-only playback works end to end.
    """
    srv = new_server(engine)
    try:
        a = t.Conn()
        t.login_to_play(a, EVENTONLY_NAME)
        drain_join(a)

        r = send(a, "record demo2", what=prefix + "record")
        check(r == [REC_OK.replace("demo1", "demo2")],
              prefix + "event-only record: success", r)

        # Chat only — NO movement packets. The event opens the path
        # (anchor = the player's current, never-moved position).
        a.chat("just chatting")
        time.sleep(0.2)
        heard = drain_chats(a, 0.4, prefix + "record-chat")
        check(heard == ['{"text":"<%s> just chatting"}' % EVENTONLY_NAME],
              prefix + "event-only: recording-phase chat broadcasts", heard)

        r = send(a, "stop", what=prefix + "stop")
        check(r == [STOP_OK], prefix + "event-only stop: success", r)

        playdemo_ts = time.monotonic()
        a.chat_command("playdemo demo2")

        want_ghost = ghost_uuid(EVENTONLY_NAME)

        # Ghost presence at the anchor.
        pid, pi, _ = read_ts(a, lambda p, b: p == 0x3A and
                             m4p.pi_update_uuid(b) == want_ghost,
                             what=prefix + "event-only ghost player_info")
        action, count, guuid, gname, gm, listed = m36.parse_player_info(pi)
        check(guuid == want_ghost and gname == EVENTONLY_NAME,
              prefix + "event-only ghost: ghost_uuid + recorded name",
              (guuid.hex(), gname))

        pid, ap, _ = read_ts(a, lambda p, b: p == 0x03 and
                             m4p.add_player(b)[1] == want_ghost,
                             what=prefix + "event-only ghost AddPlayer")
        eid_g, uuid_g, pos_g, rot_g = m4p.add_player(ap)
        # The anchor is the player's join position (never moved); assert
        # it is a sane coordinate triple.
        check(all(math.isfinite(v) for v in pos_g),
              prefix + "event-only ghost: spawns at the anchor", pos_g)

        # The /playdemo success reply.
        pid, pr64, _ = read_ts(a, lambda p, b: p == 0x64 and
                               chat_components(b) ==
                               PLAY_OK.replace("demo1", "demo2"),
                               what=prefix + "event-only playdemo reply")

        # The ghost re-says the chat (the first event anchors t0, so it
        # plays at the playback start).
        pid, gc, _ = read_ts(a, lambda p, b: p == 0x64 and
                             chat_components(b) ==
                             '{"text":"<%s> just chatting"}'
                             % EVENTONLY_NAME,
                             what=prefix + "event-only ghost chat")

        # The ghost despawns (movement done at spawn + events done).
        pid, pi2, _ = read_ts(a, lambda p, b: p == 0x39,
                              what=prefix + "event-only ghost "
                              "PlayerInfoRemove")
        check(m4p.info_remove_uuids(pi2) == [want_ghost],
              prefix + "event-only ghost: 0x39 carries the ghost uuid", "")
        pid, re_, _ = read_ts(a, lambda p, b: p == 0x3E,
                              what=prefix + "event-only ghost RemoveEntities")
        check(m4p.remove_entities_ids(re_) == [eid_g],
              prefix + "event-only ghost: 0x3e carries the ghost eid", "")

        # No movement walk ever: no MoveEntity PosRot 0x2c for the ghost.
        m4p.expect_silence(a, {0x2C}, timeout=1.0,
                           what=prefix + "event-only no walk")

        passed(prefix + "event-only: ghost spawns at the anchor (no walk), "
               "re-says the chat, despawns — event-only playback works")
    finally:
        srv.stop()


def sc_errors():
    srv = new_server()
    try:
        a = t.Conn()
        t.login_to_play(a, "M42Err")
        drain_join(a)

        # bare /record, /playdemo, /deletedemo -> the incomplete pair
        for cmd, key, prefix_txt in (("record", "record", "record"),
                                     ("playdemo", "playdemo", "playdemo"),
                                     ("deletedemo", "deletedemo",
                                      "deletedemo")):
            r = send(a, cmd, what="incomplete " + cmd)
            check(r[0] == UNK_CMD, "incomplete %s: first msg is the "
                  "unknown.command pair" % cmd, r[0] if r else "(none)")
            check(len(r) == 2 and ("/" + key) in r[1] and
                  ('"text":"' + prefix_txt + '"') in r[1],
                  "incomplete %s: suggest wrapper carries /%s + plain "
                  "prefix" % (cmd, key), r[1] if len(r) > 1 else "(none)")

        # extra args -> the unknown.argument pair
        for cmd, full, pre, bad in (("record a b", "record a b", "record ",
                                     "b"),
                                    ("stop x", "stop x", "stop ", "x"),
                                    ("lsdemo x", "lsdemo x", "lsdemo ",
                                     "x")):
            r = send(a, cmd, what="extra " + cmd)
            check(r[0] == UNK_ARG, "%s: first msg is the unknown.argument "
                  "pair" % cmd, r[0] if r else "(none)")
            check(len(r) == 2 and ("/" + full) in r[1] and
                  ('"text":"' + pre + '"') in r[1] and
                  ('"text":"' + bad + '"') in r[1],
                  "%s: wrapper carries /%s + prefix + underlined bad"
                  % (cmd, full), r[1] if len(r) > 1 else "(none)")

        # /stop idle -> red
        r = send(a, "stop", what="stop-idle")
        check(r == [STOP_IDLE], "stop idle: red failure", r)

        # /playdemo nope -> red
        r = send(a, "playdemo nope", what="playdemo-miss")
        check(r == [PLAY_MISS.replace("demo1", "nope")],
              "playdemo missing: red failure", r)

        # /deletedemo nope -> red
        r = send(a, "deletedemo nope", what="deletedemo-miss")
        check(r == [DEL_MISS.replace("demo1", "nope")],
              "deletedemo missing: red failure", r)

        passed("errors: incomplete + unknown.argument pairs + red "
               "failures, all byte-exact")
    finally:
        srv.stop()


def sc_privacy():
    srv = new_server()
    try:
        a = t.Conn()
        b = t.Conn()
        t.login_to_play(a, "M42PrivA")
        t.login_to_play(b, "M42PrivB")
        drain_join(a)
        drain_join(b)

        # A runs the (empty-recording) lifecycle; B hears nothing.
        send(a, "record demo1", what="priv-record")
        send(a, "stop", what="priv-stop")
        send(a, "playdemo demo1", what="priv-play")
        send(a, "deletedemo demo1", what="priv-del")

        heard = drain_chats(b, 1.5, "priv-B-silence")
        check(heard == [], "privacy: B hears no 0x64 across the lifecycle",
              heard)
        passed("privacy: demo replies are private to the asker (B silent)")
    finally:
        srv.stop()


def sc_vm_lifecycle():
    sc_lifecycle(engine="./libslpvm.so", prefix="vm: ")


def sc_vm_ghost():
    sc_ghost(engine="./libslpvm.so", prefix="vm: ")


def sc_vm_events():
    sc_events(engine="./libslpvm.so", prefix="vm: ")


def sc_vm_event_only():
    sc_event_only(engine="./libslpvm.so", prefix="vm: ")


def main():
    global FAILURES
    ensure_engines()
    steps = [
        ("declare", sc_declare),
        ("lifecycle", sc_lifecycle),
        ("ghost", sc_ghost),
        ("events", sc_events),
        ("event-only", sc_event_only),
        ("errors", sc_errors),
        ("privacy", sc_privacy),
        ("vm-lifecycle", sc_vm_lifecycle),
        ("vm-ghost", sc_vm_ghost),
        ("vm-events", sc_vm_events),
        ("vm-event-only", sc_vm_event_only),
    ]
    for name, fn in steps:
        try:
            fn()
        except Fail as e:
            FAILURES += 1
            print("[FAIL] %s: %s" % (name, e))
        except Exception as e:
            FAILURES += 1
            print("[FAIL] %s: unexpected %s: %s"
                  % (name, type(e).__name__, e))
    if FAILURES:
        print("\n%d failure(s)" % FAILURES)
        return 1
    print("\nall M42 demo-command scenarios passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())