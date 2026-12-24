# SPDX-License-Identifier: GPL-3.0-or-later

"""M30 Track C fall-damage test: over the wire.

Every scenario spawns its own scratch server (port 25605) with NO script —
fall damage is unconditional C code in the movement handlers (Track C), so
no observable script is needed. TWO synthetic vanilla 1.20.1 clients run
the same checks, one per engine (tree-walker + VM), byte-for-byte.

The M30 surface tested here is the fall-damage landing rule, driven purely
by the client's OWN movement packets (the server does not re-simulate
physics — the capture-pass finding, protocol/1.20.1-survival-wire.md). The
rule is vanilla's wiki-pinned 1.20.1 formula (minecraft.wiki "Damage" §
Fall damage): a player's safe fall distance is 3 blocks with damage
multiplier 1, so a landing deals floor(fall_distance - 3) damage points.
The wire face is the pair vanilla emits for a health change: damage_event
(0x18) — the hit announcement — then update_health (0x57), the re-sync.
damage_event's shape is the capture-pinned one (body d10208000000 captured
on 25599: entityId varint, sourceTypeId 8 = fall, cause 0, direct 0,
sourcePosition flag 0 = absent); sourceTypeId 8 is pinned by that capture
and the prior real-client fall experiment (type 8, health 20 -> 14 on a
9-block fall = floor(9 - 3) = 6).

GAMEMODE GATE (vanilla): fall damage applies only in SURVIVAL and
ADVENTURE. Creative and spectator players are INVULNERABLE — the abilities
byte's invulnerable bit (creative 0x0d / spectator 0x07, capture-pinned
2026-12-16) and minecraft.wiki "Spectator" ("Spectators cannot take
damage") — so they take NO fall damage. Adventure DOES take it
(minecraft.wiki "Adventure": players "receive damage from their
environment"). This corrects an earlier misreading in this suite that
"flying players are not immune"; the invulnerable ability bit is the
authoritative gate. The accumulator still runs and resets in every
gamemode — only the damage application is gated.

Scenarios:

    fall-10       — a 10-block fall (Y 70 -> 60) on an ADVENTURE server
                    deals floor(10 - 3) = 7 damage: exactly one 0x18 with
                    body {varint eid, 8, 0, 0, 0}, then a 0x57 re-sync at
                    health 13.0 (food 20, sat 5.0 unchanged). Adventure
                    takes fall damage, so this also pins the byte-exact
                    damage_event shape on a damage-applying gamemode.
    fall-safe     — a 3-block fall (Y 70 -> 67) on a SURVIVAL server is
                    exactly the safe distance: floor(3 - 3) = 0 damage, so
                    NO 0x18 and health stays 20.0 (only the join-time 0x57).
                    Proves the safe-fall threshold on a damage-applying mode.
    fall-fatal    — a 30-block fall (Y 70 -> 40) on a SURVIVAL server deals
                    floor(30 - 3) = 27 damage, more than the player's 20 HP:
                    health clamps to 0.0 AND the M31 death batch fires
                    (0x38/0x64/0x1c/0x52 + the final health-0 0x57). This
                    test's collect() watches only 0x18 and 0x57, so it pins
                    the clamp + the death batch's final health sync; the
                    death-batch shape itself is pinned by test_m31.
    fall-survival — the realistic gamemode: a 10-block fall on a SURVIVAL
                    server. Health drops to 13.0; food/sat stay 20/5.0
                    because the fall's one jump transition adds only 0.05
                    exhaustion (far under the 4.0 threshold) — hunger does
                    not pollute the damage re-sync.
    fall-order    — the 0x18 damage_event arrives BEFORE the health-13 0x57
                    re-sync on the same stream (cause then effect), on a
                    SURVIVAL server.
    fall-creative — the regression pin for the reported bug: a 10-block fall
                    on a CREATIVE server deals NO damage (creative players
                    are invulnerable). NO 0x18, health stays 20.0 (only the
                    join-time 0x57).
    fall-spectator — the same exemption on a SPECTATOR server: a 10-block
                    fall deals NO damage. NO 0x18, health stays 20.0.

Usage:  python3 tests/test_m30_fall_damage.py   (spawns its own servers)
"""
import os
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t          # noqa: E402  Conn, packet, handshake, varint
import test_m6_survival as m6s    # noqa: E402  ScratchServer, REPO

check = t.check
Fail = t.Fail
varint = t.varint
PORT = 25605   # m30's fresh scratch port — no other suite binds it

FAILURES = 0

# The capture-pinned damage_event tail: sourceTypeId 8 (fall), sourceCauseId
# 0, sourceDirectId 0, sourcePosition flag 0 (absent). Preceded by the
# player's entityId varint (parsed from Join Game). The single captured
# damage_event on 25599 (body d10208000000) pins this exact tail shape.
DMG_TAIL = bytes([0x08, 0x00, 0x00, 0x00])


def passed(what):
    print("[PASS] %s" % what)


def new_server(engine=None, gamemode="creative"):
    """A script-less scratch server; `engine` adds the script_engine key
    (the VM conf), `gamemode` picks the Join Game gameMode byte (creative
    default, or survival / adventure / spectator). Fall damage is
    engine-independent C code; the gamemode picks whether the landing rule
    applies (survival/adventure) or the invulnerability exemption kicks in
    (creative/spectator)."""
    conf = "gamemode = %s\n" % gamemode
    if engine:
        conf += "script_engine = %s\n" % engine
    srv = m6s.ScratchServer(conf, PORT)
    t.PORT = srv.port
    return srv


def login_and_get_eid(c, name):
    """handshake + login_start, capture Join Game's entityId, teleport_confirm."""
    t.handshake_login(c, name)
    eid = None
    for _ in (0x02, 0x28):
        pid, body = c.read_packet(timeout=10)
        if pid == 0x28:
            eid = struct.unpack_from(">i", body, 0)[0]
    check(eid is not None and eid > 0,
          "Join Game carries a positive entity id", eid)
    c.send(t.packet(0x00, varint(1)))  # teleport_confirm
    return eid


def send_pos(c, x, y, z, og):
    """c2s 0x14 position {f64 x, y, z, bool on_ground} — 25 bytes."""
    c.send(t.packet(0x14, struct.pack(">dddB", x, y, z, og)))


def collect(c, duration):
    """Read packets for `duration` seconds, answering keep-alives.
    Captures 0x18 damage_event bodies and 0x57 update_health bodies IN
    ARRIVAL ORDER; tolerates chunks (0x24), move relays (0x2b/0x2c/0x2d),
    presence and the rest of the join flow."""
    dmg = []      # [(pid, body)] 0x18 in order
    healths = []  # [(pid, body)] 0x57 in order
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        try:
            pid, body = c.read_packet(timeout=0.5)
        except TimeoutError:
            continue
        except ConnectionError:
            raise Fail("server closed mid-stream")
        if pid == 0x18:
            dmg.append((pid, body))
        elif pid == 0x57:
            healths.append((pid, body))
        elif pid == 0x23:
            c.send(t.packet(0x12, body))   # keep-alive: answer it
        elif pid == 0x1A:
            raise Fail("kicked mid-stream (Disconnect 0x1a)")
    return dmg, healths


def health_of(body):
    """f32 health from an update_health body {f32, varint, f32}."""
    return struct.unpack_from(">f", body, 0)[0]


# ---------------- scenarios ----------------

def sc_fall(engine=None, what_prefix=""):
    """10-block fall (Y 70 -> 60) on ADVENTURE: floor(10 - 3) = 7 damage."""
    srv = new_server(engine, gamemode="adventure")
    try:
        c = t.Conn()
        eid = login_and_get_eid(c, "M30Fall")

        # Grounded baseline at Y=70 (safe: grounded & not landing resets the
        # accumulator regardless of the spawn Y), then a clean descent.
        send_pos(c, 8.0, 70.0, 8.0, 1)   # grounded baseline
        send_pos(c, 8.0, 66.0, 8.0, 0)   # airborne, -4
        send_pos(c, 8.0, 62.0, 8.0, 0)   # airborne, -4
        send_pos(c, 8.0, 60.0, 8.0, 1)   # landing, -2  -> fall 10, dmg 7

        dmg, healths = collect(c, 2.5)

        # exactly one damage_event, byte-exact tail
        check(len(dmg) == 1,
              what_prefix + "exactly one 0x18 damage_event per fall landing",
              "%d seen" % len(dmg))
        if not dmg:
            c.close()
            return
        expect_dmg = varint(eid) + DMG_TAIL
        check(dmg[0][1] == expect_dmg,
              what_prefix + "0x18 body is byte-exact {varint eid, 8, 0, 0, 0}",
              "%s (want %s)" % (dmg[0][1].hex(), expect_dmg.hex()))

        # a 0x57 re-sync at health 13.0 (food 20, sat 5.0 unchanged)
        hp13 = [b for _, b in healths if abs(health_of(b) - 13.0) < 1e-6]
        check(len(hp13) == 1,
              what_prefix + "one 0x57 re-sync at health 13.0 after the fall",
              "%d health-13 0x57 seen" % len(hp13))
        if hp13:
            # food 20 (varint) and saturation 5.0 (f32) unchanged by damage
            check(hp13[0] == struct.pack(">f", 13.0) + varint(20)
                  + struct.pack(">f", 5.0),
                  what_prefix + "0x57 body is {f32 13.0, varint 20, f32 5.0}",
                  hp13[0].hex())

        passed(what_prefix + "fall-10: one byte-exact 0x18 (fall, dmg 7) + "
               "0x57 at health 13.0 (adventure)")
        c.close()
    finally:
        srv.stop()


def sc_fall_safe(engine=None, what_prefix=""):
    """3-block fall (Y 70 -> 67) on SURVIVAL: the safe distance, no damage."""
    srv = new_server(engine, gamemode="survival")
    try:
        c = t.Conn()
        login_and_get_eid(c, "M30Safe")

        send_pos(c, 8.0, 70.0, 8.0, 1)   # grounded baseline
        send_pos(c, 8.0, 68.5, 8.0, 0)   # airborne, -1.5
        send_pos(c, 8.0, 67.0, 8.0, 1)   # landing, -1.5 -> fall 3, dmg 0

        dmg, healths = collect(c, 2.5)

        # NO damage_event: a safe fall deals no damage
        check(len(dmg) == 0,
              what_prefix + "a 3-block safe fall emits NO 0x18",
              "%d 0x18 seen" % len(dmg))

        # health stays 20.0: only the join-time 0x57, no re-sync
        hp20 = [b for _, b in healths if abs(health_of(b) - 20.0) < 1e-6]
        check(len(hp20) == 1,
              what_prefix + "health stays 20.0 (only the join 0x57, no re-sync)",
              "%d health-20 0x57 seen" % len(hp20))

        passed(what_prefix + "fall-safe: 3-block fall deals no damage "
               "(no 0x18, health stays 20.0, survival)")
        c.close()
    finally:
        srv.stop()


def sc_fall_fatal(engine=None, what_prefix=""):
    """A 30-block fall (Y 70 -> 40) on SURVIVAL deals floor(30 - 3) = 27
    damage, but the player only has 20 HP — the clamp floors health at 0.0
    and the M31 death batch fires (collect() here watches only 0x18/0x57,
    so it pins the clamp + the batch's final health-0 sync; the full batch
    shape is pinned by test_m31). Food/saturation stay at the join values."""
    srv = new_server(engine, gamemode="survival")
    try:
        c = t.Conn()
        login_and_get_eid(c, "M30Fatal")

        send_pos(c, 8.0, 70.0, 8.0, 1)   # grounded baseline
        send_pos(c, 8.0, 55.0, 8.0, 0)   # airborne, -15
        send_pos(c, 8.0, 40.0, 8.0, 1)   # landing, -15 -> fall 30, dmg 27

        dmg, healths = collect(c, 2.5)

        # the damage_event still fires (the hit is announced regardless of
        # whether the damage exceeds remaining health)
        check(len(dmg) == 1,
              what_prefix + "a fatal fall still emits one 0x18",
              "%d seen" % len(dmg))

        # health clamps to 0.0 (not negative), food/sat unchanged
        hp0 = [b for _, b in healths if abs(health_of(b) - 0.0) < 1e-6]
        check(len(hp0) == 1,
              what_prefix + "health clamps to 0.0 on a fatal fall",
              "%d health-0 0x57 seen" % len(hp0))
        if hp0:
            check(hp0[0] == struct.pack(">f", 0.0) + varint(20)
                  + struct.pack(">f", 5.0),
                  what_prefix + "clamped 0x57 body is {f32 0.0, varint 20, "
                  "f32 5.0}", hp0[0].hex())

        passed(what_prefix + "fall-fatal: 30-block fall clamps health to 0.0 "
               "(27 dmg > 20 HP; M31 death batch fires, final sync health 0)")
        c.close()
    finally:
        srv.stop()


def sc_fall_survival(what_prefix=""):
    """The realistic gamemode: a 10-block fall on a SURVIVAL server. Health
    drops floor(10 - 3) = 7 to 13.0; food/saturation stay 20/5.0 because the
    fall's single jump transition (grounded -> airborne) adds only 0.05
    exhaustion, far below the 4.0 threshold — so hunger (M29) does not
    pollute the damage re-sync."""
    srv = new_server(gamemode="survival")
    try:
        c = t.Conn()
        login_and_get_eid(c, "M30Surv")

        send_pos(c, 8.0, 70.0, 8.0, 1)   # grounded baseline
        send_pos(c, 8.0, 66.0, 8.0, 0)   # airborne, -4 (jump transition:
                                          # +0.05 exhaustion, under 4.0)
        send_pos(c, 8.0, 62.0, 8.0, 0)   # airborne, -4
        send_pos(c, 8.0, 60.0, 8.0, 1)   # landing, -2 -> fall 10, dmg 7

        dmg, healths = collect(c, 2.5)

        check(len(dmg) == 1,
              what_prefix + "survival fall emits one 0x18",
              "%d seen" % len(dmg))

        hp13 = [b for _, b in healths if abs(health_of(b) - 13.0) < 1e-6]
        check(len(hp13) == 1,
              what_prefix + "survival fall re-syncs health to 13.0",
              "%d health-13 0x57 seen" % len(hp13))
        if hp13:
            # food 20 / saturation 5.0 UNCHANGED: the fall's exhaustion (0.05)
            # never reaches the 4.0 threshold, so no hunger 0x57 rides along
            check(hp13[0] == struct.pack(">f", 13.0) + varint(20)
                  + struct.pack(">f", 5.0),
                  what_prefix + "survival 0x57 keeps food 20 / sat 5.0 "
                  "(hunger did not pollute the re-sync)", hp13[0].hex())

        passed(what_prefix + "fall-survival: 10-block fall on survival -> "
                "health 13.0, food/sat unchanged (hunger under threshold)")
        c.close()
    finally:
        srv.stop()


def sc_fall_order(engine=None, what_prefix=""):
    """Ordering pin: the 0x18 damage_event arrives BEFORE the health-13
    0x57 re-sync on the same stream (cause then effect), on SURVIVAL."""
    srv = new_server(engine, gamemode="survival")
    try:
        c = t.Conn()
        login_and_get_eid(c, "M30Order")

        send_pos(c, 8.0, 70.0, 8.0, 1)
        send_pos(c, 8.0, 66.0, 8.0, 0)
        send_pos(c, 8.0, 62.0, 8.0, 0)
        send_pos(c, 8.0, 60.0, 8.0, 1)

        # Collect the FULL ordered stream of the two relevant pids.
        order = []   # [("dmg"|"hp13", )] in arrival order
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline:
            try:
                pid, body = c.read_packet(timeout=0.5)
            except TimeoutError:
                continue
            except ConnectionError:
                raise Fail("server closed mid-stream")
            if pid == 0x18:
                order.append("dmg")
            elif pid == 0x57 and abs(health_of(body) - 13.0) < 1e-6:
                order.append("hp13")
            elif pid == 0x23:
                c.send(t.packet(0x12, body))
            elif pid == 0x1A:
                raise Fail("kicked mid-stream (Disconnect 0x1a)")

        check(order == ["dmg", "hp13"],
              what_prefix + "0x18 damage_event precedes the health-13 0x57",
              "order %s" % order)

        passed(what_prefix + "fall ordering: 0x18 then 0x57 (cause->effect, "
               "survival)")
        c.close()
    finally:
        srv.stop()


def sc_fall_invulnerable(engine=None, gamemode="creative", what_prefix=""):
    """The invulnerability exemption: a 10-block fall on a CREATIVE or
    SPECTATOR server deals NO damage — those gamemodes are invulnerable
    (abilities bit 0x01; wiki "Spectator": "cannot take damage"). NO 0x18,
    health stays 20.0 (only the join-time 0x57). This is the regression pin
    for the reported bug (fall damage in creative)."""
    srv = new_server(engine, gamemode=gamemode)
    try:
        c = t.Conn()
        login_and_get_eid(c, "M30Inv")

        send_pos(c, 8.0, 70.0, 8.0, 1)   # grounded baseline
        send_pos(c, 8.0, 66.0, 8.0, 0)   # airborne, -4
        send_pos(c, 8.0, 62.0, 8.0, 0)   # airborne, -4
        send_pos(c, 8.0, 60.0, 8.0, 1)   # landing, -2 -> fall 10, NO damage

        dmg, healths = collect(c, 2.5)

        # NO damage_event: the invulnerable gamemode takes no fall damage
        check(len(dmg) == 0,
              what_prefix + "a 10-block fall on %s emits NO 0x18" % gamemode,
              "%d 0x18 seen" % len(dmg))

        # health stays 20.0: only the join-time 0x57, no re-sync
        hp20 = [b for _, b in healths if abs(health_of(b) - 20.0) < 1e-6]
        check(len(hp20) == 1,
              what_prefix + "health stays 20.0 on %s (only the join 0x57)"
              % gamemode,
              "%d health-20 0x57 seen" % len(hp20))

        passed(what_prefix + "fall-%s: 10-block fall deals NO damage "
                "(invulnerable; no 0x18, health stays 20.0)" % gamemode)
        c.close()
    finally:
        srv.stop()


def ensure_engines():
    for target in ("libslp", "libslpvm"):
        r = subprocess.run(["make", target], cwd=m6s.REPO,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("make %s failed:\n%s\n%s" % (target, r.stdout, r.stderr))


def main():
    global FAILURES
    ensure_engines()
    try:
        steps = [
            ("fall-10",        sc_fall),
            ("fall-safe",      sc_fall_safe),
            ("fall-fatal",     sc_fall_fatal),
            ("fall-survival",  sc_fall_survival),
            ("fall-order",     sc_fall_order),
            ("fall-creative",  lambda: sc_fall_invulnerable(
                                       gamemode="creative")),
            ("fall-spectator", lambda: sc_fall_invulnerable(
                                       gamemode="spectator")),
            ("vm-fall-10",        lambda: sc_fall(engine="./libslpvm.so",
                                                  what_prefix="vm: ")),
            ("vm-fall-creative",  lambda: sc_fall_invulnerable(
                                         engine="./libslpvm.so",
                                         gamemode="creative",
                                         what_prefix="vm: ")),
        ]
        for name, fn in steps:
            try:
                fn()
            except Fail as e:
                FAILURES += 1
                print("[FAIL] (%s) %s" % (name, e))
            except Exception as e:  # noqa: BLE001 — report, don't traceback
                FAILURES += 1
                print("[FAIL] (%s) unexpected %s: %s"
                      % (name, type(e).__name__, e))
    finally:
        pass

    if FAILURES:
        print("\n%d scenario(s) failed" % FAILURES)
        sys.exit(1)
    print("\nall M30 fall-damage checks passed")


if __name__ == "__main__":
    main()