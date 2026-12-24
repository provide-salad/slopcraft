# SPDX-License-Identifier: GPL-3.0-or-later

"""M6 commands test: ChatCommand (c2s 0x04) semantics.

Since M10 the six commands live in scripts/commands.slp — this suite
REQUIRES a server with the script loaded (`make run-scripted`); a
scriptless server fails the preflight loudly.
Reply shapes capture-pinned against vanilla 1.20.1 (25599) on
2026-12-16 — see the command block comment in packets.c.

Scenarios:

  list      — A+B in the world; A sends "list": A gets ONE 0x64 with
              translate "commands.list.players", with[] = ["2", "20",
              {extra: [A-card, gray ", " separator, B-card], text:""}]
              — count/max as JSON STRINGS, names in JOIN order, each
              card hoverable with the offline UUID + click-to-/tell.
              Replies are private: B hears nothing.
  say       — B sends "say hi there": BOTH A and B get
              {"text":"[B] hi there"} (the sender sees their own /say,
              like vanilla; multi-space messages survive).
  help      — A sends "help": A gets exactly five plain {"text":...}
              lines (/gamemode, /help, /list, /say, /time);
              B hears nothing.
  unknown   — A sends "foobar": A gets vanilla's two-message red pair
              (command.unknown.command + the underlined usage line);
              B hears nothing. "/say" with no message is the captured
              INCOMPLETE shape (plain prefix, no underline).
  gamemode  — capture-pinned 2026-12-21 (two-bot capture, every mode):
              per mode the actor gets the wire 0x34 {flags, 0.05, 0.1}
              (creative 0x0d, spectator 0x07, survival 0x00) TWICE
              (byte-identical — vanilla's mode-transition sync), the
              world-wide 0x3a {mask 4, count 1, uuid, mode} (actor
              included), 0x1f {reason 3, f32 mode} to the actor, then
              the second 0x34, then the 0x64 success. B never hears
              the 0x34/0x1f/0x64. A no-op (mode unchanged) is SILENT —
              vanilla sends nothing. "gamemode bogus" gets vanilla's
              enum-argument pair (argument.gamemode.invalid + the
              "..." line); bare "gamemode" the incomplete pair.
  time      — "time set night" replies {"translate":
              "commands.time.set","with":["13000"]} (a STRING) and
              pushes 0x5e world-wide immediately; "time set 20000"
              passes numerics through; query daytime/day/gametime
              reply with strings (day == daytime // 24000); "time add
              100" replies with the new absolute tod. The captured
              error shapes: frobnicate -> unknown.argument (bad arg
              underlined), "time set abc" -> parsing.float.expected,
              bare "time"/"time set"/"time query" -> the incomplete
              pair with the plain prefix.
  survives  — the connection lives on through all of it (a chat echo
              still relays afterwards), and a leading "/list" (slash
              included — synthetic-client friendliness) behaves like
              "list".

Usage:  ./slopcraft &   then   python3 tests/test_m6_commands.py
"""
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_m4_chat as t  # noqa: E402  (Conn, login, 0x64 parsing)
import test_m2_login as m2  # noqa: E402  (offline_uuid)

check = t.check


def dashed_uuid(raw):
    h = raw.hex()
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


def drain_chats(c, seconds, what):
    """Every 0x64 component in the window (kicks are failures)."""
    objs = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = t._pump(c, what)
        if got is None:
            continue
        if got[0] == 0x64:
            objs.append(t.parse_system_chat(got[1])[0])
    return objs


def name_card(obj_name, who_name):
    """The vanilla profile component shape one /list name entry must
    have: insertion + click-to-/tell + show_entity hover card."""
    check(obj_name.get("text") == who_name, "name entry text", obj_name)
    check(obj_name.get("insertion") == who_name, "name entry insertion",
          obj_name)
    check(obj_name.get("clickEvent", {}).get("value") ==
          "/tell %s " % who_name, "name entry click-to-/tell", obj_name)
    hover = obj_name.get("hoverEvent", {})
    check(hover.get("action") == "show_entity", "name hover is a card",
          hover)
    contents = hover.get("contents", {})
    check(contents.get("type") == "minecraft:player", "hover card type",
          contents)
    check(contents.get("id") == dashed_uuid(m2.offline_uuid(who_name)),
          "hover card carries the offline UUID", contents)


# ---------------- scenarios ----------------

def preflight():
    """M10: the six commands live in scripts/commands.slp — this suite
    REQUIRES a server with the script loaded (`make run-scripted`). A
    scriptless server answers /list with the unknown-command pair;
    say so loudly here instead of failing twenty shape checks."""
    a = t.Conn()
    try:
        t.login_to_play(a, "Preflight")
        drain_chats(a, 1.0, "preflight/drain")
        a.chat_command("list")
        objs = drain_chats(a, 2.5, "preflight/probe")
        blob = json.dumps(objs)
        if "command.unknown.command" in blob:
            raise t.Fail("server has NO SCRIPT loaded — the six commands "
                         "live in scripts/commands.slp; restart it with "
                         "'make run-scripted' (M10)")
        if "commands.list.players" not in blob:
            raise t.Fail("preflight: /list got no scripted reply — is "
                         "scripts/commands.slp loaded at all?")
        print("[PASS] preflight: the server runs scripts/commands.slp")
    finally:
        a.close()


def sc_list():
    a, b = t.Conn(), t.Conn()
    try:
        t.login_to_play(a, "ListBoss")
        t.login_to_play(b, "ListPeer")
        drain_chats(a, 2.0, "list/drain-a")
        drain_chats(b, 1.0, "list/drain-b")

        a.chat_command("list")
        objs = drain_chats(a, 1.5, "list/A")
        check(len(objs) == 1, "list: exactly one reply", len(objs))
        o = objs[0]
        check(o.get("translate") == "commands.list.players",
              "list: translate key", o)
        with_ = o.get("with", [])
        check(len(with_) == 3, "list: with has 3 args", with_)
        check(with_[0] == "2" and with_[1] == "20",
              "list: count/max are JSON STRINGS", with_[:2])
        inner = with_[2]
        check(isinstance(inner, dict) and "extra" in inner,
              "list: names live in {extra:[...],text:\"\"}", inner)
        check(inner.get("text") == "", "list: inner text empty", inner)
        extra = inner.get("extra", [])
        check(len(extra) == 3, "list: two names + one separator", extra)
        name_card(extra[0], "ListBoss")
        check(extra[1] == {"color": "gray", "text": ", "},
              "list: gray separator component", extra[1])
        name_card(extra[2], "ListPeer")
        # join order: ListBoss joined first.
        check(extra[0].get("text") == "ListBoss",
              "list: join order (not reverse)", extra[0].get("text"))

        # replies are private
        check(drain_chats(b, 1.0, "list/B-silence") == [],
              "list: B hears nothing")
        print("[PASS] list: vanilla component, string counts, join "
              "order, private reply")
    finally:
        a.close()
        b.close()


def sc_say():
    a, b = t.Conn(), t.Conn()
    try:
        t.login_to_play(a, "SayBoss")
        t.login_to_play(b, "SayPeer")
        drain_chats(a, 2.0, "say/drain-a")
        drain_chats(b, 1.0, "say/drain-b")

        b.chat_command("say hi  there")
        ao = drain_chats(a, 1.5, "say/A")
        bo = drain_chats(b, 1.0, "say/B")
        check(len(ao) == 1 and ao[0].get("text") == "[SayPeer] hi  there",
              "say: A sees the broadcast", ao)
        check(len(bo) == 1 and bo[0].get("text") == "[SayPeer] hi  there",
              "say: the sender sees their own /say", bo)
        print("[PASS] say: [name] message to everyone incl. the sender, "
              "inner spaces kept")
    finally:
        a.close()
        b.close()


def sc_help():
    a, b = t.Conn(), t.Conn()
    try:
        t.login_to_play(a, "HelpBoss")
        t.login_to_play(b, "HelpPeer")
        drain_chats(a, 2.0, "help/drain-a")
        drain_chats(b, 1.0, "help/drain-b")

        a.chat_command("help")
        objs = drain_chats(a, 1.5, "help/A")
        texts = [o.get("text") for o in objs]
        check(texts == ["/gamemode <mode>", "/help", "/list",
                        "/say <message>", "/time <set|add|query>"],
              "help: exactly the five command lines", texts)
        check(drain_chats(b, 1.0, "help/B-silence") == [],
              "help: B hears nothing")
        print("[PASS] help: one plain line per command, private")
    finally:
        a.close()
        b.close()


def sc_unknown():
    a, b = t.Conn(), t.Conn()
    try:
        t.login_to_play(a, "UnkBoss")
        t.login_to_play(b, "UnkPeer")
        drain_chats(a, 2.0, "unk/drain-a")
        drain_chats(b, 1.0, "unk/drain-b")

        a.chat_command("foobar")
        objs = drain_chats(a, 1.5, "unk/A")
        check(len(objs) == 2, "unknown: the red pair", len(objs))
        first = objs[0]
        check(first.get("color") == "red" and first.get("text") == "",
              "unknown: first message is red/empty", first)
        ex = first.get("extra", [])
        check(len(ex) == 1 and ex[0].get("translate") ==
              "command.unknown.command", "unknown: translate key", first)
        second = objs[1]
        gray = second.get("extra", [{}])[0]
        check(gray.get("color") == "gray", "unknown: usage wrapper gray",
              second)
        check(gray.get("clickEvent", {}).get("value") == "/foobar",
              "unknown: click-to-suggest the typed command", gray)
        inner = gray.get("extra", [])
        check(len(inner) == 3, "unknown: usage has 3 parts", inner)
        check(inner[1].get("text") == "foobar" and
              inner[1].get("underlined") is True and
              inner[1].get("color") == "red",
              "unknown: the typed command underlined red", inner)
        check(inner[2].get("translate") == "command.context.here",
              "unknown: context marker", inner)
        check(drain_chats(b, 1.0, "unk/B-silence") == [],
              "unknown: B hears nothing")

        # "/say" with no message = a known command stopped at a
        # missing argument — the captured INCOMPLETE shape (same as
        # bare /time on vanilla): unknown.command first, then a gray
        # wrapper whose extra holds the plain prefix "say" — no
        # underline, no leading empty (unlike the unknown-command
        # pair above)
        a.chat_command("say")
        objs = drain_chats(a, 1.5, "unk/say-empty")
        check(len(objs) == 2, "say-without-message: the red pair",
              len(objs))
        check(objs[0].get("extra", [{}])[0].get("translate") ==
              "command.unknown.command", "say-empty: unknown.command",
              objs[0])
        wrap = objs[1].get("extra", [{}])[0]
        check(wrap.get("color") == "gray" and
              wrap.get("clickEvent", {}).get("value") == "/say",
              "say-empty: gray suggest wrapper", objs[1])
        check(wrap.get("extra") == [
                  {"text": "say"},
                  {"italic": True, "color": "red",
                   "translate": "command.context.here"}],
              "say-empty: plain prefix, no underline", wrap.get("extra"))
        print("[PASS] unknown: vanilla two-message red pair; bare /say "
              "is the captured incomplete shape")
    finally:
        a.close()
        b.close()


def sc_survives():
    a = t.Conn()
    try:
        t.login_to_play(a, "SurvBoss")
        drain_chats(a, 2.0, "surv/drain")

        # a leading slash is stripped (synthetic-client friendliness;
        # a real client strips it itself)
        a.chat_command("/list")
        objs = drain_chats(a, 1.5, "surv/slash-list")
        check(len(objs) == 1 and objs[0].get("translate") ==
              "commands.list.players", "leading-slash /list works", objs)

        # and the connection is still a first-class citizen: chat
        # relays, commands keep answering
        a.chat("still here")
        t.expect_chat(a, "<SurvBoss> still here", "surv/chat-echo")
        a.chat_command("help")
        texts = [o.get("text") for o in drain_chats(a, 1.5, "surv/help2")]
        check(texts == ["/gamemode <mode>", "/help", "/list",
                        "/say <message>", "/time <set|add|query>"],
              "commands still answer after the lot", texts)
        print("[PASS] survives: slash-stripping + connection healthy "
              "through everything")
    finally:
        a.close()


def read_varint(body, i):
    """(value, next_index) — the wire's VarInt."""
    n = 0
    shift = 0
    while True:
        b = body[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n, i
        shift += 7


def parse_pinfo_gamemode(body):
    """0x3a PlayerInfoUpdate {varint mask, varint count, uuid[16],
    varint gamemode} — the mask-4 gamemode-only shape /gamemode
    broadcasts (captured 2026-12-16)."""
    mask, i = read_varint(body, 0)
    count, i = read_varint(body, i)
    uuid = body[i:i + 16]
    gm, i = read_varint(body, i + 16)
    return mask, count, uuid, gm, body[i:]


def collect(c, seconds, pids, what):
    """[(pid, body)] for the given packet ids in the window."""
    out = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = t._pump(c, what)
        if got is None:
            continue
        if got[0] in pids:
            out.append(got)
    return out


def reply_64(c, seconds, what):
    """The first 0x64 component in the window, parsed — EARLY EXIT.
    For the timing-sensitive reads: a full collect() window lets the
    world clock drift the tod between commands (20 ticks/s), so the
    query/add cross-check needs the replies back-to-back. Command
    replies are the only 0x64s in these scenarios."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = t._pump(c, what)
        if got is None:
            continue
        if got[0] == 0x64:
            return t.parse_system_chat(got[1])[0]
    return None


def sc_gamemode():
    """The /gamemode round-trip, capture-pinned (2026-12-21, two-bot
    capture on the vanilla reference — every mode): per mode the actor
    gets the captured wire 0x34 {flags, 0.05, 0.1} (twice — the second
    is vanilla's byte-identical mode-transition sync), the world-wide
    0x3a {mask 4, count 1, uuid, mode} (actor included), 0x1f
    {reason 3, f32 mode} to the actor, then the second 0x34, then the
    0x64 success. B never hears the 0x34/0x1f/0x64. A no-op (mode
    unchanged) is SILENT in vanilla — nothing on the wire. Bad/missing
    modes get their captured error shapes."""
    a, b = t.Conn(), t.Conn()
    try:
        t.login_to_play(a, "GmBoss")
        t.login_to_play(b, "GmPeer")
        drain_chats(a, 2.0, "gm/drain-a")
        drain_chats(b, 1.0, "gm/drain-b")

        rounds = [
            ("survival", 0x00, 0, "survival"),
            ("creative", 0x0d, 1, "creative"),
            ("spectator", 0x07, 3, "spectator"),
        ]
        for word, flags, gm_id, mode_name in rounds:
            a.chat_command("gamemode " + word)
            got_a = collect(a, 2.5, (0x64, 0x34, 0x3a, 0x1f), "gm/a-" + word)
            got_b = collect(b, 2.0, (0x34, 0x3a, 0x64, 0x1f), "gm/b-" + word)

            # the captured wire order: 0x34, 0x3a, 0x1f, 0x34, 0x64
            check([p for p, _ in got_a] == [0x34, 0x3a, 0x1f, 0x34, 0x64],
                  "gamemode %s: wire order 0x34/0x3a/0x1f/0x34/0x64" % word,
                  [p for p, _ in got_a])

            abils = [body for p, body in got_a if p == 0x34]
            want = bytes([flags]) + bytes.fromhex("3d4ccccd3dcccccd")
            check(len(abils) == 2 and abils[0] == want and abils[1] == want,
                  "gamemode %s: 0x34 %02x + speeds (twice)" % (word, flags),
                  [x.hex() for x in abils])

            gs = [body for p, body in got_a if p == 0x1f]
            want_gs = bytes([3]) + struct.pack(">f", float(gm_id))
            check(len(gs) == 1 and gs[0] == want_gs,
                  "gamemode %s: 0x1f reason 3 + f32 mode" % word,
                  [x.hex() for x in gs])

            infos_a = [body for p, body in got_a if p == 0x3a]
            check(len(infos_a) == 1, "gamemode %s: actor gets the 0x3a"
                  % word, len(infos_a))
            mask, count, uuid, gm, rest = parse_pinfo_gamemode(infos_a[0])
            check((mask, count, gm, rest) == (4, 1, gm_id, b""),
                  "gamemode %s: 0x3a mask/count/gamemode" % word,
                  (mask, count, gm, rest.hex()))
            check(uuid == m2.offline_uuid("GmBoss"),
                  "gamemode %s: 0x3a carries the actor's UUID" % word,
                  uuid.hex())

            infos_b = [body for p, body in got_b if p == 0x3a]
            check(len(infos_b) == 1, "gamemode %s: B sees the 0x3a"
                  % word, len(infos_b))
            mask, count, uuid, gm, rest = parse_pinfo_gamemode(infos_b[0])
            check((mask, count, gm) == (4, 1, gm_id),
                  "gamemode %s: B's 0x3a carries the mode" % word,
                  (mask, count, gm))

            succ = [t.parse_system_chat(body)[0]
                    for p, body in got_a if p == 0x64]
            check(succ == [{"translate": "commands.gamemode.success.self",
                            "with": [{"translate": "gameMode." + mode_name}]}],
                  "gamemode %s: success message" % word, succ)
            check([p for p, _ in got_b if p in (0x34, 0x1f, 0x64)] == [],
                  "gamemode %s: B hears no abilities/game_state/success"
                  % word,
                  [p for p, _ in got_b])

        # no-op: vanilla is SILENT when the mode is unchanged (captured
        # 2026-12-21). a is in spectator after the rounds; /gamemode
        # spectator must produce NOTHING (no wire, no success).
        drain_chats(a, 1.0, "gm/noop-drain")
        a.chat_command("gamemode spectator")
        got_noop = collect(a, 2.0, (0x64, 0x34, 0x3a, 0x1f), "gm/a-noop")
        check(got_noop == [], "gamemode spectator (no-op): vanilla silence",
              [p for p, _ in got_noop])

        # bad mode: vanilla's enum-argument pair (no gray wrapper, no
        # click event — captured verbatim)
        a.chat_command("gamemode bogus")
        objs = drain_chats(a, 1.5, "gm/bogus")
        check(len(objs) == 2, "gamemode bogus: the pair", len(objs))
        check(objs[0] == {"color": "red",
                          "extra": [{"translate": "argument.gamemode.invalid",
                                     "with": ["bogus"]}],
                          "text": ""},
              "gamemode bogus: argument.gamemode.invalid", objs[0])
        check(objs[1] == {"color": "red",
                          "extra": [{"text": "..."},
                                    {"text": "mode bogus"},
                                    {"italic": True, "color": "red",
                                     "translate": "command.context.here"}],
                          "text": ""},
              "gamemode bogus: the '...' line", objs[1])

        # bare /gamemode: the incomplete shape (prefix "gamemode")
        a.chat_command("gamemode")
        objs = drain_chats(a, 1.5, "gm/bare")
        check(len(objs) == 2, "bare gamemode: the pair", len(objs))
        wrap = objs[1].get("extra", [{}])[0]
        check(wrap.get("extra", [{}])[0] == {"text": "gamemode"},
              "bare gamemode: plain prefix", wrap)
        print("[PASS] gamemode: captured 0x34/0x3a/0x1f/0x34/0x64 wire, "
              "world-wide 0x3a, private abilities/game_state/success, "
              "no-op silence, captured error pairs")
    finally:
        a.close()
        b.close()


def sc_time():
    """The /time surface against the world clock: set (named + numeric)
    replies with the string tod and pushes 0x5e to EVERYONE (asker
    included — the capture shows 0x64 then 0x5e); query replies with
    string daytime/day/gametime; the captured error shapes for a bad
    subcommand, a bad value, and missing args."""
    a, b = t.Conn(), t.Conn()
    try:
        t.login_to_play(a, "TimeBoss")
        t.login_to_play(b, "TimePeer")
        drain_chats(a, 2.0, "t/drain-a")
        drain_chats(b, 1.0, "t/drain-b")

        # The FIRST set absorbs any in-flight 1Hz 0x5e ticks: once
        # dayTime is 13000, every later tick reads >= 13000, so the
        # SECOND window's first 0x5e is race-free. (Under load a stale
        # pre-set tick used to slip in ahead of the immediate
        # broadcast and fail the first-0x5e check — the observed
        # flake; the immediate broadcast itself is never in doubt.)
        a.chat_command("time set night")
        collect(a, 1.2, (0x64, 0x5e), "t/set-warmup")

        a.chat_command("time set night")
        got = collect(a, 2.0, (0x64, 0x5e), "t/set")
        reply = [t.parse_system_chat(body)[0]
                 for p, body in got if p == 0x64]
        check(reply == [{"translate": "commands.time.set",
                         "with": ["13000"]}],
              "time set night: string 13000 reply", reply)
        tods_a = [struct.unpack_from(">QQ", body, 0)[1]
                  for p, body in got if p == 0x5e]
        check(tods_a and tods_a[0] >= 13000,
              "time set night: immediate 0x5e to the asker", tods_a)
        tods_b = [struct.unpack_from(">QQ", body, 0)[1]
                  for p, body in collect(b, 1.5, (0x5e,), "t/set-b")]
        check(tods_b and tods_b[0] >= 13000,
              "time set night: the world sees it too", tods_b)

        a.chat_command("time set 20000")
        o = reply_64(a, 2.0, "t/set2")
        check(o == {"translate": "commands.time.set", "with": ["20000"]},
              "time set 20000: numeric passthrough", o)

        # back-to-back early-exit reads: the world clock runs at 20
        # ticks/s, so full collect() windows would drift the tod
        # between commands
        a.chat_command("time query daytime")
        o = reply_64(a, 2.0, "t/q1")
        check(o is not None and int(o["with"][0]) >= 20000,
              "time query daytime: string >= 20000", o)
        v_daytime = int(o["with"][0])
        check(v_daytime < 24000,
              "day query stays deterministic (set 20000 anchors it)",
              v_daytime)
        a.chat_command("time query day")
        o = reply_64(a, 2.0, "t/q2")
        v_day = int(o["with"][0])
        check(v_day == v_daytime // 24000,
              "time query day == daytime // 24000", (v_day, v_daytime))
        a.chat_command("time query gametime")
        o = reply_64(a, 2.0, "t/q3")
        check(o is not None and int(o["with"][0]) >= 0,
              "time query gametime: a number", o)

        a.chat_command("time add 100")
        o = reply_64(a, 2.0, "t/add")
        v_add = int(o["with"][0])
        check(v_daytime + 100 <= v_add <= v_daytime + 240,
              "time add 100: absolute new tod (small race window)",
              (v_daytime, v_add))

        # the captured error shapes
        a.chat_command("time frobnicate")
        objs = drain_chats(a, 1.5, "t/e1")
        check(len(objs) == 2 and objs[0].get("extra", [{}])[0].get(
                  "translate") == "command.unknown.argument",
              "time frobnicate: unknown.argument", objs[:1])
        inner = objs[1]["extra"][0]["extra"]
        check(inner[0] == {"text": "time "} and
              inner[1] == {"underlined": True, "color": "red",
                           "text": "frobnicate"},
              "time frobnicate: underlined bad arg", inner)

        a.chat_command("time set abc")
        objs = drain_chats(a, 1.5, "t/e2")
        check(len(objs) == 2 and objs[0].get("extra", [{}])[0].get(
                  "translate") == "parsing.float.expected",
              "time set abc: parsing.float.expected", objs[:1])

        for cmd, prefix in (("time", "time"),
                            ("time set", "time set"),
                            ("time query", "time query")):
            a.chat_command(cmd)
            objs = drain_chats(a, 1.2, "t/e3-" + cmd.replace(" ", "_"))
            check(len(objs) == 2, cmd + ": the pair", len(objs))
            check(objs[1]["extra"][0]["extra"][0] == {"text": prefix},
                  cmd + ": incomplete prefix", objs[1])
        print("[PASS] time: set/add/query replies are stringified, 0x5e "
              "goes world-wide, captured error shapes")
    finally:
        a.close()
        b.close()


def main():
    try:
        preflight()
    except (t.Fail, AssertionError) as e:
        print("[FAIL] (preflight) %s" % e)
        sys.exit(1)
    scenarios = [("list", sc_list), ("say", sc_say),
                 ("help", sc_help), ("unknown", sc_unknown),
                 ("survives", sc_survives),
                 ("gamemode", sc_gamemode), ("time", sc_time)]
    failed = 0
    print("--- M6 commands suite: %d scenarios ---" % len(scenarios))
    for name, fn in scenarios:
        try:
            fn()
        except (t.Fail, AssertionError) as e:
            failed += 1
            print("[FAIL] (%s) %s" % (name, e))
    if failed:
        print("\n%d scenario(s) failed" % failed)
        sys.exit(1)
    print("\nall M6 command checks passed")


if __name__ == "__main__":
    main()