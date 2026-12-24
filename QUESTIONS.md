# Questions / decisions notes (while you're away) — 2026-12-19

Working M8 (commands → SLP) from the approved plan. Nothing has blocked
so far; these are decisions I made unilaterally (veto anything you dislike)
and the one thing I genuinely cannot do.

## Needs a human

1. **Real-client acceptance** — DONE 2026-12-20 (fix commit 1c5b128,
   LOCAL ONLY). A real 1.20.1 client (`_MachineOperator`) poked the
   running scripted server through a watched 5-minute window
   (11:16-11:21 PST, 361 log lines): the experience layer came back
   clean — keep-alive 19 challenges / 19 answered, show_entity hovers +
   suggest_command clicks rendered as expected, all six commands worked
   (/list /say /help /time /gamemode /give, incl. /give @p stone
   delivery), chunk streaming followed the client, zero
   dropped-component/kick/error lines. One gap found and fixed: "No
   command suggestions" — commands.slp owned the six commands but never
   declared them (M18), so no declare_commands (0x10) rode the join;
   commit 1c5b128 adds six top-level declare_command calls, and the 0x10
   (6 commands, 56 bytes) now rides every join, byte-identical on both
   engines (m6 suites green on both, test_m18 vm-declare identical). The
   wire-level acceptance is resolved; the tab-completion display awaits
   your eyeball confirmation — the server is up on 25565, reconnect and
   press Tab after "/".

## Decisions made unilaterally (say "no" and I'll change them)

2. **New builtin names**: `say_raw(component)` (broadcast) and
   `msg_raw(player, component)` (private) for verbatim-JSON chat,
   mirroring the existing `say`/`msg` text builtins. The host validates
   the JSON (strict RFC 8259 parser + lone-surrogate rejection) and
   drops + logs invalid components — a script string bug can never kick
   a client again (the /give missing-brace precedent).

3. **`split(s)` returns a list of `[word, start_offset]` pairs**, not
   bare words — the command error shapes underline verbatim slices of
   the typed input, so the port needs token offsets. Pairs can't
   desync; bare words would need a second parallel builtin.

4. **List membership rides `contains`**: `contains(list, value)` now
   works (string behavior unchanged) — the /give port validates item
   names with `contains(items(), path)`.

5. **Overflow log fd**: factoring the give core into a host function
   makes the "inventory full" log line carry the TARGET's fd instead
   of the actor's (the line is about the target's inventory). Log-only
   difference, invisible to the wire suites, arguably more accurate.

6. **C's command implementations stay** after the port passes (the
   script claims exactly /list /say /help /time /gamemode /give;
   everything else still falls through to C). Deleting C's copies is
   the follow-up PLAN.md already describes, not M8.

7. **`/list` at 1000+ players** will be slow in the port (string
   concat is O(n²) in the scratch arena); at realistic player counts
   it's a non-issue. Documented, not fixed.

8. **New builtin `tonumber(s)`** — the one ABI addition the port
   forced that wasn't in the M8 plan. SLP arithmetic needs V_NUM and
   there was no string→number path at all (no ord/parseInt), but
   /time values and /give counts are digit tokens C parses with
   strtoll. Semantics: optional single sign, ≥1 ASCII digits, whole
   token, exact within ±2^53 — otherwise **nil, never an error** (an
   erroring handler claims nothing and C would run its own command →
   double reply). The command-level bounds (the ±4294967295 tick
   window, /give's 1..6400) live in the SCRIPT, where C checks them,
   so the error shapes stay byte-exact. The pure-language alternative
   (a 10-branch digit lookup) was uglier and buggier.

9. **Fixed a latent script.c bug the port exposed**: `arena_fmt`
   staged every `+`-concatenation through a 512-byte buffer and
   SILENTLY truncated at 511 chars. Harmless for say/msg text, fatal
   for the port's components (/list ~1 KB, /give success ~700 B) —
   they came out invalid JSON and host_chat_raw's gate dropped them
   (the gate earned its keep on day one). Now two-pass vsnprintf:
   exact length, correctly-sized arena allocation. Regression test
   pins length + content across the old boundary (157/157). No
   documented behavior said 512 was a limit; if you want a cap back,
   say so — it would belong at a much higher number, with a loud
   failure instead of a silent cut.
10. **Added a third startup check to the plugin ABI (`host_size`)**:
    `slp_api_v1` now carries `abi`, `struct_size`, AND `host_size`
    (= `sizeof(slp_host)` as the engine saw it). Rationale: the
    engine calls THROUGH the host table the server hands it at init,
    so a `slp_host` that grows between the server build and the
    engine build — with nobody bumping `SLP_ABI_VERSION` — makes the
    engine jump through function pointers at wrong offsets: heap
    corruption. The M8 table grew nine fields in one milestone;
    convention-only protection is exactly what failed on 2026-12-16.
    Mechanical check wins: mismatch is a FATAL startup error and the
    log names all six numbers (engine abi/struct/host, server
    abi/struct/host). The mismatch fixture lies about all three
    (`.host_size` left zero by the designated initializer) and
    tests/test_m9_plugin.py pins the "host 0 bytes" log fragment.

11. **The last follow-up is a product decision, so I did NOT do it**:
    deleting C's command implementations (/list /say /help /time
    /gamemode /give in packets.c) now that scripts/commands.slp claims
    them. Why it needs you: the C code is also the NO-SCRIPT fallback —
    the repo's slopcraft.conf ships WITHOUT the script key (deliberate,
    M8: "opt-in until it has proven itself"), and the M6 wire suites
    pass unmodified against that default server. Delete the C
    implementations and a scriptless server loses those commands →
    the M6 suites fail → the conf or the test harness must change too.
    Three coherent paths, your call:
    (a) keep both (status quo — the script claims, C answers when no
        script is loaded; zero risk, some dead-weight code);
    (b) delete C's implementations AND ship `script =
        scripts/commands.slp` in the default conf — the script becomes
        the one implementation, but every server now needs libslp.so
        present (a missing engine is already a loud startup error, so
        this is fail-safe, just less standalone);
    (c) delete C's implementations and keep the conf scriptless — the
        commands simply stop existing without a script; the M6 suites
        would need a script-loading harness (they currently run against
        the bare default server).
    (b) is the cleanest end-state if the plugin is here to stay; (a)
    is fine forever too. Not urgent — everything is green either way.

## Standing instructions (user, 2026-12-19 — not a decision, a rule)

- **NEVER push anything to origin** (https://github.com/provide-salad/slopcraft.git).
  The remote exists; commits stay LOCAL, permanently, unless the user
  says otherwise in a future session. Verbatim: "NO. NEVER push
  anything."
- Real-client acceptance (#1) is blocked on the USER side: the container
  has no port forwarding set up yet, so the client can't reach 25565.
  The scripted acceptance server (PID 7630, /tmp/opencode/dev-scripted.conf)
  stays running for when that changes.
- C-removal decision (#11): the user chose **(c) — delete C's command
  implementations, keep the conf scriptless**. The commands simply stop
  existing without a script; the M6 suites get a script-loading harness.
- Next milestone after the removal: **zlib packet compression** (the
  Makefile's reserved slot).

## M10 resume point (DONE 2026-12-19 — kept as a record)

M10 shipped as commit `9e06eba` (LOCAL ONLY — never push, standing
rule). All six steps below were executed; the computer crash in
between cost nothing (the repo and QUESTIONS.md persisted; only
/tmp was wiped — the acceptance snapshot was recreated). The one
thing the crash-run didn't reveal until the re-run: the give suite's
survival_consumption scenario spawns its OWN ScratchServer, which
needed `script = scripts/commands.slp` in its conf like every other
command user after M10. Final state: full wire regression 18/18
green against the scripted server, make test 163/163, zero-warning
build.

State at pause (historical): tree clean at commit 198e739 (M9 +
scripted-dev.conf + `make run-scripted`). The C-command deletion had
NOT touched the tree — packets.c was untouched; only the deletion
TOOL was built and fixed.

The tool: /home/m10-tools/delete_funcs.py (usage: `cd /home/slopcraft &&
python3 /home/m10-tools/delete_funcs.py NAME1 NAME2 ...`). It brace-
balance-parses file-scope statics (C strings/char-literals/both comment
styles) and deletes each function plus its leading doc-comment block.
Bug found and fixed: the prototype `;` check must be depth-0-only —
`conn *listed[SLP_LIST_MAX];` inside a body bailed the scan. All nine
first-pass targets verified parseable: command_list command_say
command_help command_gamemode_invalid command_time command_gamemode
command_give command_incomplete give_item_comp.

Remaining M10 steps — ALL DONE (see above):
1. Run the tool on the nine names above; then `make` and delete whatever
   -Wunused-function names next (repeat until zero warnings) — expect
   err_prefix_comp and friends; KEEP command_unknown, host_gamemode_apply,
   host_give_item, the item registry, held_wire_slot, inv_add,
   broadcast_equipment (the script's builtins ride them).
2. Shrink run_command to: strip '/', skip spaces, empty -> the
   "empty command — ignored" log line, else command_unknown(c, cmd) —
   pass cmd EXACTLY as now (post-slash pointer; the M6 suites pin the
   whole-underline shape).
3. Comment fixes: host_command (routes through the unknown-only
   dispatcher now — kept for ABI stability, no slp_host change, so no
   abi bump), the 0x04 handler's fail-open paragraph (unclaimed ->
   unknown-command reply, not a C implementation), commands.slp's
   header (lines 7-13), SCRIPTING.md ("built-ins answer as before" is
   false now; fail-open semantics), README's Commands bullet, PLAN.md
   Run & test notes (m6 entries + the workflow line: those suites need
   `make run-scripted`).
4. Harness: preflight guard in test_m6_commands.py + test_m6_give.py —
   issue /list at startup; if the 0x64 body contains
   "command.unknown.command", Fail with "no script loaded — start the
   server with make run-scripted" (the scripted /list uses
   commands.list.players; the marker is unambiguous). Docstring notes
   in both suites. test_m6_polish/survival/stress/script need NOTHING
   (verified: no command usage).
5. Pin the new contract: a scriptless server answers /list with the
   unknown-command pair — natural home: test_m9_plugin.py's opt-in
   scenario (already runs a scriptless server).
6. Full wire regression vs `make run-scripted` server (all suites) +
   scriptless spot-check + make test. Commit.

After the container reset: the repo (/home/slopcraft) and QUESTIONS.md
should persist; /tmp may not (the acceptance harnesses in /tmp/opencode
are throwaway). Restart the acceptance server with:
    cd /home/slopcraft && make run-scripted > /home/slopcraft-dev.log 2>&1 &
then point the 1.20.1 client at the forwarded port.

## Head fix (DONE 2026-12-19 — commit cd4b5a4, LOCAL ONLY)

The "heads always face South" real-client report is fixed. Vanilla pairs
every player yaw change with an Entity Head Rotation packet (play 0x42
`{varint eid, i8 headYaw}`); slopcraft never sent it, so real clients
rendered heads pinned at spawn yaw while bodies turned fine (the
MoveEntity relays turn bodies only). Diagnosis was capture-proven
against the 25599 vanilla reference with a minimal two-client probe;
packet IDs pinned empirically (protocol-763.json shapes + observed byte
values — the obfuscated jar has no reflectable static packet tables).
Fix: `relay_head_rotation()` in src/packets.c sends 0x42 immediately
after the move relay whenever the quantized yaw changes on the 0x15/0x16
path, same `rot_quant_move` byte. `sc_head` in test_m4_presence.py pins
adjacency + exact bytes + the silence cases. Regression 17/18 green,
make test 163/163, zero-warning build. Acceptance server restarted on
25565 — re-test heads with two real clients.

## Fixed 2026-12-19 — test_m2_login happy-join flake (was: known pre-existing race)

test_m2_login.py's happy-join scenario checks spawn == 8/65/8 (ring
slot 0), but the suite runs happy-join / wrong-ka / ka-timeout in
parallel threads — all three clients reach PLAY and consume spawn
slots, so happy-join intermittently gets slot 1 (x=14) or slot 2.
Reproduces IDENTICALLY on the pre-fix binary (verified: old M10 build,
same failure) — it is a test-design race, not a server bug, and not a
regression from the head fix. M10's "all 18 green" run was luck.
Options for a future pass (one thing at a time — deliberately NOT done
in the head-fix milestone):
  (a) run happy-join serially BEFORE the two slow KA scenarios;
  (b) relax the spawn check to "any unstacked ring slot" (weakens the
      slot-0 pin);
  (c) make the server assign slots deterministically per join order
      (it already does — the race is purely client-side timing).
Recommend (a): keeps the byte-exact pin, costs ~15 s of suite time.

**FIXED 2026-12-19** (hygiene pass — user picked "Hygiene first"):
option (a) implemented, with the cost cut to near-zero — happy-join
runs first and ALONE; sc_happy fires a spawn_done event right after
the spawn check, main() waits on it (finally-set, so a crashed
happy-join releases it too) before starting wrong-ka/ka-timeout. The
serial slice is only the ~1 s join sequence — happy-join's remaining
34 s keep-alive loop still overlaps the KA pair — so the suite stays
~34 s wall clock, not the ~15 s added this estimate assumed. Three
consecutive green runs against the acceptance server on 25565 (61
checks each, 34 s) + make test 163/163. Commit c56296f (LOCAL ONLY,
never pushed). No server-side change — option (c)'s observation held:
the server already assigns slots deterministically per join order.

## M11 zlib packet compression (DONE 2026-12-19 — LOCAL ONLY commit pending regression)

Ground truth pinned before writing code (tools + captures in
/tmp/opencode/headbug/):

  - decompiled vanilla jar's compression encoder (sc.class, extracted
    to /tmp/opencode/jarx/sc.txt) — the authoritative send rule:
    payload < threshold -> VarInt 0 + raw; payload >= threshold ->
    VarInt originalLen + zlib stream; outer VarInt covers the block;
    Set Compression itself is always uncompressed.
  - two live captures against 25599 (threshold 0: 7695 zlib / 0 raw;
    threshold 64: 6419 raw-marker / 464 zlib), analyzer
    analyze_comp.py: 0 framing failures across 14,584 packets.

Implementation:

  - config key `compression_threshold` (default -1 = off; any integer
    legal, garbage warns + keeps — apply_int shape, INT_MIN/MAX bound).
  - conn fields comp_threshold / compressed / cbuf / dbuf (net.h);
    threshold taken at accept from slp_cfg; `compressed` flips right
    after Set Compression (threshold >= 0) goes out.
  - net.c: packet_block() frames per the wire rule for BOTH send paths
    (net_conn_send_packet + new net_conn_append_packet for batches —
    batch_append now takes the conn); read side peels dataLen, handles
    the 0 raw marker, inflates with exact-size + bomb-guard checks
    (dataLen != inflated, corrupt stream, dataLen > 2 MB ceiling ->
    loud connection drop, no kick packet).
  - deflate = compress2 at Z_DEFAULT_COMPRESSION — matches the jar's
    `new Deflater()` (level -1, zlib wrapper). BYTE-EXACT deflate
    output NOT required and NOT achieved: JDK zlib vs system zlib
    differ in chunk boundaries/huffman registries; framing + content
    are what the wire contract demands (small packets happen to match
    Python byte-exactly; captures verified framing, not bytes).
  - Makefile: LDLIBS += -lz; stale "zlib reserved" comment updated.

Tests:

  - tests/test_m11_compression.py — 4 self-contained scenarios
    (own ScratchServers on 25590/25591/25592): threshold 0 all-zlib
    (exact 03 00 Set Compression bytes, dataLen == payload length on
    login/join-sequence/25-chunk burst, compressed keep-alive ack
    keeps the conn alive); threshold 64 mixed (exact 03 40, Login
    Success raw marker, Join Game/chunks zlib, invariant checked on
    EVERY inbound packet); malformed (truncated stream / dataLen
    mismatch / bomb -> socket dies, no kick); off regression (exact
    gotcha bytes 03 ff ff ff ff 0f, plain framing). ALL GREEN first run.
  - tests/test_config.c: default -1 + the validation matrix (incl.
    INT_MIN/INT_MAX, ERANGE, empty-string fix — strtol("") returns 0
    with end == val, guarded explicitly). make test 163/163.

Vanilla reference: testserver/server.properties restored to
network-compression-threshold=-1 (captures done).

Regression: full wire suite green against the compression build —
20/21 suites (the one "failure" was the runner's 300 s outer timeout
clipping the 300 s soak — harness, not server); soak re-run clean
(2543 chunks / 143 re-centers / 0 dups / 0 kicks, RSS plateaus
~2.4 MB — churn, not a leak). Committed locally as 5b43ba3 (never
pushed). PLAN.md Status + suite list updated; vanilla reference
restored to threshold -1 AND the 25599 process restarted (2026-12-19,
hygiene pass) so it now genuinely runs stock -1 — no stale 64 in
memory.

## Discovered divergence — vanilla does NOT send Set Compression at threshold -1 (2026-12-19)

Found during the hygiene pass (verifying the restarted vanilla
reference). Clean A/B on the exact 1.20.1 jar (versions/1.20.1/
server-1.20.1.jar), synthetic login, fresh process each time:

  - threshold -1 -> first packet is Login Success (0x02); NO Set
    Compression packet at all (verified twice: pids 0x02, 0x28, 0x6b).
  - threshold 64 -> first packet IS Set Compression: `03 40`
    (VarInt 64).

So vanilla's rule is: **send Set Compression only when threshold >= 0;
at -1 send nothing** (compression off -> the client's decoder stays
off -> no packet needed).

Slopcraft diverges: it ALWAYS sends `03 ff ff ff ff 0f` at -1 (the M2
pin asserts the packet's presence; the PLAN gotcha documents its
encoding). This is CLIENT-HARMLESS — a real 1.20.1 client receiving
Set Compression(-1) just sets compressed=false, which is the state it
was already in — so the acceptance tests are unaffected and nothing is
broken. But it is a byte-level divergence from vanilla at the DEFAULT
config, and it contradicts the implicit "vanilla sends it too" reading
of the M2 flow description.

RESOLVED 2026-12-19 — user's call: **(a) align with vanilla**.
Implemented as its own milestone (commit 398666b, LOCAL ONLY, never
pushed):

  - src/packets.c: the Set Compression send + the c->compressed flip
    are wrapped in one `compression_threshold >= 0` block; at -1
    neither happens — Login Success is the first packet and the wire
    is plain framing from packet one. (The 32-bit-VarInt gotcha stays
    documented for the >= 0 path, where the threshold still rides the
    wire as a full 5-byte VarInt.)
  - Every login-flow pin flips to [0x02, 0x28] (Login Success first,
    Set Compression ABSENT) across m1/m2/m3_chunks/m3_stress/
    m35_renderdist/m4_chat/m4_blocks/m4_presence/m5_inventory/
    m5_swing/m6_polish/m6_survival. M11's join helper becomes
    threshold-aware (3 packets at >= 0, 2 at -1) and its
    off-regression scenario now asserts the packet's ABSENCE instead
    of the gotcha bytes; the thr-0/thr-64 presence-pins are
    untouched. m3_soak reads until Join Game and pins the invariant
    compressed == (0x03 seen). test_reference drops the divergence
    from its legal-differences list (both servers now omit at -1).
  - Regression: zero-warning build; make test 163/163; ALL wire
    suites green — m1, faithful_ping, m3_chunks, m35, m4_chat /
    blocks / presence, m5_inventory / swing, m6_polish / survival /
    commands / give, m9_plugin, script, m2 (59 checks, 34 s), m11
    (all 4 scenarios), reference on BOTH 25565 and 25599, and a 20 s
    raw soak against the acceptance server. The login phase is now
    byte-identical in shape on slopcraft and vanilla.
