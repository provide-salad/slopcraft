# SPDX-License-Identifier: GPL-3.0-or-later

# Slopcraft — a vibe-coded Minecraft server.
# GNU make, C11, Linux/epoll only. Deps: libc + zlib (M11 packet
# compression — compression is OFF by default: compression_threshold = -1,
# but the linker always needs -lz because net.c carries the framing).

CC      ?= gcc
OPT     ?= -O2
CFLAGS  ?= -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wpedantic $(OPT) -g
CPPFLAGS += -MMD -MP
LDFLAGS ?=
LDLIBS  ?=
LDLIBS  += -lz   # M11: packet compression framing (net.c)

BIN     := slopcraft
LIBSLP  := libslp.so
LIBSLPVM := libslpvm.so
# src/script.c is NOT part of the server binary since M9: the
# interpreter is a dlopen(3) plugin (libslp.so, one exported symbol —
# see src/slp_api.h), and the binary links the bridge in
# src/script_engine.c instead. The unit tests still compile script.c
# directly (tests/test_script — same source, mock host).
#
# M13: src/script_vm_impl.c is the bytecode backend, NOT a standalone
# translation unit either — script.c #includes it under
# -DSLP_VM_BACKEND. Both it and script.c stay out of the server's
# object list; libslpvm.so is script.c compiled with the flag on.
SRC     := $(filter-out src/script.c src/script_vm_impl.c,$(wildcard src/*.c))
OBJ     := $(SRC:.c=.o)
DEP     := $(OBJ:.o=.d)

all: $(BIN) $(LIBSLP) $(LIBSLPVM)

# $ORIGIN: dlopen("libslp.so") — the default engine name, no slash —
# does NOT search the working directory; it searches the calling
# binary's run path. This makes the default resolve next to the
# binary, wherever the operator happens to run it from. script_engine
# overrides with any path (a value with a slash is cwd-relative to
# dlopen, like the script key).
RPATHFLAGS := -Wl,-rpath,'$$ORIGIN'

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) $(RPATHFLAGS) -o $@ $(OBJ) $(LDLIBS)

# The plugin engine. Hidden visibility keeps every symbol but the api
# struct out of the dynamic table (the struct itself carries
# visibility("default") in script.c). dlopen lives in libc since glibc
# 2.34 — no -ldl needed.
$(LIBSLP): src/script.c src/script.h src/slp_api.h src/net.h
	$(CC) $(CFLAGS) -fPIC -fvisibility=hidden -shared -o $@ src/script.c

# M13: the bytecode engine — the SAME source with -DSLP_VM_BACKEND,
# so script.c pulls in script_vm_impl.c and libslpvm.so exports the
# identical slp_api_v1 struct (same abi, same host table as the
# tree-walker — the script_engine key picks which one loads). The
# tree-walker above stays the default.
# md5.c joins the VM engine as the cache-stamp fallback (used when the
# kernel's AF_ALG sha256 is unavailable); script_vm_impl.c is #included
# by script.c, not compiled on its own.
$(LIBSLPVM): src/script.c src/script_vm_impl.c src/md5.c src/md5.h \
             src/script.h src/slp_api.h src/net.h
	$(CC) $(CFLAGS) -fPIC -fvisibility=hidden -shared -DSLP_VM_BACKEND \
	    -o $@ src/script.c src/md5.c

# PLAN.md M9's name for the target ("make libslp") — an alias for the
# file rule above, so both invocations work.
libslp: $(LIBSLP)
libslpvm: $(LIBSLPVM)

%.o: %.c slopcraft.conf
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

clean:
	rm -f $(BIN) $(ASAN_BIN) $(LIBSLP) $(LIBSLPVM) $(OBJ) $(DEP) tests/test_md5 tests/test_nbt tests/test_config tests/test_chunk tests/test_crypto tests/test_worldgen tests/test_overlay_persist tests/test_player_store tests/test_script tests/test_script_vm tests/test_store $(ASAN_CTEST_BINS)

run: $(BIN)
	./$(BIN)

# The dev server WITH scripts/commands.slp loaded (tests/fixtures/
# scripted-dev.conf) — what the M6 wire suites need: the six commands
# live in the script, not in C. Same port (25565) as `make run`; only
# one of the two can listen at a time.
run-scripted: $(BIN) $(LIBSLP)
	./$(BIN) -c tests/fixtures/scripted-dev.conf

# Fast unit vectors (MD5 / offline UUIDs) + the NBT reader self-test +
# the NBT encoder byte-exactness tests + the config parser tests — no
# server needed. The encoder suite checks a synthetic blob against the
# independent Python writer AND the real dimension codec against the
# capture's golden fingerprint (length + FNV-1a-64; the blob itself is no
# longer in the tree — see tests/test_nbt.c). The wire suites live in
# tests/*.py and want ./slopcraft running.
test: tests/test_md5 tests/test_nbt tests/test_config tests/test_chunk tests/test_protocol tests/test_fuzz tests/test_crypto tests/test_worldgen tests/test_overlay_persist tests/test_player_store tests/test_script tests/test_script_vm tests/test_store
	./tests/test_md5
	@python3 tools/nbt2snbt.py --selftest
	./tests/test_nbt
	./tests/test_config
	./tests/test_chunk
	./tests/test_protocol
	./tests/test_fuzz
	./tests/test_crypto
	./tests/test_worldgen
	./tests/test_overlay_persist
	./tests/test_player_store
	./tests/test_script
	./tests/test_script_vm
	./tests/test_store

# Wire-suite runner: runs the SELF-SPAWNING wire suites in parallel
# (tests/run_wire.py — a port-aware scheduler, 8 at a time by default;
# SLOPCRAFT_WIRE_PARALLEL tunes the bound, --serial forces one at a
# time). Not part of `make test` — each suite spawns a real server, and
# it covers only the suites that need no manual server. The
# manual-server suites (test_m1, test_faithful_ping, test_m2_*,
# test_m3_*, test_m4_*, test_m5_*, test_m6_*, test_reference) stay out
# of scope by design: they need conf juggling and ordering care. See
# the README for the run order and the runner's docstring for the
# port-sharing rationale.
wire: all
	python3 tests/run_wire.py

# Full-server sanitizer gate: build slopcraft with AddressSanitizer +
# UBSan and run a scripted session (tests/asan_session.py) that drives
# two logins + chat + leave, then SIGTERMs for the clean-shutdown
# LeakSanitizer pass. This institutionalizes the manual full-server ASan
# integration pass (PLAN.md, 2026-12-21) — the run that found the
# send_player_present wbuf leak. Built straight from $(SRC) (the server's
# translation units; script.c / script_vm_impl.c stay out, and the gate
# conf is scriptless, so no dlopen / no plugin needed beside the binary).
# A leak is invisible to a byte-identical wire suite — the sanitizer is
# the detector, so this is the regression net for that leak class.
ASAN_BIN := slopcraft-asan
# -fno-sanitize-recover=undefined turns UBSan diagnostics into a hard abort
# (non-zero exit) instead of print-and-continue. Without it a gate run can
# print "runtime error" and still exit 0 — a gate that cannot fail is not a
# gate. ASan/LSan already abort on findings; this makes UBSan match so the
# sanitizer gates are honest detectors, not observers.
ASAN_CFLAGS := -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wpedantic -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=undefined

$(ASAN_BIN): $(SRC)
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ $(SRC) $(LDLIBS)

asan: $(ASAN_BIN)
	python3 tests/asan_session.py

tests/test_md5: tests/test_md5.c src/md5.c src/md5.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_md5.c src/md5.c

tests/test_nbt: tests/test_nbt.c src/nbt.c src/nbt.h src/protocol.c src/protocol.h \
                src/dimension_codec_gen.c src/dimension_codec.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_nbt.c src/nbt.c src/protocol.c \
	      src/dimension_codec_gen.c

# Config parser + JSON-escape unit tests. config.c only needs slp_log
# from net.c, and the test stubs it — no net/packet stack required.
tests/test_config: tests/test_config.c src/config.c src/config.h src/net.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_config.c src/config.c

# M15: the persistent store — a pure module (no slp_log, no net stack),
# so the test links store.c alone.
tests/test_store: tests/test_store.c src/store.c src/store.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_store.c src/store.c

# Flat-world chunk serializer: world model + edit overlay + 0x24 packet
# builder, checked against the spec rules in protocol/1.20.1-chunk-data.md.
tests/test_chunk: tests/test_chunk.c src/chunk.c src/chunk.h src/world.c src/world.h \
                  src/world_overlay.c src/world_overlay.h \
                  src/nbt.c src/nbt.h src/protocol.c src/protocol.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_chunk.c src/chunk.c src/world.c \
	      src/world_overlay.c src/nbt.c src/protocol.c

# Wire-codec unit tests: protocol.c is a pure module (no net/slp_log deps),
# so the test links it alone. Pins the VarInt/VarLong/string/fixed-int/float
# byte layouts (hand-computed, spec literals) plus the defensive paths the
# wire suites can't reach: varint overflow, truncated encodings, string
# cap/truncation, and cursor restoration on a bad read.
tests/test_protocol: tests/test_protocol.c src/protocol.c src/protocol.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_protocol.c src/protocol.c

# M41 (roadmap #14): packet-body codec fuzzing. Same pure-module link as
# test_protocol (protocol.c alone). Feeds randomized byte sequences to every
# reader primitive + wbuf round trips, asserting the cursor-restore / pos<=len
# / round-trip contract; the ASan/UBSan rebuild below is the real OOB/UB
# detector. Deterministic: argv[1] seed (default fixed), argv[2] iteration
# count — a failure prints the seed + offending bytes so it re-runs.
tests/test_fuzz: tests/test_fuzz.c src/protocol.c src/protocol.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_fuzz.c src/protocol.c

# M38: the crypto module's unit vectors — AES-128 (FIPS-197 + zero-key),
# AES-128-CFB8 (Node cross-check + the captured vanilla disconnect stream),
# Montgomery modexp (independently-computed Python pow vectors, small +
# 1024-bit), RSA-1024 keygen + PKCS#1 v1.5 round-trips + the 162-byte SPKI
# DER layout, and the CSPRNG. crypto.c is pure (libc + getrandom syscall);
# $(LDLIBS) keeps -lz for uniformity with the rest of the suites.
tests/test_crypto: tests/test_crypto.c src/crypto.c src/crypto.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_crypto.c src/crypto.c $(LDLIBS)

# Track A: the seeded world generator — structural invariants on seeded
# output (determinism, layer rules, ore bands, caves, trees) plus the
# flat-default pins. world.c is a pure module: the test links it alone.
tests/test_worldgen: tests/test_worldgen.c src/world.c src/world.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_worldgen.c src/world.c

# Track D: world overlay persistence — save/load round trip + the
# malformation guards, file-level only (no server). world_overlay.c
# links world.c for the block_at generator fallback.
tests/test_overlay_persist: tests/test_overlay_persist.c src/world_overlay.c src/world_overlay.h src/world.c src/world.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_overlay_persist.c src/world_overlay.c src/world.c

# Track D2: per-player persistence — save/load round trip + the
# malformation guards, file-level only (no server). player_store.c is
# a pure module (like store.c): the test links it alone.
tests/test_player_store: tests/test_player_store.c src/player_store.c src/player_store.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_player_store.c src/player_store.c

# The slp scripting core: pure interpreter, no server knowledge — the
# test registers a mock slp_host and drives the event hooks directly
# (no net.o needed; script.c only reads struct conn/net_server).
# Stays STATIC even though the server loads the engine as a plugin
# (M9): same source, and the slp_api_v1 instance it compiles in is
# simply unused data here.
tests/test_script: tests/test_script.c src/script.c src/script.h src/net.h \
                   src/slp_api.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_script.c src/script.c

# M13: the SAME suite linked against the bytecode backend — the A/B
# oracle. One source, one flag, one expected outcome: every check the
# tree-walker passes must pass here too, byte for byte.
tests/test_script_vm: tests/test_script.c src/script.c src/script_vm_impl.c \
                      src/md5.c src/md5.h src/script.h src/net.h src/slp_api.h
	$(CC) $(CFLAGS) -Isrc -DSLP_VM_BACKEND -o $@ tests/test_script.c src/script.c src/md5.c

# --- C-suite sanitizer gate (make asan-test) --------------------------------
# The unit suites rebuilt under AddressSanitizer + UBSan. Each rule
# mirrors its plain test rule above — same sources, $(ASAN_CFLAGS) in place
# of $(CFLAGS), and a .asan output name so the normal test binaries are never
# polluted. Keep the source lists in sync with the rules above; a missing
# source is a loud link error, not a silent wrong result. ASan/UBSan/LSan set
# a non-zero exit on any finding, so the runner below fails the gate loudly.
ASAN_CTEST_BINS := tests/test_md5.asan tests/test_nbt.asan tests/test_config.asan \
    tests/test_store.asan tests/test_chunk.asan tests/test_protocol.asan \
    tests/test_fuzz.asan tests/test_crypto.asan tests/test_worldgen.asan \
    tests/test_overlay_persist.asan tests/test_player_store.asan \
    tests/test_script.asan tests/test_script_vm.asan

tests/test_md5.asan: tests/test_md5.c src/md5.c src/md5.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_md5.c src/md5.c

tests/test_nbt.asan: tests/test_nbt.c src/nbt.c src/protocol.c src/protocol.h \
                     src/dimension_codec_gen.c src/dimension_codec.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_nbt.c src/nbt.c src/protocol.c \
	      src/dimension_codec_gen.c

tests/test_config.asan: tests/test_config.c src/config.c src/config.h src/net.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_config.c src/config.c

tests/test_store.asan: tests/test_store.c src/store.c src/store.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_store.c src/store.c

tests/test_chunk.asan: tests/test_chunk.c src/chunk.c src/chunk.h src/world.c src/world.h \
                       src/world_overlay.c src/world_overlay.h \
                       src/nbt.c src/nbt.h src/protocol.c src/protocol.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_chunk.c src/chunk.c src/world.c \
	      src/world_overlay.c src/nbt.c src/protocol.c

tests/test_protocol.asan: tests/test_protocol.c src/protocol.c src/protocol.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_protocol.c src/protocol.c

tests/test_fuzz.asan: tests/test_fuzz.c src/protocol.c src/protocol.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_fuzz.c src/protocol.c

tests/test_crypto.asan: tests/test_crypto.c src/crypto.c src/crypto.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_crypto.c src/crypto.c $(LDLIBS)

tests/test_worldgen.asan: tests/test_worldgen.c src/world.c src/world.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_worldgen.c src/world.c

tests/test_overlay_persist.asan: tests/test_overlay_persist.c src/world_overlay.c src/world_overlay.h \
                                 src/world.c src/world.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_overlay_persist.c src/world_overlay.c src/world.c

tests/test_player_store.asan: tests/test_player_store.c src/player_store.c src/player_store.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_player_store.c src/player_store.c

tests/test_script.asan: tests/test_script.c src/script.c src/script.h src/net.h src/slp_api.h
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ tests/test_script.c src/script.c

tests/test_script_vm.asan: tests/test_script.c src/script.c src/script_vm_impl.c \
                           src/md5.c src/md5.h src/script.h src/net.h src/slp_api.h
	$(CC) $(ASAN_CFLAGS) -Isrc -DSLP_VM_BACKEND -o $@ tests/test_script.c src/script.c src/md5.c

asan-test: $(ASAN_CTEST_BINS)
	@for b in $(ASAN_CTEST_BINS); do echo "=== $$b ==="; ./$$b || exit 1; done

# Cross-server conformance suite: by default it targets the reference
# vanilla server (start it first: tools/run_testserver.sh start). Override
# with TARGET_PORT=25565 to run the same checks against slopcraft.
test-ref:
	@TARGET_PORT=$${TARGET_PORT:-25599} python3 tests/test_reference.py

# Third-party chunk validation: tools/validate_prismarine.js logs into a
# running server, parses the join-burst chunk packets field by field
# (heightmap NBT included) and hands them to prismarine-chunk — the
# roadmap's Prismarine validation extension (delivered 2026-12-21).
# Needs Node on PATH: the container's Node lives in ~/.local/node
# (PLAN.md, Run & test notes). Usage: make prismarine [TARGET_PORT=N]
# (default 25565 — the acceptance server).
prismarine:
	@command -v node >/dev/null 2>&1 || { echo "prismarine: node not on PATH — see PLAN.md run & test notes (Node lives in ~/.local/node/bin)"; exit 1; }
	node tools/validate_prismarine.js 127.0.0.1 $${TARGET_PORT:-25565}

# Packet-decode ground truth: tools/decode_packet.js decodes raw 1.20.1
# packet bytes into named fields against minecraft-data's authoritative
# protocol.json schemas, with a byte-exact re-encode check (delivered
# 2026-12-21 — the instrument that settled the 0x18 trailing-byte question).
# `make decode` runs the tool's selftest (capture-derived constants: the
# 0x57 join body, the 0x18 damage_event body, a 0x14 position round-trip,
# the void bundle_delimiter, the UUID datatype). Needs Node on PATH (PLAN.md,
# Run & test notes). For capture-file scanning / single-packet decoding see
# the tool's header comment — those modes are investigation tools, not gates.
decode:
	@command -v node >/dev/null 2>&1 || { echo "decode: node not on PATH — see PLAN.md run & test notes (Node lives in ~/.local/node/bin)"; exit 1; }
	node tools/decode_packet.js selftest

# Packet-reference consistency gate: tools/pktref_audit.py verifies every
# packet-name reference ("0xNN <name>", "<name> 0xNN", and the
# parenthesized "<name> (0xNN)" heading form) in docs/, protocol/, src/,
# tests/, scripts/, tools/ (node_modules excluded) and PLAN.md against
# the authoritative protocol-763.json name->id table. It caught the
# 0x52 / 0x6a / 0x00 mislabels fixed in 88a203b; the six
# investigated-and-dismissed false-positive patterns (loose shorthand,
# message-content words, state names, ability-bitmask bits — 16
# instances tree-wide) are whitelisted in the tool so the gate stays
# clean while any NEW mislabel trips it (exit 1). Four companion checks
# run alongside: WHITELIST RELEVANCE (informational stale-entry report),
# BARE-ID VALIDATION (every standalone 0xNN in docs/+protocol prose must
# be a valid packet id or a schema constant — 0xff/0x80 — exit 1
# otherwise), CROSS-REFERENCE INTEGRITY (every .md file reference in
# docs/+protocol must resolve to a file — exit 1 on a broken doc link),
# and PINNED-SUITE INTEGRITY (every tests/test_*.py ref in the protocol/
# pinning tables must resolve to a tests/*.py file — exit 1 otherwise;
# protocol/ only, since docs/ ROADMAP/SCRIPTING test refs are historical
# planning artifacts, not verification claims).
# `--selftest` verifies the gate's own logic (16 pinned name->id facts,
# synthetic scan refs, whitelist sanity, bare-id + docref + testref
# fixtures); the tool excludes its own source from the scan (its
# fixtures/examples are not doc claims). Current tree: 138 files, 586
# refs, 0 errors, 16 whitelisted FPs, 0 stale whitelist entries, 873
# bare tokens all valid-or-constant, 67 doc refs all resolvable, 85
# pinned-suite refs all resolvable.
pktref:
	@command -v python3 >/dev/null 2>&1 || { echo "pktref: python3 not on PATH"; exit 1; }
	python3 tools/pktref_audit.py

# Header dependency tracking: -MMD -MP wrote these .d files all along, but
# nothing ever INCLUDED them — a header-only edit (e.g. a field added to
# struct conn in net.h) left dependent objects stale, and the mismatched
# struct layouts corrupted the heap (found the hard way, 2026-12-16:
# net.c calloc'd the old smaller conn while packets.o wrote the new field
# past the end). -include makes header changes rebuild what they touch.
-include $(DEP)

.PHONY: all clean run run-scripted test wire asan asan-test test-ref prismarine libslp libslpvm pktref
