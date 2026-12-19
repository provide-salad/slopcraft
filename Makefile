# SPDX-License-Identifier: GPL-3.0-or-later

# Slopcraft — a vibe-coded Minecraft server.
# GNU make, C11, Linux/epoll only. Deps: libc (+ zlib reserved for later
# packet compression; compression stays OFF for now, per PLAN.md).

CC      ?= gcc
OPT     ?= -O2
CFLAGS  ?= -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wpedantic $(OPT) -g
CPPFLAGS += -MMD -MP
LDFLAGS ?=
LDLIBS  ?=

BIN     := slopcraft
SRC     := $(wildcard src/*.c)
OBJ     := $(SRC:.c=.o)
DEP     := $(OBJ:.o=.d)

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

%.o: %.c slopcraft.conf
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

clean:
	rm -f $(BIN) $(OBJ) $(DEP) tests/test_md5 tests/test_nbt tests/test_config tests/test_chunk tests/test_script

run: $(BIN)
	./$(BIN)

# Fast unit vectors (MD5 / offline UUIDs) + the NBT reader self-test +
# the NBT encoder byte-exactness tests + the config parser tests — no
# server needed. The encoder suite checks a synthetic blob against the
# independent Python writer AND the real dimension codec against the
# capture's golden fingerprint (length + FNV-1a-64; the blob itself is no
# longer in the tree — see tests/test_nbt.c). The wire suites live in
# tests/*.py and want ./slopcraft running.
test: tests/test_md5 tests/test_nbt tests/test_config tests/test_chunk tests/test_script
	./tests/test_md5
	@python3 tools/nbt2snbt.py --selftest
	./tests/test_nbt
	./tests/test_config
	./tests/test_chunk
	./tests/test_script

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

# Flat-world chunk serializer: world model + edit overlay + 0x24 packet
# builder, checked against the spec rules in protocol/1.20.1-chunk-data.md.
tests/test_chunk: tests/test_chunk.c src/chunk.c src/chunk.h src/world.c src/world.h \
                  src/world_overlay.c src/world_overlay.h \
                  src/nbt.c src/nbt.h src/protocol.c src/protocol.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_chunk.c src/chunk.c src/world.c \
	      src/world_overlay.c src/nbt.c src/protocol.c

# The slp scripting core: pure interpreter, no server knowledge — the
# test registers a mock slp_host and drives the event hooks directly
# (no net.o needed; script.c only reads struct conn/net_server).
tests/test_script: tests/test_script.c src/script.c src/script.h src/net.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_script.c src/script.c

# Cross-server conformance suite: by default it targets the reference
# vanilla server (start it first: tools/run_testserver.sh start). Override
# with TARGET_PORT=25565 to run the same checks against slopcraft.
test-ref:
	@TARGET_PORT=$${TARGET_PORT:-25599} python3 tests/test_reference.py

# Header dependency tracking: -MMD -MP wrote these .d files all along, but
# nothing ever INCLUDED them — a header-only edit (e.g. a field added to
# struct conn in net.h) left dependent objects stale, and the mismatched
# struct layouts corrupted the heap (found the hard way, 2026-12-16:
# net.c calloc'd the old smaller conn while packets.o wrote the new field
# past the end). -include makes header changes rebuild what they touch.
-include $(DEP)

.PHONY: all clean run test test-ref
