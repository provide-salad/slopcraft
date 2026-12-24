// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * dimension_codec.h — the dimensionCodec registry snapshot for Join Game.
 *
 * 1.20.1 Join Game carries a ~39 KB NBT blob (six registries: trim_pattern,
 * trim_material, chat_type, dimension_type, damage_type, worldgen/biome)
 * that the client deserializes into the dimension registry. It used to be
 * an opaque captured byte array in this file; now it's generated
 * structured C (dimension_codec_gen.c) replayed through the src/nbt.c
 * encoder at join time — byte-identical to the vanilla capture, guarded
 * by tests/test_nbt.c (encoder output vs the capture's fingerprint) and
 * test_m2_login.py (wire compare of what actually goes out).
 *
 * Source of truth: dimension_codec.bin, captured byte-for-byte from a
 * real vanilla 1.20.1 server (tools/capture_joingame.py). The blob was
 * deleted from the tree in c975d7f — a documented ghost (PLAN.md's
 * ghost note: the pre-squash objects are unrecoverable), so it cannot
 * be restored from git; re-capture it with tools/capture_joingame.py.
 * Don't hand-edit the generated file; its banner records the capture's
 * length + sha256, and the tests fail on any drift from that
 * fingerprint.
 */
#ifndef SLOPCRAFT_DIMENSION_CODEC_H
#define SLOPCRAFT_DIMENSION_CODEC_H

#include "nbt.h"

/* Append the full dimensionCodec NBT (one top-level compound) to n. */
void dimension_codec_build(nbt *n);

#endif /* SLOPCRAFT_DIMENSION_CODEC_H */
