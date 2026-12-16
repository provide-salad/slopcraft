// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * nbt.h — NBT encoder: build Java Edition NBT into a wbuf, byte-exact.
 *
 * The inverse of tools/nbt2snbt.py (which READS NBT). Use this whenever
 * the server has to emit NBT — the dimension codec today, chunk data
 * and block entities in M3. Do NOT hand-roll NBT bytes anywhere else:
 * the two traps that killed every hand-rolled parser/encoder we've met
 * are encoded here —
 *   1. compound MEMBERS are full tags (type byte + name + payload),
 *   2. list ELEMENTS are bare payloads (no type byte, no name), and
 *      an empty typed list carries element type 0 (TAG_End).
 * Everything is big-endian, like the rest of the protocol.
 *
 * Shapes:
 *   - named tags (root + compound members): nbt_string(&n, "name", "v")
 *   - bare payloads (list elements):        nbt_pl_string(&n, "v")
 *   - compounds: nbt_compound_begin(&n, "Outer") ... nbt_compound_end(&n)
 *     (inside a compound list, elements use nbt_compound_elem_begin —
 *      no name — and close with the same nbt_compound_end)
 *   - lists: nbt_list_begin(&n, "items", NBT_COMPOUND) ... nbt_list_end(&n)
 *     (the element count is back-patched at list_end; nesting is fine)
 *
 * Error handling follows wbuf: one sticky flag, checked once. nbt_init
 * borrows the wbuf (does not own it); on any failure n->bad is set and
 * every later call is a no-op.
 */
#ifndef SLOPCRAFT_NBT_H
#define SLOPCRAFT_NBT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protocol.h"

/* NBT tag type bytes (the spec's numbers, verbatim) */
#define NBT_END         0
#define NBT_BYTE        1
#define NBT_SHORT       2
#define NBT_INT         3
#define NBT_LONG        4
#define NBT_FLOAT       5
#define NBT_DOUBLE      6
#define NBT_BYTE_ARRAY  7
#define NBT_STRING      8
#define NBT_LIST        9
#define NBT_COMPOUND   10
#define NBT_INT_ARRAY  11
#define NBT_LONG_ARRAY 12

/* Max open nesting (lists AND compounds). The codec tops out around 6;
 * 64 is generous for anything chunk-shaped. */
#define NBT_MAX_DEPTH 64

/* One open compound or list. Lists also carry the back-patch bookkeeping
 * for their count field (element count, NOT bytes — that was a bug once). */
typedef struct {
    bool     is_list;
    size_t   count_off;   /* list: where the i32 count field sits */
    uint32_t count;       /* list: bare payloads written into it so far */
} nbt_frame;

typedef struct {
    wbuf      *w;
    nbt_frame  frames[NBT_MAX_DEPTH];
    int        depth;
    bool       bad;
} nbt;

void nbt_init(nbt *n, wbuf *w);

/* ---- scalars: named member tags (also the root tag) ---- */
bool nbt_byte  (nbt *n, const char *name, int8_t v);
bool nbt_short (nbt *n, const char *name, int16_t v);
bool nbt_int   (nbt *n, const char *name, int32_t v);
bool nbt_long  (nbt *n, const char *name, int64_t v);
bool nbt_float (nbt *n, const char *name, float v);
bool nbt_double(nbt *n, const char *name, double v);
bool nbt_string(nbt *n, const char *name, const char *v);

/* ---- arrays: i32 count + elements, named ---- */
bool nbt_byte_array (nbt *n, const char *name, const int8_t *v, size_t count);
bool nbt_int_array  (nbt *n, const char *name, const int32_t *v, size_t count);
bool nbt_long_array (nbt *n, const char *name, const int64_t *v, size_t count);

/* ---- bare payloads: list elements (no type byte, no name) ---- */
bool nbt_pl_byte  (nbt *n, int8_t v);
bool nbt_pl_short (nbt *n, int16_t v);
bool nbt_pl_int   (nbt *n, int32_t v);
bool nbt_pl_long  (nbt *n, int64_t v);
bool nbt_pl_float (nbt *n, float v);
bool nbt_pl_double(nbt *n, double v);
bool nbt_pl_string(nbt *n, const char *v);
bool nbt_pl_byte_array (nbt *n, const int8_t *v, size_t count);
bool nbt_pl_int_array  (nbt *n, const int32_t *v, size_t count);
bool nbt_pl_long_array (nbt *n, const int64_t *v, size_t count);

/* ---- compounds ---- */
/* Named compound (member tag or root): type byte + name, members between
 * begin and end, TAG_End terminator written by nbt_compound_end. */
bool nbt_compound_begin(nbt *n, const char *name);
/* Bare compound: a list-of-compounds element — just the member stream,
 * no type/name header. Closes with nbt_compound_end like any compound. */
bool nbt_compound_elem_begin(nbt *n);
bool nbt_compound_end(nbt *n);

/* ---- lists ---- */
/* Named list: header (type, name, element type) + count placeholder;
 * elements are BARE payloads between begin and end; nbt_list_end
 * back-patches the count. elem_type is a NBT_* byte; NBT_END (0) means
 * "empty, typeless" — prefer nbt_empty_list for that. */
bool nbt_list_begin(nbt *n, const char *name, uint8_t elem_type);
bool nbt_list_begin_elem(nbt *n, uint8_t elem_type); /* bare: list element
                                                      * that is itself a list */
bool nbt_list_end(nbt *n);
/* The empty-list special case: element type 0, count 0, nothing between. */
bool nbt_empty_list(nbt *n, const char *name);
bool nbt_pl_empty_list(nbt *n);                      /* bare version, for
                                                      * lists-of-lists */

#endif /* SLOPCRAFT_NBT_H */
