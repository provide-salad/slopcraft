// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * nbt.c — NBT encoder implementation.
 *
 * Thin layer over wbuf: most of the wire format is already wbuf's home
 * turf (big-endian fixed-width ints, IEEE-754 floats), so this file is
 * mostly "type byte, then name, then payload, in the right order".
 *
 * Three things wbuf does NOT give us:
 *   - NBT strings are u16-length prefixed; wbuf_string is VarInt-length
 *     (packet framing). Different — don't confuse them.
 *   - List element COUNTS (element count, not bytes!) aren't known until
 *     the elements are written, so list_begin reserves the i32 count
 *     field and list_end back-patches it. The frame stack below tracks
 *     which payloads are list elements: a bare payload (nbt_pl_*) counts
 *     toward the innermost open list ONLY when that list is the innermost
 *     open context — inside a compound, members are named and don't
 *     count. Compound-in-list elements use nbt_compound_elem_begin,
 *     which pushes a compound frame so their members stay out of the
 *     list's count.
 *   - Unbalanced begin/end: compound_end and list_end check the top
 *     frame and set bad on mismatch, so caller bugs fail loudly instead
 *     of emitting quietly-wrong bytes.
 *
 * Failure model (same as wbuf): one sticky flag. Any failed write sets
 * n->bad, and every subsequent call is a no-op — the caller checks once
 * at the end and kills the connection on a bad packet.
 */
#include "nbt.h"

#include <string.h>

#define NBT_DEAD(n) ((n)->bad || (n)->w->oom)

void nbt_init(nbt *n, wbuf *w)
{
    n->w = w;
    n->depth = 0;
    n->bad = false;
}

/* propagate a wbuf failure into the sticky flag */
static bool nbt_set(nbt *n, bool ok)
{
    if (!ok)
        n->bad = true;
    return ok;
}

static bool nbt_frame_push(nbt *n, bool is_list)
{
    if (n->depth >= NBT_MAX_DEPTH) {
        n->bad = true;   /* nesting deeper than the stack — refuse, don't corrupt */
        return false;
    }
    n->frames[n->depth].is_list = is_list;
    n->frames[n->depth].count_off = 0;
    n->frames[n->depth].count = 0;
    n->depth++;
    return true;
}

static nbt_frame *nbt_top(nbt *n)
{
    return n->depth > 0 ? &n->frames[n->depth - 1] : NULL;
}

/* NBT string: u16 BE length + raw UTF-8 bytes. NOT wbuf_string (VarInt). */
static bool nbt_str(nbt *n, const char *s)
{
    size_t len = strlen(s);
    if (len > 0xFFFF) {          /* NBT can't frame it; don't try */
        n->bad = true;
        return false;
    }
    if (!nbt_set(n, wbuf_u16(n->w, (uint16_t)len)))
        return false;
    return nbt_set(n, wbuf_bytes(n->w, s, len));
}

/* full tag header: type byte + u16-length name. The root tag and every
 * compound member gets one; list elements never do. */
static bool nbt_tag_begin(nbt *n, uint8_t type, const char *name)
{
    if (!nbt_set(n, wbuf_u8(n->w, type)))
        return false;
    return nbt_str(n, name);
}

/* ---------------- raw payload writers (never count) ---------------- */

static bool wr_byte(nbt *n, int8_t v)
{
    return nbt_set(n, wbuf_i8(n->w, v));
}

static bool wr_short(nbt *n, int16_t v)
{
    return nbt_set(n, wbuf_i16(n->w, v));
}

static bool wr_int(nbt *n, int32_t v)
{
    return nbt_set(n, wbuf_i32(n->w, v));
}

static bool wr_long(nbt *n, int64_t v)
{
    return nbt_set(n, wbuf_u64(n->w, (uint64_t)v)); /* same bytes */
}

static bool wr_float(nbt *n, float v)
{
    return nbt_set(n, wbuf_f32(n->w, v));
}

static bool wr_double(nbt *n, double v)
{
    return nbt_set(n, wbuf_f64(n->w, v));
}

static bool wr_string(nbt *n, const char *v)
{
    return nbt_str(n, v);
}

static bool wr_byte_array(nbt *n, const int8_t *v, size_t count)
{
    if (count > INT32_MAX) {
        n->bad = true;
        return false;
    }
    if (!wr_int(n, (int32_t)count))
        return false;
    for (size_t i = 0; i < count; i++) {
        if (!wr_byte(n, v[i]))
            return false;
    }
    return true;
}

static bool wr_int_array(nbt *n, const int32_t *v, size_t count)
{
    if (count > INT32_MAX) {
        n->bad = true;
        return false;
    }
    if (!wr_int(n, (int32_t)count))
        return false;
    for (size_t i = 0; i < count; i++) {
        if (!wr_int(n, v[i]))
            return false;
    }
    return true;
}

static bool wr_long_array(nbt *n, const int64_t *v, size_t count)
{
    if (count > INT32_MAX) {
        n->bad = true;
        return false;
    }
    if (!wr_int(n, (int32_t)count))
        return false;
    for (size_t i = 0; i < count; i++) {
        if (!wr_long(n, v[i]))
            return false;
    }
    return true;
}

/* a bare payload is a list element when a list is the innermost context */
static void nbt_count_element(nbt *n)
{
    nbt_frame *f = nbt_top(n);
    if (f && f->is_list)
        f->count++;
}

/* ---------------- bare payloads (list elements): count + write ---------- */

bool nbt_pl_byte(nbt *n, int8_t v)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_byte(n, v);
}

bool nbt_pl_short(nbt *n, int16_t v)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_short(n, v);
}

bool nbt_pl_int(nbt *n, int32_t v)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_int(n, v);
}

bool nbt_pl_long(nbt *n, int64_t v)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_long(n, v);
}

bool nbt_pl_float(nbt *n, float v)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_float(n, v);
}

bool nbt_pl_double(nbt *n, double v)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_double(n, v);
}

bool nbt_pl_string(nbt *n, const char *v)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_string(n, v);
}

bool nbt_pl_byte_array(nbt *n, const int8_t *v, size_t count)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_byte_array(n, v, count);
}

bool nbt_pl_int_array(nbt *n, const int32_t *v, size_t count)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_int_array(n, v, count);
}

bool nbt_pl_long_array(nbt *n, const int64_t *v, size_t count)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return wr_long_array(n, v, count);
}

bool nbt_pl_empty_list(nbt *n)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    if (!nbt_set(n, wbuf_u8(n->w, NBT_END)))   /* the "typeless" element type */
        return false;
    return wr_int(n, 0);
}

/* ---------------- named tags (root + compound members) ---------------- */

bool nbt_byte(nbt *n, const char *name, int8_t v)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_BYTE, name) && wr_byte(n, v);
}

bool nbt_short(nbt *n, const char *name, int16_t v)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_SHORT, name) && wr_short(n, v);
}

bool nbt_int(nbt *n, const char *name, int32_t v)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_INT, name) && wr_int(n, v);
}

bool nbt_long(nbt *n, const char *name, int64_t v)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_LONG, name) && wr_long(n, v);
}

bool nbt_float(nbt *n, const char *name, float v)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_FLOAT, name) && wr_float(n, v);
}

bool nbt_double(nbt *n, const char *name, double v)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_DOUBLE, name) && wr_double(n, v);
}

bool nbt_string(nbt *n, const char *name, const char *v)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_STRING, name) && wr_string(n, v);
}

bool nbt_byte_array(nbt *n, const char *name, const int8_t *v, size_t count)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_BYTE_ARRAY, name) &&
           wr_byte_array(n, v, count);
}

bool nbt_int_array(nbt *n, const char *name, const int32_t *v, size_t count)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_INT_ARRAY, name) &&
           wr_int_array(n, v, count);
}

bool nbt_long_array(nbt *n, const char *name, const int64_t *v, size_t count)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_LONG_ARRAY, name) &&
           wr_long_array(n, v, count);
}

/* ---------------- compounds ---------------- */

bool nbt_compound_begin(nbt *n, const char *name)
{
    if (NBT_DEAD(n))
        return false;
    if (!nbt_tag_begin(n, NBT_COMPOUND, name))
        return false;
    return nbt_frame_push(n, false);
}

/*
 * A compound INSIDE a list is a bare payload: no type byte, no name —
 * just the member stream, closed by TAG_End. The frame push is what
 * keeps the element's members from counting toward the enclosing list;
 * the count_element call is what makes the compound itself count as
 * ONE element of that list.
 */
bool nbt_compound_elem_begin(nbt *n)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);
    return nbt_frame_push(n, false);
}

bool nbt_compound_end(nbt *n)
{
    if (NBT_DEAD(n))
        return false;
    nbt_frame *f = nbt_top(n);
    if (!f || f->is_list) {
        n->bad = true;   /* unbalanced: end without a compound open */
        return false;
    }
    n->depth--;
    return nbt_set(n, wbuf_u8(n->w, NBT_END));
}

/* ---------------- lists ---------------- */

/* shared body: push the list frame, element type byte, reserved i32 count */
static bool nbt_list_header(nbt *n, uint8_t elem_type)
{
    if (!nbt_frame_push(n, true))
        return false;
    if (!nbt_set(n, wbuf_u8(n->w, elem_type)))
        return false;
    nbt_top(n)->count_off = n->w->len;  /* the count field goes here */
    return nbt_set(n, wbuf_i32(n->w, 0)); /* placeholder, patched at end */
}

bool nbt_list_begin(nbt *n, const char *name, uint8_t elem_type)
{
    if (NBT_DEAD(n))
        return false;
    return nbt_tag_begin(n, NBT_LIST, name) && nbt_list_header(n, elem_type);
}

bool nbt_list_begin_elem(nbt *n, uint8_t elem_type)
{
    if (NBT_DEAD(n))
        return false;
    nbt_count_element(n);   /* the nested list itself is ONE element */
    return nbt_list_header(n, elem_type);
}

bool nbt_list_end(nbt *n)
{
    if (NBT_DEAD(n))
        return false;
    nbt_frame *f = nbt_top(n);
    if (!f || !f->is_list) {
        n->bad = true;   /* unbalanced: end without a list open */
        return false;
    }
    n->depth--;
    if (f->count > UINT32_MAX) {
        n->bad = true;
        return false;
    }
    uint32_t count = f->count;
    uint8_t be[4] = { (uint8_t)(count >> 24), (uint8_t)(count >> 16),
                      (uint8_t)(count >> 8),  (uint8_t)count };
    /* back-patch in place. count_off was recorded right after a successful
     * i32 write, so the field is inside the buffer and len only grows. */
    memcpy(n->w->data + f->count_off, be, 4);
    return true;
}

bool nbt_empty_list(nbt *n, const char *name)
{
    if (NBT_DEAD(n))
        return false;
    if (!nbt_tag_begin(n, NBT_LIST, name))
        return false;
    if (!nbt_set(n, wbuf_u8(n->w, NBT_END)))   /* the "typeless" element type */
        return false;
    return wr_int(n, 0);
}
