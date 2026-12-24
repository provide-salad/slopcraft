// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * script_vm_impl.c — M13: the bytecode execution backend.
 *
 * NOT a standalone translation unit: script.c includes this file under
 * -DSLP_VM_BACKEND (the Makefile filters it out of SRC and builds it
 * as libslpvm.so). Everything above the include point in script.c —
 * lexer, parser, AST, builtins, env, do_assign, the op/depth counters,
 * the arenas — is shared with the tree-walking engine; only EXECUTION
 * differs here. The acceptance criterion for the whole backend is
 * byte-identical behaviour against the tree-walker: the same
 * tests/test_script.c suite runs linked against this TU
 * (tests/test_script_vm), and the same wire suites run against a
 * libslpvm.so engine server.
 *
 * Shape: a stack machine. Each function body (and the top-level
 * block) compiles ONCE at load into a stream of 12-byte instructions
 * {op, line, arg}; every instruction carries its SOURCE LINE so
 * runtime errors keep the exact "[script] file:line: msg" shape the
 * tree-walker produces. Semantics are not reimplemented: operators,
 * field/index access, variable lookup, assignment, arity checks and
 * the safety nets all call the shared helpers in script.c
 * (bin_apply, field_apply, lookup_var, do_assign, tick_op, call_fn's
 * guards ...), so the engines can only drift on HOW they run, never
 * on WHAT anything means.
 *
 * Faithfulness notes (each one pinned by the shared suite):
 *   - AND/OR short-circuit and return a BOOLEAN, never the operand
 *     value — compiled as jumps (OP_JF/OP_JT + OP_TRUTH).
 *   - break/continue resolve to jumps at compile time against the
 *     innermost enclosing loop; outside a loop they become
 *     OP_BREAK_OUT/OP_CONT_OUT, which error with the tree-walker's
 *     exact message and the CALL SITE's line (call_fn's line
 *     parameter — the VM frame remembers it). At top level (init)
 *     they are silent no-op signals, exactly like exec_block's
 *     discarded SIG_BREAK.
 *   - The op counter ticks in exactly the same two places the
 *     tree-walker ticks it: every call (OP_CALL -> call_fn ->
 *     tick_op) and every while iteration (OP_TICK). Same limit, same
 *     message, same timing.
 *   - Call frames are the tree-walker's env/binding structures
 *     (env_new/env_bind, scratch-arena, die with the dispatch), so
 *     locals/globals scoping and the global-string pool coercion are
 *     identical by construction.
 *   - The value stack lives in the scratch arena and is reset per
 *     dispatch (vm_dispatch_reset, called from dispatch()).
 */

#include <fcntl.h>
#include <linux/if_alg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "md5.h" /* M13 cache stamp fallback when AF_ALG is unavailable */

/* ------------------------------------------------------------------ */
/* instruction stream                                                   */
/* ------------------------------------------------------------------ */

typedef struct slp_bc {
    uint8_t op;
    int32_t line; /* source line — runtime errors report THIS line */
    int32_t arg;
} slp_bc;

enum {
    OP_NUM,        /* push const arg (number)            */
    OP_STR,        /* push const arg (string)            */
    OP_BOOL,       /* push arg ? true : false            */
    OP_NIL,        /* push nil                           */
    OP_POP,        /* discard the top value              */
    OP_LOADVAR,    /* push lookup_var(cur, const arg)    */
    OP_STORE,      /* do_assign(cur, const arg, pop)     */
    OP_PLAYERS,    /* push players_list(line)            */
    OP_INDEX,      /* push index_apply(pop, pop, line)   */
    OP_FIELD,      /* push field_apply(pop, const arg)   */
    OP_BIN,        /* push bin_apply(arg, pop, pop)      */
    OP_UN,         /* push un_apply(arg, pop)            */
    OP_CALL,       /* call user fn:  arg = nargs<<24|idx */
    OP_BUILTIN,    /* call builtin:  arg = nargs<<24|idx */
    OP_UNRESOLVED, /* call_builtin(const arg) — the       */
                   /* tree-walker's "unknown function"   */
                   /* path, AFTER the args evaluated     */
    OP_TICK,       /* tick_op(line): a while iteration   */
    OP_JMP,        /* ip = arg                           */
    OP_JF,         /* pop; jump if falsy                 */
    OP_JT,         /* pop; jump if truthy                */
    OP_TRUTH,      /* pop; push val_bool(vtruthy)        */
    OP_RETURN,     /* pop -> frame out; SIG_RETURN       */
    OP_RETURN_NIL, /* frame out = nil; SIG_RETURN        */
    OP_BREAK_OUT,  /* break outside a loop (or top level) */
    OP_CONT_OUT    /* continue outside a loop             */
};

/* nargs packs into the high byte of arg; fn/builtin/const indices
 * into the low 24 bits. 255 arguments to one call is a limit no real
 * script can reach — and it fails LOUD at compile time, never
 * silently (the tree-walker has no such limit; this is the one
 * deliberate, logged divergence for absurd input). */
#define VM_NARGS_MAX 255

/* ------------------------------------------------------------------ */
/* constant pool                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    int    kind; /* 0 = number, 1 = string */
    double num;
    char  *s;    /* load-arena owned (lexer/parser strings) */
} vm_const;

static vm_const *g_consts;
static int g_nconsts, g_consts_cap;

static void consts_reset(void)
{
    free(g_consts);
    g_consts = NULL;
    g_nconsts = 0;
    g_consts_cap = 0;
}

static int const_num(double n)
{
    if (g_nconsts == g_consts_cap) {
        int ncap = g_consts_cap ? g_consts_cap * 2 : 32;
        vm_const *nc = realloc(g_consts, (size_t)ncap * sizeof(vm_const));
        if (!nc)
            slp_err(0, "out of memory");
        g_consts = nc;
        g_consts_cap = ncap;
    }
    g_consts[g_nconsts].kind = 0;
    g_consts[g_nconsts].num = n;
    g_consts[g_nconsts].s = NULL;
    return g_nconsts++;
}

static int const_str(const char *s)
{
    if (g_nconsts == g_consts_cap) {
        int ncap = g_consts_cap ? g_consts_cap * 2 : 32;
        vm_const *nc = realloc(g_consts, (size_t)ncap * sizeof(vm_const));
        if (!nc)
            slp_err(0, "out of memory");
        g_consts = nc;
        g_consts_cap = ncap;
    }
    g_consts[g_nconsts].kind = 1;
    g_consts[g_nconsts].num = 0;
    g_consts[g_nconsts].s = (char *)s; /* load arena: never freed */
    return g_nconsts++;
}

/* ------------------------------------------------------------------ */
/* compiled units                                                       */
/* ------------------------------------------------------------------ */

/*
 * One compiled unit: a function body, a handler body, or the
 * top-level block. Units live in a FIXED order — the g_fns list,
 * then handlers per event in registration order, then the top-level
 * block last — which is exactly what lets the M13 disk cache hand
 * code back positionally (a cache entry is only valid for the source
 * whose hash it carries, and the parser is deterministic, so the
 * order always matches).
 */
typedef struct {
    const slp_bc *code;
    int ncode;
} vm_unit;

static vm_unit *g_units; /* malloc'd; unit_add grows it */
static int g_nunits, g_units_cap;

static void unit_add(const slp_bc *code, int ncode)
{
    if (g_nunits == g_units_cap) {
        int ncap = g_units_cap ? g_units_cap * 2 : 16;
        vm_unit *nu = realloc(g_units, (size_t)ncap * sizeof(vm_unit));
        if (!nu)
            slp_err(0, "out of memory");
        g_units = nu;
        g_units_cap = ncap;
    }
    g_units[g_nunits++] = (vm_unit){ code, ncode };
}

/* ------------------------------------------------------------------ */
/* M13 disk cache: kernel-crypto source stamp + .slpbc bytecode files   */
/* ------------------------------------------------------------------ */

/*
 * The cache lives NEXT TO the script: <script path>.slpbc. A file
 * load (slp_script_init) and the M12 reload transaction set the
 * target via vm_cache_set before init_mem; a memory load (the unit
 * tests' init_mem) never has one, so nothing is ever written from
 * tests' in-memory scripts. The target is CONSUMED by the next
 * vm_compile_all, so a stale target can never leak into a later load.
 *
 * File format (version 2, all little-endian — Linux/x86-64 + ARM64
 * only, the repo's platform contract):
 *
 *   "SLPBC"            magic (4)
 *   u32                compiler version (SLP_BC_VERSION)
 *   u8                 stamp algorithm (0 = sha256, 1 = md5)
 *   u8[N]              source stamp, N = 32 (sha256) or 16 (md5)
 *   u8[N]              BUILTINS-table stamp, same algorithm/length
 *   u32 nunits         units: g_fns order, handlers per event, top LAST
 *   u32 nconsts
 *   per unit:   u32 ncode, then ncode instructions of
 *               u8 op | u32 line | u32 arg   (9 bytes each)
 *   per const:  u8 kind (0 = number, 1 = string);
 *               kind 0: f64;  kind 1: u32 len + len bytes
 *
 * A cache entry is valid ONLY when magic + version + stamp algorithm
 * + source hash + BUILTINS-table stamp all match; anything else
 * (missing file, stale stamp, algorithm change, table-shape change,
 * truncation, garbage) is a MISS and the script compiles from source.
 * Writes are atomic (tmp + rename); every failure is silent —
 * best-effort by contract, script loading never depends on it.
 *
 * WHY version 2 (the M19 incident): OP_BUILTIN instructions carry
 * the builtin's INDEX into the BUILTINS table, so bytecode compiled
 * against one table shape is only sound for that exact shape.
 * Version-1 caches were stamped with the source text alone: when M19
 * added four declare_* builtins AFTER scripts/commands.slp.slpbc had
 * been written, the table indices shifted, len(t) dispatched to
 * declare_stonecutting, and the /list command died with a runtime
 * arity error on an unchanged script. The table stamp makes that
 * class of staleness a MISS; the version bump invalidates every v1
 * cache at once.
 */

#define SLP_CACHE_MAGIC "SLPBC"
#define SLP_BC_VERSION  2u

/* The cache target for the next compile — borrowed from the caller
 * (g_cur_path / the init path), valid only until vm_compile_all
 * consumes it. NULL = no cache this load. */
static const char *g_cache_target;

void vm_cache_set(const char *path)
{
    g_cache_target = path;
}

/* Source-stamp algorithms. The cache file records WHICH one produced
 * its stamp, so a sha256-stamped entry and an md5-stamped entry never
 * collide and an algorithm change invalidates cleanly. */
#define SLP_HASH_ALG_SHA256 0u /* kernel AF_ALG sha256 — preferred */
#define SLP_HASH_ALG_MD5    1u /* repo MD5 — fallback               */
#define SLP_HASH_SHA256_LEN 32u
#define SLP_HASH_MD5_LEN    16u
#define SLP_HASH_MAX_LEN    32u

static size_t hash_len_of(uint8_t alg)
{
    return alg == SLP_HASH_ALG_SHA256 ? SLP_HASH_SHA256_LEN
                                      : SLP_HASH_MD5_LEN;
}

/*
 * Stamp the source text. PREFERRED: the kernel's crypto engine
 * (AF_ALG sha256) — no hashing code of our own to audit. FALLBACK:
 * when the kernel does not expose AF_ALG (a sandboxed socket returns
 * EPERM), the repo's own MD5 — always available — so the cache
 * degrades gracefully instead of silently turning off. `out` must be
 * SLP_HASH_MAX_LEN bytes; only hash_len_of(*alg) are written.
 * Always returns true (md5 cannot fail); *alg names the producer.
 */
static bool cache_hash(const char *src, uint8_t *alg, uint8_t out[SLP_HASH_MAX_LEN])
{
    size_t len = strlen(src);

    /* tier 1 — kernel sha256 */
    int algfd = socket(AF_ALG, SOCK_SEQPACKET, 0);
    if (algfd >= 0) {
        struct sockaddr_alg sa;
        memset(&sa, 0, sizeof sa);
        sa.salg_family = AF_ALG;
        memcpy(sa.salg_type, "hash", 4);
        memcpy(sa.salg_name, "sha256", 6);
        if (bind(algfd, (struct sockaddr *)&sa, sizeof sa) == 0) {
            int opfd = accept(algfd, NULL, NULL);
            if (opfd >= 0) {
                size_t sent = 0;
                bool sent_ok = true;
                while (sent < len) {
                    size_t chunk = len - sent < 65536 ? len - sent : 65536;
                    ssize_t n = send(opfd, src + sent, chunk, MSG_NOSIGNAL);
                    if (n <= 0) {
                        sent_ok = false;
                        break;
                    }
                    sent += (size_t)n;
                }
                if (sent_ok &&
                    read(opfd, out, SLP_HASH_SHA256_LEN) ==
                        (ssize_t)SLP_HASH_SHA256_LEN) {
                    close(opfd);
                    close(algfd);
                    *alg = SLP_HASH_ALG_SHA256;
                    return true;
                }
                close(opfd);
            }
        }
        close(algfd);
    }

    /* tier 2 — repo MD5 (src/md5.c), always available */
    md5(src, len, out);
    *alg = SLP_HASH_ALG_MD5;
    return true;
}

/* Canonical serialization of the BUILTINS table for the cache stamp:
 * "name\nnargs\n" per entry, in table order. OP_BUILTIN carries the
 * table INDEX, so the stamp must cover the table's exact shape —
 * names, arities AND order. The algorithm byte is shared with the
 * source stamp (cache_hash is deterministic within a process, so the
 * single header alg byte names both producers). */
static bool table_stamp(uint8_t *alg, uint8_t out[SLP_HASH_MAX_LEN])
{
    char canon[8192];
    size_t n = 0;
    for (size_t i = 0; i < sizeof BUILTINS / sizeof BUILTINS[0]; i++) {
        int r = snprintf(canon + n, sizeof canon - n, "%s\n%d\n",
                         BUILTINS[i].name, BUILTINS[i].nargs);
        if (r < 0 || (size_t)r >= sizeof canon - n)
            return false; /* table too big to stamp — caches must MISS */
        n += (size_t)r;
    }
    canon[n] = '\0';
    return cache_hash(canon, alg, out);
}

/* Explicit little-endian codec — no struct-layout or endianness
 * assumptions between the file and memory. */
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static double rd64(const uint8_t *p)
{
    uint64_t bits = 0;
    for (int i = 0; i < 8; i++)
        bits |= (uint64_t)p[i] << (8 * i);
    double d;
    memcpy(&d, &bits, sizeof d);
    return d;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr64(uint8_t *p, double d)
{
    uint64_t bits;
    memcpy(&bits, &d, sizeof bits);
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)((bits >> (8 * i)) & 0xFFu);
}

/* NUL-terminated arena copy of an exact-length slice (the cache's
 * string bytes need not be NUL-terminated in the file). */
static char *arena_dupn(slp_arena *a, const char *s, size_t len)
{
    char *d = arena_alloc(a, len + 1);
    if (!d)
        return NULL;
    memcpy(d, s, len);
    d[len] = '\0';
    return d;
}

static char *cache_path_of(const char *script_path)
{
    size_t n = strlen(script_path) + sizeof ".slpbc";
    char *p = malloc(n);
    if (!p)
        return NULL;
    snprintf(p, n, "%s.slpbc", script_path);
    return p;
}

/* Sanity caps — a corrupt header must never drive a huge allocation. */
#define SLP_CACHE_MAX_UNITS   (1 << 20)
#define SLP_CACHE_MAX_CONSTS  (1 << 20)
#define SLP_CACHE_MAX_CODE    (1 << 24)
#define SLP_CACHE_MAX_STRLEN  (4 * 1024 * 1024)

/*
 * Try to load <script_path>.slpbc for `src`. true ONLY when magic,
 * version and source hash all match AND every section parses inside
 * the file with nothing left over; the units and const pool are then
 * installed (code decoded into the load arena, strings arena-copied)
 * and the fn/handler/top pointers are wired positionally. Every
 * failure path munmaps and returns false — the caller compiles from
 * source. Never longjmps: a cache problem must not abort a load.
 */
static bool cache_load(const char *script_path, const char *src)
{
    uint8_t alg = 0;
    uint8_t stamp[SLP_HASH_MAX_LEN];
    uint8_t tstamp[SLP_HASH_MAX_LEN];
    cache_hash(src, &alg, stamp); /* always true; alg names the producer */
    if (!table_stamp(&alg, tstamp))
        return false; /* unstamped table shape: never trust a cache */

    char *cpath = cache_path_of(script_path);
    if (!cpath)
        return false;

    int fd = open(cpath, O_RDONLY | O_CLOEXEC);
    free(cpath);
    if (fd < 0)
        return false; /* miss: no cache file yet */

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        return false;
    }
    size_t end = (size_t)st.st_size;
    void *raw = mmap(NULL, end, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (raw == MAP_FAILED)
        return false;
    const uint8_t *p = raw; /* read-only view of the mapping */

    bool ok = false;
    size_t off = 0;

    /* header: magic | version | alg | src_stamp[N] | tbl_stamp[N] | nunits | nconsts */
    if (end < 4 + 4 + 1 + 2 * SLP_HASH_MD5_LEN + 4 + 4)
        goto done; /* smaller than even the shortest possible header */
    if (memcmp(p, SLP_CACHE_MAGIC, 4) != 0)
        goto done;
    if (rd32(p + 4) != SLP_BC_VERSION)
        goto done; /* engine/compiler moved on — recompile */
    uint8_t fallg = p[8];
    if (fallg != SLP_HASH_ALG_SHA256 && fallg != SLP_HASH_ALG_MD5)
        goto done; /* unknown algorithm — recompile */
    size_t hlen = hash_len_of(fallg);
    if (end < 4 + 4 + 1 + 2 * hlen + 4 + 4)
        goto done; /* stamps truncated */
    if (fallg != alg)
        goto done; /* stamp algorithm changed — recompile */
    if (memcmp(p + 9, stamp, hlen) != 0)
        goto done; /* source changed — recompile */
    if (memcmp(p + 9 + hlen, tstamp, hlen) != 0)
        goto done; /* BUILTINS table shape changed — recompile */

    uint32_t nunits = rd32(p + 9 + 2 * hlen);
    uint32_t nconsts = rd32(p + 13 + 2 * hlen);
    if (nunits > SLP_CACHE_MAX_UNITS || nconsts > SLP_CACHE_MAX_CONSTS)
        goto done;
    off = 17 + 2 * hlen;

    /* The unit count must match what THIS parse produced — the
     * positional wiring below is only sound when it does. */
    uint32_t want = 1; /* the top-level unit */
    for (slp_fn *f = g_fns; f; f = f->next)
        want++;
    for (int ev = 0; ev < EV_COUNT; ev++)
        for (slp_fn *h = g_handlers[ev]; h; h = h->next)
            want++;
    if (nunits != want)
        goto done;

    vm_unit *uv = malloc((size_t)want * sizeof(vm_unit));
    if (!uv)
        goto done;

    for (uint32_t i = 0; i < nunits; i++) {
        if (off + 4 > end)
            goto done_bad;
        uint32_t nc = rd32(p + off);
        off += 4;
        if (nc > SLP_CACHE_MAX_CODE)
            goto done_bad;
        if (off + (size_t)nc * 9 > end)
            goto done_bad;
        slp_bc *code =
            arena_alloc(&g_load,
                        (size_t)(nc > 0 ? nc : 1) * sizeof(slp_bc));
        if (!code)
            goto done_bad;
        for (uint32_t k = 0; k < nc; k++) {
            code[k].op = (uint8_t)p[off];
            code[k].line = (int32_t)rd32(p + off + 1);
            code[k].arg = (int32_t)rd32(p + off + 5);
            off += 9;
        }
        uv[i] = (vm_unit){ code, (int)nc };
    }

    /* const pool: replace the (empty) one wholesale */
    consts_reset();
    vm_const *cs =
        malloc((size_t)(nconsts > 0 ? nconsts : 1) * sizeof(vm_const));
    if (!cs)
        goto done_bad;
    for (uint32_t i = 0; i < nconsts; i++) {
        if (off + 1 > end)
            goto done_bad;
        uint8_t kind = p[off];
        off += 1;
        if (kind == 0) {
            if (off + 8 > end)
                goto done_bad;
            cs[i].kind = 0;
            cs[i].num = rd64(p + off);
            cs[i].s = NULL;
            off += 8;
        } else if (kind == 1) {
            if (off + 4 > end)
                goto done_bad;
            uint32_t len = rd32(p + off);
            off += 4;
            if (len > SLP_CACHE_MAX_STRLEN || len > (uint32_t)(end - off))
                goto done_bad;
            cs[i].kind = 1;
            cs[i].num = 0;
            cs[i].s = arena_dupn(&g_load, (const char *)p + off, len);
            if (!cs[i].s)
                goto done_bad;
            off += len;
        } else {
            goto done_bad;
        }
    }
    if (off != end)
        goto done_bad; /* trailing garbage — corrupt */

    /* wire the units positionally: fns, handlers, top */
    free(g_units);
    g_units = uv;
    uv = NULL; /* installed — done_bad must not free it */
    g_nunits = (int)nunits;
    g_units_cap = (int)nunits;
    g_consts = cs;
    g_nconsts = (int)nconsts;
    g_consts_cap = (int)nconsts;
    int ui = 0;
    for (slp_fn *f = g_fns; f; f = f->next) {
        f->vm_code = g_units[ui].code;
        f->vm_ncode = g_units[ui].ncode;
        ui++;
    }
    for (int ev = 0; ev < EV_COUNT; ev++)
        for (slp_fn *h = g_handlers[ev]; h; h = h->next) {
            h->vm_code = g_units[ui].code;
            h->vm_ncode = g_units[ui].ncode;
            ui++;
        }
    ok = true;

done_bad:
    free(uv);
done:
    munmap(raw, end);
    return ok;
}

/*
 * Write the fresh cache for `src` after a from-source compile.
 * Atomic (tmp + rename); silent on any failure — best-effort.
 */
static bool cache_write(const char *script_path, const char *src)
{
    uint8_t alg = 0;
    uint8_t stamp[SLP_HASH_MAX_LEN];
    uint8_t tstamp[SLP_HASH_MAX_LEN];
    cache_hash(src, &alg, stamp); /* always true; alg names the producer */
    if (!table_stamp(&alg, tstamp))
        return false; /* unstamped table shape: no cache this load */
    size_t hlen = hash_len_of(alg);

    size_t cap = 4 + 4 + 1 + 2 * hlen + 4 + 4;
    for (int i = 0; i < g_nunits; i++)
        cap += 4 + (size_t)g_units[i].ncode * 9;
    for (int i = 0; i < g_nconsts; i++)
        cap += 1 + (g_consts[i].kind == 0
                        ? 8
                        : 4 + strlen(g_consts[i].s));

    uint8_t *buf = malloc(cap);
    if (!buf)
        return false;

    size_t off = 0;
    memcpy(buf + off, SLP_CACHE_MAGIC, 4);
    off += 4;
    wr32(buf + off, SLP_BC_VERSION);
    off += 4;
    buf[off] = alg;
    off += 1;
    memcpy(buf + off, stamp, hlen);
    off += hlen;
    memcpy(buf + off, tstamp, hlen);
    off += hlen;
    wr32(buf + off, (uint32_t)g_nunits);
    off += 4;
    wr32(buf + off, (uint32_t)g_nconsts);
    off += 4;
    for (int i = 0; i < g_nunits; i++) {
        wr32(buf + off, (uint32_t)g_units[i].ncode);
        off += 4;
        for (int k = 0; k < g_units[i].ncode; k++) {
            const slp_bc *in = &g_units[i].code[k];
            buf[off] = in->op;
            wr32(buf + off + 1, (uint32_t)in->line);
            wr32(buf + off + 5, (uint32_t)in->arg);
            off += 9;
        }
    }
    for (int i = 0; i < g_nconsts; i++) {
        buf[off] = (uint8_t)g_consts[i].kind;
        off += 1;
        if (g_consts[i].kind == 0) {
            wr64(buf + off, g_consts[i].num);
            off += 8;
        } else {
            size_t len = strlen(g_consts[i].s);
            wr32(buf + off, (uint32_t)len);
            off += 4;
            memcpy(buf + off, g_consts[i].s, len);
            off += len;
        }
    }

    char *cpath = cache_path_of(script_path);
    if (!cpath) {
        free(buf);
        return false;
    }
    size_t tn = strlen(cpath) + sizeof ".tmp";
    char *tmp = malloc(tn);
    bool ok = false;
    if (tmp) {
        snprintf(tmp, tn, "%s.tmp", cpath);
        int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            size_t written = 0;
            while (written < off) {
                ssize_t n = write(fd, buf + written, off - written);
                if (n <= 0)
                    break;
                written += (size_t)n;
            }
            close(fd);
            if (written == off && rename(tmp, cpath) == 0)
                ok = true;
            unlink(tmp); /* no-op on success; cleanup on failure */
        }
        free(tmp);
    }
    free(cpath);
    free(buf);
    return ok;
}

/* ------------------------------------------------------------------ */
/* compiler                                                             */
/* ------------------------------------------------------------------ */

typedef struct vm_loop {
    int ltop; /* pc of the loop's OP_TICK — continue jumps here */
} vm_loop;

typedef struct {
    slp_bc *code;
    int     n, cap;
    int    *brk_pc;   /* JMP sites waiting for their loop's end label */
    int     nbrk, brk_cap;
    vm_loop loops[128];
    int     nloops;
} cbuf;

static int bc_emit(cbuf *b, int op, int line, int arg)
{
    if (b->n == b->cap) {
        int ncap = b->cap ? b->cap * 2 : 64;
        slp_bc *nc = realloc(b->code, (size_t)ncap * sizeof(slp_bc));
        if (!nc)
            slp_err(line, "out of memory");
        b->code = nc;
        b->cap = ncap;
    }
    b->code[b->n].op = (uint8_t)op;
    b->code[b->n].line = line;
    b->code[b->n].arg = arg;
    return b->n++;
}

static void bc_patch(cbuf *b, int pc, int target)
{
    b->code[pc].arg = target;
}

static int bc_here(const cbuf *b)
{
    return b->n;
}

static void bc_brk_push(cbuf *b, int pc)
{
    if (b->nbrk == b->brk_cap) {
        int ncap = b->brk_cap ? b->brk_cap * 2 : 16;
        int *np = realloc(b->brk_pc, (size_t)ncap * sizeof(int));
        if (!np)
            slp_err(0, "out of memory");
        b->brk_pc = np;
        b->brk_cap = ncap;
    }
    b->brk_pc[b->nbrk++] = pc;
}

static void cbuf_free(cbuf *b)
{
    free(b->code);
    free(b->brk_pc);
}

/* Resolve an E_CALL's name at COMPILE time: user fns first (g_fns,
 * exactly the tree-walker's lookup order), then builtins. A name that
 * resolves to neither stays OP_UNRESOLVED and errors at RUNTIME with
 * the tree-walker's message — AFTER its arguments evaluated, which is
 * the observable order (a side-effecting arg runs either way). */
static void compile_expr(cbuf *b, ast_expr *e)
{
    switch (e->t) {
    case E_NUM:
        bc_emit(b, OP_NUM, e->line, const_num(e->num));
        break;
    case E_STR:
        bc_emit(b, OP_STR, e->line, const_str(e->s));
        break;
    case E_BOOL:
        bc_emit(b, OP_BOOL, e->line, e->bl ? 1 : 0);
        break;
    case E_NIL:
        bc_emit(b, OP_NIL, e->line, 0);
        break;
    case E_VAR:
        bc_emit(b, OP_LOADVAR, e->line, const_str(e->s));
        break;
    case E_PLAYERS:
        bc_emit(b, OP_PLAYERS, e->line, 0);
        break;
    case E_INDEX:
        compile_expr(b, e->a);
        compile_expr(b, e->b);
        bc_emit(b, OP_INDEX, e->line, 0);
        break;
    case E_FIELD:
        compile_expr(b, e->a);
        bc_emit(b, OP_FIELD, e->line, const_str(e->s));
        break;
    case E_UN:
        compile_expr(b, e->a);
        bc_emit(b, OP_UN, e->line, e->op);
        break;
    case E_BIN:
        if (e->op == OP_AND) {
            /* a && b -> bool: short-circuit like eval_bin */
            compile_expr(b, e->a);
            int jf = bc_emit(b, OP_JF, e->line, -1);
            compile_expr(b, e->b);
            bc_emit(b, OP_TRUTH, e->line, 0);
            int jmp = bc_emit(b, OP_JMP, e->line, -1);
            bc_patch(b, jf, bc_here(b));       /* false path: push false */
            bc_emit(b, OP_BOOL, e->line, 0);
            bc_patch(b, jmp, bc_here(b));
        } else if (e->op == OP_OR) {
            compile_expr(b, e->a);
            int jt = bc_emit(b, OP_JT, e->line, -1);
            compile_expr(b, e->b);
            bc_emit(b, OP_TRUTH, e->line, 0);
            int jmp = bc_emit(b, OP_JMP, e->line, -1);
            bc_patch(b, jt, bc_here(b));       /* true path: push true */
            bc_emit(b, OP_BOOL, e->line, 1);
            bc_patch(b, jmp, bc_here(b));
        } else {
            compile_expr(b, e->a);
            compile_expr(b, e->b);
            bc_emit(b, OP_BIN, e->line, e->op);
        }
        break;
    case E_CALL: {
        for (int i = 0; i < e->nargs; i++)
            compile_expr(b, e->args[i]);
        int nargs = e->nargs;
        if (nargs > VM_NARGS_MAX)
            slp_err(e->line, "call takes more than %d arguments",
                    VM_NARGS_MAX);
        /* nargs lives in the HIGH byte of the 32-bit arg, idx in the low
         * 24. For nargs >= 128 the top bit is set, so `nargs << 24` on a
         * signed int overflows (UB) and a signed `arg >> 24` on decode
         * yields a NEGATIVE count -> vstack_take reads out of bounds.
         * Pack/unpack through uint32_t so the whole 0..VM_NARGS_MAX range
         * is well-defined (the tree-walker accepts these arg counts too). */
        int packed = (int)((uint32_t)nargs << 24);
        int idx = 0;
        slp_fn *f = NULL;
        for (slp_fn *g = g_fns; g; g = g->next) {
            if (strcmp(g->name, e->s) == 0) {
                f = g;
                break;
            }
            idx++;
        }
        if (f) {
            bc_emit(b, OP_CALL, e->line, packed | idx);
        } else {
            int bi = -1;
            for (size_t i = 0; i < sizeof BUILTINS / sizeof BUILTINS[0]; i++)
                if (strcmp(BUILTINS[i].name, e->s) == 0) {
                    bi = (int)i;
                    break;
                }
            if (bi >= 0)
                bc_emit(b, OP_BUILTIN, e->line, packed | bi);
            else
                bc_emit(b, OP_UNRESOLVED, e->line,
                        packed | const_str(e->s));
        }
        break;
    }
    }
}

static void compile_block(cbuf *b, ast_block *blk)
{
    for (int i = 0; i < blk->n; i++) {
        ast_stmt *s = blk->stmts[i];
        switch (s->t) {
        case S_EXPR:
            compile_expr(b, s->e);
            bc_emit(b, OP_POP, s->line, 0);
            break;
        case S_ASSIGN:
            compile_expr(b, s->e);
            bc_emit(b, OP_STORE, s->line, const_str(s->name));
            break;
        case S_IF:
            compile_expr(b, s->e);
            int jf = bc_emit(b, OP_JF, s->line, -1);
            compile_block(b, s->then_b);
            int jmp = bc_emit(b, OP_JMP, s->line, -1);
            int lelse = bc_here(b);
            if (s->else_b)
                compile_block(b, s->else_b);
            bc_patch(b, jf, lelse);
            bc_patch(b, jmp, bc_here(b));
            break;
        case S_WHILE: {
            int ltop = bc_here(b);
            if (b->nloops >= (int)(sizeof b->loops / sizeof b->loops[0]))
                slp_err(s->line, "while nesting too deep (max 128)");
            b->loops[b->nloops++] = (vm_loop){ ltop };
            bc_emit(b, OP_TICK, s->line, 0);
            compile_expr(b, s->e);
            int jf = bc_emit(b, OP_JF, s->line, -1);
            int mark = b->nbrk;
            compile_block(b, s->body);
            bc_emit(b, OP_JMP, s->line, ltop);
            int lend = bc_here(b);
            bc_patch(b, jf, lend);
            for (int k = mark; k < b->nbrk; k++)
                bc_patch(b, b->brk_pc[k], lend);
            /* Pop this loop's break entries off the patch stack. Without
             * this, an ENCLOSING loop's cleanup would re-point these
             * inner breaks at the OUTER exit — a `break` in a nested
             * inner loop would then end the whole outer loop instead of
             * just the inner one (the tree-walker's SIG_BREAK is caught
             * by the innermost loop only). The entries stay in the array;
             * nbrk rewinds so later pushes reuse the slots. */
            b->nbrk = mark;
            b->nloops--;
            break;
        }
        case S_BREAK:
            if (b->nloops > 0)
                bc_brk_push(b, bc_emit(b, OP_JMP, s->line, -1));
            else
                bc_emit(b, OP_BREAK_OUT, s->line, 0);
            break;
        case S_CONTINUE:
            if (b->nloops > 0)
                bc_emit(b, OP_JMP, s->line, b->loops[b->nloops - 1].ltop);
            else
                bc_emit(b, OP_CONT_OUT, s->line, 0);
            break;
        case S_RETURN:
            if (s->e) {
                compile_expr(b, s->e);
                bc_emit(b, OP_RETURN, s->line, 0);
            } else {
                bc_emit(b, OP_RETURN_NIL, s->line, 0);
            }
            break;
        }
    }
}

/* Compile one function body into the load arena (never freed; the
 * arena reset on the next init claims it back — no per-reload leak). */
static void compile_fn(slp_fn *f)
{
    cbuf b;
    memset(&b, 0, sizeof b);
    compile_block(&b, f->body);
    size_t sz = (size_t)(b.n > 0 ? b.n : 1) * sizeof(slp_bc);
    slp_bc *code = arena_alloc(&g_load, sz);
    if (!code)
        slp_err(f->line, "out of memory");
    if (b.n > 0)
        memcpy(code, b.code, (size_t)b.n * sizeof(slp_bc));
    f->vm_code = code;
    f->vm_ncode = b.n;
    unit_add(code, b.n);
    cbuf_free(&b);
}

/*
 * Compile everything: every function, every handler, and the
 * top-level block, into units. M13: when a cache target is set (file
 * loads only — vm_cache_set), a FRESH .slpbc for this exact source is
 * loaded from disk instead of compiling, and after a from-source
 * compile the fresh cache is written. Best-effort both ways: any
 * failure (no kernel sha256, missing/stale/corrupt file, OOM) falls
 * back to compiling, so script loading NEVER depends on the cache.
 */
static void vm_compile_all(ast_block *prog, const char *src)
{
    const char *target = g_cache_target;
    g_cache_target = NULL; /* consumed: a memory load never inherits one */

    if (target && cache_load(target, src))
        return; /* hit: units + const pool installed from disk */

    consts_reset();
    g_nunits = 0;
    for (slp_fn *f = g_fns; f; f = f->next)
        compile_fn(f);
    for (int ev = 0; ev < EV_COUNT; ev++)
        for (slp_fn *h = g_handlers[ev]; h; h = h->next)
            compile_fn(h);
    /* the top-level block compiles like any body; vm_exec_top runs
     * the LAST unit — the cache stores it in the same position */
    cbuf b;
    memset(&b, 0, sizeof b);
    compile_block(&b, prog);
    size_t sz = (size_t)(b.n > 0 ? b.n : 1) * sizeof(slp_bc);
    slp_bc *top = arena_alloc(&g_load, sz);
    if (!top)
        slp_err(0, "out of memory");
    if (b.n > 0)
        memcpy(top, b.code, (size_t)b.n * sizeof(slp_bc));
    cbuf_free(&b);
    unit_add(top, b.n);
    if (target)
        cache_write(target, src);
}

/* ------------------------------------------------------------------ */
/* the VM                                                               */
/* ------------------------------------------------------------------ */

/* The value stack: scratch-arena storage, per-dispatch (the arena is
 * reset after every dispatch; vm_dispatch_reset re-arms it). Pushes
 * grow by doubling; pops just rewind sp — the arena never shrinks,
 * which is fine inside one dispatch (the op limit bounds it). */
static slp_value *g_vstack;
static int g_vsp, g_vcap;

void vm_dispatch_reset(void)
{
    g_vstack = NULL;
    g_vsp = 0;
    g_vcap = 0;
}

static void vpush(slp_value v, int line)
{
    if (g_vsp == g_vcap) {
        int ncap = g_vcap ? g_vcap * 2 : 64;
        slp_value *ns =
            arena_alloc(&g_scratch, (size_t)ncap * sizeof(slp_value));
        if (!ns)
            slp_err(line, "out of memory");
        if (g_vsp > 0)
            memcpy(ns, g_vstack, (size_t)g_vsp * sizeof(slp_value));
        g_vstack = ns;
        g_vcap = ncap;
    }
    g_vstack[g_vsp++] = v;
}

static slp_value vpop(int line)
{
    if (g_vsp == 0)
        slp_err(line, "internal vm error: stack underflow");
    return g_vstack[--g_vsp];
}

/* Pop nargs values into an array in argument order (arg0 is the
 * DEEPEST stack entry — copy, don't pop-reverse). */
static slp_value *vstack_take(int nargs, int line)
{
    int base = g_vsp - nargs;
    slp_value *a = arena_alloc(&g_scratch,
                               (size_t)(nargs > 0 ? nargs : 1) *
                               sizeof(slp_value));
    if (!a)
        slp_err(line, "out of memory");
    for (int i = 0; i < nargs; i++)
        a[i] = g_vstack[base + i];
    g_vsp = base;
    return a;
}

static slp_fn *fn_at_index(int idx)
{
    slp_fn *f = g_fns;
    for (int i = 0; i < idx && f; i++)
        f = f->next;
    return f;
}

/* The VM's call_fn — same signature, same guards, same messages as
 * the tree-walker's: arity at the CALL SITE's line, tick_op, depth
 * cap, scratch frame, and the break/continue-outside-a-loop error.
 * dispatch() and the top-level init call this through the same name
 * the tree-walker uses, so the shared glue is untouched. */
static int vm_exec(const slp_bc *code, int ncode, env *cur,
                   slp_value *out, const char *fn_name, int call_line,
                   int is_top);

static slp_value call_fn(slp_fn *f, slp_value *args, int nargs, int line)
{
    if (nargs != f->nparams)
        slp_err(line, "function '%s' takes %d argument(s), got %d",
                f->name, f->nparams, nargs);
    tick_op(line);
    if (++g_depth > SLP_DEPTH_MAX) {
        g_depth--;
        slp_err(line, "call stack too deep (%d) — runaway recursion?",
                SLP_DEPTH_MAX);
    }
    env *e = env_new();
    for (int i = 0; i < f->nparams; i++)
        env_bind(e, f->params[i], args[i]);

    slp_value r = { V_NIL, { 0 } };
    int sig = vm_exec((const slp_bc *)f->vm_code, f->vm_ncode, e, &r,
                      f->name, line, 0);
    g_depth--;
    /* Belt-and-suspenders: OP_BREAK_OUT/OP_CONT_OUT already error
     * inside a function, so this never fires — but the tree-walker's
     * shape is kept verbatim. */
    if (sig == SIG_BREAK || sig == SIG_CONT)
        slp_err(line, "'%s' outside a loop (inside function '%s')",
                sig == SIG_BREAK ? "break" : "continue", f->name);
    return r;
}

static int vm_exec(const slp_bc *code, int ncode, env *cur,
                   slp_value *out, const char *fn_name, int call_line,
                   int is_top)
{
    int ip = 0;
    while (ip < ncode) {
        const slp_bc *in = &code[ip];
        int line = in->line;
        int arg = in->arg;
        switch (in->op) {
        case OP_NUM:
            vpush(val_num(g_consts[arg].num), line);
            ip++;
            break;
        case OP_STR:
            vpush(val_str(g_consts[arg].s), line);
            ip++;
            break;
        case OP_BOOL:
            vpush(val_bool(arg != 0), line);
            ip++;
            break;
        case OP_NIL:
            vpush((slp_value){ V_NIL, { 0 } }, line);
            ip++;
            break;
        case OP_POP:
            vpop(line);
            ip++;
            break;
        case OP_LOADVAR:
            vpush(lookup_var(cur, g_consts[arg].s, line), line);
            ip++;
            break;
        case OP_STORE: {
            slp_value v = vpop(line);
            do_assign(cur, line, g_consts[arg].s, v);
            ip++;
            break;
        }
        case OP_PLAYERS:
            vpush(players_list(line), line);
            ip++;
            break;
        case OP_INDEX: {
            slp_value idx = vpop(line);
            slp_value base = vpop(line);
            vpush(index_apply(base, idx, line), line);
            ip++;
            break;
        }
        case OP_FIELD: {
            slp_value base = vpop(line);
            vpush(field_apply(base, g_consts[arg].s, line), line);
            ip++;
            break;
        }
        case OP_BIN: {
            slp_value b = vpop(line);
            slp_value a = vpop(line);
            vpush(bin_apply(arg, a, b, line), line);
            ip++;
            break;
        }
        case OP_UN: {
            slp_value a = vpop(line);
            vpush(un_apply(arg, a, line), line);
            ip++;
            break;
        }
        case OP_CALL: {
            int nargs = (int)((uint32_t)arg >> 24); /* high byte, unsigned */
            slp_value *a = vstack_take(nargs, line);
            slp_value r = call_fn(fn_at_index(arg & 0xFFFFFF), a, nargs,
                                  line);
            vpush(r, line);
            ip++;
            break;
        }
        case OP_BUILTIN: {
            int nargs = (int)((uint32_t)arg >> 24); /* high byte, unsigned */
            slp_value *a = vstack_take(nargs, line);
            slp_value r = call_builtin(BUILTINS[arg & 0xFFFFFF].name,
                                       a, nargs, line);
            vpush(r, line);
            ip++;
            break;
        }
        case OP_UNRESOLVED: {
            int nargs = (int)((uint32_t)arg >> 24); /* high byte, unsigned */
            slp_value *a = vstack_take(nargs, line);
            /* call_builtin's not-found path: "unknown function '%s'"
             * — AFTER the args evaluated, exactly like eval_call. */
            slp_value r = call_builtin(g_consts[arg & 0xFFFFFF].s,
                                       a, nargs, line);
            vpush(r, line);
            ip++;
            break;
        }
        case OP_TICK:
            tick_op(line);
            ip++;
            break;
        case OP_JMP:
            ip = arg;
            break;
        case OP_JF: {
            slp_value v = vpop(line);
            ip = vtruthy(&v) ? ip + 1 : arg;
            break;
        }
        case OP_JT: {
            slp_value v = vpop(line);
            ip = vtruthy(&v) ? arg : ip + 1;
            break;
        }
        case OP_TRUTH: {
            slp_value v = vpop(line);
            vpush(val_bool(vtruthy(&v)), line);
            ip++;
            break;
        }
        case OP_RETURN:
            *out = vpop(line);
            return SIG_RETURN;
        case OP_RETURN_NIL:
            *out = (slp_value){ V_NIL, { 0 } };
            return SIG_RETURN;
        case OP_BREAK_OUT:
            /* Top level (init): the tree-walker's exec_block discards
             * SIG_BREAK — no error. Inside a function: the tree-walker
             * errors from call_fn at the CALL SITE's line. */
            if (is_top)
                return SIG_BREAK;
            slp_err(call_line, "'%s' outside a loop (inside function '%s')",
                    "break", fn_name);
            break; /* not reached (slp_err longjmps) */
        case OP_CONT_OUT:
            if (is_top)
                return SIG_CONT;
            slp_err(call_line, "'%s' outside a loop (inside function '%s')",
                    "continue", fn_name);
            break;
        default:
            slp_err(line, "internal vm error: bad opcode %u",
                    (unsigned)in->op);
            break;
        }
    }
    return SIG_OK;
}

/*
 * The top-level block: compiled as the LAST unit by vm_compile_all
 * (or loaded from the cache in that same position) and executed here
 * WITHOUT a frame — g_global is the env, is_top makes stray
 * break/continue silent signals (init_mem discards them, exactly like
 * exec_block's discarded SIG_BREAK), and a bare `return` at top level
 * returns SIG_RETURN for init_mem to ignore.
 */
static void vm_exec_top(slp_value *out)
{
    vm_unit *u = &g_units[g_nunits - 1];
    vm_exec(u->code, u->ncode, g_global, out, NULL, 0, 1);
}