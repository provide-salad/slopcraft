// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * script.c — the "slp" scripting language: lexer, parser, and a
 * tree-walking interpreter, plus the event-dispatch glue the server
 * hooks call into.
 *
 * Design constraints (see script.h for the public contract):
 *
 *   - Pure language core. Every server action goes through the
 *     slp_host callback table; this file never touches sockets, the
 *     world overlay, or the command table. That keeps it unit-
 *     testable (tests/test_script.c registers mock hosts) and keeps
 *     all wire knowledge in packets.c.
 *   - C11, no dependencies, no libm: floor/ceil are hand-rolled from
 *     truncating casts (the repo links without -lm).
 *   - Three arenas, three lifetimes:
 *       g_load    — parse-time: tokens, AST nodes, identifier names,
 *                   fn/handler structs. Never freed (one load per
 *                   process); uncapped.
 *       g_scratch — one event dispatch: locals, concatenations, the
 *                   players list. Reset at the start of every
 *                   dispatch, so a script cannot leak per-event and
 *                   longjmp error unwinding needs no cleanup.
 *       g_pool    — global variables' strings, copied in on store.
 *                   Never reset; capped at 1 MB so a runaway
 *                   `g = g + "x"` errors out instead of OOMing.
 *
 * Language summary (full reference: docs/SCRIPTING.md):
 *
 *   on join(p) { say("welcome " + p.name) }
 *
 *   # comments: # or // to end of line. Statements end at newline or
 *   ';'. Expressions never span newlines.
 *
 *   fn fib(n) { if (n < 2) { return n } return fib(n-1) + fib(n-2) }
 *
 *   values:  number (double), string, true/false, nil, player, list
 *   players: the global list of joined players (read-only)
 *   player fields: p.name p.x p.y p.z p.yaw p.pitch p.gamemode p.id p.uuid
 *   builtins: say msg give gamemode teleport teleport_face entity spawn
 *             setblock getBlock kick log reload time random len contains
 *             substr abs floor ceil min max
 *   events:   join(p) leave(p) chat(p, message) command(p, command)
 *             place(p, x, y, z, block) break(p, x, y, z, block)
 *             tick()
 *
 * Variables: a function's parameters are locals; everything else is
 * global (assigned names that no parameter shadows live in the
 * persistent global frame and survive across events). Builtins and
 * function names cannot be assigned to.
 */
#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "script.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <time.h>
#include <math.h>

#include "net.h"
#include "slp_api.h"

/* ------------------------------------------------------------------ */
/* limits                                                              */
/* ------------------------------------------------------------------ */

#define SLP_OP_LIMIT   1000000  /* loop iterations + calls per dispatch */
#define SLP_DEPTH_MAX  1000     /* call-stack depth */
#define SLP_POOL_MAX   (1u << 20) /* global-string pool cap: 1 MB */
#define SLP_CHUNK      (64u << 10) /* arena chunk size */

/* ------------------------------------------------------------------ */
/* arenas                                                              */
/* ------------------------------------------------------------------ */

typedef struct slp_chunk {
    struct slp_chunk *next;
    size_t used;
    size_t cap;   /* usable data bytes (excludes the header) */
    char  *data;
} slp_chunk;

typedef struct {
    slp_chunk *head;   /* first chunk; survives resets */
    slp_chunk *tail;   /* last chunk == where new ones link on */
    slp_chunk *hchunk; /* the chunk `cur` points into (== head) */
    char      *cur;    /* bump pointer into hchunk->data */
    char      *end;    /* hchunk->data + hchunk->cap */
    uint64_t   used;   /* total bytes handed out (cap checks) */
    uint64_t   cap;    /* 0 = uncapped */
} slp_arena;

static slp_arena g_load;    /* parse-time, never freed */
static slp_arena g_scratch; /* one dispatch, reset every time */
static slp_arena g_pool;    /* global strings, capped, never freed */

static void *arena_alloc(slp_arena *a, size_t n)
{
    n = (n + 7u) & ~(size_t)7u; /* keep everything 8-byte aligned */
    if (a->cap && a->used + n > a->cap)
        return NULL;
    if (a->hchunk && (size_t)(a->end - a->cur) >= n) {
        char *p = a->cur;
        a->cur += n;
        a->used += n;
        a->hchunk->used += n;
        return p;
    }
    /* start a new chunk: at least SLP_CHUNK, or n when n is bigger */
    size_t cap = SLP_CHUNK;
    if (n > cap)
        cap = n;
    slp_chunk *ch = malloc(sizeof(slp_chunk) + cap);
    if (!ch)
        return NULL;
    ch->next = NULL;
    ch->cap = cap;
    ch->used = 0;
    ch->data = (char *)ch + sizeof(slp_chunk);
    if (a->tail) {
        a->tail->next = ch;
        a->tail = ch;
    } else {
        a->head = a->tail = ch;
    }
    ch->used = n;
    a->cur = ch->data + n;
    a->end = ch->data + cap;
    a->hchunk = ch;
    a->used += n;
    return ch->data;
}

static void *arena_dup(slp_arena *a, const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = arena_alloc(a, n);
    if (p)
        memcpy(p, s, n);
    return p;
}

/* Formatted string into the arena; truncates at 511 chars. */
static char *arena_fmt(slp_arena *a, const char *fmt, ...)
{
    /* Two-pass vsnprintf: exact length, no fixed buffer. The old
     * 512-byte staging buffer SILENTLY truncated every concatenation
     * past 511 chars — fine for say/msg text, fatal for the command
     * port's components (/list ~1 KB, /give success ~700 B), which
     * came out invalid JSON and got dropped by host_chat_raw's gate.
     * A truncated component is a dropped reply; an exact one costs a
     * correctly-sized arena allocation. */
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0)
        return NULL;
    char *buf = arena_alloc(a, (size_t)n + 1);
    if (!buf)
        return NULL;
    va_start(ap, fmt);
    vsnprintf(buf, (size_t)n + 1, fmt, ap);
    va_end(ap);
    return buf;
}

/* Reset: free every chunk but the first and rewind it. The head chunk
 * survives so a busy server stops allocating after warm-up. */
static void arena_reset(slp_arena *a)
{
    if (!a->head)
        return;
    slp_chunk *t = a->head->next;
    while (t) {
        slp_chunk *next = t->next;
        free(t);
        t = next;
    }
    a->head->next = NULL;
    a->head->used = 0;
    a->tail = a->head;
    a->hchunk = a->head;
    a->cur = a->head->data;
    a->end = a->head->data + a->head->cap;
    a->used = 0;
}

/* ------------------------------------------------------------------ */
/* values                                                              */
/* ------------------------------------------------------------------ */

typedef enum { V_NIL, V_BOOL, V_NUM, V_STR, V_PLAYER, V_ARRAY } vtype;

typedef struct slp_arr slp_arr; /* full definition below slp_value */

typedef struct slp_value {
    vtype t;
    union {
        bool     b;
        double   n;
        char    *s;   /* NUL-terminated, arena-owned; never mutated */
        conn    *c;
        slp_arr *a;
    } u;
} slp_value;

struct slp_arr {
    int          n;
    slp_value   *items; /* scratch-arena storage */
};

static const char *vtypeName(const slp_value *v)
{
    switch (v->t) {
    case V_NIL:    return "nil";
    case V_BOOL:   return "boolean";
    case V_NUM:    return "number";
    case V_STR:    return "string";
    case V_PLAYER: return "player";
    case V_ARRAY:  return "list";
    }
    return "?";
}

/* Lua-ish truthiness: nil and false are falsy; 0 and "" are TRUTHY. */
static bool vtruthy(const slp_value *v)
{
    if (v->t == V_NIL)
        return false;
    if (v->t == V_BOOL)
        return v->u.b;
    return true;
}

static slp_value val_bool(bool b)  { slp_value v = { V_BOOL, { 0 } }; v.u.b = b; return v; }
static slp_value val_num(double n) { slp_value v = { V_NUM, { 0 } };  v.u.n = n; return v; }
static slp_value val_str(char *s)  { slp_value v = { V_STR, { 0 } };  v.u.s = s; return v; }
static slp_value val_player(conn *c) { slp_value v = { V_PLAYER, { 0 } }; v.u.c = c; return v; }
static slp_value val_arr(slp_arr *a) { slp_value v = { V_ARRAY, { 0 } }; v.u.a = a; return v; }

/* Error reporting: formatted "[script]"-prefixed line through the host
 * log, then longjmp out of the current dispatch (or out of the parse
 * in slp_script_init_mem — both install the jump buffer). Always
 * called with a live g_jmp. */
static const slp_host *g_host; /* set by slp_script_init_mem */
static jmp_buf g_jmp;
static const char *g_what = "<script>";

static void slp_err(int line, const char *fmt, ...)
{
    char buf[384];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    char out[448];
    snprintf(out, sizeof out, "%s:%d: %s", g_what, line, buf);
    if (g_host && g_host->log)
        g_host->log(out);
    longjmp(g_jmp, 1);
}

/* Display form of a number: whole numbers print without a decimal
 * point, everything else at 10 significant digits. Scratch-arena. */
static char *fmt_num(slp_arena *a, double x)
{
    if (x == (double)(long long)x && x > -1e15 && x < 1e15) {
        long long i = (long long)x;
        return arena_fmt(a, "%lld", i);
    }
    return arena_fmt(a, "%.10g", x);
}

/* Coerce to the string used by concatenation / say / msg / log:
 * strings pass through, numbers format, everything else is an error.
 * (Player/list values have no sane text form — scripts that want a
 * player's name use p.name.) */
static char *to_text(const slp_value *v, int line)
{
    extern void slp_err(int line, const char *fmt, ...);
    switch (v->t) {
    case V_STR:
        return v->u.s;
    case V_NUM:
        return fmt_num(&g_scratch, v->u.n);
    default:
        slp_err(line, "expected a string or number, got %s",
                vtypeName(v));
    }
    return NULL; /* not reached (slp_err longjmps) */
}/* ------------------------------------------------------------------ */
/* lexer                                                               */
/* ------------------------------------------------------------------ */

typedef enum {
    T_EOF, T_NL, T_SEMI,
    T_NUM, T_STR, T_IDENT,
    T_LPAREN, T_RPAREN, T_LBRACE, T_RBRACE,
    T_LBRACKET, T_RBRACKET, T_COMMA, T_DOT,
    T_ASSIGN, T_EQ, T_NE, T_LT, T_GT, T_LE, T_GE,
    T_PLUS, T_MINUS, T_STAR, T_SLASH, T_PERCENT,
    T_BANG, T_AMPAMP, T_PIPEPIPE,
    /* keywords */
    T_FN, T_RETURN, T_IF, T_ELSE, T_WHILE,
    T_BREAK, T_CONTINUE, T_TRUE, T_FALSE, T_NILK,
    T_ON, T_PLAYERS
} toktype;

typedef struct {
    toktype  t;
    int      line;
    double   num;   /* T_NUM */
    const char *s;  /* T_STR (unescaped) / T_IDENT */
} token;

typedef struct {
    const char *src;
    size_t      pos;
    int         line;
    token      *toks;
    int         n, cap;
    bool        failed;
    int         err_line;
    char        err_msg[160];
} lexer;

static void lex_fail(lexer *lx, const char *fmt, ...)
{
    if (lx->failed)
        return;
    lx->failed = true;
    lx->err_line = lx->line;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(lx->err_msg, sizeof lx->err_msg, fmt, ap);
    va_end(ap);
}

static void lex_push(lexer *lx, toktype t, int line)
{
    if (lx->failed)
        return;
    if (lx->n == lx->cap) {
        int ncap = lx->cap ? lx->cap * 2 : 64;
        token *nt = realloc(lx->toks, (size_t)ncap * sizeof(token));
        if (!nt) {
            lex_fail(lx, "out of memory");
            return;
        }
        lx->toks = nt;
        lx->cap = ncap;
    }
    lx->toks[lx->n].t = t;
    lx->toks[lx->n].line = line;
    lx->toks[lx->n].num = 0;
    lx->toks[lx->n].s = NULL;
    lx->n++;
}

static bool lex_is_ident_char(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '_';
}

/* "players" is a keyword too, so scripts cannot accidentally shadow
 * the global player list. */
static toktype lex_keyword(const char *id)
{
    static const struct { const char *name; toktype t; } kw[] = {
        { "fn", T_FN },       { "return", T_RETURN },
        { "if", T_IF },       { "else", T_ELSE },
        { "while", T_WHILE }, { "break", T_BREAK },
        { "continue", T_CONTINUE },
        { "true", T_TRUE },   { "false", T_FALSE },
        { "nil", T_NILK },    { "on", T_ON },
        { "players", T_PLAYERS },
    };
    for (size_t i = 0; i < sizeof kw / sizeof kw[0]; i++)
        if (strcmp(id, kw[i].name) == 0)
            return kw[i].t;
    return T_IDENT;
}

static void lex_run(lexer *lx)
{
    const char *s = lx->src;
    size_t n = strlen(s);
    bool at_line_start = true; /* suppress duplicate newlines */

    while (!lx->failed && lx->pos < n) {
        char ch = lx->pos < n ? s[lx->pos] : '\0';

        /* comments + whitespace */
        if (ch == ' ' || ch == '\t' || ch == '\r') {
            lx->pos++;
            continue;
        }
        if (ch == '\n') {
            lx->pos++;
            lx->line++;
            if (!at_line_start) {
                lex_push(lx, T_NL, lx->line - 1);
                at_line_start = true;
            }
            continue;
        }
        if (ch == '#') {
            while (lx->pos < n && s[lx->pos] != '\n')
                lx->pos++;
            continue; /* the newline itself is handled above */
        }
        if (ch == '/' && lx->pos + 1 < n && s[lx->pos + 1] == '/') {
            while (lx->pos < n && s[lx->pos] != '\n')
                lx->pos++;
            continue;
        }
        at_line_start = false;

        /* numbers: digits [. digits] — no exponents, no leading dot */
        if (ch >= '0' && ch <= '9') {
            size_t start = lx->pos;
            while (lx->pos < n && s[lx->pos] >= '0' && s[lx->pos] <= '9')
                lx->pos++;
            if (lx->pos < n && s[lx->pos] == '.' &&
                lx->pos + 1 < n && s[lx->pos + 1] >= '0' &&
                s[lx->pos + 1] <= '9') {
                lx->pos++;
                while (lx->pos < n && s[lx->pos] >= '0' && s[lx->pos] <= '9')
                    lx->pos++;
            }
            size_t len = lx->pos - start;
            char buf[64];
            if (len >= sizeof buf) {
                lex_fail(lx, "number literal too long");
                break;
            }
            memcpy(buf, s + start, len);
            buf[len] = '\0';
            lex_push(lx, T_NUM, lx->line);
            if (!lx->failed)
                lx->toks[lx->n - 1].num = strtod(buf, NULL);
            continue;
        }

        /* strings: "..." with \n \t \r \" \\ escapes */
        if (ch == '"') {
            lx->pos++;
            size_t cap = 64, len = 0;
            char *buf = arena_alloc(&g_load, cap);
            if (!buf) {
                lex_fail(lx, "out of memory");
                break;
            }
            bool closed = false;
            while (lx->pos < n) {
                char q = s[lx->pos];
                if (q == '"') {
                    lx->pos++;
                    closed = true;
                    break;
                }
                if (q == '\n') {
                    lex_fail(lx, "unterminated string (newline inside)");
                    break;
                }
                char esc = q;
                if (q == '\\') {
                    if (lx->pos + 1 >= n) {
                        lex_fail(lx, "unterminated escape");
                        break;
                    }
                    lx->pos++;
                    switch (s[lx->pos]) {
                    case 'n': esc = '\n'; break;
                    case 't': esc = '\t'; break;
                    case 'r': esc = '\r'; break;
                    case '"': esc = '"';  break;
                    case '\\': esc = '\\'; break;
                    default:
                        lex_fail(lx, "invalid escape '\\%c'", s[lx->pos]);
                        break;
                    }
                }
                if (lx->failed)
                    break;
                if (len + 2 > cap) {
                    cap *= 2;
                    char *nb = arena_alloc(&g_load, cap);
                    if (!nb) {
                        lex_fail(lx, "out of memory");
                        break;
                    }
                    memcpy(nb, buf, len + 1);
                    buf = nb;
                }
                buf[len++] = esc;
                lx->pos++;
            }
            if (lx->failed)
                break;
            if (!closed) {
                lex_fail(lx, "unterminated string");
                break;
            }
            buf[len] = '\0';
            lex_push(lx, T_STR, lx->line);
            if (!lx->failed)
                lx->toks[lx->n - 1].s = buf;
            continue;
        }

        /* identifiers / keywords (never starting with a digit) */
        if (lex_is_ident_char(ch)) {
            size_t start = lx->pos;
            while (lx->pos < n && lex_is_ident_char(s[lx->pos]))
                lx->pos++;
            size_t len = lx->pos - start;
            char buf[80];
            if (len >= sizeof buf) {
                lex_fail(lx, "identifier too long");
                break;
            }
            memcpy(buf, s + start, len);
            buf[len] = '\0';
            toktype t = lex_keyword(buf);
            lex_push(lx, t, lx->line);
            if (t == T_IDENT && !lx->failed)
                lx->toks[lx->n - 1].s = arena_dup(&g_load, buf);
            continue;
        }

        /* symbols — two-character forms first */
        {
            char nx = (lx->pos + 1 < n) ? s[lx->pos + 1] : '\0';
            int line = lx->line;
            switch (ch) {
            case '(': lx->pos++; lex_push(lx, T_LPAREN, line); continue;
            case ')': lx->pos++; lex_push(lx, T_RPAREN, line); continue;
            case '{': lx->pos++; lex_push(lx, T_LBRACE, line); continue;
            case '}': lx->pos++; lex_push(lx, T_RBRACE, line); continue;
            case '[': lx->pos++; lex_push(lx, T_LBRACKET, line); continue;
            case ']': lx->pos++; lex_push(lx, T_RBRACKET, line); continue;
            case ',': lx->pos++; lex_push(lx, T_COMMA, line); continue;
            case '.': lx->pos++; lex_push(lx, T_DOT, line); continue;
            case '+': lx->pos++; lex_push(lx, T_PLUS, line); continue;
            case '-': lx->pos++; lex_push(lx, T_MINUS, line); continue;
            case '*': lx->pos++; lex_push(lx, T_STAR, line); continue;
            case '/': lx->pos++; lex_push(lx, T_SLASH, line); continue;
            case '%': lx->pos++; lex_push(lx, T_PERCENT, line); continue;
            case ';': lx->pos++; lex_push(lx, T_SEMI, line); continue;
            case '=':
                if (nx == '=') { lx->pos += 2; lex_push(lx, T_EQ, line); }
                else { lx->pos++; lex_push(lx, T_ASSIGN, line); }
                continue;
            case '!':
                if (nx == '=') { lx->pos += 2; lex_push(lx, T_NE, line); }
                else { lx->pos++; lex_push(lx, T_BANG, line); }
                continue;
            case '<':
                if (nx == '=') { lx->pos += 2; lex_push(lx, T_LE, line); }
                else { lx->pos++; lex_push(lx, T_LT, line); }
                continue;
            case '>':
                if (nx == '=') { lx->pos += 2; lex_push(lx, T_GE, line); }
                else { lx->pos++; lex_push(lx, T_GT, line); }
                continue;
            case '&':
                if (nx == '&') { lx->pos += 2; lex_push(lx, T_AMPAMP, line); }
                else lex_fail(lx, "unexpected '&' (did you mean '&&'?)");
                continue;
            case '|':
                if (nx == '|') { lx->pos += 2; lex_push(lx, T_PIPEPIPE, line); }
                else lex_fail(lx, "unexpected '|' (did you mean '||'?)");
                continue;
            default:
                lex_fail(lx, "unexpected character '%c'", ch);
                continue;
            }
        }
    }
    if (!lx->failed)
        lex_push(lx, T_EOF, lx->line);
}

static const char *tokname(toktype t)
{
    switch (t) {
    case T_EOF: return "end of file";
    case T_NL: return "newline";
    case T_SEMI: return "';'";
    case T_NUM: return "number";
    case T_STR: return "string";
    case T_IDENT: return "identifier";
    case T_LPAREN: return "'('";
    case T_RPAREN: return "')'";
    case T_LBRACE: return "'{'";
    case T_RBRACE: return "'}'";
    case T_LBRACKET: return "'['";
    case T_RBRACKET: return "']'";
    case T_COMMA: return "','";
    case T_DOT: return "'.'";
    case T_ASSIGN: return "'='";
    case T_EQ: return "'=='";
    case T_NE: return "'!='";
    case T_LT: return "'<'";
    case T_GT: return "'>'";
    case T_LE: return "'<='";
    case T_GE: return "'>='";
    case T_PLUS: return "'+'";
    case T_MINUS: return "'-'";
    case T_STAR: return "'*'";
    case T_SLASH: return "'/'";
    case T_PERCENT: return "'%'";
    case T_BANG: return "'!'";
    case T_AMPAMP: return "'&&'";
    case T_PIPEPIPE: return "'||'";
    default: return "keyword";
    }
}/* ------------------------------------------------------------------ */
/* AST                                                                 */
/* ------------------------------------------------------------------ */

typedef struct ast_expr ast_expr;
typedef struct ast_block ast_block;
typedef struct ast_stmt ast_stmt;

typedef enum {
    E_NUM, E_STR, E_BOOL, E_NIL, E_VAR, E_PLAYERS,
    E_CALL, E_INDEX, E_FIELD, E_BIN, E_UN
} etype;

/* binary/unary operators */
enum {
    OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD,
    OP_EQ, OP_NE, OP_LT, OP_GT, OP_LE, OP_GE,
    OP_AND, OP_OR, OP_NOT, OP_NEG
};

struct ast_expr {
    etype t;
    int   line;
    double num;             /* E_NUM */
    bool   bl;              /* E_BOOL */
    const char *s;          /* E_STR / E_VAR / E_FIELD / E_CALL name */
    ast_expr *a, *b;        /* operands / base / index */
    ast_expr **args;        /* E_CALL */
    int nargs;
    int cap;                /* args capacity; arena-grown (E_CALL) */
    int op;                 /* E_BIN / E_UN */
};

typedef enum {
    S_EXPR, S_ASSIGN, S_IF, S_WHILE, S_BREAK, S_CONTINUE, S_RETURN
} stype;

struct ast_stmt {
    stype t;
    int   line;
    const char *name;       /* S_ASSIGN target */
    ast_expr *e;            /* rhs / operand / condition */
    ast_block *then_b, *else_b; /* S_IF */
    ast_block *body;        /* S_WHILE */
};

struct ast_block {
    ast_stmt **stmts;
    int n;
    int cap;   /* stmts capacity; arena-grown, arena_reset reclaims */
};

/* ------------------------------------------------------------------ */
/* functions + event handlers (registered at parse time)               */
/* ------------------------------------------------------------------ */

typedef enum {
    EV_JOIN, EV_LEAVE, EV_CHAT, EV_COMMAND,
    EV_PLACE, EV_BREAK, EV_CHUNK_LOAD, EV_STATUS, EV_TICK, EV_COUNT
} event_id;

static const struct { const char *name; int nargs; } SLP_EVENTS[EV_COUNT] = {
    { "join", 1 }, { "leave", 1 }, { "chat", 2 }, { "command", 2 },
    { "place", 5 }, { "break", 5 }, { "chunk_load", 3 },
    { "status", 0 }, { "tick", 0 },
};

typedef struct slp_fn {
    struct slp_fn *next;
    const char  *name;
    const char **params;
    int          nparams;
    ast_block   *body;
    int          line;
    int          is_handler;
    int          event;
    /* M13: the bytecode VM's compiled body for this function (slp_bc*
     * in script_vm_impl.c). const void* keeps this core struct
     * backend-agnostic — the tree-walker never reads it, and the VM
     * only ever reads the bytecode (cache hits point into decoded
     * arena copies, compiles point into arena blocks). */
    const void *vm_code;
    int         vm_ncode;
} slp_fn;

static slp_fn *g_fns;                    /* callable user functions */
static slp_fn *g_handlers[EV_COUNT];     /* on <event> handlers */

/* ------------------------------------------------------------------ */
/* parser                                                              */
/* ------------------------------------------------------------------ */

typedef struct {
    token *toks;
    int    n;
    int    pos;
    int    depth; /* brace depth: fn/on declarations are top-level */
} parser;

static ast_expr *ae(etype t, int line)
{
    ast_expr *e = arena_alloc(&g_load, sizeof(ast_expr));
    if (!e)
        slp_err(line, "out of memory");
    memset(e, 0, sizeof *e);
    e->t = t;
    e->line = line;
    return e;
}

static ast_stmt *as_(stype t, int line)
{
    ast_stmt *s = arena_alloc(&g_load, sizeof(ast_stmt));
    if (!s)
        slp_err(line, "out of memory");
    memset(s, 0, sizeof *s);
    s->t = t;
    s->line = line;
    return s;
}

static ast_block *ab_new(void)
{
    ast_block *b = arena_alloc(&g_load, sizeof(ast_block));
    if (!b)
        slp_err(0, "out of memory");
    memset(b, 0, sizeof *b);
    return b;
}

/*
 * Growable pointer array backed by the parse arena. These arrays —
 * block stmts, call args, fn params — belong to the AST, whose
 * lifetime is one init, so they must live in g_load: arena_reset
 * reclaims them on the next (re)load. A bare realloc here would be
 * orphaned by every M12 hot reload (ASan flags it in the C suites,
 * which load several scripts per process). Growth takes a fresh,
 * larger arena block and copies the live elements; the superseded
 * block is arena garbage reclaimed at the next reset.
 */
static void *arena_grow(void *old, int *cap, int oldn, int need,
                        size_t elem, int line)
{
    if (need <= *cap)
        return old;                    /* room for element [oldn] */
    int ncap = *cap ? *cap * 2 : 4;
    void *p = arena_alloc(&g_load, (size_t)ncap * elem);
    if (!p)
        slp_err(line, "out of memory");
    if (oldn)
        memcpy(p, old, (size_t)oldn * elem);
    *cap = ncap;
    return p;
}

/* Growable stmt/expr arrays inside a block/call. */
static void block_add(ast_block *b, ast_stmt *s)
{
    b->stmts = arena_grow(b->stmts, &b->cap, b->n, b->n + 1,
                          sizeof(ast_stmt *), s->line);
    b->stmts[b->n++] = s;
}

static void call_add_arg(ast_expr *call, ast_expr *arg)
{
    call->args = arena_grow(call->args, &call->cap, call->nargs,
                            call->nargs + 1, sizeof(ast_expr *),
                            call->line);
    call->args[call->nargs++] = arg;
}

static token *p_peek(parser *p)
{
    return &p->toks[p->pos < p->n ? p->pos : p->n - 1];
}

static token *p_next(parser *p)
{
    token *t = p_peek(p);
    if (p->pos < p->n - 1)
        p->pos++;
    return t;
}

static bool p_accept(parser *p, toktype t)
{
    if (p_peek(p)->t == t) {
        p->pos++;
        return true;
    }
    return false;
}

static token *p_expect(parser *p, toktype t, const char *what)
{
    if (p_peek(p)->t != t)
        slp_err(p_peek(p)->line, "expected %s, got %s", what,
                tokname(p_peek(p)->t));
    return p_next(p);
}

/* Statements end at a newline, ';', '}' or EOF. Anything else is a
 * mistake worth a loud error (`x = 1 y = 2` must not parse). */
static void p_end_stmt(parser *p)
{
    toktype t = p_peek(p)->t;
    if (t != T_NL && t != T_SEMI && t != T_RBRACE && t != T_EOF)
        slp_err(p_peek(p)->line, "unexpected %s after statement",
                tokname(t));
}

static ast_expr *p_parse_expr(parser *p);
static ast_block *p_parse_block(parser *p);
static bool name_is_builtin(const char *name); /* defined with the builtins */

/* --- expressions: or < and < equality < relational < additive <
 * multiplicative < unary < postfix < primary ------------------------- */

static ast_expr *p_parse_primary(parser *p)
{
    token *t = p_peek(p);
    switch (t->t) {
    case T_NUM:
        p_next(p);
        { ast_expr *e = ae(E_NUM, t->line); e->num = t->num; return e; }
    case T_STR:
        p_next(p);
        { ast_expr *e = ae(E_STR, t->line); e->s = t->s; return e; }
    case T_TRUE:
    case T_FALSE:
        p_next(p);
        { ast_expr *e = ae(E_BOOL, t->line); e->bl = (t->t == T_TRUE); return e; }
    case T_NILK:
        p_next(p);
        return ae(E_NIL, t->line);
    case T_PLAYERS:
        p_next(p);
        return ae(E_PLAYERS, t->line);
    case T_LPAREN: {
        p_next(p);
        ast_expr *inner = p_parse_expr(p);
        p_expect(p, T_RPAREN, "')'");
        return inner;
    }
    case T_IDENT: {
        p_next(p);
        if (p_peek(p)->t == T_LPAREN) {
            p_next(p); /* '(' */
            ast_expr *call = ae(E_CALL, t->line);
            call->s = t->s;
            if (p_peek(p)->t != T_RPAREN) {
                for (;;) {
                    ast_expr *arg = p_parse_expr(p);
                    call_add_arg(call, arg);
                    if (p_accept(p, T_COMMA))
                        continue;
                    break;
                }
            }
            p_expect(p, T_RPAREN, "')' after call arguments");
            return call;
        }
        { ast_expr *e = ae(E_VAR, t->line); e->s = t->s; return e; }
    }
    default:
        slp_err(t->line, "unexpected %s in expression", tokname(t->t));
        return NULL;
    }
}

static ast_expr *p_parse_postfix(parser *p)
{
    ast_expr *base = p_parse_primary(p);
    for (;;) {
        if (p_peek(p)->t == T_LBRACKET) {
            int line = p_peek(p)->line;
            p_next(p);
            ast_expr *idx = p_parse_expr(p);
            p_expect(p, T_RBRACKET, "']'");
            ast_expr *e = ae(E_INDEX, line);
            e->a = base;
            e->b = idx;
            base = e;
            continue;
        }
        if (p_peek(p)->t == T_DOT) {
            int line = p_peek(p)->line;
            p_next(p);
            token *f = p_expect(p, T_IDENT, "field name after '.'");
            ast_expr *e = ae(E_FIELD, line);
            e->a = base;
            e->s = f->s;
            base = e;
            continue;
        }
        return base;
    }
}

static ast_expr *p_parse_unary(parser *p)
{
    token *t = p_peek(p);
    if (t->t == T_BANG || t->t == T_MINUS) {
        p_next(p);
        ast_expr *e = ae(E_UN, t->line);
        e->op = (t->t == T_BANG) ? OP_NOT : OP_NEG;
        e->a = p_parse_unary(p);
        return e;
    }
    return p_parse_postfix(p);
}

static ast_expr *p_parse_bin(parser *p, int op_lo, int op_hi,
                             ast_expr *(*sub)(parser *))
{
    ast_expr *left = sub(p);
    for (;;) {
        toktype t = p_peek(p)->t;
        int op = -1;
        switch (t) {
        case T_PLUS:  op = OP_ADD; break;
        case T_MINUS: op = OP_SUB; break;
        case T_STAR:  op = OP_MUL; break;
        case T_SLASH: op = OP_DIV; break;
        case T_PERCENT: op = OP_MOD; break;
        default: break;
        }
        if (op < 0 || op < op_lo || op > op_hi)
            return left;
        int line = p_peek(p)->line;
        p_next(p);
        ast_expr *e = ae(E_BIN, line);
        e->op = op;
        e->a = left;
        e->b = sub(p);
        left = e;
    }
}

static ast_expr *p_parse_mul(parser *p)
{
    return p_parse_bin(p, OP_MUL, OP_MOD, p_parse_unary);
}

static ast_expr *p_parse_add(parser *p)
{
    return p_parse_bin(p, OP_ADD, OP_SUB, p_parse_mul);
}

static ast_expr *p_parse_cmp(parser *p)
{
    ast_expr *left = p_parse_add(p);
    for (;;) {
        toktype t = p_peek(p)->t;
        int op = -1;
        switch (t) {
        case T_EQ: op = OP_EQ; break;
        case T_NE: op = OP_NE; break;
        case T_LT: op = OP_LT; break;
        case T_GT: op = OP_GT; break;
        case T_LE: op = OP_LE; break;
        case T_GE: op = OP_GE; break;
        default: return left;
        }
        int line = p_peek(p)->line;
        p_next(p);
        ast_expr *e = ae(E_BIN, line);
        e->op = op;
        e->a = left;
        e->b = p_parse_add(p);
        left = e;
    }
}

static ast_expr *p_parse_and(parser *p)
{
    ast_expr *left = p_parse_cmp(p);
    while (p_peek(p)->t == T_AMPAMP) {
        int line = p_peek(p)->line;
        p_next(p);
        ast_expr *e = ae(E_BIN, line);
        e->op = OP_AND;
        e->a = left;
        e->b = p_parse_cmp(p);
        left = e;
    }
    return left;
}

static ast_expr *p_parse_or(parser *p)
{
    ast_expr *left = p_parse_and(p);
    while (p_peek(p)->t == T_PIPEPIPE) {
        int line = p_peek(p)->line;
        p_next(p);
        ast_expr *e = ae(E_BIN, line);
        e->op = OP_OR;
        e->a = left;
        e->b = p_parse_and(p);
        left = e;
    }
    return left;
}

static ast_expr *p_parse_expr(parser *p)
{
    return p_parse_or(p);
}

/* --- statements ------------------------------------------------------ */

static void p_parse_params(parser *p, const char ***params, int *nparams,
                           int line)
{
    p_expect(p, T_LPAREN, "'(' after function name");
    int cap = 0, n = 0;
    const char **list = NULL;
    if (p_peek(p)->t != T_RPAREN) {
        for (;;) {
            token *t = p_expect(p, T_IDENT, "parameter name");
            for (int i = 0; i < n; i++)
                if (strcmp(list[i], t->s) == 0)
                    slp_err(t->line, "duplicate parameter '%s'", t->s);
            if (n == cap) {
                list = (const char **)arena_grow((void *)list, &cap, n,
                                                 n + 1, sizeof(char *),
                                                 t->line);
            }
            list[n++] = t->s;
            if (p_accept(p, T_COMMA))
                continue;
            break;
        }
    }
    p_expect(p, T_RPAREN, "')' after parameters");
    *params = list;
    *nparams = n;
    (void)line;
}

static slp_fn *p_register_fn(parser *p, const char *name, int is_handler,
                             int event, int line)
{
    const char **params;
    int nparams;
    p_parse_params(p, &params, &nparams, line);
    p_expect(p, T_LBRACE, "'{' after function header");

    if (!is_handler && name_is_builtin(name))
        slp_err(line, "cannot redefine builtin '%s'", name);
    if (is_handler && nparams != SLP_EVENTS[event].nargs)
        slp_err(line, "event '%s' takes %d argument(s), got %d",
                name, SLP_EVENTS[event].nargs, nparams);

    slp_fn *f = arena_alloc(&g_load, sizeof(slp_fn));
    if (!f)
        slp_err(line, "out of memory");
    memset(f, 0, sizeof *f);
    f->name = name;
    f->params = params;
    f->nparams = nparams;
    f->line = line;
    f->is_handler = is_handler;
    f->event = event;
    f->body = p_parse_block(p);

    if (is_handler) {
        /* append, so multiple handlers for one event run in SOURCE
         * order (fns are only looked up by name — prepend is fine there) */
        slp_fn **t = &g_handlers[event];
        while (*t)
            t = &(*t)->next;
        *t = f;
    } else {
        /* duplicate names: first wins is confusing; loud error wins */
        for (slp_fn *g = g_fns; g; g = g->next)
            if (strcmp(g->name, f->name) == 0)
                slp_err(line, "function '%s' already defined", f->name);
        f->next = g_fns;
        g_fns = f;
    }
    return f;
}

static ast_stmt *p_parse_stmt(parser *p)
{
    token *t = p_peek(p);

    switch (t->t) {
    case T_FN:
    case T_ON: {
        if (p->depth != 0)
            slp_err(t->line, "'%s' must be at the top level",
                    t->t == T_FN ? "fn" : "on");
        p_next(p);
        if (t->t == T_FN) {
            token *name_t = p_expect(p, T_IDENT, "function name");
            p_register_fn(p, name_t->s, 0, 0, t->line);
        } else {
            /* event name: an identifier from the table — except
             * "break", which lexes as its keyword token */
            const char *ename = NULL;
            toktype et = p_peek(p)->t;
            if (et == T_IDENT)
                ename = p_peek(p)->s;
            else if (et == T_BREAK)
                ename = "break";
            if (!ename)
                slp_err(p_peek(p)->line, "expected an event name after 'on'");
            int event = -1;
            for (int i = 0; i < EV_COUNT; i++)
                if (strcmp(SLP_EVENTS[i].name, ename) == 0) {
                    event = i;
                    break;
                }
            if (event < 0)
                slp_err(p_peek(p)->line,
                        "unknown event '%s' (try: join, leave, chat, "
                        "command, place, break, chunk_load, status, "
                        "tick)", ename);
            p_next(p); /* the event name (identifier or keyword) */
            p_register_fn(p, ename, 1, event, t->line);
        }
        p_end_stmt(p);
        return NULL; /* declarations are not statements */
    }
    case T_IF: {
        p_next(p);
        ast_stmt *s = as_(S_IF, t->line);
        p_expect(p, T_LPAREN, "'(' after 'if'");
        s->e = p_parse_expr(p);
        p_expect(p, T_RPAREN, "')' after if condition");
        p_expect(p, T_LBRACE, "'{' after if condition");
        s->then_b = p_parse_block(p);
        /* 'else' may sit on the next line: peek past newlines, but
         * only consume them when an 'else' actually follows — otherwise
         * p_end_stmt needs to see the newlines that terminate the if */
        {
            int save = p->pos;
            while (p_peek(p)->t == T_NL)
                p->pos++;
            if (p_peek(p)->t != T_ELSE)
                p->pos = save;
        }
        if (p_peek(p)->t == T_ELSE) {
            p_next(p);
            if (p_peek(p)->t == T_IF) {
                /* else-if: a nested if-statement in a synthetic block */
                s->else_b = ab_new();
                block_add(s->else_b, p_parse_stmt(p));
            } else {
                p_expect(p, T_LBRACE, "'{' after 'else'");
                s->else_b = p_parse_block(p);
            }
        }
        p_end_stmt(p);
        return s;
    }
    case T_WHILE: {
        p_next(p);
        ast_stmt *s = as_(S_WHILE, t->line);
        p_expect(p, T_LPAREN, "'(' after 'while'");
        s->e = p_parse_expr(p);
        p_expect(p, T_RPAREN, "')' after while condition");
        p_expect(p, T_LBRACE, "'{' after while condition");
        s->body = p_parse_block(p);
        p_end_stmt(p);
        return s;
    }
    case T_BREAK:
        p_next(p);
        { ast_stmt *s = as_(S_BREAK, t->line); p_end_stmt(p); return s; }
    case T_CONTINUE:
        p_next(p);
        { ast_stmt *s = as_(S_CONTINUE, t->line); p_end_stmt(p); return s; }
    case T_RETURN: {
        p_next(p);
        ast_stmt *s = as_(S_RETURN, t->line);
        toktype nt = p_peek(p)->t;
        if (nt != T_NL && nt != T_SEMI && nt != T_RBRACE && nt != T_EOF)
            s->e = p_parse_expr(p);
        p_end_stmt(p);
        return s;
    }
    default:
        break;
    }

    /* assignment: IDENT '=' expr — only a bare identifier is an
     * lvalue (p.name = ... is not; player fields are read-only) */
    if (t->t == T_IDENT &&
        p->toks[p->pos + 1 < p->n ? p->pos + 1 : p->n - 1].t == T_ASSIGN) {
        p_next(p);
        p_next(p); /* '=' */
        ast_stmt *s = as_(S_ASSIGN, t->line);
        s->name = t->s;
        s->e = p_parse_expr(p);
        p_end_stmt(p);
        return s;
    }

    /* expression statement */
    {
        ast_stmt *s = as_(S_EXPR, t->line);
        s->e = p_parse_expr(p);
        p_end_stmt(p);
        return s;
    }
}

static ast_block *p_parse_block(parser *p)
{
    ast_block *b = ab_new();
    p->depth++;
    for (;;) {
        while (p_peek(p)->t == T_NL || p_peek(p)->t == T_SEMI)
            p->pos++;
        if (p_peek(p)->t == T_RBRACE) {
            p->pos++;
            break;
        }
        if (p_peek(p)->t == T_EOF)
            slp_err(p_peek(p)->line, "unterminated block");
        ast_stmt *s = p_parse_stmt(p);
        if (s)
            block_add(b, s);
    }
    p->depth--;
    return b;
}

/* Top level: declarations + statements until EOF. */
static ast_block *p_parse_program(parser *p)
{
    ast_block *b = ab_new();
    for (;;) {
        while (p_peek(p)->t == T_NL || p_peek(p)->t == T_SEMI)
            p->pos++;
        if (p_peek(p)->t == T_EOF)
            break;
        ast_stmt *s = p_parse_stmt(p);
        if (s)
            block_add(b, s);
    }
    return b;
}/* ------------------------------------------------------------------ */
/* interpreter: environments, calls, expression/statement evaluation   */
/* ------------------------------------------------------------------ */

static net_server *g_srv; /* set by slp_script_init_mem; players walk it */

typedef struct binding {
    struct binding *next;
    const char *name; /* load-arena string; never freed */
    slp_value   v;
} binding;

typedef struct env {
    binding *vars; /* call frames: scratch-arena, die with the dispatch */
} env;

/* The persistent global frame: malloc'd once, bindings malloc'd, so
 * globals outlive dispatches (and longjmp unwinds). */
static env *g_global;

static binding *env_find(env *e, const char *name)
{
    for (binding *b = e ? e->vars : NULL; b; b = b->next)
        if (strcmp(b->name, name) == 0)
            return b;
    if (e != g_global && g_global)
        for (binding *b = g_global->vars; b; b = b->next)
            if (strcmp(b->name, name) == 0)
                return b;
    return NULL;
}

static env *env_new(void) /* scratch-allocated call frame */
{
    env *e = arena_alloc(&g_scratch, sizeof(env));
    if (!e)
        slp_err(0, "out of memory");
    e->vars = NULL;
    return e;
}

static void env_bind(env *e, const char *name, slp_value v)
{
    binding *b = arena_alloc(&g_scratch, sizeof(binding));
    if (!b)
        slp_err(0, "out of memory");
    b->name = name;
    b->v = v;
    b->next = e->vars;
    e->vars = b;
}

static void global_bind(const char *name, slp_value v)
{
    binding *b = malloc(sizeof(binding));
    if (!b)
        slp_err(0, "out of memory");
    b->name = name;
    b->v = v;
    b->next = g_global->vars;
    g_global->vars = b;
}

/* Values stored into globals must outlive the dispatch: strings are
 * copied into the (capped) pool; lists are refused — the only list in
 * the language is `players`, rebuilt per dispatch, and storing a
 * dangling pointer would be a use-after-free waiting to happen. */
static slp_value global_coerce(slp_value v, int line)
{
    if (v.t == V_ARRAY)
        slp_err(line, "cannot store a list in a global variable");
    if (v.t == V_STR) {
        char *p = arena_alloc(&g_pool, strlen(v.u.s) + 1);
        if (!p)
            slp_err(line, "global string pool exhausted (1 MB cap) — "
                          "a global is being reassigned in a loop?");
        strcpy(p, v.u.s);
        v.u.s = p;
    }
    return v;
}

/* Assignment target resolution: a parameter of the running function
 * is a local; everything else lives in the persistent global frame
 * (update if the name exists there, create if not). Builtins and
 * user function names are off-limits. */
static void do_assign(env *cur, int line, const char *name, slp_value v)
{
    if (name_is_builtin(name) || strcmp(name, "players") == 0)
        slp_err(line, "cannot assign to '%s'", name);
    for (slp_fn *f = g_fns; f; f = f->next)
        if (strcmp(f->name, name) == 0)
            slp_err(line, "cannot assign to function '%s'", name);

    for (binding *b = cur ? cur->vars : NULL; b; b = b->next)
        if (strcmp(b->name, name) == 0) {
            b->v = v;
            return;
        }
    for (binding *b = g_global->vars; b; b = b->next)
        if (strcmp(b->name, name) == 0) {
            b->v = global_coerce(v, line);
            return;
        }
    global_bind(name, global_coerce(v, line));
}

/* Variable lookup: the running frame's locals first, then the global
 * frame. M13: shared by BOTH execution backends — the tree-walker's
 * eval_expr and the bytecode VM's OP_LOADVAR call this, so scoping
 * has exactly one implementation. */
static slp_value lookup_var(env *cur, const char *name, int line)
{
    binding *b = env_find(cur, name);
    if (!b)
        slp_err(line, "unknown variable '%s'", name);
    return b->v;
}

/* --- dispatch guards ------------------------------------------------ */

static uint64_t g_ops;
static int      g_depth;

static void tick_op(int line)
{
    if (++g_ops > SLP_OP_LIMIT)
        slp_err(line, "operation limit exceeded (%d loop/call steps — "
                      "infinite loop?)", SLP_OP_LIMIT);
}

/* --- the players list ------------------------------------------------ */

static slp_value players_list(int line)
{
    (void)line;
    int n = 0;
    if (g_srv)
        for (conn *c = g_srv->conns; c; c = c->next)
            if (c->state == CONN_PLAY && c->joined && !c->dead && !c->closing)
                n++;
    slp_arr *a = arena_alloc(&g_scratch, sizeof(slp_arr));
    if (!a)
        slp_err(line, "out of memory");
    a->n = n;
    a->items = arena_alloc(&g_scratch,
                           (size_t)(n > 0 ? n : 1) * sizeof(slp_value));
    if (!a->items)
        slp_err(line, "out of memory");
    int i = 0;
    if (g_srv)
        for (conn *c = g_srv->conns; c; c = c->next)
            if (c->state == CONN_PLAY && c->joined && !c->dead && !c->closing)
                a->items[i++] = val_player(c);
    return val_arr(a);
}

/* ------------------------------------------------------------------ */
/* semantic helpers shared by BOTH execution backends (M13)             */
/*                                                                      */
/* The tree-walker below and the bytecode VM (script_vm_impl.c) call   */
/* these, so what an operator / field / index MEANS has exactly one    */
/* implementation and the two engines cannot drift on semantics — the  */
/* A/B suites only have to catch HOW they run it.                       */
/* ------------------------------------------------------------------ */

enum { SIG_OK, SIG_BREAK, SIG_CONT, SIG_RETURN };

static bool v_eq(const slp_value *a, const slp_value *b)
{
    if (a->t != b->t)
        return false;
    switch (a->t) {
    case V_NIL:    return true;
    case V_BOOL:   return a->u.b == b->u.b;
    case V_NUM:    return a->u.n == b->u.n;
    case V_STR:    return strcmp(a->u.s, b->u.s) == 0;
    case V_PLAYER: return a->u.c == b->u.c;
    case V_ARRAY:  return a->u.a == b->u.a;
    }
    return false;
}

static const char *binop_name(int op)
{
    switch (op) {
    case OP_ADD: return "+";
    case OP_SUB: return "-";
    case OP_MUL: return "*";
    case OP_DIV: return "/";
    case OP_MOD: return "%";
    case OP_LT:  return "<";
    case OP_GT:  return ">";
    case OP_LE:  return "<=";
    case OP_GE:  return ">=";
    default:     return "?";
    }
}

/* The non-short-circuit binary operators (AND/OR short-circuit in both
 * backends — the tree-walker here, the VM as jumps). */
static slp_value bin_apply(int op, slp_value a, slp_value b, int line)
{
    switch (op) {
    case OP_ADD:
        if (a.t == V_NUM && b.t == V_NUM)
            return val_num(a.u.n + b.u.n);
        if (a.t == V_STR || b.t == V_STR) {
            char *sa = to_text(&a, line);
            char *sb = to_text(&b, line);
            char *out = arena_fmt(&g_scratch, "%s%s", sa, sb);
            if (!out)
                slp_err(line, "out of memory");
            return val_str(out);
        }
        slp_err(line, "cannot add %s and %s (string concatenation "
                         "needs a string operand)",
                vtypeName(&a), vtypeName(&b));
        break;
    case OP_SUB:
    case OP_MUL:
    case OP_DIV:
    case OP_MOD: {
        if (a.t != V_NUM || b.t != V_NUM)
            slp_err(line, "'%s' needs numbers (got %s and %s)",
                    binop_name(op), vtypeName(&a), vtypeName(&b));
        double x = a.u.n, y = b.u.n;
        switch (op) {
        case OP_SUB: return val_num(x - y);
        case OP_MUL: return val_num(x * y);
        case OP_DIV:
            if (y == 0.0)
                slp_err(line, "division by zero");
            return val_num(x / y);
        default: /* OP_MOD — whole numbers only (no libm fmod) */
            if (y == 0.0)
                slp_err(line, "modulo by zero");
            if (x != (double)(long long)x || y != (double)(long long)y)
                slp_err(line, "'%%' needs whole numbers (got %g and %g)",
                        x, y);
            return val_num((double)((long long)x % (long long)y));
        }
    }
    case OP_EQ: return val_bool(v_eq(&a, &b));
    case OP_NE: return val_bool(!v_eq(&a, &b));
    default: /* OP_LT OP_GT OP_LE OP_GE */
        if (a.t != V_NUM || b.t != V_NUM)
            slp_err(line, "'%s' needs numbers (got %s and %s)",
                    binop_name(op), vtypeName(&a), vtypeName(&b));
        if (op == OP_LT) return val_bool(a.u.n <  b.u.n);
        if (op == OP_GT) return val_bool(a.u.n >  b.u.n);
        if (op == OP_LE) return val_bool(a.u.n <= b.u.n);
        return val_bool(a.u.n >= b.u.n);
    }
    return (slp_value){ V_NIL, { 0 } }; /* not reached (slp_err) */
}

static slp_value un_apply(int op, slp_value a, int line)
{
    if (op == OP_NOT)
        return val_bool(!vtruthy(&a));
    if (a.t != V_NUM)
        slp_err(line, "unary '-' needs a number (got %s)", vtypeName(&a));
    return val_num(-a.u.n);
}

static slp_value index_apply(slp_value base, slp_value idx, int line)
{
    if (base.t != V_ARRAY)
        slp_err(line, "cannot index a %s", vtypeName(&base));
    if (idx.t != V_NUM || idx.u.n != (double)(long long)idx.u.n)
        slp_err(line, "list index must be a whole number");
    long long i = (long long)idx.u.n;
    if (i < 0 || i >= base.u.a->n)
        slp_err(line, "list index %lld out of range (0..%d)",
                i, base.u.a->n - 1);
    return base.u.a->items[i];
}

/* Field access: players only. The VM's OP_FIELD pops the base and
 * calls this with the field name from the constant pool. */
static slp_value field_apply(slp_value base, const char *f, int line)
{
    if (base.t != V_PLAYER)
        slp_err(line, "a %s has no fields (field access works on "
                         "players)", vtypeName(&base));
    conn *c = base.u.c;
    if (strcmp(f, "name") == 0)
        return val_str(c->player_name);
    if (strcmp(f, "x") == 0)
        return val_num(c->px);
    if (strcmp(f, "y") == 0)
        return val_num(c->py);
    if (strcmp(f, "z") == 0)
        return val_num(c->pz);
    if (strcmp(f, "yaw") == 0)
        return val_num((double)c->yaw);
    if (strcmp(f, "pitch") == 0)
        return val_num((double)c->pitch);
    if (strcmp(f, "gamemode") == 0)
        return val_num((double)c->gamemode);
    if (strcmp(f, "id") == 0)
        return val_num((double)c->entity_id);
    if (strcmp(f, "uuid") == 0) {
        const uint8_t *u = c->player_uuid;
        char buf[37];
        snprintf(buf, sizeof buf,
                 "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
                 "%02x%02x%02x%02x%02x%02x",
                 u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                 u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
        return val_str(arena_dup(&g_scratch, buf));
    }
    slp_err(line, "player has no field '%s' (try: name, x, y, z, "
                     "yaw, pitch, gamemode, id, uuid)", f);
    return (slp_value){ V_NIL, { 0 } };
}

#ifndef SLP_VM_BACKEND
/* --- field access (tree-walk) --------------------------------------- */

static slp_value eval_expr(ast_expr *e, env *cur);

static slp_value eval_field(ast_expr *e, env *cur)
{
    return field_apply(eval_expr(e->a, cur), e->s, e->line);
}
#endif

#ifndef SLP_VM_BACKEND
/* --- binary / unary evaluation (tree-walk) ---------------------------- */

static slp_value eval_bin(ast_expr *e, env *cur)
{
    /* short-circuit logicals — both backends return a BOOLEAN, never
     * the operand value (the VM compiles these as jumps) */
    if (e->op == OP_AND) {
        slp_value a = eval_expr(e->a, cur);
        if (!vtruthy(&a))
            return val_bool(false);
        slp_value b = eval_expr(e->b, cur);
        return val_bool(vtruthy(&b));
    }
    if (e->op == OP_OR) {
        slp_value a = eval_expr(e->a, cur);
        if (vtruthy(&a))
            return val_bool(true);
        slp_value b = eval_expr(e->b, cur);
        return val_bool(vtruthy(&b));
    }
    return bin_apply(e->op, eval_expr(e->a, cur), eval_expr(e->b, cur),
                     e->line);
}

static slp_value eval_un(ast_expr *e, env *cur)
{
    return un_apply(e->op, eval_expr(e->a, cur), e->line);
}
#endif

#ifndef SLP_VM_BACKEND
/* --- calls ------------------------------------------------------------ */

static int exec_block(ast_block *b, env *e, slp_value *out);
static int exec_stmt(ast_stmt *s, env *e, slp_value *out);

static slp_value call_fn(slp_fn *f, slp_value *args, int nargs, int line);
static slp_value call_builtin(const char *name, slp_value *args, int nargs,
                              int line);

static slp_value eval_call(ast_expr *e, env *cur)
{
    slp_value stack_args[8];
    slp_value *args = stack_args;
    if (e->nargs > 8) {
        args = arena_alloc(&g_scratch,
                           (size_t)e->nargs * sizeof(slp_value));
        if (!args)
            slp_err(e->line, "out of memory");
    }
    for (int i = 0; i < e->nargs; i++)
        args[i] = eval_expr(e->args[i], cur);

    for (slp_fn *f = g_fns; f; f = f->next)
        if (strcmp(f->name, e->s) == 0)
            return call_fn(f, args, e->nargs, e->line);

    return call_builtin(e->s, args, e->nargs, e->line);
}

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
    int sig = exec_block(f->body, e, &r);
    g_depth--;
    if (sig == SIG_BREAK || sig == SIG_CONT)
        slp_err(line, "'%s' outside a loop (inside function '%s')",
                sig == SIG_BREAK ? "break" : "continue", f->name);
    return r;
}

/* --- expressions / statements ---------------------------------------- */

static slp_value eval_expr(ast_expr *e, env *cur)
{
    switch (e->t) {
    case E_NUM:    return val_num(e->num);
    case E_STR:    return val_str((char *)e->s);
    case E_BOOL:   return val_bool(e->bl);
    case E_NIL:    return (slp_value){ V_NIL, { 0 } };
    case E_VAR:    return lookup_var(cur, e->s, e->line);
    case E_PLAYERS: return players_list(e->line);
    case E_CALL:   return eval_call(e, cur);
    case E_INDEX:
        return index_apply(eval_expr(e->a, cur), eval_expr(e->b, cur),
                           e->line);
    case E_FIELD: return eval_field(e, cur);
    case E_BIN:   return eval_bin(e, cur);
    case E_UN:    return eval_un(e, cur);
    }
    return (slp_value){ V_NIL, { 0 } };
}

static int exec_stmt(ast_stmt *s, env *e, slp_value *out)
{
    switch (s->t) {
    case S_EXPR: {
        slp_value v = eval_expr(s->e, e);
        (void)v;
        return SIG_OK;
    }
    case S_ASSIGN: {
        slp_value v = eval_expr(s->e, e);
        do_assign(e, s->line, s->name, v);
        return SIG_OK;
    }
    case S_IF: {
        slp_value c = eval_expr(s->e, e);
        if (vtruthy(&c))
            return exec_block(s->then_b, e, out);
        if (s->else_b)
            return exec_block(s->else_b, e, out);
        return SIG_OK;
    }
    case S_WHILE:
        for (;;) {
            tick_op(s->line);
            slp_value c = eval_expr(s->e, e);
            if (!vtruthy(&c))
                return SIG_OK;
            int sig = exec_block(s->body, e, out);
            if (sig == SIG_BREAK)
                return SIG_OK;
            if (sig == SIG_RETURN)
                return sig;
            /* SIG_CONT: loop again */
        }
    case S_BREAK:    return SIG_BREAK;
    case S_CONTINUE: return SIG_CONT;
    case S_RETURN:
        if (s->e) {
            *out = eval_expr(s->e, e);
        } else {
            *out = (slp_value){ V_NIL, { 0 } };
        }
        return SIG_RETURN;
    }
    return SIG_OK;
}

static int exec_block(ast_block *b, env *e, slp_value *out)
{
    for (int i = 0; i < b->n; i++) {
        int sig = exec_stmt(b->stmts[i], e, out);
        if (sig != SIG_OK)
            return sig;
    }
    return SIG_OK;
}
#endif
/* ------------------------------------------------------------------ */
/* builtins                                                            */
/* ------------------------------------------------------------------ */

typedef slp_value (*slp_builtin_fn)(slp_value *args, int nargs, int line);

static slp_value bi_say(slp_value *args, int nargs, int line)
{
    (void)nargs;
    g_host->say(g_srv, to_text(&args[0], line));
    return (slp_value){ V_NIL, { 0 } };
}

static conn *b_player(slp_value *v, int line, const char *who)
{
    if (v->t != V_PLAYER)
        slp_err(line, "%s: expected a player, got %s", who, vtypeName(v));
    return v->u.c;
}

static const char *b_str(slp_value *v, int line, const char *who, int idx)
{
    if (v->t != V_STR)
        slp_err(line, "%s: argument %d must be a string (got %s)",
                who, idx, vtypeName(v));
    return v->u.s;
}

static double b_num(slp_value *v, int line, const char *who, int idx)
{
    if (v->t != V_NUM)
        slp_err(line, "%s: argument %d must be a number (got %s)",
                who, idx, vtypeName(v));
    return v->u.n;
}

static void b_whole(double x, int line, const char *who, int idx)
{
    if (x != (double)(long long)x)
        slp_err(line, "%s: argument %d must be a whole number (got %g)",
                who, idx, x);
}

static slp_value bi_msg(slp_value *args, int nargs, int line)
{
    (void)nargs;
    conn *c = b_player(&args[0], line, "msg");
    g_host->msg(c, to_text(&args[1], line));
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_give(slp_value *args, int nargs, int line)
{
    (void)nargs;
    conn *c = b_player(&args[0], line, "give");
    const char *item = b_str(&args[1], line, "give", 2);
    double cnt = b_num(&args[2], line, "give", 3);
    b_whole(cnt, line, "give", 3);
    /*
     * M10: rides the give CORE (host_give_item — the same registry +
     * vanilla-style placement + held-slot resync the script's /give
     * uses) instead of the deleted command machinery. The command's
     * WIRE error shapes (bad count, too many items) belong to
     * scripts/commands.slp now; this builtin rejects the same bounds
     * loudly as a script error so the two stay consistent, and an
     * unknown item surfaces as -1 from the core -> script error.
     */
    if (!g_host->give_item)
        slp_err(line, "give: this host has no give support");
    if (cnt < 1 || cnt > 6400)
        slp_err(line, "give: count must be 1-6400 (got %lld)",
                (long long)cnt);
    if (g_host->give_item(c, item, (int)cnt) < 0)
        slp_err(line, "give: unknown item '%s'", item);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_gamemode(slp_value *args, int nargs, int line)
{
    (void)nargs;
    conn *c = b_player(&args[0], line, "gamemode");
    int mode = -1;
    if (args[1].t == V_NUM) {
        double m = args[1].u.n;
        if (m < 0 || m > 3 || m != (double)(long long)m)
            slp_err(line, "gamemode: mode must be 0-3 or a mode name");
        mode = (int)m;
    } else if (args[1].t == V_STR) {
        /* The mode names map to the 1.20.1 WIRE bytes (protocol
         * constants: survival 0, creative 1, adventure 2, spectator
         * 3) — the same names scripts/commands.slp's cmd_gamemode
         * accepts. The config's two-name map is for the conf key,
         * not this. */
        const char *s = args[1].u.s;
        if (strcmp(s, "survival") == 0)
            mode = 0;
        else if (strcmp(s, "creative") == 0)
            mode = 1;
        else if (strcmp(s, "adventure") == 0)
            mode = 2;
        else if (strcmp(s, "spectator") == 0)
            mode = 3;
        else
            slp_err(line, "gamemode: unknown mode name '%s'", s);
    } else {
        slp_err(line, "gamemode: mode must be a number or a name");
        return (slp_value){ V_NIL, { 0 } };
    }
    /*
     * M10: rides the gamemode CORE (host_gamemode_apply — the captured
     * vanilla wire: 0x34 abilities to the actor, world-wide 0x3a,
     * 0x1f game_state_change, a second 0x34), same as the
     * apply_gamemode builtin. The old command path's success chat is
     * NOT sent: that component is the script command layer's job
     * now (commands.slp builds it), and duplicating it here would be
     * exactly the drift the cores exist to prevent.
     */
    if (!g_host->gamemode_apply)
        slp_err(line, "gamemode: this host has no gamemode support");
    if (!g_host->gamemode_apply(c, mode))
        slp_err(line, "gamemode: apply failed (see the log)");
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_teleport(slp_value *args, int nargs, int line)
{
    (void)nargs;
    conn *c = b_player(&args[0], line, "teleport");
    double x = b_num(&args[1], line, "teleport", 2);
    double y = b_num(&args[2], line, "teleport", 3);
    double z = b_num(&args[3], line, "teleport", 4);
    g_host->teleport(c, x, y, z);
    return (slp_value){ V_NIL, { 0 } };
}

/*
 * M17: teleport_face — the rotation-controllable teleport. Same 0x3c
 * shape as teleport, but the yaw/pitch are EXPLICIT arguments (degrees)
 * instead of the player's current facing. This is the one proven wire
 * that re-orients a player's OWN client (a look packet only relays to
 * OTHERS; the client owns its camera otherwise), so it is the script's
 * handle on player facing. Goes to the target alone, like vanilla /tp.
 */
static slp_value bi_teleport_face(slp_value *args, int nargs, int line)
{
    (void)nargs;
    conn *c = b_player(&args[0], line, "teleport_face");
    double x = b_num(&args[1], line, "teleport_face", 2);
    double y = b_num(&args[2], line, "teleport_face", 3);
    double z = b_num(&args[3], line, "teleport_face", 4);
    double yaw = b_num(&args[4], line, "teleport_face", 5);
    double pitch = b_num(&args[5], line, "teleport_face", 6);
    if (!g_host->teleport_face)
        slp_err(line, "teleport_face: this host has no teleport support");
    g_host->teleport_face(c, x, y, z, yaw, pitch);
    return (slp_value){ V_NIL, { 0 } };
}

/*
 * M17: entity(id) — the registry lookup. Returns the player value for
 * the live joined conn carrying this entity_id (the AddPlayer id), or
 * nil when no entity carries it. The registry IS the joined-player
 * list: entity(id) and players[i] agree on who exists, because both
 * walk the same live conns with the same eligibility filter. This is
 * the handle scripts use to reach "any entity by id"; M17b spawning
 * grows the registry to non-player entities without changing the call.
 */
static slp_value bi_entity(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double id = b_num(&args[0], line, "entity", 1);
    b_whole(id, line, "entity", 1);
    if (id < 0 || id > 2147483647.0)
        slp_err(line, "entity: id must be 0-2147483647 (got %g)", id);
    if (!g_host->entity_find)
        slp_err(line, "entity: this host has no entity registry");
    conn *c = g_host->entity_find(g_srv, (int32_t)id);
    if (!c)
        return (slp_value){ V_NIL, { 0 } };
    return (slp_value){ V_PLAYER, { .c = c } };
}

/*
 * M17b: spawn(type, x, y, z) — broadcast a spawn_entity (play 0x01) for
 * a non-player entity and return the entity id the clients track it by.
 * `type` is the vanilla entity-registry id: a plain non-negative varint
 * on the wire (the capture showed 18 for a naturally spawned mob), so
 * the wire takes any id in int32 range — the human label table is a
 * follow-up, not a wire requirement. Position is the spawn point. v1
 * sends rotation, objectData and velocity zeroed. The broadcast reaches
 * every joined player (the toy-scale audience model); entity(id) stays
 * the joined-PLAYER registry, so a spawned mob's id does not resolve
 * through it — tracking/destroy is the documented follow-up.
 */
static slp_value bi_spawn(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double type = b_num(&args[0], line, "spawn", 1);
    b_whole(type, line, "spawn", 1);
    if (!(type >= 0.0 && type <= 2147483647.0))
        slp_err(line, "spawn: type must be 0-2147483647 (got %g)", type);
    double x = b_num(&args[1], line, "spawn", 2);
    double y = b_num(&args[2], line, "spawn", 3);
    double z = b_num(&args[3], line, "spawn", 4);
    if (!isfinite(x) || !isfinite(y) || !isfinite(z))
        slp_err(line, "spawn: position must be finite (got %g, %g, %g)",
                x, y, z);
    if (!g_host->spawn_entity)
        slp_err(line, "spawn: this host has no entity spawning");
    int32_t id = g_host->spawn_entity(g_srv, (int32_t)type, x, y, z);
    if (id < 0)
        slp_err(line, "spawn: the host refused the spawn");
    return val_num((double)id);
}

/*
 * M39: spawn_orb(x, y, z, amount) — spawn an XP orb (the capture-proven
 * 0x02 spawn_entity_experience_orb) and return the entity id the clients
 * track it by. `amount` is the XP the orb carries (1..32767 — the i16
 * count field range, validated here and re-checked by the host). The orb
 * persists until a nearby player collects it (0x3e destroy broadcast +
 * the collector's 0x56 XP update) and is re-sent to late joiners. Errors
 * loudly on a non-finite position / bad amount / host refusal, the same
 * convention as spawn().
 */
static slp_value bi_spawn_orb(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double x = b_num(&args[0], line, "spawn_orb", 1);
    double y = b_num(&args[1], line, "spawn_orb", 2);
    double z = b_num(&args[2], line, "spawn_orb", 3);
    if (!isfinite(x) || !isfinite(y) || !isfinite(z))
        slp_err(line, "spawn_orb: position must be finite (got %g, %g, %g)",
                x, y, z);
    double amount = b_num(&args[3], line, "spawn_orb", 4);
    b_whole(amount, line, "spawn_orb", 4);
    if (!(amount >= 1.0 && amount <= 32767.0))
        slp_err(line, "spawn_orb: amount must be 1-32767 (got %g)", amount);
    if (!g_host->spawn_orb)
        slp_err(line, "spawn_orb: this host has no orb spawning");
    int32_t id = g_host->spawn_orb(g_srv, x, y, z, (int)amount);
    if (id < 0)
        slp_err(line, "spawn_orb: the host refused the spawn");
    return val_num((double)id);
}

/*
 * M23: destroy(entity_id) — remove a spawned mob. M17b's spawn records
 * every mob in the server's mob registry; destroy finds it there and,
 * when found, broadcasts RemoveEntities (play 0x3e: {varint count,
 * varint ids[]}, one id per packet — the capture-proven mob-despawn
 * wire) to every joined player and forgets it. Returns true when the
 * mob was removed, false when no mob carries that id (a player id, an
 * already-destroyed id, or a never-spawned id) — a plain false, not a
 * loud error (the same "not found" convention as entity()/load()). The
 * id is the entity id spawn() returned.
 */
static slp_value bi_destroy(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double id = b_num(&args[0], line, "destroy", 1);
    b_whole(id, line, "destroy", 1);
    if (id < 0 || id > 2147483647.0)
        slp_err(line, "destroy: id must be 0-2147483647 (got %g)", id);
    if (!g_host->destroy_entity)
        slp_err(line, "destroy: this host has no mob registry");
    return val_bool(g_host->destroy_entity(g_srv, (int32_t)id));
}

/*
 * M36: spawn_fake_player(name, x, y, z, yaw, pitch) — announce a
 * script-owned "minecraft:player" entity (no client attached) to every
 * joined client and return the entity id the clients track it by. The
 * wire is the capture-proven PRESENCE path (PlayerInfoUpdate 0x3a +
 * AddPlayer 0x03 + the companion trio), NOT spawn_entity 0x01 — the
 * 2026-12-22 two-client capture proved players never ride 0x01. `name`
 * is the username (the host enforces 1..16 chars); the offline UUID is
 * minted from it (md5.c), stable per name like a real offline player's.
 * Returns the entity id (a number) or errors loudly when the host
 * refuses (bad name / out-of-bounds position / OOM).
 */
static slp_value bi_spawn_fake_player(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *name = b_str(&args[0], line, "spawn_fake_player", 1);
    double x = b_num(&args[1], line, "spawn_fake_player", 2);
    double y = b_num(&args[2], line, "spawn_fake_player", 3);
    double z = b_num(&args[3], line, "spawn_fake_player", 4);
    double yaw = b_num(&args[4], line, "spawn_fake_player", 5);
    double pitch = b_num(&args[5], line, "spawn_fake_player", 6);
    if (!isfinite(x) || !isfinite(y) || !isfinite(z))
        slp_err(line, "spawn_fake_player: position must be finite "
                "(got %g, %g, %g)", x, y, z);
    if (!g_host->spawn_fake_player)
        slp_err(line, "spawn_fake_player: this host has no fake-player "
                "support");
    int32_t id = g_host->spawn_fake_player(g_srv, name, x, y, z, yaw, pitch);
    if (id < 0)
        slp_err(line, "spawn_fake_player: the host refused the spawn "
                "(see the log)");
    return val_num((double)id);
}

/*
 * M36: fake_player_move(eid, x, y, z, yaw, pitch) — drive a fake
 * player's position + rotation; the change relays to every joined client
 * with the jar's exact quantization (MoveEntity PosRot 0x2c / Rot 0x2d +
 * a paired head rotation 0x42). Returns true when the fake player was
 * found and the move applied, false when no fake player carries the id
 * (a plain false, the same "not found" convention as destroy()).
 */
static slp_value bi_fake_player_move(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double id = b_num(&args[0], line, "fake_player_move", 1);
    b_whole(id, line, "fake_player_move", 1);
    if (id < 0 || id > 2147483647.0)
        slp_err(line, "fake_player_move: id must be 0-2147483647 (got %g)",
                id);
    double x = b_num(&args[1], line, "fake_player_move", 2);
    double y = b_num(&args[2], line, "fake_player_move", 3);
    double z = b_num(&args[3], line, "fake_player_move", 4);
    double yaw = b_num(&args[4], line, "fake_player_move", 5);
    double pitch = b_num(&args[5], line, "fake_player_move", 6);
    if (!isfinite(x) || !isfinite(y) || !isfinite(z))
        slp_err(line, "fake_player_move: position must be finite "
                "(got %g, %g, %g)", x, y, z);
    if (!g_host->fake_player_move)
        slp_err(line, "fake_player_move: this host has no fake-player "
                "support");
    return val_bool(g_host->fake_player_move(g_srv, (int32_t)id,
                                              x, y, z, yaw, pitch));
}

/*
 * M36: fake_player_set_hand(eid, item, count) — SetEquipment (0x55) the
 * fake player's main hand to every joined client. `item` is an SLP_ITEMS
 * vocabulary name (resolved to the registry id, like give); `count` 1..64
 * is the stack, count 0 clears the hand (present 0). Returns true when
 * applied, false when no fake player carries the id or the item/count is
 * bad (a plain false for a missing id, a loud error for a bad count).
 */
static slp_value bi_fake_player_set_hand(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double id = b_num(&args[0], line, "fake_player_set_hand", 1);
    b_whole(id, line, "fake_player_set_hand", 1);
    if (id < 0 || id > 2147483647.0)
        slp_err(line, "fake_player_set_hand: id must be 0-2147483647 "
                "(got %g)", id);
    const char *item = b_str(&args[1], line, "fake_player_set_hand", 2);
    double cnt = b_num(&args[2], line, "fake_player_set_hand", 3);
    b_whole(cnt, line, "fake_player_set_hand", 3);
    if (cnt < 0 || cnt > 64)
        slp_err(line, "fake_player_set_hand: count must be 0-64 (got %lld)",
                (long long)cnt);
    if (!g_host->fake_player_set_hand)
        slp_err(line, "fake_player_set_hand: this host has no fake-player "
                "support");
    return val_bool(g_host->fake_player_set_hand(g_srv, (int32_t)id,
                                                  item, (int)cnt));
}

/*
 * M36: fake_player_despawn(eid) — remove a fake player: PlayerInfoRemove
 * (0x39: {count 1, UUID}) + RemoveEntities (0x3e: {count 1, eid}) to
 * every joined client (the leave pair, capture-proven), then forget it.
 * Returns true when removed, false when no fake player carries the id
 * (a plain false, the destroy() convention).
 */
static slp_value bi_fake_player_despawn(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double id = b_num(&args[0], line, "fake_player_despawn", 1);
    b_whole(id, line, "fake_player_despawn", 1);
    if (id < 0 || id > 2147483647.0)
        slp_err(line, "fake_player_despawn: id must be 0-2147483647 "
                "(got %g)", id);
    if (!g_host->fake_player_despawn)
        slp_err(line, "fake_player_despawn: this host has no fake-player "
                "support");
    return val_bool(g_host->fake_player_despawn(g_srv, (int32_t)id));
}

/*
 * M37: demo_record(name) — start capturing fake-player ops into a named
 * demo. While recording, every fake-player op the script performs
 * (spawn_fake_player / fake_player_move / fake_player_set_hand /
 * fake_player_despawn) appends to the demo's timeline in order. One
 * recording at a time; the name must be fresh (demo_delete the old one
 * first — v1 has no overwrite). Returns true when recording started,
 * false when the host refused (empty/over-long name, an active
 * recording, or a duplicate name — a plain false, the destroy()
 * convention).
 */
static slp_value bi_demo_record(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *name = b_str(&args[0], line, "demo_record", 1);
    if (!g_host->demo_record)
        slp_err(line, "demo_record: this host has no demo support");
    return val_bool(g_host->demo_record(g_srv, name));
}

/*
 * M42: demo_record_player(name) — start capturing REAL player movement into
 * a named demo. While a demo is being real-recorded, the server's movement
 * handlers (0x14/0x15/0x16/0x17) sample every joined player's tracked
 * position/rotation/ground state into the demo as a per-player path.
 * Playback of a real recording spawns ghost fake players that re-walk the
 * recorded paths at the recorded cadence. Returns true when recording
 * started, false when the host refused (empty/over-long name, an active
 * recording, or a duplicate name — a plain false, the destroy()
 * convention).
 */
static slp_value bi_demo_record_player(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *name = b_str(&args[0], line, "demo_record_player", 1);
    if (!g_host->demo_record_player)
        slp_err(line, "demo_record_player: this host has no demo support");
    return val_bool(g_host->demo_record_player(g_srv, name));
}

/*
 * M37: demo_stop() — end the active recording; the demo keeps the ops
 * captured so far. Returns false when no demo is being recorded (a plain
 * false, the destroy() convention).
 */
static slp_value bi_demo_stop(slp_value *args, int nargs, int line)
{
    (void)args; (void)nargs;
    if (!g_host->demo_stop)
        slp_err(line, "demo_stop: this host has no demo support");
    return val_bool(g_host->demo_stop());
}

/*
 * M37: demo_play(name) — re-execute a demo's timeline through the same
 * M36 fake-player host functions (capture-proven wire, fake players
 * resolved by name at play time). Playback requires a quiet world (no
 * active recording, no fake player already carrying a spawn op's name)
 * and is fail-fast: the first unplayable op aborts the whole timeline.
 * Returns true when the full timeline replayed, false when the demo is
 * missing or playback aborted (a plain false for a missing demo).
 */
static slp_value bi_demo_play(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *name = b_str(&args[0], line, "demo_play", 1);
    if (!g_host->demo_play)
        slp_err(line, "demo_play: this host has no demo support");
    return val_bool(g_host->demo_play(g_srv, name));
}

/*
 * M37: demo_delete(name) — forget a demo and free its timeline. Deleting
 * the demo being recorded stops the recording. Returns true when deleted,
 * false when no demo carries the name (a plain false, the destroy()
 * convention).
 */
static slp_value bi_demo_delete(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *name = b_str(&args[0], line, "demo_delete", 1);
    if (!g_host->demo_delete)
        slp_err(line, "demo_delete: this host has no demo support");
    return val_bool(g_host->demo_delete(g_srv, name));
}

/*
 * M42: demo_list() — the demo registry's names in CREATION order
 * (oldest first; the demo being recorded counts — it lives in the
 * registry from demo_record on). The /lsdemo chat command lists them.
 * The same count + index accessor pattern as items() (item_count /
 * item_name_at): the host owns the registry (g_demos in packets.c),
 * so the listed names can never drift from what demo_play /
 * demo_delete resolve. The list rides as a return value — lists are
 * never stored in globals (the language's pool-copy rule).
 */
static slp_value bi_demo_list(slp_value *args, int nargs, int line)
{
    (void)args; (void)nargs;
    if (!g_host->demo_count || !g_host->demo_name_at)
        slp_err(line, "demo_list: this host has no demo support");
    int n = g_host->demo_count();
    if (n < 0)
        slp_err(line, "demo_list: the host reported a negative count");

    slp_arr *a = arena_alloc(&g_scratch, sizeof(slp_arr));
    if (!a)
        slp_err(line, "out of memory");
    a->n = n;
    a->items = arena_alloc(&g_scratch,
                           (size_t)(n > 0 ? n : 1) * sizeof(slp_value));
    if (!a->items)
        slp_err(line, "out of memory");
    for (int i = 0; i < n; i++) {
        const char *nm = g_host->demo_name_at(i);
        if (!nm)
            slp_err(line, "demo_list: the registry shrank under us (%d)", i);
        char *copy = arena_dup(&g_scratch, nm);
        if (!copy)
            slp_err(line, "out of memory");
        a->items[i] = val_str(copy);
    }
    return val_arr(a);
}

/*
 * M18: declare_command(name, description) — register a named command in
 * the server's command tree. The tree is advertised to every joining
 * player as a declare_commands (play 0x10). `description` is server-side
 * metadata: the 763 wire format carries no description field, so it is
 * stored for the script's own help/logging and never goes on the wire.
 * Per-command BEHAVIOR stays in the existing M8 claim hook
 * (`on command(p, c)` returning true claims) — registration is
 * metadata-only. A duplicate name or a host refusal aborts the load
 * loudly (a duplicate literal would crash the client's brigadier tree).
 */
static slp_value bi_declare_command(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *name = b_str(&args[0], line, "declare_command", 1);
    const char *desc = b_str(&args[1], line, "declare_command", 2);
    if (!name[0])
        slp_err(line, "declare_command: name must not be empty");
    if (!g_host->declare_command)
        slp_err(line, "declare_command: this host has no command registration");
    if (!g_host->declare_command(name, desc))
        slp_err(line, "declare_command: the host refused '%s'", name);
    return (slp_value){ V_NIL, { 0 } };
}

/* M19: a whole-number argument that also fits int32 (the host takes
 * ints). b_whole guarantees wholeness; the range check is the int32
 * guard, same rule as getBlock's coordinates. */
static int b_int(slp_value *v, int line, const char *who, int idx)
{
    double x = b_num(v, line, who, idx);
    b_whole(x, line, who, idx);
    if (!(x >= (double)INT32_MIN && x <= (double)INT32_MAX))
        slp_err(line, "%s: argument %d out of int32 range (got %g)",
                who, idx, x);
    return (int)x;
}

/*
 * M19: the recipe builtins. Each maps 1:1 onto a declare_recipes (play
 * 0x6d) recipe family and hands the raw script arguments to the host,
 * which resolves item names through the registry and owns the wire-side
 * copies. Item names are the /give vocabulary (items()) — an unknown
 * name is a loud script error (the host's false becomes one), so a
 * recipe can never carry an item the clients can't resolve.
 */
static slp_value bi_declare_shapeless(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *id = b_str(&args[0], line, "declare_shapeless", 1);
    int category = b_int(&args[1], line, "declare_shapeless", 2);
    const char *ing = b_str(&args[2], line, "declare_shapeless", 3);
    const char *res = b_str(&args[3], line, "declare_shapeless", 4);
    int count = b_int(&args[4], line, "declare_shapeless", 5);
    if (!g_host->declare_shapeless)
        slp_err(line, "declare_shapeless: this host has no recipe registration");
    if (!g_host->declare_shapeless(id, category, ing, res, count))
        slp_err(line, "declare_shapeless: the host refused '%s'", id);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_declare_shaped(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *id = b_str(&args[0], line, "declare_shaped", 1);
    int category = b_int(&args[1], line, "declare_shaped", 2);
    const char *cells = b_str(&args[2], line, "declare_shaped", 3);
    int width = b_int(&args[3], line, "declare_shaped", 4);
    int height = b_int(&args[4], line, "declare_shaped", 5);
    const char *res = b_str(&args[5], line, "declare_shaped", 6);
    int count = b_int(&args[6], line, "declare_shaped", 7);
    if (args[7].t != V_BOOL)
        slp_err(line, "declare_shaped: argument 8 must be a boolean (got %s)",
                vtypeName(&args[7]));
    bool show_notification = args[7].u.b;
    if (!g_host->declare_shaped)
        slp_err(line, "declare_shaped: this host has no recipe registration");
    if (!g_host->declare_shaped(id, category, cells, width, height, res,
                                count, show_notification))
        slp_err(line, "declare_shaped: the host refused '%s'", id);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_declare_smelting(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *kind = b_str(&args[0], line, "declare_smelting", 1);
    const char *id = b_str(&args[1], line, "declare_smelting", 2);
    int category = b_int(&args[2], line, "declare_smelting", 3);
    const char *ing = b_str(&args[3], line, "declare_smelting", 4);
    const char *res = b_str(&args[4], line, "declare_smelting", 5);
    int count = b_int(&args[5], line, "declare_smelting", 6);
    double exp = b_num(&args[6], line, "declare_smelting", 7);
    int cook = b_int(&args[7], line, "declare_smelting", 8);
    if (!g_host->declare_smelting)
        slp_err(line, "declare_smelting: this host has no recipe registration");
    if (!g_host->declare_smelting(kind, id, category, ing, res, count,
                                  (float)exp, cook))
        slp_err(line, "declare_smelting: the host refused '%s'", id);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_declare_stonecutting(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *id = b_str(&args[0], line, "declare_stonecutting", 1);
    const char *ing = b_str(&args[1], line, "declare_stonecutting", 2);
    const char *res = b_str(&args[2], line, "declare_stonecutting", 3);
    int count = b_int(&args[3], line, "declare_stonecutting", 4);
    if (!g_host->declare_stonecutting)
        slp_err(line, "declare_stonecutting: this host has no recipe registration");
    if (!g_host->declare_stonecutting(id, ing, res, count))
        slp_err(line, "declare_stonecutting: the host refused '%s'", id);
    return (slp_value){ V_NIL, { 0 } };
}

/*
 * M33: the loot-table builtin. declare_loot(block, table, drops) hands
 * the raw script arguments to the host, which resolves the block name
 * and every "item:min:max" drop token through the registry and owns the
 * server-side copies. An unknown block/item name or a bad range is a
 * loud script error (the host's false becomes one), so a drop can never
 * carry an item the clients can't resolve. Loot tables are server-side
 * (protocol-763.json has NO loot packet) — the table id is provenance
 * for the log, never wire.
 */
static slp_value bi_declare_loot(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *block = b_str(&args[0], line, "declare_loot", 1);
    const char *table = b_str(&args[1], line, "declare_loot", 2);
    const char *drops = b_str(&args[2], line, "declare_loot", 3);
    if (!g_host->declare_loot)
        slp_err(line, "declare_loot: this host has no loot registration");
    if (!g_host->declare_loot(block, table, drops))
        slp_err(line, "declare_loot: the host refused '%s'", block);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_setblock(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double x = b_num(&args[0], line, "setblock", 1);
    double y = b_num(&args[1], line, "setblock", 2);
    double z = b_num(&args[2], line, "setblock", 3);
    b_whole(x, line, "setblock", 1);
    b_whole(y, line, "setblock", 2);
    b_whole(z, line, "setblock", 3);
    const char *blk = b_str(&args[3], line, "setblock", 4);
    g_host->setblock(g_srv, (int)x, (int)y, (int)z, blk);
    return (slp_value){ V_NIL, { 0 } };
}

/*
 * M14: getBlock(x, y, z) — the world's read path. The host returns the
 * block-state id at (x, y, z) (the overlay edit when there is one, the
 * flat generator otherwise), or -1 when y is outside the world's
 * vertical extent. This builtin turns that into the block NAME — via
 * block_name with the "block#<id>" fallback, the same naming the
 * place/break event args carry — or nil for -1. Coordinates must be
 * whole numbers fitting int32 (the host takes ints): b_whole only
 * guarantees wholeness, so the int32 range is checked loudly here.
 */
static slp_value bi_getblock(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double x = b_num(&args[0], line, "getBlock", 1);
    double y = b_num(&args[1], line, "getBlock", 2);
    double z = b_num(&args[2], line, "getBlock", 3);
    b_whole(x, line, "getBlock", 1);
    b_whole(y, line, "getBlock", 2);
    b_whole(z, line, "getBlock", 3);
    if (!(x >= (double)INT32_MIN && x <= (double)INT32_MAX))
        slp_err(line, "getBlock: argument 1 out of int32 range (got %g)", x);
    if (!(y >= (double)INT32_MIN && y <= (double)INT32_MAX))
        slp_err(line, "getBlock: argument 2 out of int32 range (got %g)", y);
    if (!(z >= (double)INT32_MIN && z <= (double)INT32_MAX))
        slp_err(line, "getBlock: argument 3 out of int32 range (got %g)", z);
    if (!g_host->get_block)
        slp_err(line, "getBlock: this host has no world-query support");
    int state = g_host->get_block((int)x, (int)y, (int)z);
    if (state < 0)
        return (slp_value){ V_NIL, { 0 } }; /* outside the world */
    const char *nm = NULL;
    if (g_host->block_name((uint32_t)state, &nm))
        return val_str((char *)nm);
    char *fb = arena_fmt(&g_scratch, "block#%u", (unsigned)state);
    if (!fb)
        slp_err(line, "out of memory");
    return val_str(fb);
}

/*
 * M15: persistent storage — the save/load/save_at/load_at builtins.
 * The store is the bridge's durable key->string table (src/store.c);
 * the SCRIPT owns value serialization — it packs its own data with
 * concat/tonumber and unpacks on read. Keys are strings;
 * values are strings or numbers (to_text); a missing key loads as nil.
 * Per-player entries are namespaced by the player's dashed offline UUID
 * (the same form `p.uuid` exposes), so save_at/load_at take a player
 * object. When storage is not configured (no "store" key) these raise
 * loudly rather than silently dropping data — the loud-failure contract.
 */
static void conn_uuid_str(conn *c, char *out)
{
    const uint8_t *u = c->player_uuid;
    snprintf(out, 37,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
             "%02x%02x%02x%02x%02x%02x",
             u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
             u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

static slp_value bi_save(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *key = b_str(&args[0], line, "save", 1);
    char *val = to_text(&args[1], line);
    if (!g_host->store_ready)
        slp_err(line, "save: this host has no persistent storage");
    if (!g_host->store_ready())
        slp_err(line, "save: persistent storage is not configured "
                      "(add a 'store = <path>' key to slopcraft.conf)");
    if (!g_host->store_set(key, val))
        slp_err(line, "save: could not persist '%s'", key);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_load(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *key = b_str(&args[0], line, "load", 1);
    if (!g_host->store_ready)
        slp_err(line, "load: this host has no persistent storage");
    if (!g_host->store_ready())
        slp_err(line, "load: persistent storage is not configured "
                      "(add a 'store = <path>' key to slopcraft.conf)");
    const char *val = g_host->store_get(key);
    if (!val)
        return (slp_value){ V_NIL, { 0 } }; /* missing key -> nil */
    return val_str(arena_dup(&g_scratch, val));
}

static slp_value bi_save_at(slp_value *args, int nargs, int line)
{
    (void)nargs;
    conn *c = b_player(&args[0], line, "save_at");
    const char *key = b_str(&args[1], line, "save_at", 2);
    char *val = to_text(&args[2], line);
    if (!g_host->store_ready)
        slp_err(line, "save_at: this host has no persistent storage");
    if (!g_host->store_ready())
        slp_err(line, "save_at: persistent storage is not configured "
                      "(add a 'store = <path>' key to slopcraft.conf)");
    char uuid[37];
    conn_uuid_str(c, uuid);
    if (!g_host->store_set_at(uuid, key, val))
        slp_err(line, "save_at: could not persist '%s' for %s", key,
                c->player_name);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_load_at(slp_value *args, int nargs, int line)
{
    (void)nargs;
    conn *c = b_player(&args[0], line, "load_at");
    const char *key = b_str(&args[1], line, "load_at", 2);
    if (!g_host->store_ready)
        slp_err(line, "load_at: this host has no persistent storage");
    if (!g_host->store_ready())
        slp_err(line, "load_at: persistent storage is not configured "
                      "(add a 'store = <path>' key to slopcraft.conf)");
    char uuid[37];
    conn_uuid_str(c, uuid);
    const char *val = g_host->store_get_at(uuid, key);
    if (!val)
        return (slp_value){ V_NIL, { 0 } }; /* missing key -> nil */
    return val_str(arena_dup(&g_scratch, val));
}

static slp_value bi_kick(slp_value *args, int nargs, int line)
{
    (void)nargs;
    conn *c = b_player(&args[0], line, "kick");
    g_host->kick(c, to_text(&args[1], line));
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_log(slp_value *args, int nargs, int line)
{
    (void)nargs;
    g_host->log(to_text(&args[0], line));
    return (slp_value){ V_NIL, { 0 } };
}

/*
 * M12: the reload builtin. It does NOT reload here — a reload that ran
 * mid-dispatch would reset the very state the dispatch is walking
 * (arenas, handlers, globals) under its feet. It asks the host for a
 * reload, and the server defers it to the next tick boundary. Returns
 * true (so a command handler can `return reload()` and claim the
 * command); false is never produced — the request itself cannot fail,
 * only the deferred reload can, and that outcome is logged by the
 * server, not here.
 */
static slp_value bi_reload(slp_value *args, int nargs, int line)
{
    (void)args; (void)nargs; (void)line;
    if (!g_host || !g_host->request_reload)
        slp_err(line, "reload: no host table — cannot request a reload");
    g_host->request_reload();
    return val_bool(true);
}

static slp_value bi_time(slp_value *args, int nargs, int line)
{
    (void)args; (void)nargs; (void)line;
    return val_num((double)time(NULL));
}

static slp_value bi_random(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double n = b_num(&args[0], line, "random", 1);
    if (n < 1 || n > 2147483647.0)
        slp_err(line, "random: n must be between 1 and 2147483647");
    return val_num((double)(rand() % (int)n));
}

static slp_value bi_len(slp_value *args, int nargs, int line)
{
    (void)nargs;
    /* strings AND lists: len(players) is the only way to iterate the
     * player list, so list support is load-bearing, not a convenience */
    if (args[0].t == V_STR)
        return val_num((double)strlen(args[0].u.s));
    if (args[0].t == V_ARRAY)
        return val_num((double)args[0].u.a->n);
    slp_err(line, "len: argument 1 must be a string or list (got %s)",
            vtypeName(&args[0]));
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_contains(slp_value *args, int nargs, int line)
{
    (void)nargs;
    /* list form: contains(items(), "stone") — membership by same-type
     * equality (v_eq), so contains(list, "x") is false for non-string
     * elements. The /give port validates item names with this. */
    if (args[0].t == V_ARRAY) {
        for (int i = 0; i < args[0].u.a->n; i++)
            if (v_eq(&args[0].u.a->items[i], &args[1]))
                return val_bool(true);
        return val_bool(false);
    }
    const char *s = b_str(&args[0], line, "contains", 1);
    const char *sub = b_str(&args[1], line, "contains", 2);
    return val_bool(strstr(s, sub) != NULL);
}

static slp_value bi_substr(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *s = b_str(&args[0], line, "substr", 1);
    double start = b_num(&args[1], line, "substr", 2);
    double count = b_num(&args[2], line, "substr", 3);
    b_whole(start, line, "substr", 2);
    b_whole(count, line, "substr", 3);
    if (start < 0 || count < 0)
        slp_err(line, "substr: start and count must be >= 0");
    size_t len = strlen(s);
    size_t from = (size_t)start;
    if (from > len)
        from = len;
    size_t want = (size_t)count;
    if (want > len - from)
        want = len - from;
    char *out = arena_alloc(&g_scratch, want + 1);
    if (!out)
        slp_err(line, "out of memory");
    memcpy(out, s + from, want);
    out[want] = '\0';
    return val_str(out);
}

/* floor/ceil without libm: truncating cast, then fix up the sign. */
static double slp_floor(double x)
{
    if (x != x) /* NaN */
        return x;
    if (x >= -9.0e15 && x <= 9.0e15) {
        double t = (double)(long long)x;
        return x < t ? t - 1.0 : t;
    }
    return x;
}

static double slp_ceil(double x)
{
    if (x != x)
        return x;
    if (x >= -9.0e15 && x <= 9.0e15) {
        double t = (double)(long long)x;
        return x > t ? t + 1.0 : t;
    }
    return x;
}

static slp_value bi_abs(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double x = b_num(&args[0], line, "abs", 1);
    return val_num(x < 0 ? -x : x);
}

static slp_value bi_floor(slp_value *args, int nargs, int line)
{
    (void)nargs;
    return val_num(slp_floor(b_num(&args[0], line, "floor", 1)));
}

static slp_value bi_ceil(slp_value *args, int nargs, int line)
{
    (void)nargs;
    return val_num(slp_ceil(b_num(&args[0], line, "ceil", 1)));
}

static slp_value bi_min(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double a = b_num(&args[0], line, "min", 1);
    double b = b_num(&args[1], line, "min", 2);
    return val_num(a < b ? a : b);
}

static slp_value bi_max(slp_value *args, int nargs, int line)
{
    (void)nargs;
    double a = b_num(&args[0], line, "max", 1);
    double b = b_num(&args[1], line, "max", 2);
    return val_num(a > b ? a : b);
}

/* --- M8: the command port's builtins --------------------------------
 *
 * split/esc/items exist for scripts/commands.slp (the /list /say
 * /help /time /gamemode /give port); say_raw/msg_raw are its wire
 * path. None of them touch the host except through the table, so the
 * unit tests keep mocking them. */

/* split(s): the command line's tokens as [word, start_offset] pairs.
 * Space-delimited, runs of spaces collapse, no empty tokens — the
 * exact shape of the C tokenizer the commands were captured with, so
 * the error shapes that underline verbatim slices of the typed input
 * can find their offsets. The offset is the pair's second element:
 * substr(cmd, 0, split(cmd)[1][0]) is the typed prefix before the
 * second token, spaces included. */
static slp_value bi_split(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *s = b_str(&args[0], line, "split", 1);

    int ntok = 0;
    const char *p = s;
    while (*p) {
        while (*p == ' ')
            p++;
        if (!*p)
            break;
        ntok++;
        while (*p && *p != ' ')
            p++;
    }

    slp_arr *a = arena_alloc(&g_scratch, sizeof(slp_arr));
    if (!a)
        slp_err(line, "out of memory");
    a->n = ntok;
    a->items = arena_alloc(&g_scratch,
                           (size_t)(ntok > 0 ? ntok : 1) *
                               sizeof(slp_value));
    if (!a->items)
        slp_err(line, "out of memory");

    p = s;
    long long off = 0;
    for (int i = 0; i < ntok; i++) {
        while (*p == ' ') {
            p++;
            off++;
        }
        const char *w = p;
        while (*p && *p != ' ')
            p++;
        size_t wlen = (size_t)(p - w);
        char *word = arena_alloc(&g_scratch, wlen + 1);
        if (!word)
            slp_err(line, "out of memory");
        memcpy(word, w, wlen);
        word[wlen] = '\0';

        slp_arr *pair = arena_alloc(&g_scratch, sizeof(slp_arr));
        if (!pair)
            slp_err(line, "out of memory");
        pair->n = 2;
        pair->items = arena_alloc(&g_scratch, 2 * sizeof(slp_value));
        if (!pair->items)
            slp_err(line, "out of memory");
        pair->items[0] = val_str(word);
        pair->items[1] = val_num((double)off);
        a->items[i] = val_arr(pair);
        off += (long long)wlen; /* the offset counts BYTES: past the
                                 * word just recorded, so the next
                                 * token's start lands on its first
                                 * character, spaces and all */
    }
    return val_arr(a);
}

/* esc(s): JSON-escape a string for embedding inside a component —
 * player names and chat text are untrusted input. The escape set is
 * byte-identical to config.c's slp_json_escape (" \\ and the control
 * chars; other < 0x20 as \\u%04x; UTF-8 passes through), so script-
 * built components and C-built ones agree on the wire. Self-contained
 * on purpose: tests/test_script links script.c alone (no config.o),
 * and M9's libslp.so is script.c alone too. */
static slp_value bi_esc(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *s = b_str(&args[0], line, "esc", 1);
    size_t n = strlen(s);
    char *out = arena_alloc(&g_scratch, n * 6 + 1); /* worst case:
                                     every char a \\uXXXX */
    if (!out)
        slp_err(line, "out of memory");
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        const char *rep = NULL;
        char uni[8];
        switch (*p) {
        case '"':  rep = "\\\""; break;
        case '\\': rep = "\\\\"; break;
        case '\b': rep = "\\b";  break;
        case '\f': rep = "\\f";  break;
        case '\n': rep = "\\n";  break;
        case '\r': rep = "\\r";  break;
        case '\t': rep = "\\t";  break;
        default:
            if (*p < 0x20) {
                snprintf(uni, sizeof uni, "\\u%04x", *p);
                rep = uni;
            }
            break;
        }
        if (rep) {
            size_t rl = strlen(rep);
            memcpy(out + o, rep, rl);
            o += rl;
        } else {
            out[o++] = (char)*p;
        }
    }
    out[o] = '\0';
    return val_str(out);
}

/* tonumber(s): a whole-token decimal integer — optional sign, then
 * one or more digits, nothing else (strtoll's syntax: leading
 * whitespace is skipped, trailing garbage rejects). nil when the
 * string isn't one, or when the value doesn't fit a double exactly
 * (|v| > 2^53): the language has no other string->number path, and
 * scripts/commands.slp needs it to parse /time values and /give
 * counts. Command-level bounds (the commands' +-2^32 tick window,
 * /give's 1..6400) are the SCRIPT's business — this only says
 * "is it a number, and can a double hold it exactly". */
static slp_value bi_tonumber(slp_value *args, int nargs, int line)
{
    (void)nargs;
    const char *s = b_str(&args[0], line, "tonumber", 1);
    char *endp;
    long long v = strtoll(s, &endp, 10);
    if (endp == s || *endp != '\0')
        return (slp_value){ V_NIL, { 0 } };
    if (v > 9007199254740992LL || v < -9007199254740992LL)
        return (slp_value){ V_NIL, { 0 } };
    return val_num((double)v);
}

/* items(): the server's item registry names, in table order. The
 * give port validates the parsed item name against this
 * (contains(items(), path)); the host owns the table (SLP_ITEMS in
 * packets.c), so both sides can never drift apart. */
static slp_value bi_items(slp_value *args, int nargs, int line)
{
    (void)args; (void)nargs;
    if (!g_host->item_count || !g_host->item_name_at)
        slp_err(line, "items: this host has no item registry");
    int n = g_host->item_count();
    if (n < 0)
        slp_err(line, "items: the host reported a negative count");

    slp_arr *a = arena_alloc(&g_scratch, sizeof(slp_arr));
    if (!a)
        slp_err(line, "out of memory");
    a->n = n;
    a->items = arena_alloc(&g_scratch,
                           (size_t)(n > 0 ? n : 1) * sizeof(slp_value));
    if (!a->items)
        slp_err(line, "out of memory");
    for (int i = 0; i < n; i++) {
        const char *nm = g_host->item_name_at(i);
        if (!nm)
            slp_err(line, "items: the registry shrank under us (%d)", i);
        char *copy = arena_dup(&g_scratch, nm);
        if (!copy)
            slp_err(line, "out of memory");
        a->items[i] = val_str(copy);
    }
    return val_arr(a);
}

/* say_raw / msg_raw: the verbatim-component chat path. The component
 * goes on the wire (0x64) as-is — the host validates it as JSON
 * first and drops + logs invalid input, so a script string bug can
 * never kick a real client (the /give missing-brace incident,
 * 2026-12-16). say_raw broadcasts to every joined player; msg_raw
 * reaches one. Unlike say/msg these take a STRING only — a number
 * here would be a component the script meant to build, not text to
 * coerce. */
static slp_value bi_say_raw(slp_value *args, int nargs, int line)
{
    (void)nargs;
    if (!g_host->chat_raw)
        slp_err(line, "say_raw: this host has no chat_raw");
    const char *comp = b_str(&args[0], line, "say_raw", 1);
    g_host->chat_raw(g_srv, NULL, comp);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_msg_raw(slp_value *args, int nargs, int line)
{
    (void)nargs;
    if (!g_host->chat_raw)
        slp_err(line, "msg_raw: this host has no chat_raw");
    conn *c = b_player(&args[0], line, "msg_raw");
    const char *comp = b_str(&args[1], line, "msg_raw", 2);
    g_host->chat_raw(g_srv, c, comp);
    return (slp_value){ V_NIL, { 0 } };
}

/* The world clock: reads for /time query, set_time for /time set/add.
 * The numbers are ticks; whole numbers print without a decimal point,
 * so stringifying one for a component just works. day is daytime /
 * 24000 truncated toward zero (Java's integer division) — computed
 * host-side, because SLP has no integer division and floating / then
 * floor would round negative daytimes the wrong way. */
static slp_value bi_time_daytime(slp_value *args, int nargs, int line)
{
    (void)args; (void)nargs; (void)line;
    if (!g_host->time_daytime)
        slp_err(line, "time_daytime: this host has no clock");
    return val_num((double)g_host->time_daytime());
}

static slp_value bi_time_day(slp_value *args, int nargs, int line)
{
    (void)args; (void)nargs; (void)line;
    if (!g_host->time_day)
        slp_err(line, "time_day: this host has no clock");
    return val_num((double)g_host->time_day());
}

static slp_value bi_time_gametime(slp_value *args, int nargs, int line)
{
    (void)args; (void)nargs; (void)line;
    if (!g_host->time_gametime)
        slp_err(line, "time_gametime: this host has no clock");
    return val_num((double)g_host->time_gametime());
}

static slp_value bi_set_time(slp_value *args, int nargs, int line)
{
    (void)nargs;
    if (!g_host->time_set)
        slp_err(line, "set_time: this host has no clock");
    double x = b_num(&args[0], line, "set_time", 1);
    b_whole(x, line, "set_time", 1);
    /* 2^62 ticks ≈ 69 billion years of world clock — past this the
     * double is no longer a whole number anyway, and the cast would
     * be UB */
    if (x < -4.5e18 || x > 4.5e18)
        slp_err(line, "set_time: %g is beyond any sane world clock", x);
    g_host->time_set(g_srv, (int64_t)x);
    return (slp_value){ V_NIL, { 0 } };
}

/* apply_gamemode: the wire half of /gamemode (the captured vanilla wire:
 * 0x34 + world-wide 0x3a + 0x1f game_state_change + a second 0x34)
 * WITHOUT the success chat — the script sends its own component, and
 * the gamemode() builtin (M10: rewired onto this same host function
 * when the command machinery was deleted) rides it too, so there is
 * exactly ONE implementation and nothing can drift. */
static slp_value bi_apply_gamemode(slp_value *args, int nargs, int line)
{
    (void)nargs;
    if (!g_host->gamemode_apply)
        slp_err(line, "apply_gamemode: this host has no gamemode support");
    conn *c = b_player(&args[0], line, "apply_gamemode");
    double m = b_num(&args[1], line, "apply_gamemode", 2);
    b_whole(m, line, "apply_gamemode", 2);
    if (m < 0 || m > 3)
        slp_err(line, "apply_gamemode: mode must be 0-3");
    g_host->gamemode_apply(c, (int)m);
    return (slp_value){ V_NIL, { 0 } };
}

/* give_item: the wire half of /give (registry lookup + inventory
 * placement + SetSlot/0x55 resync + overflow log) — the command-level
 * parsing (selectors, error shapes, the success component) is the
 * script's. The 1..6400 range is the script's business too (it's an
 * error SHAPE up there, not a builtin's); this only refuses what the
 * wire can't carry. */
static slp_value bi_give_item(slp_value *args, int nargs, int line)
{
    (void)nargs;
    if (!g_host->give_item)
        slp_err(line, "give_item: this host has no give support");
    conn *c = b_player(&args[0], line, "give_item");
    const char *name = b_str(&args[1], line, "give_item", 2);
    double n = b_num(&args[2], line, "give_item", 3);
    b_whole(n, line, "give_item", 3);
    if (n < 1 || n > 2147483647.0)
        slp_err(line, "give_item: count must be between 1 and 2147483647");
    g_host->give_item(c, name, (int)n);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_max_players(slp_value *args, int nargs, int line)
{
    (void)args; (void)nargs; (void)line;
    if (!g_host->max_players)
        slp_err(line, "max_players: this host has no config");
    return val_num((double)g_host->max_players());
}

static const struct {
    const char   *name;
    int           nargs;
    slp_builtin_fn fn;
} BUILTINS[] = {
    { "say",      1, bi_say },
    { "msg",      2, bi_msg },
    { "give",     3, bi_give },
    { "gamemode", 2, bi_gamemode },
    { "teleport", 4, bi_teleport },
    { "teleport_face", 6, bi_teleport_face }, /* M17: rotation control */
    { "entity",   1, bi_entity },   /* M17: entity registry lookup */
    { "spawn",    4, bi_spawn },    /* M17b: non-player entity spawn */
    { "destroy",  1, bi_destroy },  /* M23: remove a spawned mob (0x3e) */
    { "spawn_orb", 4, bi_spawn_orb }, /* M39: XP orb spawn (0x02) */
    { "spawn_fake_player",    6, bi_spawn_fake_player },    /* M36: fake players */
    { "fake_player_move",     6, bi_fake_player_move },     /* M36 */
    { "fake_player_set_hand", 3, bi_fake_player_set_hand }, /* M36 */
    { "fake_player_despawn",  1, bi_fake_player_despawn },  /* M36 */
    { "demo_record", 1, bi_demo_record },  /* M37: demo recording */
    { "demo_record_player", 1, bi_demo_record_player }, /* M42: real-player capture */
    { "demo_stop",   0, bi_demo_stop },    /* M37 */
    { "demo_play",   1, bi_demo_play },    /* M37 */
    { "demo_delete", 1, bi_demo_delete },  /* M37 */
    { "demo_list",   0, bi_demo_list },    /* M42: demo registry listing */
    { "declare_command", 2, bi_declare_command }, /* M18: command registration */
    { "declare_shapeless",  5, bi_declare_shapeless },  /* M19: recipes */
    { "declare_shaped",     8, bi_declare_shaped },     /* M19: recipes */
    { "declare_smelting",   8, bi_declare_smelting },   /* M19: recipes */
    { "declare_stonecutting", 4, bi_declare_stonecutting }, /* M19: recipes */
    { "declare_loot", 3, bi_declare_loot },  /* M33: loot tables */
    { "setblock", 4, bi_setblock },
    { "getBlock", 3, bi_getblock }, /* M14: world read path */
    { "save",     2, bi_save },     /* M15: persistent storage */
    { "load",     1, bi_load },
    { "save_at",  3, bi_save_at },
    { "load_at",  2, bi_load_at },
    { "kick",     2, bi_kick },
    { "log",      1, bi_log },
    { "reload",   0, bi_reload },   /* M12: deferred hot reload */
    { "time",     0, bi_time },
    { "random",   1, bi_random },
    { "len",      1, bi_len },
    { "contains", 2, bi_contains },
    { "substr",   3, bi_substr },
    { "abs",      1, bi_abs },
    { "floor",    1, bi_floor },
    { "ceil",     1, bi_ceil },
    { "min",      2, bi_min },
    { "max",      2, bi_max },
    /* M8: the command port (scripts/commands.slp) */
    { "split",         1, bi_split },
    { "esc",           1, bi_esc },
    { "tonumber",      1, bi_tonumber },
    { "items",         0, bi_items },
    { "say_raw",       1, bi_say_raw },
    { "msg_raw",       2, bi_msg_raw },
    { "time_daytime",  0, bi_time_daytime },
    { "time_day",      0, bi_time_day },
    { "time_gametime", 0, bi_time_gametime },
    { "set_time",      1, bi_set_time },
    { "apply_gamemode", 2, bi_apply_gamemode },
    { "give_item",     3, bi_give_item },
    { "max_players",   0, bi_max_players },
};

static bool name_is_builtin(const char *name)
{
    for (size_t i = 0; i < sizeof BUILTINS / sizeof BUILTINS[0]; i++)
        if (strcmp(BUILTINS[i].name, name) == 0)
            return true;
    return false;
}

static slp_value call_builtin(const char *name, slp_value *args, int nargs,
                              int line)
{
    for (size_t i = 0; i < sizeof BUILTINS / sizeof BUILTINS[0]; i++) {
        if (strcmp(BUILTINS[i].name, name) != 0)
            continue;
        if (nargs != BUILTINS[i].nargs)
            slp_err(line, "%s takes %d argument(s), got %d",
                    name, BUILTINS[i].nargs, nargs);
        return BUILTINS[i].fn(args, nargs, line);
    }
    slp_err(line, "unknown function '%s'", name);
    return (slp_value){ V_NIL, { 0 } };
}

/*
 * M13: the bytecode backend. script_vm_impl.c is NOT a standalone
 * translation unit — it is included here under -DSLP_VM_BACKEND (the
 * Makefile filters it out of SRC). Same front-end above (lexer,
 * parser, builtins, env, safety nets); only execution differs: fn
 * bodies compile to stack-machine bytecode at load and dispatch runs
 * that stream. Build it as libslpvm.so; the tree-walker above stays
 * libslp.so. tests/test_script_vm links this TU with the flag on —
 * the SAME 181 checks are the A/B oracle for the two engines.
 */
#ifdef SLP_VM_BACKEND
#include "script_vm_impl.c"
#endif

/* ------------------------------------------------------------------ */
/* dispatch                                                            */
/* ------------------------------------------------------------------ */

static bool g_loaded;

/*
 * M12: hot-reload bookkeeping. g_cur_path is the file the last
 * successful FILE load (slp_script_init) came from; g_cur_src is its
 * source text, kept so a failed reload can restore the previous
 * script: init_mem resets ALL state BEFORE parsing, so a parse
 * failure would otherwise leave the server scriptless. The restore is
 * a second init_mem with the old source — which parsed against this
 * same engine before, so it cannot fail. init_mem alone does not
 * touch these: only a file load defines what a reload re-reads.
 */
static char *g_cur_path;
static char *g_cur_src;

/*
 * M32: the status claim. The first EV_STATUS handler returning a
 * STRING claims the server-list status response; the string is copied
 * here BEFORE the dispatch's arena reset (the handler's string is
 * arena garbage afterwards), so the bridge can consume it after
 * dispatch returns. Static storage on purpose: the setjmp/longjmp
 * indeterminate rule covers only automatic locals of the setjmp
 * function, so a claim copied before a LATER handler errors survives
 * (the command event's "claim stands" semantics). A claim of
 * SLP_STATUS_CLAIM_CAP bytes or more is refused with a log —
 * fail-open to the built-in default, never a truncated JSON on the
 * wire. The bridge consumes the buffer synchronously (validate +
 * send), so one buffer is enough: dispatches never nest. The cap is
 * SLP_STATUS_CLAIM_CAP (script.h — exposed so the unit tests pin the
 * refusal path).
 */
static char g_status_claim[SLP_STATUS_CLAIM_CAP];
static bool g_status_claimed;

/*
 * Run every handler of `ev`, in registration order. The scratch arena
 * is reset AFTER the dispatch (not before): hooks allocate their
 * argument strings in it before calling in, and those must stay valid
 * for the whole dispatch. The reset covers the error path too, so a
 * script that errors on every chat message cannot leak per-event.
 *
 * Reentrancy: handlers run synchronously inside packet processing and
 * cannot trigger another dispatch (a kick inside a handler only marks
 * the conn dead; the leave event fires later, from the reaper).
 *
 * Returns whether any handler CLAIMED the command (EV_COMMAND only —
 * for every other event the return is false and nobody looks): a
 * handler whose return value is the boolean true claims. The flag
 * survives a later handler erroring (the first handler's claim stands);
 * an error BEFORE any true means no claim — fail-open to the built-in.
 *
 * EV_STATUS (M32) claims differently: the first handler returning a
 * STRING claims, and the claim is copied into g_status_claim (above)
 * before the arena reset; slp_script_status reads it afterwards. A
 * later handler's return never overwrites an earlier claim.
 */
static bool dispatch(int ev, slp_value *args, int nargs)
{
    /* volatile: claimed changes between setjmp and longjmp — without
     * it the C standard leaves its value indeterminate when a handler
     * errors out of the loop (and a mid-dispatch error must still
     * report the claims made BEFORE the error) */
    volatile bool claimed_v = false;
    if (!g_loaded || !g_handlers[ev]) {
        arena_reset(&g_scratch);
        return false;
    }
    g_ops = 0;
    g_depth = 0;
#ifdef SLP_VM_BACKEND
    vm_dispatch_reset(); /* M13: the VM value stack is per-dispatch */
#endif
    if (setjmp(g_jmp) == 0) {
        for (slp_fn *h = g_handlers[ev]; h; h = h->next) {
            slp_value r = call_fn(h, args, nargs, h->line);
            if (ev == EV_COMMAND && r.t == V_BOOL && r.u.b)
                claimed_v = true;
            else if (ev == EV_STATUS && r.t == V_STR && !g_status_claimed) {
                size_t len = strlen(r.u.s);
                if (len >= SLP_STATUS_CLAIM_CAP) {
                    /* host->log takes plain text — build the line here */
                    char msg[96];
                    snprintf(msg, sizeof msg,
                             "status claim is %zu bytes — over the "
                             "%d-byte cap, not claimed",
                             len, SLP_STATUS_CLAIM_CAP);
                    if (g_host && g_host->log)
                        g_host->log(msg);
                } else {
                    memcpy(g_status_claim, r.u.s, len + 1);
                    g_status_claimed = true;
                }
            }
        }
    }
    arena_reset(&g_scratch);
    return claimed_v;
}

/* ------------------------------------------------------------------ */
/* event hooks (called from packets.c / net.c)                         */
/* ------------------------------------------------------------------ */

static slp_value *hook_args(int n)
{
    slp_value *a = arena_alloc(&g_scratch, (size_t)n * sizeof(slp_value));
    if (!a) {
        if (g_host && g_host->log)
            g_host->log("out of memory building event arguments");
        return NULL;
    }
    return a;
}

void slp_script_join(conn *c)
{
    if (!g_loaded || !g_handlers[EV_JOIN])
        return;
    slp_value *a = hook_args(1);
    if (!a)
        return;
    a[0] = val_player(c);
    dispatch(EV_JOIN, a, 1);
}

void slp_script_leave(conn *c)
{
    if (!g_loaded || !g_handlers[EV_LEAVE])
        return;
    slp_value *a = hook_args(1);
    if (!a)
        return;
    a[0] = val_player(c);
    dispatch(EV_LEAVE, a, 1);
}

void slp_script_chat(conn *c, const char *msg)
{
    if (!g_loaded || !g_handlers[EV_CHAT])
        return;
    slp_value *a = hook_args(2);
    if (!a)
        return;
    char *m = arena_dup(&g_scratch, msg);
    if (!m) {
        if (g_host && g_host->log)
            g_host->log("out of memory copying chat message");
        return;
    }
    a[0] = val_player(c);
    a[1] = val_str(m);
    dispatch(EV_CHAT, a, 2);
}

bool slp_script_command(conn *c, const char *cmd)
{
    if (!g_loaded || !g_handlers[EV_COMMAND])
        return false;
    slp_value *a = hook_args(2);
    if (!a)
        return false;
    char *m = arena_dup(&g_scratch, cmd);
    if (!m) {
        if (g_host && g_host->log)
            g_host->log("out of memory copying command");
        return false;
    }
    a[0] = val_player(c);
    a[1] = val_str(m);
    return dispatch(EV_COMMAND, a, 2);
}

static void hook_block(int ev, conn *c, int x, int y, int z,
                       uint32_t state)
{
    if (!g_loaded || !g_handlers[ev])
        return;
    slp_value *a = hook_args(5);
    if (!a)
        return;
    a[0] = val_player(c);
    a[1] = val_num(x);
    a[2] = val_num(y);
    a[3] = val_num(z);
    /* The block name: the SLP_ITEMS-backed lookup in packets.c, with
     * a numeric fallback for states the table doesn't know. The
     * fallback lives on this stack frame and is only read during the
     * synchronous dispatch — safe. */
    const char *nm = NULL;
    char buf[32];
    if (!g_host->block_name(state, &nm)) {
        snprintf(buf, sizeof buf, "block#%u", state);
        nm = buf;
    }
    a[4] = val_str((char *)nm);
    dispatch(ev, a, 5);
}

void slp_script_place(conn *c, int x, int y, int z, uint32_t state)
{
    hook_block(EV_PLACE, c, x, y, z, state);
}

void slp_script_break(conn *c, int x, int y, int z, uint32_t state)
{
    hook_block(EV_BREAK, c, x, y, z, state);
}

/*
 * M16: the chunk_load hook, called from stream_chunks_around (packets.c)
 * for every chunk column that goes out on the wire for this conn for
 * the FIRST time — BEFORE chunk_build, so a handler's setblock edits
 * ride the chunk the client is about to receive. x/z are CHUNK-column
 * coordinates (floor(block/16)); the handler gets (player, x, z).
 * Fail-open like every event: a handler error is logged by dispatch's
 * setjmp path and the burst continues.
 */
void slp_script_chunk_load(conn *c, int x, int z)
{
    if (!g_loaded || !g_handlers[EV_CHUNK_LOAD])
        return;
    slp_value *a = hook_args(3);
    if (!a)
        return;
    a[0] = val_player(c);
    a[1] = val_num(x);
    a[2] = val_num(z);
    dispatch(EV_CHUNK_LOAD, a, 3);
}

/*
 * M32: the status hook, called from handle_status (packets.c) on every
 * server-list status request BEFORE the response is built. The first
 * handler returning a string claims the JSON; dispatch copied it into
 * g_status_claim before the arena reset, so the pointer below stays
 * valid for the bridge's synchronous consume. No args: a status
 * connection is not a player. No claim (nil return, non-string, error,
 * no script, no handler) -> NULL, and the caller serves the built-in
 * default. Each request claims fresh: g_status_claimed resets before
 * the dispatch, so a previous request's claim never leaks forward.
 */
const char *slp_script_status(void)
{
    if (!g_loaded || !g_handlers[EV_STATUS])
        return NULL;
    g_status_claimed = false;
    dispatch(EV_STATUS, NULL, 0);
    return g_status_claimed ? g_status_claim : NULL;
}

static uint64_t g_last_tick;
static bool     g_tick_armed;

void slp_script_tick(uint64_t now_ms)
{
    if (!g_loaded || !g_handlers[EV_TICK])
        return;
    if (!g_tick_armed) {
        g_last_tick = now_ms;
        g_tick_armed = true;
        return;
    }
    if (now_ms - g_last_tick < 1000)
        return;
    g_last_tick = now_ms;
    dispatch(EV_TICK, NULL, 0);
}

/* ------------------------------------------------------------------ */
/* init                                                                */
/* ------------------------------------------------------------------ */

bool slp_script_init_mem(net_server *srv, const char *src, const char *what,
                         const slp_host *host)
{
    g_srv = srv;
    g_host = host;
    g_what = what ? what : "<script>";

    /* Fresh state — the C tests load several scripts in one process,
     * and a second init must not see the first script's handlers. */
    arena_reset(&g_load);
    arena_reset(&g_scratch);
    arena_reset(&g_pool);
    /* Cap only. arena_reset keeps g_pool's head chunk for warm-up; a
     * memset-based arena_init here would ORPHAN that head on every
     * reload (one 64 KB chunk lost per load — ASan flags it). Setting
     * the cap directly preserves the head. On the very first load the
     * arena is all-zero (static), arena_reset is a no-op, and the
     * first arena_alloc seats a fresh head — so this is safe both ways. */
    g_pool.cap = SLP_POOL_MAX;
    g_fns = NULL;
    memset(g_handlers, 0, sizeof g_handlers);
    /* M18: wipe the command tree BEFORE top-level code re-runs. The
     * declare_command builtin APPENDS to the host's tree, and the
     * engine re-runs top-level code on every load/reload — so each load
     * must start from an empty tree, or a reload would stack the old
     * script's commands on top of the new one's. A failed load leaves
     * the tree empty; the reload wrapper re-inits the previous source,
     * which re-declares it (so a failed reload still restores the old
     * command surface). */
    if (host && host->cmd_tree_reset)
        host->cmd_tree_reset();
    /* M19: wipe the recipe registry BEFORE top-level code re-runs — the
     * declare_* recipe builtins APPEND, exactly like declare_command, so
     * each load must start from an empty registry or a reload would stack
     * the old script's recipes on top of the new one's. */
    if (host && host->recipe_reset)
        host->recipe_reset();
    /* M33: wipe the loot registry BEFORE top-level code re-runs — the
     * declare_loot builtin APPENDS, exactly like the recipe builtins,
     * so each load must start from an empty registry or a reload would
     * stack the old script's loot on top of the new one's. */
    if (host && host->loot_reset)
        host->loot_reset();
    g_loaded = false;
    g_tick_armed = false;
    g_ops = 0;
    g_depth = 0;

    if (g_global) {
        for (binding *b = g_global->vars; b;) {
            binding *next = b->next;
            free(b);
            b = next;
        }
        g_global->vars = NULL;
    } else {
        g_global = malloc(sizeof(env));
        if (!g_global) {
            if (host && host->log)
                host->log("out of memory");
            return false;
        }
        g_global->vars = NULL;
    }

    lexer lx;
    memset(&lx, 0, sizeof lx);
    lx.src = src;
    lx.line = 1;
    lex_run(&lx);
    if (lx.failed) {
        char out[256];
        snprintf(out, sizeof out, "%s:%d: %s", g_what, lx.err_line,
                 lx.err_msg);
        if (host && host->log)
            host->log(out);
        free(lx.toks);
        return false;
    }

    parser p;
    memset(&p, 0, sizeof p);
    p.toks = lx.toks;
    p.n = lx.n;

    bool ok = false;
    if (setjmp(g_jmp) == 0) {
        ast_block *prog = p_parse_program(&p);
        /* Top-level statements run once, at load: that is where
         * scripts initialise their globals. */
        slp_value r = { V_NIL, { 0 } };
        g_ops = 0;
        g_depth = 0;
#ifdef SLP_VM_BACKEND
        vm_compile_all(prog, src); /* every body -> bytecode (M13:
                                   * disk cache when a file-load
                                   * target is set) */
        vm_exec_top(&r);           /* top-level statements run as bytecode */
#else
        exec_block(prog, g_global, &r);
#endif
        ok = true;
    }
    free(lx.toks);
    if (ok)
        g_loaded = true;
#ifdef SLP_VM_BACKEND
    else
        /* Parse failed: vm_compile_all never ran, so a file-load cache
         * target set by vm_cache_set would survive unconsumed and could
         * leak into a LATER load (e.g. a memory load writing a spurious
         * .slpbc). Drop it — the contract is that a target never leaks. */
        vm_cache_set(NULL);
#endif
    return ok;
}

/*
 * Read a script file into a malloc'd NUL-terminated buffer. NULL on
 * any failure, reason already logged through host. Shared by the
 * startup load and the M12 reload transaction — same size cap, same
 * loud failure shapes.
 */
static char *read_script_file(const char *path, const slp_host *host)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (host && host->log) {
            char out[600];
            snprintf(out, sizeof out, "cannot open script file '%s'",
                     path);
            host->log(out);
        }
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        if (host && host->log) {
            char out[600];
            snprintf(out, sizeof out, "cannot seek script file '%s'",
                     path);
            host->log(out);
        }
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0 || n > 4 * 1024 * 1024) {
        if (host && host->log) {
            char out[600];
            snprintf(out, sizeof out,
                     "script '%s' missing or larger than 4 MB", path);
            host->log(out);
        }
        fclose(f);
        return NULL;
    }
    rewind(f);
    char *src = malloc((size_t)n + 1);
    if (!src || fread(src, 1, (size_t)n, f) != (size_t)n) {
        if (host && host->log) {
            char out[600];
            snprintf(out, sizeof out, "cannot read script file '%s'",
                     path);
            host->log(out);
        }
        free(src);
        fclose(f);
        return NULL;
    }
    src[n] = '\0';
    fclose(f);
    return src;
}

bool slp_script_init(net_server *srv, const char *path,
                     const slp_host *host)
{
    char *src = read_script_file(path, host);
    if (!src)
        return false;
#ifdef SLP_VM_BACKEND
    /* M13: this file load may use/write the .slpbc bytecode cache.
     * The target is consumed by vm_compile_all inside init_mem (and
     * never survives into a later memory load). */
    vm_cache_set(path);
#endif
    bool ok = slp_script_init_mem(srv, src, path, host);
    if (!ok) {
        free(src);
        return false;
    }
    /*
     * M12: the successful FILE load becomes what reload re-reads and
     * restores. Ownership of src moves into g_cur_src; the path gets
     * its own copy (the caller's may be a stack buffer).
     */
    free(g_cur_src);
    g_cur_src = src;
    free(g_cur_path);
    g_cur_path = strdup(path);
    if (!g_cur_path) {
        /* OOM: the script IS loaded; reload just loses its target. */
        if (host && host->log)
            host->log("reload bookkeeping out of memory — reload disabled");
    }
    return true;
}

/*
 * M12: the hot-reload transaction. The bridge calls this ONLY at a
 * tick boundary — never mid-dispatch (a reload that reset the state
 * a dispatch was walking would corrupt it; the whole deferral design
 * exists for that).
 *
 * Failure semantics: a file that vanished or became unreadable fails
 * BEFORE any state reset — the old script keeps running untouched. A
 * parse failure resets state first (init_mem's fresh-state contract),
 * so the last good source is restored with a second init_mem and the
 * old script keeps running; either failure returns false, logged.
 */
bool slp_script_reload(net_server *srv, const slp_host *host)
{
    if (!g_cur_path || !g_cur_src) {
        if (host && host->log)
            host->log("reload: no script file loaded — nothing to reload");
        return false;
    }
    char *src = read_script_file(g_cur_path, host);
    if (!src)
        return false; /* state untouched */

#ifdef SLP_VM_BACKEND
    /* M13: the reload re-reads the SAME file — its .slpbc cache is
     * keyed by source hash, so an unchanged file hits and an edited
     * one recompiles + rewrites. (A parse failure leaves the target
     * unconsumed, so the restore below hits the old source's cache.) */
    vm_cache_set(g_cur_path);
#endif
    if (slp_script_init_mem(srv, src, g_cur_path, host)) {
        free(g_cur_src);
        g_cur_src = src;
        return true;
    }
    /*
     * Parse failed — init_mem already logged the error. Restore the
     * previous script (same source, same engine: the restore cannot
     * fail) and keep it running.
     */
    if (host && host->log)
        host->log("reload failed — kept the previous script");
#ifdef SLP_VM_BACKEND
    vm_cache_set(g_cur_path);
#endif
    (void)slp_script_init_mem(srv, g_cur_src, g_cur_path, host);
    free(src);
    return false;
}

/* ------------------------------------------------------------------ */
/* The plugin boundary (M9): the ONE symbol libslp.so exports.        */
/* ------------------------------------------------------------------ */

/*
 * script.c builds two ways: statically into tests/test_script.c (the
 * unit tests link the source directly — same interpreter, mock host)
 * and as libslp.so with -fvisibility=hidden. The attribute below is
 * what survives the hidden build: exactly this struct leaves the .so,
 * everything else stays internal. The server never links script.o —
 * it dlopen(3)s the .so and reaches the interpreter through this
 * struct's function pointers (src/script_engine.c is the bridge).
 *
 * struct_size is filled from sizeof at compile time on both sides; a
 * mismatch at dlopen time means the engine and the server were built
 * against different headers, and script_engine.c refuses startup.
 */
__attribute__((visibility("default"))) const slp_api slp_api_v1 = {
    .abi = SLP_ABI_VERSION,
    .struct_size = (uint32_t)sizeof(slp_api),
    .host_size = (uint32_t)sizeof(slp_host),
    .init = slp_script_init,
    .init_mem = slp_script_init_mem,
    .join = slp_script_join,
    .leave = slp_script_leave,
    .chat = slp_script_chat,
    .command = slp_script_command,
    .place = slp_script_place,
    .break_block = slp_script_break,
    .chunk_load = slp_script_chunk_load,  /* M16: first-stream hook */
    .status = slp_script_status,          /* M32: status claim hook */
    .tick = slp_script_tick,
    .reload = slp_script_reload,   /* M12: deferred hot reload */
};
