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
 *   player fields: p.name p.x p.y p.z p.gamemode p.id p.uuid
 *   builtins: say msg give gamemode teleport setblock kick log time
 *             random len contains substr abs floor ceil min max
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

#include "net.h"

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

static void arena_init(slp_arena *a, uint64_t cap)
{
    memset(a, 0, sizeof *a);
    a->cap = cap;
}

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
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    return arena_dup(a, buf);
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
};

/* ------------------------------------------------------------------ */
/* functions + event handlers (registered at parse time)               */
/* ------------------------------------------------------------------ */

typedef enum {
    EV_JOIN, EV_LEAVE, EV_CHAT, EV_COMMAND,
    EV_PLACE, EV_BREAK, EV_TICK, EV_COUNT
} event_id;

static const struct { const char *name; int nargs; } SLP_EVENTS[EV_COUNT] = {
    { "join", 1 }, { "leave", 1 }, { "chat", 2 }, { "command", 2 },
    { "place", 5 }, { "break", 5 }, { "tick", 0 },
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

/* Growable stmt/expr arrays inside a block/call. */
static void block_add(ast_block *b, ast_stmt *s)
{
    ast_stmt **ns = realloc(b->stmts, (size_t)(b->n + 1) * sizeof(ast_stmt *));
    if (!ns)
        slp_err(s->line, "out of memory");
    b->stmts = ns;
    b->stmts[b->n++] = s;
}

static void call_add_arg(ast_expr *call, ast_expr *arg)
{
    ast_expr **na = realloc(call->args,
                             (size_t)(call->nargs + 1) * sizeof(ast_expr *));
    if (!na)
        slp_err(call->line, "out of memory");
    call->args = na;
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
                cap = cap ? cap * 2 : 4;
                const char **nl = realloc((void *)list,
                                          (size_t)cap * sizeof(char *));
                if (!nl)
                    slp_err(t->line, "out of memory");
                list = (const char **)nl;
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
                        "command, place, break, tick)", ename);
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

static slp_value eval_var(env *cur, ast_expr *e)
{
    binding *b = env_find(cur, e->s);
    if (!b)
        slp_err(e->line, "unknown variable '%s'", e->s);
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

/* --- field access ---------------------------------------------------- */

static slp_value eval_expr(ast_expr *e, env *cur);

static slp_value eval_field(ast_expr *e, env *cur)
{
    slp_value base = eval_expr(e->a, cur);
    if (base.t != V_PLAYER)
        slp_err(e->line, "a %s has no fields (field access works on "
                         "players)", vtypeName(&base));
    conn *c = base.u.c;
    const char *f = e->s;
    if (strcmp(f, "name") == 0)
        return val_str(c->player_name);
    if (strcmp(f, "x") == 0)
        return val_num(c->px);
    if (strcmp(f, "y") == 0)
        return val_num(c->py);
    if (strcmp(f, "z") == 0)
        return val_num(c->pz);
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
    slp_err(e->line, "player has no field '%s' (try: name, x, y, z, "
                     "gamemode, id, uuid)", f);
    return (slp_value){ V_NIL, { 0 } };
}

/* --- equality / arithmetic ------------------------------------------- */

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

static slp_value eval_bin(ast_expr *e, env *cur)
{
    /* short-circuit logicals */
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

    slp_value a = eval_expr(e->a, cur);
    slp_value b = eval_expr(e->b, cur);

    switch (e->op) {
    case OP_ADD:
        if (a.t == V_NUM && b.t == V_NUM)
            return val_num(a.u.n + b.u.n);
        if (a.t == V_STR || b.t == V_STR) {
            char *sa = to_text(&a, e->line);
            char *sb = to_text(&b, e->line);
            char *out = arena_fmt(&g_scratch, "%s%s", sa, sb);
            if (!out)
                slp_err(e->line, "out of memory");
            return val_str(out);
        }
        slp_err(e->line, "cannot add %s and %s (string concatenation "
                         "needs a string operand)",
                vtypeName(&a), vtypeName(&b));
        break;
    case OP_SUB:
    case OP_MUL:
    case OP_DIV:
    case OP_MOD: {
        if (a.t != V_NUM || b.t != V_NUM)
            slp_err(e->line, "'%s' needs numbers (got %s and %s)",
                    binop_name(e->op), vtypeName(&a), vtypeName(&b));
        double x = a.u.n, y = b.u.n;
        switch (e->op) {
        case OP_SUB: return val_num(x - y);
        case OP_MUL: return val_num(x * y);
        case OP_DIV:
            if (y == 0.0)
                slp_err(e->line, "division by zero");
            return val_num(x / y);
        default: /* OP_MOD — whole numbers only (no libm fmod) */
            if (y == 0.0)
                slp_err(e->line, "modulo by zero");
            if (x != (double)(long long)x || y != (double)(long long)y)
                slp_err(e->line, "'%%' needs whole numbers (got %g and %g)",
                        x, y);
            return val_num((double)((long long)x % (long long)y));
        }
    }
    case OP_EQ: return val_bool(v_eq(&a, &b));
    case OP_NE: return val_bool(!v_eq(&a, &b));
    default: /* OP_LT OP_GT OP_LE OP_GE */
        if (a.t != V_NUM || b.t != V_NUM)
            slp_err(e->line, "'%s' needs numbers (got %s and %s)",
                    binop_name(e->op), vtypeName(&a), vtypeName(&b));
        if (e->op == OP_LT) return val_bool(a.u.n <  b.u.n);
        if (e->op == OP_GT) return val_bool(a.u.n >  b.u.n);
        if (e->op == OP_LE) return val_bool(a.u.n <= b.u.n);
        return val_bool(a.u.n >= b.u.n);
    }
    return (slp_value){ V_NIL, { 0 } }; /* not reached (slp_err) */
}

static slp_value eval_un(ast_expr *e, env *cur)
{
    slp_value a = eval_expr(e->a, cur);
    if (e->op == OP_NOT)
        return val_bool(!vtruthy(&a));
    if (a.t != V_NUM)
        slp_err(e->line, "unary '-' needs a number (got %s)",
                vtypeName(&a));
    return val_num(-a.u.n);
}

/* --- calls ------------------------------------------------------------ */

enum { SIG_OK, SIG_BREAK, SIG_CONT, SIG_RETURN };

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
    case E_VAR:    return eval_var(cur, e);
    case E_PLAYERS: return players_list(e->line);
    case E_CALL:   return eval_call(e, cur);
    case E_INDEX: {
        slp_value base = eval_expr(e->a, cur);
        slp_value idx = eval_expr(e->b, cur);
        if (base.t != V_ARRAY)
            slp_err(e->line, "cannot index a %s", vtypeName(&base));
        if (idx.t != V_NUM || idx.u.n != (double)(long long)idx.u.n)
            slp_err(e->line, "list index must be a whole number");
        long long i = (long long)idx.u.n;
        if (i < 0 || i >= base.u.a->n)
            slp_err(e->line, "list index %lld out of range (0..%d)",
                    i, base.u.a->n - 1);
        return base.u.a->items[i];
    }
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
}/* ------------------------------------------------------------------ */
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
    /* Rides the /give machinery, so the item table, count ceilings and
     * error messages are exactly the ones players already see. */
    char cmd[256];
    snprintf(cmd, sizeof cmd, "give %s %s %lld",
             c->player_name, item, (long long)cnt);
    g_host->command(c, cmd);
    return (slp_value){ V_NIL, { 0 } };
}

static slp_value bi_gamemode(slp_value *args, int nargs, int line)
{
    (void)nargs;
    conn *c = b_player(&args[0], line, "gamemode");
    char cmd[128];
    if (args[1].t == V_NUM) {
        double m = args[1].u.n;
        if (m < 0 || m > 3 || m != (double)(long long)m)
            slp_err(line, "gamemode: mode must be 0-3 or a mode name");
        snprintf(cmd, sizeof cmd, "gamemode %lld", (long long)m);
    } else if (args[1].t == V_STR) {
        snprintf(cmd, sizeof cmd, "gamemode %s", args[1].u.s);
    } else {
        slp_err(line, "gamemode: mode must be a number or a name");
        return (slp_value){ V_NIL, { 0 } };
    }
    g_host->command(c, cmd);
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
    { "setblock", 4, bi_setblock },
    { "kick",     2, bi_kick },
    { "log",      1, bi_log },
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

/* ------------------------------------------------------------------ */
/* dispatch                                                            */
/* ------------------------------------------------------------------ */

static bool g_loaded;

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
 */
static void dispatch(int ev, slp_value *args, int nargs)
{
    if (!g_loaded || !g_handlers[ev]) {
        arena_reset(&g_scratch);
        return;
    }
    g_ops = 0;
    g_depth = 0;
    if (setjmp(g_jmp) == 0) {
        for (slp_fn *h = g_handlers[ev]; h; h = h->next)
            call_fn(h, args, nargs, h->line);
    }
    arena_reset(&g_scratch);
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

void slp_script_command(conn *c, const char *cmd)
{
    if (!g_loaded || !g_handlers[EV_COMMAND])
        return;
    slp_value *a = hook_args(2);
    if (!a)
        return;
    char *m = arena_dup(&g_scratch, cmd);
    if (!m) {
        if (g_host && g_host->log)
            g_host->log("out of memory copying command");
        return;
    }
    a[0] = val_player(c);
    a[1] = val_str(m);
    dispatch(EV_COMMAND, a, 2);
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
    arena_init(&g_pool, SLP_POOL_MAX); /* the 1 MB global-string cap */
    g_fns = NULL;
    memset(g_handlers, 0, sizeof g_handlers);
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
        exec_block(prog, g_global, &r);
        ok = true;
    }
    free(lx.toks);
    if (ok)
        g_loaded = true;
    return ok;
}

bool slp_script_init(net_server *srv, const char *path,
                     const slp_host *host)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (host && host->log) {
            char out[600];
            snprintf(out, sizeof out, "cannot open script file '%s'",
                     path);
            host->log(out);
        }
        return false;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        if (host && host->log) {
            char out[600];
            snprintf(out, sizeof out, "cannot seek script file '%s'",
                     path);
            host->log(out);
        }
        fclose(f);
        return false;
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
        return false;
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
        return false;
    }
    src[n] = '\0';
    fclose(f);
    bool ok = slp_script_init_mem(srv, src, path, host);
    free(src);
    return ok;
}