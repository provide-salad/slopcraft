// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * test_script.c — unit tests for the "slp" scripting core (src/script.c).
 *
 * The language core knows nothing about the server: it talks to the
 * world exclusively through the slp_host callback table. That makes it
 * testable in isolation — this file registers a MOCK host that records
 * every call, builds fake conn structs, and drives the event hooks
 * directly. No sockets, no epoll, no world overlay.
 *
 * Covered: lexing (escapes, comments, error messages), parsing
 * (precedence, arity, shadowing rules, top-level-only declarations),
 * evaluation (arithmetic, strings, truthiness, control flow, functions,
 * recursion, forward refs), the players list, every builtin, global
 * persistence across dispatches, the safety nets (op limit, call depth,
 * pool cap message shape), tick timing, and error reporting with line
 * numbers.
 *
 * Build & run:  make test   (or: gcc -std=c11 -D_GNU_SOURCE -Wall
 *   -Wextra -Wpedantic -Isrc -o /tmp/ts tests/test_script.c src/script.c
 *   && /tmp/ts)
 */
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "net.h"
#include "script.h"

static int failures, checks;

static void check(bool ok, const char *what)
{
    checks++;
    if (ok) {
        printf("[PASS] %s\n", what);
    } else {
        printf("[FAIL] %s\n", what);
        failures++;
    }
}

/* ------------------------------------------------------------------ */
/* mock host: records every call the script makes                      */
/* ------------------------------------------------------------------ */

typedef struct {
    char say[32][256];
    int  nsay;
    char msg_who[32][17], msg_txt[32][256];
    int  nmsg;
    char cmd_who[32][17], cmd_txt[32][256];
    int  ncmd;
    char kick_who[32][17], kick_txt[32][256];
    int  nkick;
    struct { const char *who; double x, y, z; } tp[32];
    int  ntp;
    struct { int x, y, z; char name[64]; } sb[32];
    int  nsb;
    char logs[128][384];
    int  nlog;
} mock_host;

static mock_host M;

static void m_reset(void) { memset(&M, 0, sizeof M); }

static int mclamp(int n) { return n < 31 ? n : 31; }

static void m_log(const char *text)
{
    if (M.nlog < 128)
        snprintf(M.logs[M.nlog++], 384, "%s", text);
}
static void m_say(net_server *s, const char *text)
{
    (void)s;
    int i = mclamp(M.nsay++);
    if (M.nsay <= 32)
        snprintf(M.say[i], 256, "%s", text);
}
static void m_msg(conn *c, const char *text)
{
    int i = mclamp(M.nmsg++);
    if (M.nmsg <= 32) {
        snprintf(M.msg_who[i], 17, "%s", c->player_name);
        snprintf(M.msg_txt[i], 256, "%s", text);
    }
}
static void m_command(conn *c, const char *cmd)
{
    int i = mclamp(M.ncmd++);
    if (M.ncmd <= 32) {
        snprintf(M.cmd_who[i], 17, "%s", c->player_name);
        snprintf(M.cmd_txt[i], 256, "%s", cmd);
    }
}
static void m_teleport(conn *c, double x, double y, double z)
{
    int i = mclamp(M.ntp++);
    if (M.ntp <= 32) {
        M.tp[i].who = c->player_name;
        M.tp[i].x = x; M.tp[i].y = y; M.tp[i].z = z;
    }
}
static void m_setblock(net_server *s, int x, int y, int z, const char *name)
{
    (void)s;
    int i = mclamp(M.nsb++);
    if (M.nsb <= 32) {
        M.sb[i].x = x; M.sb[i].y = y; M.sb[i].z = z;
        snprintf(M.sb[i].name, 64, "%s", name);
    }
}
static void m_kick(conn *c, const char *reason)
{
    int i = mclamp(M.nkick++);
    if (M.nkick <= 32) {
        snprintf(M.kick_who[i], 17, "%s", c->player_name);
        snprintf(M.kick_txt[i], 256, "%s", reason);
    }
}
/* state 7 is "grass_block" in the mock registry; everything else is
 * unknown, which exercises script.c's "block#N" fallback. */
static bool m_block_name(uint32_t state, const char **name)
{
    if (state == 7) {
        *name = "grass_block";
        return true;
    }
    return false;
}

static const slp_host HOST = {
    .log = m_log, .say = m_say, .msg = m_msg, .command = m_command,
    .teleport = m_teleport, .setblock = m_setblock, .kick = m_kick,
    .block_name = m_block_name,
};

/* ------------------------------------------------------------------ */
/* fake server + connections                                           */
/* ------------------------------------------------------------------ */

static net_server SRV;

static conn *mkconn(const char *name, double x, double y, double z,
                    int gamemode, int entity_id)
{
    conn *c = calloc(1, sizeof(conn));
    if (!c) {
        printf("[FAIL] out of memory allocating mock conn\n");
        exit(1);
    }
    c->srv = &SRV;
    c->state = CONN_PLAY;
    c->joined = true;
    snprintf(c->player_name, sizeof c->player_name, "%s", name);
    c->px = x; c->py = y; c->pz = z;
    c->gamemode = gamemode;
    c->entity_id = entity_id;
    for (int i = 0; i < 16; i++)
        c->player_uuid[i] = (uint8_t)(0x10 + i);
    c->next = SRV.conns;
    SRV.conns = c;
    return c;
}

static void srv_clear(void)
{
    for (conn *c = SRV.conns; c;) {
        conn *n = c->next;
        free(c);
        c = n;
    }
    SRV.conns = NULL;
}

static bool run(const char *src)
{
    return slp_script_init_mem(&SRV, src, "<test>", &HOST);
}

/* last recorded log line, or "" */
static const char *lastlog(void)
{
    return M.nlog > 0 ? M.logs[M.nlog - 1] : "";
}

/* ------------------------------------------------------------------ */
/* tests                                                               */
/* ------------------------------------------------------------------ */

static void test_hooks_before_init(void)
{
    /* hooks must be no-ops when nothing was ever loaded — the whole
     * "no script key = zero behavior change" guarantee rides on this */
    conn *c = mkconn("pre", 0, 64, 0, 0, 1);
    m_reset();
    slp_script_join(c);
    slp_script_leave(c);
    slp_script_chat(c, "hi");
    slp_script_command(c, "help");
    slp_script_place(c, 0, 0, 0, 7);
    slp_script_break(c, 0, 0, 0, 0);
    slp_script_tick(1000);
    check(M.nsay == 0 && M.nmsg == 0 && M.nlog == 0,
          "hooks are no-ops before init");
    srv_clear();
}

static void test_parse_errors(void)
{
    struct { const char *src; const char *frag; const char *what; } t[] = {
        { "on join(p) { say(\"unterminated }", "unterminated string",
          "unterminated string" },
        { "on join(p) { say(\"bad \\q escape\") }", "invalid escape",
          "invalid escape" },
        { "x = 1 @ 2", "unexpected character", "unexpected character" },
        { "x = 1 & 2", "did you mean", "single & rejected" },
        { "on join(p) { log(\"a\") ", "unterminated block",
          "unterminated block" },
        { "fn f( { }", "expected", "missing ')' in params" },
        { "on join(p) { x = 1 y = 2 }", "unexpected identifier",
          "two statements on one line" },
        { "on fly(p) { }", "unknown event", "unknown event name" },
        { "on join(p, q) { }", "takes 1 argument", "join arity" },
        { "on tick(a) { }", "takes 0 argument", "tick arity" },
        { "fn say(x) { }", "cannot redefine builtin", "builtin redefinition" },
        { "fn f() { }\nfn f() { }", "already defined", "duplicate fn" },
        { "fn f(a, a) { }", "duplicate parameter", "duplicate param" },
        { "on join(p) { fn g() { } }", "must be at the top level",
          "fn inside handler" },
        { "x = players", "cannot store a list",
          "storing players in a global" },
        { "players = 1", "unexpected '='", "assign to players keyword" },
        { "say = 1", "cannot assign", "assign to builtin name" },
        { "fn f() { }\nf = 1", "cannot assign to function",
          "assign over function name" },
        { "on join(p) { p.name = \"x\" }", "unexpected '='",
          "field lvalue" },
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        m_reset();
        bool ok = run(t[i].src);
        check(!ok && strstr(lastlog(), t[i].frag) != NULL, t[i].what);
    }
    srv_clear();
}

static void test_line_numbers(void)
{
    m_reset();
    bool ok = run("on join(p) {\n  say(\"x\")\n  say(zz)\n}\n");
    check(ok, "script with dispatch-time error still loads");
    m_reset();
    conn *c = mkconn("li", 0, 0, 0, 0, 1);
    slp_script_join(c);
    check(strstr(lastlog(), "<test>:3:") != NULL &&
              strstr(lastlog(), "unknown variable 'zz'") != NULL,
          "error carries file:line and message");
    srv_clear();
}static void test_arith_strings(void)
{
    /* numbers format cleanly inside strings */
    m_reset();
    check(run("on tick() {\n"
              "  say(\"a\" + 1)\n"
              "  say(\"\" + 3.5)\n"
              "  say(\"\" + -0.25)\n"
              "  say(\"\" + (0.1 + 0.2))\n"
              "  say(\"\" + 7 / 2)\n"
              "  say(\"\" + 999999999999999)\n"
              "}\n"),
          "tick script loads");
    slp_script_tick(0);      /* arms the clock */
    slp_script_tick(1000);   /* fires */
    check(M.nsay == 6 &&
              strcmp(M.say[0], "a1") == 0 &&
              strcmp(M.say[1], "3.5") == 0 &&
              strcmp(M.say[2], "-0.25") == 0 &&
              strcmp(M.say[3], "0.3") == 0 &&
              strcmp(M.say[4], "3.5") == 0 &&
              strcmp(M.say[5], "999999999999999") == 0,
          "number formatting: ints, doubles, neg, 0.1+0.2, division, big int");

    /* precedence + parens */
    m_reset();
    check(run("on tick() {\n"
              "  if (1 + 2 * 3 == 7) { say(\"prec\") }\n"
              "  if ((1 + 2) * 3 == 9) { say(\"paren\") }\n"
              "  if (10 - 3 - 2 == 5) { say(\"lassoc\") }\n"
              "  if (2 * 3 % 4 == 2) { say(\"mix\") }\n"
              "  if (-3 + 5 == 2) { say(\"uneg\") }\n"
              "}\n"),
          "precedence script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 5 && strcmp(M.say[0], "prec") == 0 &&
              strcmp(M.say[4], "uneg") == 0,
          "operator precedence and associativity");

    /* comparisons / equality semantics */
    m_reset();
    check(run("on tick() {\n"
              "  if (1 < 2 && 2 <= 2) { say(\"cmp\") }\n"
              "  if (!(3 > 4)) { say(\"not\") }\n"
              "  if (\"abc\" == \"abc\") { say(\"seq\") }\n"
              "  if (\"abc\" != \"abd\") { say(\"sne\") }\n"
              "  if (nil == nil) { say(\"nilnil\") }\n"
              "  if (nil != false) { say(\"nilnefalse\") }\n"
              "  if (1 == \"1\") { say(\"cross\") } else { say(\"crossno\") }\n"
              "  if (true && \"t\") { say(\"andstr\") }\n"
              "  if (false || 0) { say(\"orzero\") }\n"
              "}\n"),
          "comparison script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 9 && strcmp(M.say[6], "crossno") == 0 &&
              strcmp(M.say[8], "orzero") == 0,
          "equality is same-type-only; 0 and \"\" are truthy");

    /* type errors */
    struct { const char *src; const char *frag; const char *what; } t[] = {
        { "on tick() { say(1 / 0) }", "division by zero", "div by zero" },
        { "on tick() { say(1 % 0) }", "modulo by zero", "mod by zero" },
        { "on tick() { say(1.5 % 2) }", "whole numbers", "mod fractions" },
        { "on tick() { say(\"a\" - 1) }", "needs numbers", "string minus" },
        { "on tick() { say(\"a\" < \"b\") }", "needs numbers", "string lt" },
        { "on tick() { say(-\"a\") }", "unary '-' needs a number",
          "negate string" },
        { "on tick() { say(true) }", "expected a string or number",
          "say(bool)" },
        { "on tick() { say(nil) }", "expected a string or number",
          "say(nil)" },
        { "on tick() { say(zz) }", "unknown variable", "unknown var" },
        { "on tick() { nosuch(1) }", "unknown function", "unknown fn" },
        { "on tick() { say(1, 2) }", "say takes 1 argument", "builtin arity" },
        { "on tick() { say(len(5)) }", "must be a string or list",
          "len(number)" },
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        m_reset();
        check(run(t[i].src), "error-case script loads");
        slp_script_tick(0);
        slp_script_tick(1000);
        check(strstr(lastlog(), t[i].frag) != NULL, t[i].what);
    }
}

static void test_control_flow(void)
{
    m_reset();
    check(run(
        "fn classify(n) {\n"
        "  if (n < 0) { return \"neg\" }\n"
        "  else if (n == 0) { return \"zero\" }\n"
        "  else { return \"pos\" }\n"
        "}\n"
        "on tick() {\n"
        "  say(classify(-5))\n"
        "  say(classify(0))\n"
        "  say(classify(5))\n"
        "  i = 0\n"
        "  while (i < 10) {\n"
        "    i = i + 1\n"
        "    if (i % 2 == 0) { continue }\n"
        "    if (i > 5) { break }\n"
        "    say(\"odd\" + i)\n"
        "  }\n"
        "  say(\"end\" + i)\n"
        "  if (nil) { say(\"nil truthy?\") }\n"
        "  if (\"\") { say(\"empty truthy\") }\n"
        "}\n"),
        "control-flow script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    /* odd i values 1,3,5 printed; i=7 breaks before say; then the
     * post-loop say and the ""-truthiness check still run */
    check(M.nsay == 8 &&
              strcmp(M.say[0], "neg") == 0 &&
              strcmp(M.say[1], "zero") == 0 &&
              strcmp(M.say[2], "pos") == 0 &&
              strcmp(M.say[3], "odd1") == 0 &&
              strcmp(M.say[4], "odd3") == 0 &&
              strcmp(M.say[5], "odd5") == 0 &&
              strcmp(M.say[6], "end7") == 0 &&
              strcmp(M.say[7], "empty truthy") == 0,
          "if/else-if/else, while, break, continue, truthy \"\"");
    check(M.nlog == 0, "no errors during control flow");
}

static void test_functions(void)
{
    m_reset();
    check(run(
        "fn fib(n) {\n"
        "  if (n < 2) { return n }\n"
        "  return fib(n-1) + fib(n-2)\n"
        "}\n"
        "fn later(x) { return helper(x) * 2 }\n"
        "fn helper(x) { return x + 1 }\n"
        "on tick() {\n"
        "  say(\"\" + fib(10))\n"
        "  say(\"\" + later(4))\n"
        "  r = fib(5)\n"
        "  if (r == 5) { say(\"fib5\") }\n"
        "}\n"),
        "function script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 3 && strcmp(M.say[0], "55") == 0 &&
              strcmp(M.say[1], "10") == 0 &&
              strcmp(M.say[2], "fib5") == 0,
          "recursion (fib 10 = 55) and forward references");

    /* arity errors at call time */
    m_reset();
    check(run("fn f(a, b) { return a }\non tick() { f(1) }"),
          "arity-error script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(strstr(lastlog(), "function 'f' takes 2 argument(s), got 1") !=
              NULL,
          "user fn arity error");

    /* runaway recursion */
    m_reset();
    check(run("fn f(n) { return f(n + 1) }\non tick() { f(0) }"),
          "runaway script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(strstr(lastlog(), "call stack too deep") != NULL,
          "call depth limit");

    /* infinite loop */
    m_reset();
    check(run("on tick() { while (true) { } }"), "loop script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(strstr(lastlog(), "operation limit exceeded") != NULL,
          "op limit (infinite loop)");

    /* break/continue outside a loop */
    m_reset();
    check(run("fn f() { break }\non tick() { f() }"), "break-fn script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(strstr(lastlog(), "'break' outside a loop") != NULL,
          "break outside loop is an error");

    /* locals shadow globals; globals persist across dispatches */
    m_reset();
    check(run(
        "n = 0\n"
        "fn double(x) { x = x * 2; return x }\n"
        "on join(p) {\n"
        "  n = n + 1\n"
        "  msg(p, \"join #\" + n)\n"
        "  d = double(n)\n"
        "  msg(p, \"double=\" + d + \" n still \" + n)\n"
        "}\n"),
        "global-persistence script loads");
    conn *a = mkconn("ann", 0, 0, 0, 0, 1);
    conn *b = mkconn("bob", 0, 0, 0, 0, 2);
    slp_script_join(a);
    slp_script_join(b);
    check(M.nmsg == 4 &&
              strcmp(M.msg_txt[0], "join #1") == 0 &&
              strcmp(M.msg_txt[1], "double=2 n still 1") == 0 &&
              strcmp(M.msg_txt[2], "join #2") == 0 &&
              strcmp(M.msg_txt[3], "double=4 n still 2") == 0,
          "globals persist across dispatches; params are locals");

    /* strings stored in globals survive the scratch reset (copy, not
     * alias): dirty the scratch between the two dispatches */
    m_reset();
    check(run(
        "on join(p) { greeting = \"hello \" + p.name }\n"
        "on tick() { log(greeting + \" again\") }\n"),
        "global-string script loads");
    conn *g = mkconn("gus", 0, 0, 0, 0, 3);
    slp_script_join(g);
    for (int i = 0; i < 50; i++) {
        char junk[32];
        snprintf(junk, sizeof junk, "scratch%d", i);
        slp_script_chat(g, junk); /* no chat handler: still resets? no —
                                   * dispatch() resets scratch even with
                                   * no handlers */
    }
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nlog == 1 && strcmp(M.logs[0], "hello gus again") == 0,
          "global strings are copied into the pool, not aliased");
    srv_clear();
}

static void test_players_list(void)
{
    m_reset();
    check(run(
        "on join(p) {\n"
        "  say(\"hi \" + p.name)\n"
        "  say(\"n=\" + len(players))\n"
        "  say(\"first=\" + players[0].name)\n"
        "  i = 0\n"
        "  while (i < len(players)) {\n"
        "    msg(players[i], \"you are \" + players[i].name + \" at \" + players[i].x + \",\" + players[i].y)\n"
        "    i = i + 1\n"
        "  }\n"
        "}\n"),
        "players script loads");
    conn *a = mkconn("ann", 8, 65, -3, 0, 1);
    conn *b = mkconn("bob", 0, 0, 0, 1, 2);
    conn *hidden = mkconn("ghost", 0, 0, 0, 0, 3);
    b->joined = false;      /* not joined yet — must not appear */
    hidden->joined = false; /* never will be */
    slp_script_join(a);
    check(M.nsay == 3 && M.nmsg == 1 &&
              strcmp(M.say[0], "hi ann") == 0 &&
              strcmp(M.say[1], "n=1") == 0 &&
              strcmp(M.say[2], "first=ann") == 0 &&
              strcmp(M.msg_txt[0], "you are ann at 8,65") == 0,
          "players list reflects joined conns (a sees only itself)");
    m_reset();
    b->joined = true;
    slp_script_join(b);
    /* list order follows the conn list: ghost skipped, bob, ann */
    check(M.nsay == 3 && strcmp(M.say[0], "hi bob") == 0 &&
              strcmp(M.say[1], "n=2") == 0 &&
              strcmp(M.say[2], "first=bob") == 0,
          "second join sees both players");
    check(M.nmsg == 2, "loop msg'd both players");

    /* index errors */
    m_reset();
    check(run("on tick() { say(\"\" + players[5]) }"), "oob script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(strstr(lastlog(), "out of range") != NULL, "list index OOB");
    m_reset();
    check(run("on tick() { say(players[0].nope) }"), "bad field script");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(strstr(lastlog(), "player has no field 'nope'") != NULL,
          "unknown player field");
    m_reset();
    check(run("on tick() { say(5 . name) }"), "numeric field script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(strstr(lastlog(), "a number has no fields") != NULL,
          "field access on a number");
    srv_clear();
}

static void test_builtins(void)
{
    m_reset();
    check(run(
        "on tick() {\n"
        "  say(\"\" + len(\"hello\"))\n"
        "  if (contains(\"hello\", \"ell\")) { say(\"yes\") }\n"
        "  if (!contains(\"hello\", \"xyz\")) { say(\"no\") }\n"
        "  say(substr(\"hello\", 1, 3))\n"
        "  say(substr(\"hello\", 10, 3))\n"
        "  say(substr(\"hi\", 0, 99))\n"
        "  say(\"\" + abs(-7))\n"
        "  say(\"\" + floor(3.7))\n"
        "  say(\"\" + floor(-3.2))\n"
        "  say(\"\" + ceil(3.2))\n"
        "  say(\"\" + ceil(-3.7))\n"
        "  say(\"\" + min(3, 5))\n"
        "  say(\"\" + max(3, 5))\n"
        "  r = random(10)\n"
        "  if (r >= 0 && r < 10) { say(\"rand\") }\n"
        "  if (time() > 1700000000) { say(\"time\") }\n"
        "  log(\"logged\")\n"
        "}\n"),
        "builtins script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 15 &&
              strcmp(M.say[0], "5") == 0 &&
              strcmp(M.say[1], "yes") == 0 &&
              strcmp(M.say[2], "no") == 0 &&
              strcmp(M.say[3], "ell") == 0 &&
              strcmp(M.say[4], "") == 0 &&
              strcmp(M.say[5], "hi") == 0 &&
              strcmp(M.say[6], "7") == 0 &&
              strcmp(M.say[7], "3") == 0 &&
              strcmp(M.say[8], "-4") == 0 &&
              strcmp(M.say[9], "4") == 0 &&
              strcmp(M.say[10], "-3") == 0 &&
              strcmp(M.say[11], "3") == 0 &&
              strcmp(M.say[12], "5") == 0 &&
              strcmp(M.say[13], "rand") == 0 &&
              strcmp(M.say[14], "time") == 0,
          "string + math builtins");
    check(M.nlog == 1 && strcmp(M.logs[0], "logged") == 0,
          "log builtin recorded");

    /* action builtins route through the host */
    m_reset();
    check(run(
        "on command(p, cmd) {\n"
        "  if (cmd == \"gift\") {\n"
        "    give(p, \"diamond_sword\", 2)\n"
        "    gamemode(p, 1)\n"
        "    teleport(p, 1.5, 64, -2.5)\n"
        "    setblock(3, 4, 5, \"stone\")\n"
        "    msg(p, \"done\")\n"
        "    kick(p, \"bye\")\n"
        "  }\n"
        "}\n"),
        "action script loads");
    conn *a = mkconn("ann", 0, 0, 0, 0, 1);
    slp_script_command(a, "gift");
    check(M.ncmd == 2 &&
              strcmp(M.cmd_txt[0], "give ann diamond_sword 2") == 0 &&
              strcmp(M.cmd_txt[1], "gamemode 1") == 0,
          "give/gamemode ride the command path");
    check(M.ntp == 1 && strcmp(M.tp[0].who, "ann") == 0 &&
              M.tp[0].x == 1.5 && M.tp[0].y == 64 && M.tp[0].z == -2.5,
          "teleport coordinates");
    check(M.nsb == 1 && M.sb[0].x == 3 && M.sb[0].y == 4 && M.sb[0].z == 5 &&
              strcmp(M.sb[0].name, "stone") == 0,
          "setblock coordinates + name");
    check(M.nmsg == 1 && strcmp(M.msg_txt[0], "done") == 0, "msg");
    check(M.nkick == 1 && strcmp(M.kick_who[0], "ann") == 0 &&
              strcmp(M.kick_txt[0], "bye") == 0,
          "kick");
    srv_clear();
}

static void test_events(void)
{
    /* handler order: multiple handlers for one event run in source order */
    m_reset();
    check(run(
        "on join(p) { say(\"first \" + p.name) }\n"
        "on join(p) { say(\"second \" + p.name) }\n"
        "on chat(p, m) { say(p.name + \" said \" + m) }\n"
        "on leave(p) { say(p.name + \" left\") }\n"),
        "multi-handler script loads");
    conn *a = mkconn("ann", 0, 0, 0, 0, 1);
    slp_script_join(a);
    check(M.nsay == 2 && strcmp(M.say[0], "first ann") == 0 &&
              strcmp(M.say[1], "second ann") == 0,
          "multiple join handlers run in source order");
    m_reset();
    slp_script_chat(a, "hello world");
    check(M.nsay == 1 && strcmp(M.say[0], "ann said hello world") == 0,
          "chat event passes the message");
    m_reset();
    slp_script_leave(a);
    check(M.nsay == 1 && strcmp(M.say[0], "ann left") == 0,
          "leave event");

    /* place/break: block name mapping + numeric fallback */
    m_reset();
    check(run(
        "on place(p, x, y, z, b) { say(\"place \" + b + \" at \" + x + \" \" + y + \" \" + z) }\n"
        "on break(p, x, y, z, b) { say(\"break \" + b) }\n"),
        "block-event script loads");
    conn *p = mkconn("ann", 0, 0, 0, 0, 1);
    slp_script_place(p, 1, 2, 3, 7);
    slp_script_break(p, 4, 5, 6, 999);
    check(M.nsay == 2 && strcmp(M.say[0], "place grass_block at 1 2 3") == 0 &&
              strcmp(M.say[1], "break block#999") == 0,
          "place/break pass coordinates + block names (with fallback)");

    /* command event: no leading slash, verbatim otherwise */
    m_reset();
    check(run("on command(p, c) { log(\"cmd:\" + c) }"),
          "command-event script loads");
    conn *b = mkconn("bob", 0, 0, 0, 0, 2);
    slp_script_command(b, "time set day");
    check(M.nlog == 1 && strcmp(M.logs[0], "cmd:time set day") == 0,
          "command event passes the command without the slash");

    /* tick timing: first call arms, <1s no fire, >=1s fires */
    m_reset();
    check(run("on tick() { say(\"t\") }"), "tick script loads");
    slp_script_tick(5000);
    check(M.nsay == 0, "tick: first call only arms the clock");
    slp_script_tick(5500);
    check(M.nsay == 0, "tick: <1000ms since last fire does not fire");
    slp_script_tick(6001);
    check(M.nsay == 1, "tick: >=1000ms fires");
    slp_script_tick(6500);
    check(M.nsay == 1, "tick: still inside the same second");
    slp_script_tick(7001);
    check(M.nsay == 2, "tick: fires again after another second");
    srv_clear();
}

static void test_misc(void)
{
    /* comments, semicolons, escapes, empty script, top-level init */
    m_reset();
    check(run("# hash comment\n"
              "// slash comment\n"
              "g = \"v\" + 1; # trailing\n"
              "on join(p) { say(g + \"\\t\\\"q\\\"\\\\n\") }\n"),
          "comment/escape script loads");
    conn *a = mkconn("ann", 0, 0, 0, 0, 1);
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "v1\t\"q\"\\n") == 0,
          "top-level init + escapes (\\t \\\" \\\\ keep literal n)");

    m_reset();
    check(run(""), "empty script loads");
    check(run("# only a comment\n"), "comment-only script loads");

    /* re-init wipes the previous script's handlers */
    m_reset();
    check(run("on join(p) { say(\"old\") }"), "old script loads");
    slp_script_join(a);
    check(M.nsay == 1, "old handler fired");
    m_reset();
    check(run("on join(p) { say(\"new\") }"), "new script loads");
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "new") == 0,
          "re-init replaces handlers");

    /* player fields: uuid format, id, gamemode */
    m_reset();
    check(run("on join(p) {\n"
              "  log(p.name)\n"
              "  log(\"\" + p.id)\n"
              "  log(\"\" + p.gamemode)\n"
              "  log(\"\" + p.x + \"/\" + p.y + \"/\" + p.z)\n"
              "  log(p.uuid)\n"
              "}\n"),
          "field script loads");
    conn *c = mkconn("carl", 1.5, 64, -2.5, 2, 42);
    slp_script_join(c);
    check(M.nlog == 5 &&
              strcmp(M.logs[0], "carl") == 0 &&
              strcmp(M.logs[1], "42") == 0 &&
              strcmp(M.logs[2], "2") == 0 &&
              strcmp(M.logs[3], "1.5/64/-2.5") == 0 &&
              strcmp(M.logs[4],
                     "10111213-1415-1617-1819-1a1b1c1d1e1f") == 0,
          "player fields incl. uuid 8-4-4-4-12 hex");

    /* file-based init: missing file is a clean false + log */
    m_reset();
    check(!slp_script_init(&SRV, "/nonexistent/nope.slp", &HOST),
          "missing script file fails init");
    check(strstr(lastlog(), "cannot open script file") != NULL,
          "missing-file error logged");
    srv_clear();
}

int main(void)
{
    memset(&SRV, 0, sizeof SRV);
    test_hooks_before_init();
    test_parse_errors();
    test_line_numbers();
    test_arith_strings();
    test_control_flow();
    test_functions();
    test_players_list();
    test_builtins();
    test_events();
    test_misc();
    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}