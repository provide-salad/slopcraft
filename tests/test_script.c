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
 * pool cap message shape), tick timing, error reporting with line
 * numbers, M12 hot reload (the reload() builtin's deferral and the
 * file transaction: re-read on edit, restore-on-failure), and M32
 * status claims (the on-status event's string-claim semantics: first
 * claim wins, non-strings/errors/over-cap fall open).
 *
 * Build & run:  make test   (or: gcc -std=c11 -D_GNU_SOURCE -Wall
 *   -Wextra -Wpedantic -Isrc -o /tmp/ts tests/test_script.c src/script.c
 *   && /tmp/ts)
 */
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <math.h>   /* fabs — the M19 experience float check */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h> /* stat/inode — the M13 cache fixture */
#include <unistd.h>   /* unlink — the M12 reload + M13 cache fixtures */

#include "net.h"
#include "script.h"
#include "slp_api.h"
#include "world.h" /* M14: the world's vertical bounds, so the mock
                    * get_block's out-of-world signal matches the real
                    * host exactly (constants only — world.c is not
                    * linked into this test) */

/* M12: the reload transaction is an api member — the unit test reaches
 * it through the same struct the plugin boundary exposes (the
 * Makefile compiles slp_api_v1 into this binary; it is no longer
 * unused data). */
extern const slp_api slp_api_v1;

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
    /* M17: teleport_face records the explicit yaw/pitch too */
    struct { const char *who; double x, y, z, yaw, pitch; } tpf[32];
    int  ntpf;
    /* M17b: spawn records type/position + the id the host returned */
    struct { int32_t type; double x, y, z; int32_t id; } sp[32];
    int  nsp;
    /* M39: spawn_orb records position/amount + the id the host handed
     * back; orb_reject forces the host-refusal path (the mock returns
     * -1) so the builtin's loud-error branch is covered. */
    struct { int32_t id; double x, y, z; int amount; } orb[32];
    int  norb;
    int  orb_reject;
    /* M18: command registration records name + description (copied —
     * script strings die with the per-load arena); dc_reject forces the
     * refusal path; nreset counts cmd_tree_reset calls (the mock's reset
     * also clears dc[], mirroring the real tree wipe) */
    struct { char name[64]; char desc[256]; } dc[32];
    int  ndc;
    int  dc_reject;
    int  nreset;
    /* M19: recipe registration records (copied — script strings die with
     * the per-load arena). rc_reject forces the refusal path; nrcreset
     * counts recipe_reset calls (the mock's reset also clears rc[],
     * mirroring the real registry wipe). One record per declared recipe;
     * the family-specific fields are filled by the matching mock. */
    struct {
        char  type[48];
        char  id[64];
        char  ing[256];   /* shapeless ingredient list / single ingredient */
        char  cells[256]; /* shaped grid string */
        char  res[32];
        int   category;
        int   count;
        int   width, height;
        bool  notif;
        float exp;
        int   cook;
    } rc[32];
    int  nrc;
    int  rc_reject;
    int  nrcreset;
    struct { int x, y, z; char name[64]; } sb[32];
    int  nsb;
    char logs[128][384];
    int  nlog;
    /* M8: the command port's host callbacks */
    char raw_who[32][17], raw_txt[32][256]; /* who "*" = broadcast */
    int  nraw;
    int64_t clk_daytime, clk_gametime;      /* the clock the mock serves */
    int  nset;
    int64_t last_set;
    struct { const char *who; int gm; } gma[32];
    int  ngma;
    struct { const char *who; char name[64]; int count; } gv[32];
    int  dgv;
    int  nreload;                  /* M12: request_reload calls */
    /* M14: the world-query mock — a tiny preset world. gb[] are edits;
     * any other in-bounds position reads gb_def. y outside the world's
     * vertical extent reads -1, the real host's out-of-world signal. */
    struct { int x, y, z; int state; } gb[32];
    int  ngb;
    int  gb_def;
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
/* M17: teleport_face — same shape as teleport plus the explicit
 * yaw/pitch the builtin passes through. */
static void m_teleport_face(conn *c, double x, double y, double z,
                            double yaw, double pitch)
{
    int i = mclamp(M.ntpf++);
    if (M.ntpf <= 32) {
        M.tpf[i].who = c->player_name;
        M.tpf[i].x = x; M.tpf[i].y = y; M.tpf[i].z = z;
        M.tpf[i].yaw = yaw; M.tpf[i].pitch = pitch;
    }
}
/* M17: the entity registry — walk the mock conns with the SAME
 * eligibility filter the real host uses (CONN_PLAY + joined + not
 * dead/closing), so the mock and the server agree on who exists. */
static conn *m_entity_find(net_server *s, int32_t entity_id)
{
    for (conn *o = s->conns; o; o = o->next) {
        if (o->state == CONN_PLAY && o->joined && !o->dead &&
            !o->closing && o->entity_id == entity_id)
            return o;
    }
    return NULL;
}
/* M17b: spawn — records type/position and hands back a fresh id from a
 * simple counter, so the builtin's return value is observable. The real
 * host allocates from next_entity_id; the mock just needs a number. */
static int32_t m_spawn_entity(net_server *s, int32_t type, double x,
                              double y, double z)
{
    (void)s;
    int32_t id = (int32_t)(100 + M.nsp);
    int i = mclamp(M.nsp++);
    if (M.nsp <= 32) {
        M.sp[i].type = type;
        M.sp[i].x = x; M.sp[i].y = y; M.sp[i].z = z;
        M.sp[i].id = id;
    }
    return id;
}
/* M39: spawn_orb — records position/amount and hands back a fresh id from
 * a simple counter (the mock serves 200 for the first), so the builtin's
 * return value is observable. orb_reject forces the host-refusal path.
 * Mirrors m_spawn_entity's shape. */
static int32_t m_spawn_orb(net_server *s, double x, double y, double z,
                           int amount)
{
    (void)s;
    if (M.orb_reject)
        return -1;
    int32_t id = (int32_t)(200 + M.norb);
    int i = mclamp(M.norb++);
    if (M.norb <= 32) {
        M.orb[i].id = id;
        M.orb[i].x = x; M.orb[i].y = y; M.orb[i].z = z;
        M.orb[i].amount = amount;
    }
    return id;
}
/* M18: command registration. The mock records name+description and
 * returns true; dc_reject forces the refusal path so the builtin's
 * loud-error branch is covered. cmd_tree_reset clears the recorded
 * tree (mirroring the real wipe) and counts the call. */
static bool m_declare_command(const char *name, const char *desc)
{
    if (M.dc_reject)
        return false;
    int i = mclamp(M.ndc++);
    if (M.ndc <= 32) {
        snprintf(M.dc[i].name, 64, "%s", name);
        snprintf(M.dc[i].desc, 256, "%s", desc);
    }
    return true;
}
static void m_cmd_tree_reset(void) { M.nreset++; M.ndc = 0; }
/* M19: the recipe mocks record what the builtin handed the host. They do
 * NOT re-implement the real host's name/range validation (that lives in
 * packets.c and is covered by the wire suite); rc_reject just forces the
 * builtin's loud-error branch. recipe_reset clears rc[] + counts, like
 * the real wipe. */
static bool m_declare_shapeless(const char *id, int category,
                                const char *ing, const char *res, int count)
{
    if (M.rc_reject) return false;
    int i = mclamp(M.nrc++);
    if (M.nrc <= 32) {
        snprintf(M.rc[i].type, 48, "minecraft:crafting_shapeless");
        snprintf(M.rc[i].id, 64, "%s", id);
        snprintf(M.rc[i].ing, 256, "%s", ing);
        snprintf(M.rc[i].res, 32, "%s", res);
        M.rc[i].category = category;
        M.rc[i].count = count;
    }
    return true;
}
static bool m_declare_shaped(const char *id, int category, const char *cells,
                             int width, int height, const char *res,
                             int count, bool notif)
{
    if (M.rc_reject) return false;
    int i = mclamp(M.nrc++);
    if (M.nrc <= 32) {
        snprintf(M.rc[i].type, 48, "minecraft:crafting_shaped");
        snprintf(M.rc[i].id, 64, "%s", id);
        snprintf(M.rc[i].cells, 256, "%s", cells);
        snprintf(M.rc[i].res, 32, "%s", res);
        M.rc[i].category = category;
        M.rc[i].count = count;
        M.rc[i].width = width;
        M.rc[i].height = height;
        M.rc[i].notif = notif;
    }
    return true;
}
static bool m_declare_smelting(const char *kind, const char *id, int category,
                               const char *ing, const char *res, int count,
                               float exp, int cook)
{
    if (M.rc_reject) return false;
    int i = mclamp(M.nrc++);
    if (M.nrc <= 32) {
        snprintf(M.rc[i].type, 48, "minecraft:%s", kind);
        snprintf(M.rc[i].id, 64, "%s", id);
        snprintf(M.rc[i].ing, 256, "%s", ing);
        snprintf(M.rc[i].res, 32, "%s", res);
        M.rc[i].category = category;
        M.rc[i].count = count;
        M.rc[i].exp = exp;
        M.rc[i].cook = cook;
    }
    return true;
}
static bool m_declare_stonecutting(const char *id, const char *ing,
                                   const char *res, int count)
{
    if (M.rc_reject) return false;
    int i = mclamp(M.nrc++);
    if (M.nrc <= 32) {
        snprintf(M.rc[i].type, 48, "minecraft:stonecutting");
        snprintf(M.rc[i].id, 64, "%s", id);
        snprintf(M.rc[i].ing, 256, "%s", ing);
        snprintf(M.rc[i].res, 32, "%s", res);
        M.rc[i].count = count;
    }
    return true;
}
static void m_recipe_reset(void) { M.nrcreset++; M.nrc = 0; }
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

/* M14: the world read path. Mirrors the real host: y outside the
 * world's vertical extent is -1 (script.c maps that to nil); an edit
 * in gb[] wins, everything else reads gb_def. */
static int m_get_block(int x, int y, int z)
{
    if (y < WORLD_MIN_Y || y >= WORLD_MAX_Y)
        return -1;
    for (int i = 0; i < M.ngb && i < 32; i++)
        if (M.gb[i].x == x && M.gb[i].y == y && M.gb[i].z == z)
            return M.gb[i].state;
    return M.gb_def;
}

/* --- M8: the command port's host callbacks --------------------------- */

static bool m_chat_raw(net_server *s, conn *dst, const char *component)
{
    (void)s;
    int i = mclamp(M.nraw++);
    if (M.nraw <= 32) {
        snprintf(M.raw_who[i], 17, "%s", dst ? dst->player_name : "*");
        snprintf(M.raw_txt[i], 256, "%s", component);
    }
    return true;
}
static int64_t m_time_daytime(void)  { return M.clk_daytime; }
static int64_t m_time_day(void)      { return M.clk_daytime / 24000; }
static int64_t m_time_gametime(void) { return M.clk_gametime; }
static bool m_time_set(net_server *s, int64_t ticks)
{
    (void)s;
    M.nset++;
    M.last_set = ticks;
    M.clk_daytime = ticks;
    return true;
}
static bool m_gamemode_apply(conn *c, int gm)
{
    int i = mclamp(M.ngma++);
    if (M.ngma <= 32) {
        M.gma[i].who = c->player_name;
        M.gma[i].gm = gm;
    }
    return true;
}
static int m_give_item(conn *t, const char *name, int count)
{
    int i = mclamp(M.dgv++);
    if (M.dgv <= 32) {
        M.gv[i].who = t->player_name;
        snprintf(M.gv[i].name, 64, "%s", name);
        M.gv[i].count = count;
    }
    return count; /* the mock always fits everything */
}
/* a 3-name registry; past-the-end is NULL (the out-of-range check) */
static int m_item_count(void) { return 3; }
static const char *m_item_name_at(int i)
{
    static const char *reg[3] = { "stone", "dirt", "diamond_sword" };
    if (i < 0 || i >= 3)
        return NULL;
    return reg[i];
}
static int m_max_players(void) { return 20; }
/* M12: record reload requests — the builtin asks, the host defers */
static void m_request_reload(void) { M.nreload++; }

static const slp_host HOST = {
    .log = m_log, .say = m_say, .msg = m_msg, .command = m_command,
    .teleport = m_teleport, .setblock = m_setblock, .kick = m_kick,
    .block_name = m_block_name,
    /* M8: the command port */
    .chat_raw = m_chat_raw, .time_daytime = m_time_daytime,
    .time_day = m_time_day, .time_gametime = m_time_gametime,
    .time_set = m_time_set, .gamemode_apply = m_gamemode_apply,
    .give_item = m_give_item, .item_count = m_item_count,
    .item_name_at = m_item_name_at, .max_players = m_max_players,
    .request_reload = m_request_reload, /* M12: hot reload */
    .get_block = m_get_block,           /* M14: world query */
    /* M17: entity registry + player control */
    .entity_find = m_entity_find,
    .teleport_face = m_teleport_face,
    /* M17b: non-player spawning */
    .spawn_entity = m_spawn_entity,
    /* M39: XP orb spawning */
    .spawn_orb = m_spawn_orb,
    /* M18: command registration */
    .declare_command = m_declare_command,
    .cmd_tree_reset = m_cmd_tree_reset,
    /* M19: recipe registration */
    .declare_shapeless = m_declare_shapeless,
    .declare_shaped = m_declare_shaped,
    .declare_smelting = m_declare_smelting,
    .declare_stonecutting = m_declare_stonecutting,
    .recipe_reset = m_recipe_reset,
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

/* M12 fixture helper: overwrite a file (the reload target) */
static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (!f) {
        printf("[FAIL] cannot write fixture %s\n", path);
        failures++;
        exit(1);
    }
    fputs(text, f);
    fclose(f);
}

/* M12: does ANY recorded log line contain `frag`? (the reload path
 * logs the parse error AND then "reload failed", so lastlog alone
 * misses the first) */
static bool log_has(const char *frag)
{
    for (int i = 0; i < M.nlog; i++)
        if (strstr(M.logs[i], frag) != NULL)
            return true;
    return false;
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
    check(slp_script_status() == NULL,
          "status hook claims nothing before init");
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

/*
 * Nested-loop control flow (M13 review regression). A `break`/`continue`
 * in the INNER loop must act on the inner loop only — the tree-walker's
 * SIG_BREAK/SIG_CONT are caught by the innermost loop. The VM compiles
 * break targets through a per-loop patch stack; an outer loop must not
 * re-point an inner loop's breaks at the OUTER exit. These three cases
 * pin that scoping on both engines.
 */
static void test_nested_loops(void)
{
    /* break in the inner loop exits ONLY the inner loop */
    m_reset();
    check(run(
        "on tick() {\n"
        "  i = 0\n"
        "  while (i < 3) {\n"
        "    i = i + 1\n"
        "    j = 0\n"
        "    while (j < 3) {\n"
        "      j = j + 1\n"
        "      if (j == 2) { break }\n"
        "      say(\"inner\" + j)\n"
        "    }\n"
        "    say(\"after\" + i)\n"
        "  }\n"
        "  say(\"done\")\n"
        "}\n"),
        "nested-break script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 7 &&
              strcmp(M.say[0], "inner1") == 0 &&
              strcmp(M.say[1], "after1") == 0 &&
              strcmp(M.say[2], "inner1") == 0 &&
              strcmp(M.say[3], "after2") == 0 &&
              strcmp(M.say[4], "inner1") == 0 &&
              strcmp(M.say[5], "after3") == 0 &&
              strcmp(M.say[6], "done") == 0,
          "break in inner loop exits only the inner loop");
    check(M.nlog == 0, "nested break: no errors");

    /* continue in the inner loop skips only the inner iteration */
    m_reset();
    check(run(
        "on tick() {\n"
        "  i = 0\n"
        "  while (i < 2) {\n"
        "    i = i + 1\n"
        "    j = 0\n"
        "    while (j < 3) {\n"
        "      j = j + 1\n"
        "      if (j == 1) { continue }\n"
        "      say(\"c\" + i + j)\n"
        "    }\n"
        "  }\n"
        "}\n"),
        "nested-continue script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    /* i=1: j=1 cont, j=2 -> c12, j=3 -> c13; i=2: j=1 cont, c22, c23 */
    check(M.nsay == 4 &&
              strcmp(M.say[0], "c12") == 0 &&
              strcmp(M.say[1], "c13") == 0 &&
              strcmp(M.say[2], "c22") == 0 &&
              strcmp(M.say[3], "c23") == 0,
          "continue in inner loop skips only the inner iteration");
    check(M.nlog == 0, "nested continue: no errors");

    /* return in the inner loop exits the FUNCTION (not just the loop) */
    m_reset();
    check(run(
        "fn f() {\n"
        "  i = 0\n"
        "  while (i < 3) {\n"
        "    i = i + 1\n"
        "    j = 0\n"
        "    while (j < 3) {\n"
        "      j = j + 1\n"
        "      if (j == 2) { return \"ret\" + i }\n"
        "    }\n"
        "  }\n"
        "  return \"noreturn\"\n"
        "}\n"
        "on tick() { say(f()) }\n"),
        "nested-return script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 1 && strcmp(M.say[0], "ret1") == 0,
          "return in inner loop exits the function");
    check(M.nlog == 0, "nested return: no errors");
}

/*
 * M13 review regression: large-argument call packing. The VM packs the
 * argument count into the HIGH byte of the 32-bit instruction arg (the
 * callee index in the low 24). For counts >= 128 the top bit is set, so
 * a signed pack (`nargs << 24`) overflows and an arithmetic `arg >> 24`
 * decode yields a NEGATIVE count — vstack_take would then corrupt the
 * stack before the arity check. The tree-walker accepts these counts
 * (arena-backed arg list) and reports the true arity, so the VM must
 * match. This pins unsigned pack/unpack across the whole 0..255 range.
 */
static void test_large_call_args(void)
{
    char src[512];
    int n = snprintf(src, sizeof src,
                     "fn f(a, b) { return a }\non tick() { f(");
    for (int i = 0; i < 128; i++)
        n += snprintf(src + n, sizeof src - (size_t)n, "%s1", i ? "," : "");
    n += snprintf(src + n, sizeof src - (size_t)n, ")}\n");
    m_reset();
    check(run(src), "large-call script loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(strstr(lastlog(), "got 128") != NULL,
          "128-arg call reports the true arity count (not a negative)");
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
    check(M.ncmd == 0 && M.dgv == 1 &&
              strcmp(M.gv[0].who, "ann") == 0 &&
              strcmp(M.gv[0].name, "diamond_sword") == 0 &&
              M.gv[0].count == 2 && M.ngma == 1 &&
              strcmp(M.gma[0].who, "ann") == 0 && M.gma[0].gm == 1,
          "give/gamemode ride the cores directly (M10)");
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

/* M14: getBlock(x, y, z) — the world read path. The mock world has one
 * edit; everything else in bounds reads gb_def; out-of-bounds y reads
 * -1, which script.c maps to nil. Runs on BOTH engines (shared
 * BUILTINS table), so this is the tree-walker/VM oracle for the
 * callback. */
static void test_getblock(void)
{
    /* a known state -> the registry name */
    m_reset();
    M.gb[0].x = 0; M.gb[0].y = 64; M.gb[0].z = 0; M.gb[0].state = 7;
    M.ngb = 1;
    check(run("on tick() { say(getBlock(0, 64, 0)) }"), "getBlock loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 1 && strcmp(M.say[0], "grass_block") == 0,
          "getBlock: known state -> registry name");

    /* an unknown state -> the "block#<id>" fallback */
    m_reset();
    M.gb_def = 1; /* stone: not in the mock registry */
    check(run("on tick() { say(getBlock(0, 10, 0)) }"), "getBlock loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 1 && strcmp(M.say[0], "block#1") == 0,
          "getBlock: unknown state -> block#<id> fallback");

    /* out-of-world y -> nil (the host's -1 signal) */
    m_reset();
    check(run("on tick() {\n"
              "  if (getBlock(0, 400, 0) == nil) { say(\"nil\") }\n"
              "  else { say(\"notnil\") }\n"
              "}"), "getBlock nil-case loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 1 && strcmp(M.say[0], "nil") == 0,
          "getBlock: y outside the world -> nil");

    /* the read path is edit-over-generator: an edit wins, the rest
     * reads gb_def */
    m_reset();
    M.gb_def = 10; /* unknown -> block#10 */
    M.gb[0].x = 5; M.gb[0].y = 20; M.gb[0].z = -3; M.gb[0].state = 7;
    M.ngb = 1;
    check(run("on tick() {\n"
              "  say(getBlock(5, 20, -3))\n"
              "  say(getBlock(9, 20, -3))\n"
              "}"), "getBlock edit/default loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 2 && strcmp(M.say[0], "grass_block") == 0 &&
              strcmp(M.say[1], "block#10") == 0,
          "getBlock: edit wins, gb_def for the rest");

    /* argument errors: type, wholeness, int32 range, arity */
    struct { const char *src; const char *frag; const char *what; } t[] = {
        { "on tick() { say(getBlock(\"a\", 64, 0)) }",
          "must be a number", "getBlock non-number" },
        { "on tick() { say(getBlock(1.5, 64, 0)) }",
          "must be a whole number", "getBlock non-whole" },
        { "on tick() { say(getBlock(100000 * 100000, 64, 0)) }",
          "out of int32 range", "getBlock int32 range" },
        { "on tick() { say(getBlock(1, 2)) }",
          "getBlock takes 3 argument(s)", "getBlock arity" },
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        m_reset();
        check(run(t[i].src), "getBlock error-case loads");
        slp_script_tick(0);
        slp_script_tick(1000);
        check(strstr(lastlog(), t[i].frag) != NULL, t[i].what);
    }
    srv_clear();
}

/* M17: entity registry + player control. entity(id) resolves a live
 * joined conn by its AddPlayer id (nil when none carries it); the
 * resolved player reads its fields (including the new yaw/pitch);
 * teleport_face routes explicit yaw/pitch through the host. Runs on
 * BOTH engines (shared BUILTINS table) — the tree-walker/VM oracle. */
static void test_m17_entity(void)
{
    /* two conns with distinct entity ids — the registry has two
     * entries; ann carries a facing so the yaw/pitch fields read */
    m_reset();
    conn *a = mkconn("ann", 0, 64, 0, 0, 1);
    conn *b = mkconn("bob", 10, 64, 10, 1, 2);
    a->yaw = 90; a->pitch = -45;

    /* entity(id) resolves the player and its fields read through */
    check(run(
        "on command(p, cmd) {\n"
        "  if (cmd == \"look\") {\n"
        "    say(entity(p.id).name)\n"
        "    say(entity(2).name)\n"
        "    say(entity(p.id).yaw)\n"
        "    say(entity(p.id).pitch)\n"
        "  }\n"
        "}\n"), "M17 registry script loads");
    slp_script_command(a, "look");
    check(M.nsay == 4 &&
              strcmp(M.say[0], "ann") == 0 &&
              strcmp(M.say[1], "bob") == 0 &&
              strcmp(M.say[2], "90") == 0 &&
              strcmp(M.say[3], "-45") == 0,
          "entity(id) resolves + yaw/pitch fields read");

    /* entity(p.id) == p — the registry hands back the SAME conn the
     * handler holds (pointer equality): registry and players agree */
    m_reset();
    check(run("on command(p, cmd) {\n"
              "  if (entity(p.id) == p) { say(\"self\") }\n"
              "}"), "M17 self-lookup loads");
    slp_script_command(a, "x");
    check(M.nsay == 1 && strcmp(M.say[0], "self") == 0,
          "entity(p.id) == p (same conn)");

    /* eligibility: a conn that is NOT joined is not in the registry */
    m_reset();
    conn *g = mkconn("ghost", 0, 64, 0, 0, 3);
    g->joined = false;
    check(run("on tick() {\n"
              "  if (entity(3) == nil) { say(\"nil\") }\n"
              "  else { say(\"notnil\") }\n"
              "}"), "M17 eligibility loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 1 && strcmp(M.say[0], "nil") == 0,
          "entity: unjoined conn is not in the registry");

    /* unknown id -> nil */
    m_reset();
    check(run("on tick() {\n"
              "  if (entity(999) == nil) { say(\"nil\") }\n"
              "  else { say(\"notnil\") }\n"
              "}"), "M17 nil-case loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(M.nsay == 1 && strcmp(M.say[0], "nil") == 0,
          "entity(unknown) -> nil");

    /* teleport_face records x/y/z/yaw/pitch through the host */
    m_reset();
    check(run("on command(p, cmd) {\n"
              "  if (cmd == \"face\") {\n"
              "    teleport_face(p, 1.5, 64, -2.5, 90, -45)\n"
              "  }\n"
              "}"), "M17 teleport_face loads");
    slp_script_command(b, "face");
    check(M.ntpf == 1 && strcmp(M.tpf[0].who, "bob") == 0 &&
              M.tpf[0].x == 1.5 && M.tpf[0].y == 64 && M.tpf[0].z == -2.5 &&
              M.tpf[0].yaw == 90 && M.tpf[0].pitch == -45,
          "teleport_face records coords + yaw/pitch");

    /* argument errors: entity id type/wholeness/range/arity (all in a
     * tick context — entity needs no player), teleport_face first-arg
     * type (a string literal is a valid expression, arity 6 holds) */
    struct { const char *src; const char *frag; const char *what; } t[] = {
        { "on tick() { entity(\"a\") }", "must be a number",
          "entity non-number" },
        { "on tick() { entity(1.5) }", "must be a whole number",
          "entity non-whole" },
        { "on tick() { entity(-1) }", "id must be 0-2147483647",
          "entity negative" },
        { "on tick() { entity(100000 * 100000) }", "id must be 0-2147483647",
          "entity int32 range" },
        { "on tick() { entity(1, 2) }", "entity takes 1 argument(s)",
          "entity arity" },
        { "on tick() { teleport_face(\"x\", 0, 64, 0, 0, 0) }",
          "expected a player", "teleport_face non-player" },
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        m_reset();
        check(run(t[i].src), "M17 error-case loads");
        slp_script_tick(0);
        slp_script_tick(1000);
        check(strstr(lastlog(), t[i].frag) != NULL, t[i].what);
    }

    /* teleport_face arity: 5 args where 6 are required. p is a valid
     * player expression, so the arity check (not a type error) fires */
    m_reset();
    check(run("on command(p, cmd) {\n"
              "  teleport_face(p, 0, 64, 0, 0)\n"
              "}"), "M17 teleport_face arity loads");
    slp_script_command(a, "x");
    check(strstr(lastlog(), "teleport_face takes 6 argument(s)") != NULL,
          "teleport_face arity");

    srv_clear();
}

/*
 * M17b: spawn(type, x, y, z) routes through the host and returns the
 * entity id the host handed back; argument errors fire loudly. Runs on
 * BOTH engines (shared BUILTINS table) — the tree-walker/VM oracle.
 */
static void test_m17b_spawn(void)
{
    /* spawn records type/position through the host; the builtin returns
     * the id the host handed back (the mock serves 100 for the first) */
    m_reset();
    conn *a = mkconn("ann", 0, 64, 0, 0, 1);
    check(run(
        "on command(p, cmd) {\n"
        "  if (cmd == \"go\") {\n"
        "    say(spawn(18, 1.5, 64, -2.5))\n"
        "  }\n"
        "}"), "M17b spawn loads");
    slp_script_command(a, "go");
    check(M.nsp == 1 && M.sp[0].type == 18 &&
              M.sp[0].x == 1.5 && M.sp[0].y == 64 && M.sp[0].z == -2.5 &&
              M.sp[0].id == 100 && strcmp(M.say[0], "100") == 0,
          "spawn records type/position + returns the id");

    /* argument errors: type/position types, wholeness, range, arity */
    struct { const char *src; const char *frag; const char *what; } t[] = {
        { "on tick() { spawn(\"a\", 0, 64, 0) }", "must be a number",
          "spawn non-number type" },
        { "on tick() { spawn(1.5, 0, 64, 0) }", "must be a whole number",
          "spawn non-whole type" },
        { "on tick() { spawn(-1, 0, 64, 0) }", "type must be 0-2147483647",
          "spawn negative type" },
        { "on tick() { spawn(100000 * 100000, 0, 64, 0) }",
          "type must be 0-2147483647", "spawn type int32 range" },
        { "on tick() { spawn(1, \"x\", 64, 0) }", "must be a number",
          "spawn non-number x" },
        { "on tick() { spawn(1, 0, 64) }", "spawn takes 4 argument(s)",
          "spawn arity" },
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        m_reset();
        check(run(t[i].src), "M17b error-case loads");
        slp_script_tick(0);
        slp_script_tick(1000);
        check(strstr(lastlog(), t[i].frag) != NULL, t[i].what);
    }

    srv_clear();
}

/*
 * M39 / roadmap #12: spawn_orb(x, y, z, amount) — the XP-orb builtin.
 * The mock host records position/amount and serves a fresh id; the
 * builtin returns it. Covers: the happy path, the host-refusal branch
 * (orb_reject -> -1 -> loud error), and the argument-validation errors
 * (types, wholeness, the 1..32767 i16-count range, arity).
 */
static void test_m39_spawn_orb(void)
{
    /* happy path: spawn_orb records position/amount through the host;
     * the builtin returns the id the host handed back (mock: 200 first) */
    m_reset();
    conn *a = mkconn("ann", 0, 64, 0, 0, 1);
    check(run(
        "on command(p, cmd) {\n"
        "  if (cmd == \"go\") {\n"
        "    say(spawn_orb(1.5, 64, -2.5, 5))\n"
        "  }\n"
        "}"), "M39 spawn_orb loads");
    slp_script_command(a, "go");
    check(M.norb == 1 && M.orb[0].x == 1.5 && M.orb[0].y == 64 &&
              M.orb[0].z == -2.5 && M.orb[0].amount == 5 &&
              M.orb[0].id == 200 && strcmp(M.say[0], "200") == 0,
          "spawn_orb records position/amount + returns the id");

    /* host refusal: orb_reject -> the mock returns -1 -> the builtin
     * turns it into a loud error (the same convention as spawn()) */
    m_reset();
    M.orb_reject = 1;
    check(run("on tick() { spawn_orb(0, 64, 0, 1) }"), "M39 reject loads");
    slp_script_tick(0);
    slp_script_tick(1000);
    check(strstr(lastlog(), "the host refused the spawn") != NULL,
          "spawn_orb host refusal is loud");

    /* argument errors: types, wholeness, the i16-count range, arity */
    struct { const char *src; const char *frag; const char *what; } t[] = {
        { "on tick() { spawn_orb(\"a\", 0, 0, 1) }", "must be a number",
          "spawn_orb non-number x" },
        { "on tick() { spawn_orb(0, 64, 0, \"x\") }", "must be a number",
          "spawn_orb non-number amount" },
        { "on tick() { spawn_orb(0, 64, 0, 1.5) }", "must be a whole number",
          "spawn_orb non-whole amount" },
        { "on tick() { spawn_orb(0, 64, 0, 0) }", "amount must be 1-32767",
          "spawn_orb amount zero" },
        { "on tick() { spawn_orb(0, 64, 0, 40000) }", "amount must be 1-32767",
          "spawn_orb amount over i16" },
        { "on tick() { spawn_orb(0, 64, 0) }", "spawn_orb takes 4 argument(s)",
          "spawn_orb arity" },
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        m_reset();
        check(run(t[i].src), "M39 error-case loads");
        slp_script_tick(0);
        slp_script_tick(1000);
        check(strstr(lastlog(), t[i].frag) != NULL, t[i].what);
    }

    srv_clear();
}

/*
 * M18: declare_command(name, description) registers through the host,
 * and init_mem wipes the command tree BEFORE top-level code re-runs
 * (so a reload never stacks the old script's commands on the new
 * one's). Argument errors and host refusals fire loudly. Runs on BOTH
 * engines (shared BUILTINS table) — the tree-walker/VM oracle.
 */
static void test_m18_declare(void)
{
    /* top-level declare_command records name + description through the
     * host; nreset counts the init_mem tree wipe that precedes the
     * top-level run */
    m_reset();
    check(run("declare_command(\"slopo\", \"A slopcraft command\")\n"),
          "M18 declare_command loads");
    check(M.ndc == 1 &&
              strcmp(M.dc[0].name, "slopo") == 0 &&
              strcmp(M.dc[0].desc, "A slopcraft command") == 0,
          "declare_command records name + description");
    check(M.nreset == 1, "init_mem wiped the tree before top-level ran");

    /* every (re)load wipes the tree first — a reload must not stack the
     * old script's commands on top of the new one's */
    m_reset();
    check(run("declare_command(\"a\", \"x\")"), "first load declares a");
    check(M.ndc == 1 && strcmp(M.dc[0].name, "a") == 0, "a is recorded");
    check(run("declare_command(\"b\", \"y\")"), "second load declares b");
    check(M.ndc == 1 && strcmp(M.dc[0].name, "b") == 0,
          "the reload wiped the tree — only b remains, not stacked");

    /* argument errors: each fails the load loudly */
    struct { const char *src; const char *frag; const char *what; } t[] = {
        { "declare_command(\"a\")",
          "declare_command takes 2 argument(s)", "arity" },
        { "declare_command(1, \"b\")",
          "argument 1 must be a string", "non-string name" },
        { "declare_command(\"a\", 2)",
          "argument 2 must be a string", "non-string description" },
        { "declare_command(\"\", \"b\")",
          "name must not be empty", "empty name" },
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        m_reset();
        check(!run(t[i].src), "M18 error-case fails the load");
        check(strstr(lastlog(), t[i].frag) != NULL, t[i].what);
    }

    /* a host refusal (false) aborts the load loudly */
    m_reset();
    M.dc_reject = 1;
    check(!run("declare_command(\"a\", \"x\")"), "refusal fails the load");
    check(strstr(lastlog(), "the host refused") != NULL,
          "host refusal raises a loud script error");

    srv_clear();
}

/*
 * M19: the declare_* recipe builtins register through the host, and
 * init_mem wipes the recipe registry BEFORE top-level code re-runs (so a
 * reload never stacks the old script's recipes). The mock records what the
 * builtin handed the host; the real host's name/range validation lives in
 * packets.c and is covered by the wire suite. Argument errors and host
 * refusals fire loudly. Runs on BOTH engines (shared BUILTINS table) —
 * the tree-walker/VM oracle.
 */
static void test_m19_declare(void)
{
    /* declare_shapeless records type + id + ingredients + result + count */
    m_reset();
    check(run("declare_shapeless(\"slopo_recipe\", 0, \"stone dirt\", "
              "\"stone\", 2)\n"),
          "M19 declare_shapeless loads");
    check(M.nrc == 1 && M.nrcreset == 1 &&
              strcmp(M.rc[0].type, "minecraft:crafting_shapeless") == 0 &&
              strcmp(M.rc[0].id, "slopo_recipe") == 0 &&
              strcmp(M.rc[0].ing, "stone dirt") == 0 &&
              strcmp(M.rc[0].res, "stone") == 0 &&
              M.rc[0].category == 0 && M.rc[0].count == 2,
          "declare_shapeless records its fields; init_mem wiped the "
          "registry first");

    /* declare_shaped records the grid + width/height + notification */
    m_reset();
    check(run("declare_shaped(\"sloop_grid\", 1, \"stone stone stone stone\", "
              "2, 2, \"cobblestone\", 1, true)\n"),
          "M19 declare_shaped loads");
    check(M.nrc == 1 &&
              strcmp(M.rc[0].type, "minecraft:crafting_shaped") == 0 &&
              strcmp(M.rc[0].cells, "stone stone stone stone") == 0 &&
              M.rc[0].width == 2 && M.rc[0].height == 2 &&
              M.rc[0].notif == true && M.rc[0].count == 1 &&
              M.rc[0].category == 1,
          "declare_shaped records grid + dims + notification");

    /* declare_smelting records kind-prefixed type + experience + cookTime */
    m_reset();
    check(run("declare_smelting(\"smelting\", \"sloop_glass\", 2, \"sand\", "
              "\"glass\", 1, 0.7, 100)\n"),
          "M19 declare_smelting loads");
    check(M.nrc == 1 &&
              strcmp(M.rc[0].type, "minecraft:smelting") == 0 &&
              strcmp(M.rc[0].ing, "sand") == 0 &&
              strcmp(M.rc[0].res, "glass") == 0 &&
              fabs(M.rc[0].exp - (float)0.7) < 1e-6 &&
              M.rc[0].cook == 100 && M.rc[0].category == 2,
          "declare_smelting records kind + experience + cook time");

    /* declare_stonecutting records type + ingredient + result */
    m_reset();
    check(run("declare_stonecutting(\"sloop_slab\", \"stone\", \"cobblestone\", "
              "2)\n"),
          "M19 declare_stonecutting loads");
    check(M.nrc == 1 &&
              strcmp(M.rc[0].type, "minecraft:stonecutting") == 0 &&
              strcmp(M.rc[0].ing, "stone") == 0 &&
              strcmp(M.rc[0].res, "cobblestone") == 0 &&
              M.rc[0].count == 2,
          "declare_stonecutting records its fields");

    /* every (re)load wipes the registry first — a reload must not stack */
    m_reset();
    check(run("declare_shapeless(\"a\", 0, \"stone\", \"stone\", 1)"),
          "first load declares a");
    check(M.nrc == 1 && strcmp(M.rc[0].id, "a") == 0, "a is recorded");
    check(run("declare_shapeless(\"b\", 0, \"stone\", \"stone\", 1)"),
          "second load declares b");
    check(M.nrc == 1 && strcmp(M.rc[0].id, "b") == 0,
          "the reload wiped the registry — only b remains, not stacked");

    /* argument errors: each fails the load loudly */
    struct { const char *src; const char *frag; const char *what; } t[] = {
        { "declare_shapeless(\"a\", 0, \"b\", \"c\")",
          "declare_shapeless takes 5 argument(s)", "shapeless arity" },
        { "declare_shapeless(1, 0, \"b\", \"c\", 1)",
          "argument 1 must be a string", "shapeless non-string id" },
        { "declare_shapeless(\"a\", \"x\", \"b\", \"c\", 1)",
          "argument 2 must be a number", "shapeless non-number category" },
        { "declare_shapeless(\"a\", 0, \"b\", 2, 1)",
          "argument 4 must be a string", "shapeless non-string result" },
        { "declare_shapeless(\"a\", 1.5, \"b\", \"c\", 1)",
          "argument 2 must be a whole number", "shapeless fractional category" },
        { "declare_shaped(\"a\", 0, \"b\", 1, 1, \"c\", 1)",
          "declare_shaped takes 8 argument(s)", "shaped arity" },
        { "declare_shaped(\"a\", 0, \"b\", 1, 1, \"c\", 1, \"x\")",
          "argument 8 must be a boolean", "shaped non-bool notification" },
        { "declare_smelting(1, \"a\", 0, \"b\", \"c\", 1, 0.5, 100)",
          "argument 1 must be a string", "smelting non-string kind" },
        { "declare_smelting(\"smelting\", \"a\", 0, \"b\", \"c\", 1, 0.5)",
          "declare_smelting takes 8 argument(s)", "smelting arity" },
        { "declare_stonecutting(\"a\", \"b\", \"c\")",
          "declare_stonecutting takes 4 argument(s)", "stonecutting arity" },
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        m_reset();
        check(!run(t[i].src), "M19 error-case fails the load");
        check(strstr(lastlog(), t[i].frag) != NULL, t[i].what);
    }

    /* a host refusal (false) aborts the load loudly */
    m_reset();
    M.rc_reject = 1;
    check(!run("declare_shapeless(\"a\", 0, \"stone\", \"stone\", 1)"),
          "refusal fails the load");
    check(strstr(lastlog(), "the host refused") != NULL,
          "host refusal raises a loud script error");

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

/* M16: the chunk_load event — dispatch args, strict arity, multi-handler
 * order, and fail-open on a handler error. */
static void test_chunk_load(void)
{
    /* dispatch: (player, x, z) — chunk coords, negatives included */
    m_reset();
    check(run("on chunk_load(p, x, z) { say(p.name + \" \" + x + \" \" + z) }"),
          "chunk_load script loads");
    conn *a = mkconn("ann", 0, 0, 0, 0, 1);
    slp_script_chunk_load(a, 3, -5);
    check(M.nsay == 1 && strcmp(M.say[0], "ann 3 -5") == 0,
          "chunk_load passes the player and chunk coords");

    /* multiple handlers run in source order */
    m_reset();
    check(run("on chunk_load(p, x, z) { say(\"first \" + x) }\n"
              "on chunk_load(p, x, z) { say(\"second \" + z) }"),
          "multi-handler chunk_load script loads");
    slp_script_chunk_load(a, 7, -2);
    check(M.nsay == 2 && strcmp(M.say[0], "first 7") == 0 &&
              strcmp(M.say[1], "second -2") == 0,
          "chunk_load handlers run in source order");

    /* strict arity: the parser refuses a wrong parameter count, like
     * every other event (SLP_EVENTS says chunk_load takes 3) */
    m_reset();
    check(!run("on chunk_load(p, x) { say(x) }"),
          "chunk_load with 2 params is a parse error");
    check(strstr(lastlog(), "chunk_load") != NULL &&
          strstr(lastlog(), "3 argument") != NULL,
          "the arity error names chunk_load and its 3 args");
    m_reset();
    check(!run("on chunk_load(p, x, z, w) { say(x) }"),
          "chunk_load with 4 params is a parse error");

    /* fail-open: a handler error is logged and the dispatch aborts
     * without propagating — the streaming loop keeps going */
    m_reset();
    check(run("on chunk_load(p, x, z) { log(split(\"a b\")[7][0]) }\n"
              "on chunk_load(p, x, z) { say(\"never runs\") }"),
          "erroring chunk_load script loads");
    slp_script_chunk_load(a, 1, 1);
    check(M.nsay == 0, "fail-open: the handler after the error never ran");
    check(M.nlog == 1 && strstr(M.logs[0], "out of range") != NULL,
          "fail-open: the error was reported");

    /* no handler subscribed: the hook is a no-op (no script loaded
     * at all is the pre-M16 contract — this covers the loaded-but-
     * unsubscribed case) */
    m_reset();
    check(run("on join(p) { say(p.name) }"), "join-only script loads");
    slp_script_chunk_load(a, 0, 0);
    check(M.nsay == 0, "chunk_load with no handler is a no-op");
    srv_clear();
}

static void test_m32_status(void)
{
    /* M32: the status event — the FIRST handler returning a STRING
     * claims the server-list status response; everything else (nil,
     * non-strings, errors, no script, no handler) claims nothing and
     * falls open to the built-in default the bridge serves. Runs on
     * BOTH engines (tree-walker + VM) — the claim machinery lives in
     * dispatch, backend-agnostic. */
    conn *a = mkconn("stat", 0, 0, 0, 0, 1);
    const char *claim;

    /* a loaded script with NO status handler claims nothing */
    m_reset();
    check(run("on join(p) { say(\"hi\") }"), "script without status loads");
    check(slp_script_status() == NULL, "no status handler -> no claim");
    check(M.nlog == 0, "no handler ran");

    /* a string claim is returned verbatim (the buffer survives the
     * dispatch's arena reset — static storage) */
    m_reset();
    check(run("on status() { return \"{\\\"motd\\\":\\\"x\\\"}\" }"),
          "claim handler loads");
    claim = slp_script_status();
    check(claim != NULL && strcmp(claim, "{\"motd\":\"x\"}") == 0,
          "string return claims the JSON verbatim");

    /* non-string returns do not claim: true, numbers, nil */
    m_reset();
    check(run("on status() { return true }"), "true handler loads");
    check(slp_script_status() == NULL, "true does not claim");
    m_reset();
    check(run("on status() { return 42 }"), "number handler loads");
    check(slp_script_status() == NULL, "number does not claim");
    m_reset();
    check(run("on status() { }"), "nil handler loads");
    check(slp_script_status() == NULL, "nil does not claim");

    /* the first claim stands: a later handler's string never
     * overwrites it (both handlers still run — source order) */
    m_reset();
    check(run("on status() { return \"first\" }\n"
              "on status() { log(\"second ran\"); return \"second\" }"),
          "two claim handlers load");
    claim = slp_script_status();
    check(claim != NULL && strcmp(claim, "first") == 0,
          "first string claim wins");
    check(M.nlog == 1, "the later handler still ran");

    /* an error AFTER a claim: the claim stands (command semantics) */
    m_reset();
    check(run("on status() { return \"stands\" }\n"
              "on status() { log(split(\"a b\")[7][0]) }"),
          "error-after-claim script loads");
    claim = slp_script_status();
    check(claim != NULL && strcmp(claim, "stands") == 0,
          "claim survives a later error");
    check(M.nlog == 1 && strstr(M.logs[0], "out of range") != NULL,
          "the later handler's error was reported");

    /* an error BEFORE any claim: fail-open — no claim */
    m_reset();
    check(run("on status() { log(split(\"a b\")[7][0]) }\n"
              "on status() { return \"never reached\" }"),
          "error-before-claim script loads");
    check(slp_script_status() == NULL, "error aborts before the claim");
    check(M.nlog == 1 && strstr(M.logs[0], "out of range") != NULL,
          "fail-open: only the erroring handler ran");

    /* an over-cap claim is refused with a log — never truncated onto
     * the wire (the cap is SLP_STATUS_CLAIM_CAP, script.h) */
    {
        char *longstr = malloc(SLP_STATUS_CLAIM_CAP + 2);
        char *src = malloc(SLP_STATUS_CLAIM_CAP + 32);
        if (!longstr || !src) {
            printf("[FAIL] out of memory allocating the M32 fixtures\n");
            failures++;
        } else {
            memset(longstr, 'x', SLP_STATUS_CLAIM_CAP + 1);
            longstr[SLP_STATUS_CLAIM_CAP + 1] = '\0';
            snprintf(src, SLP_STATUS_CLAIM_CAP + 32,
                     "on status() { return \"%s\" }", longstr);
            m_reset();
            check(run(src), "over-cap claim script loads");
            check(slp_script_status() == NULL, "over-cap claim is refused");
            check(M.nlog == 1 && strstr(M.logs[0], "not claimed") != NULL,
                  "the refusal is logged");
        }
        free(src);
        free(longstr);
    }

    /* each request claims fresh: a claim never leaks forward into a
     * later script that has no status handler */
    m_reset();
    check(run("on status() { return \"A\" }"), "claimer loads");
    check(slp_script_status() != NULL, "first request claims");
    m_reset();
    check(run("on join(p) { say(\"x\") }"), "script without status reloads");
    check(slp_script_status() == NULL,
          "a reload without a status handler claims nothing");

    srv_clear();
}

static void test_m8_commands(void)
{
    /* ---- claim semantics: slp_script_command returns whether a
     * handler took the command (strict boolean true only) ---- */
    conn *a = mkconn("ann", 0, 0, 0, 0, 1);

    /* implicit nil return (no return statement) does not claim */
    m_reset();
    check(run("on command(p, c) { log(\"seen \" + c) }"),
          "nil handler loads");
    check(!slp_script_command(a, "help"), "nil return does not claim");
    check(M.nlog == 1, "handler still ran");

    /* false, 0 and "" do not claim — only the boolean true does */
    m_reset();
    check(run("on command(p, c) { return false }"), "false handler loads");
    check(!slp_script_command(a, "help"), "false does not claim");
    m_reset();
    check(run("on command(p, c) { return 0 }"), "0 handler loads");
    check(!slp_script_command(a, "help"), "0 does not claim");
    m_reset();
    check(run("on command(p, c) { return \"\" }"), "\"\" handler loads");
    check(!slp_script_command(a, "help"), "\"\" does not claim");

    /* boolean true claims; a branch that falls through does not */
    m_reset();
    check(run("on command(p, c) { if (c == \"list\") { return true } }"),
          "claim handler loads");
    check(slp_script_command(a, "list"), "true claims");
    check(!slp_script_command(a, "help"), "non-matching branch falls through");

    /* every handler runs in source order; a later true still claims */
    m_reset();
    check(run("on command(p, c) { log(\"h1\") }\n"
              "on command(p, c) { log(\"h2\"); return true }"),
          "two handlers load");
    check(slp_script_command(a, "list"), "later handler claims");
    check(M.nlog == 2, "both handlers ran");

    /* an error AFTER a claim: the claim stands (the built-in is only
     * skipped when somebody positively claimed — never re-run a
     * command another handler already handled) */
    m_reset();
    check(run("on command(p, c) { return true }\n"
              "on command(p, c) { log(split(\"a b\")[7][0]) }"),
          "error-after-claim script loads");
    check(slp_script_command(a, "list"), "claim survives a later error");
    check(M.nlog == 1 && strstr(M.logs[0], "out of range") != NULL,
          "the later handler's error was reported");

    /* an error BEFORE any claim: fail-open — the built-in runs */
    m_reset();
    check(run("on command(p, c) { log(split(\"a b\")[7][0]) }\n"
              "on command(p, c) { return true }"),
          "error-before-claim script loads");
    check(!slp_script_command(a, "list"), "error aborts before the claim");
    check(M.nlog == 1 && strstr(M.logs[0], "out of range") != NULL,
          "fail-open: only the erroring handler ran");

    /* ---- split: tokens + verbatim start offsets ---- */
    m_reset();
    check(run("on command(p, c) {\n"
              "  log(split(c)[0][0])\n"
              "  log(split(c)[1][0])\n"
              "  log(\"\" + split(c)[1][1])\n"
              "  log(split(c)[2][0])\n"
              "  log(\"\" + split(c)[2][1])\n"
              "  log(split(c)[3][0])\n"
              "  log(\"\" + split(c)[3][1])\n"
              "}\n"),
          "split script loads");
    /* "give  ann  stone 5": runs of spaces collapse, offsets are the
     * byte position of each token's first character */
    slp_script_command(a, "give  ann  stone 5");
    check(M.nlog == 7 &&
          strcmp(M.logs[0], "give") == 0 &&
          strcmp(M.logs[1], "ann") == 0 &&
          strcmp(M.logs[2], "6") == 0 &&
          strcmp(M.logs[3], "stone") == 0 &&
          strcmp(M.logs[4], "11") == 0 &&
          strcmp(M.logs[5], "5") == 0 &&
          strcmp(M.logs[6], "17") == 0,
          "split gives words + start offsets");

    m_reset();
    check(run("on command(p, c) { log(len(split(c))) }"),
          "empty-split script loads");
    slp_script_command(a, "");
    check(M.nlog == 1 && strcmp(M.logs[0], "0") == 0,
          "split(\"\") is an empty list");
    slp_script_command(a, "   ");
    check(M.nlog == 2 && strcmp(M.logs[1], "0") == 0,
          "split of spaces is an empty list");

    /* ---- esc: byte-identical to config.c's slp_json_escape ---- */
    m_reset();
    check(run("on command(p, c) { log(esc(c)) }"), "esc script loads");
    slp_script_command(a, "a\"b\\c\td\x01\x7f");
    check(M.nlog == 1 && strcmp(M.logs[0], "a\\\"b\\\\c\\td\\u0001\x7f") == 0,
          "esc escapes \" \\ \\t and <0x20, passes the rest through");

    /* ---- tonumber: the command port's string->number path ---- */
    m_reset();
    check(run("on command(p, c) {\n"
              "  if (tonumber(c) == nil) { log(\"nil\") } else { log(\"\" + tonumber(c)) }\n"
              "}\n"),
          "tonumber script loads");
    slp_script_command(a, "42");
    slp_script_command(a, "-7");
    slp_script_command(a, "+7");
    slp_script_command(a, "007");
    slp_script_command(a, " 12");   /* strtoll skips leading whitespace */
    slp_script_command(a, "1.5");
    slp_script_command(a, "abc");
    slp_script_command(a, "");
    slp_script_command(a, "12a");
    slp_script_command(a, "9007199254740993"); /* 2^53 + 1: not exact */
    check(M.nlog == 10 &&
          strcmp(M.logs[0], "42") == 0 &&
          strcmp(M.logs[1], "-7") == 0 &&
          strcmp(M.logs[2], "7") == 0 &&
          strcmp(M.logs[3], "7") == 0 &&
          strcmp(M.logs[4], "12") == 0 &&
          strcmp(M.logs[5], "nil") == 0 &&
          strcmp(M.logs[6], "nil") == 0 &&
          strcmp(M.logs[7], "nil") == 0 &&
          strcmp(M.logs[8], "nil") == 0 &&
          strcmp(M.logs[9], "nil") == 0,
          "tonumber: whole-token decimals, nil on garbage/overflow");

    /* ---- concatenation past 512 bytes ----
     * The command port's components ride on `+` (/list ~1 KB,
     * /give success ~700 B); arena_fmt used to stage through a
     * 512-byte buffer and SILENTLY truncate every longer concat —
     * the port's first acceptance run caught it (invalid-JSON
     * drops). This pins exact length + content across the old
     * truncation boundary and the tail. */
    m_reset();
    check(run("fn cat600(acc, i) {\n"
              "  while (i < 60) {\n"
              "    acc = acc + \"0123456789\"\n"
              "    i = i + 1\n"
              "  }\n"
              "  return acc\n"
              "}\n"
              "on command(p, c) {\n"
              "  r = cat600(c, 0)\n"
              "  log(len(r))\n"
              "  log(substr(r, 98, 4))\n"
              "  log(substr(r, 695, 5))\n"
              "}\n"),
          "long-concat script loads");
    slp_script_command(a, "xxxxxxxxxxxxxxxxxxxx"
                          "xxxxxxxxxxxxxxxxxxxx"
                          "xxxxxxxxxxxxxxxxxxxx"
                          "xxxxxxxxxxxxxxxxxxxx"
                          "xxxxxxxxxxxxxxxxxxxx");
    check(M.nlog == 3 &&
          strcmp(M.logs[0], "700") == 0 &&      /* 100 + 60*10, uncut */
          strcmp(M.logs[1], "xx01") == 0 &&     /* seed/pattern seam */
          strcmp(M.logs[2], "56789") == 0,      /* the tail survives */
          "concat past 512 bytes is exact, not truncated");

    /* ---- items() + contains(list, value) ---- */
    m_reset();
    /* booleans have no text form (to_text is string/number only), so
     * the membership checks log through if/else */
    check(run("on command(p, c) {\n"
              "  log(len(items()))\n"
              "  log(items()[0])\n"
              "  log(items()[2])\n"
              "  if (contains(items(), c)) { log(\"list-hit\") } else { log(\"list-miss\") }\n"
              "  if (contains(items(), \"nope\")) { log(\"bad\") } else { log(\"clean\") }\n"
              "  if (contains(\"haystack\", \"stack\")) { log(\"sub-hit\") } else { log(\"sub-miss\") }\n"
              "  if (contains(\"haystack\", c)) { log(\"str-hit\") } else { log(\"str-miss\") }\n"
              "}\n"),
          "items script loads");
    slp_script_command(a, "dirt");
    check(M.nlog == 7 &&
          strcmp(M.logs[0], "3") == 0 &&
          strcmp(M.logs[1], "stone") == 0 &&
          strcmp(M.logs[2], "diamond_sword") == 0 &&
          strcmp(M.logs[3], "list-hit") == 0 &&
          strcmp(M.logs[4], "clean") == 0 &&
          strcmp(M.logs[5], "sub-hit") == 0 &&
          strcmp(M.logs[6], "str-miss") == 0,
          "items() lists the registry; contains works on lists and strings");

    /* ---- say_raw / msg_raw: verbatim components through chat_raw ---- */
    m_reset();
    check(run("on command(p, c) {\n"
              "  say_raw(\"{\\\"text\\\":\\\"\" + esc(c) + \"\\\"}\")\n"
              "  msg_raw(p, \"{\\\"text\\\":\\\"hi\\\"}\")\n"
              "}\n"),
          "raw-chat script loads");
    slp_script_command(a, "hello");
    check(M.nraw == 2 &&
          strcmp(M.raw_who[0], "*") == 0 &&
          strcmp(M.raw_txt[0], "{\"text\":\"hello\"}") == 0 &&
          strcmp(M.raw_who[1], "ann") == 0 &&
          strcmp(M.raw_txt[1], "{\"text\":\"hi\"}") == 0,
          "say_raw broadcasts, msg_raw targets, components verbatim");

    /* ---- the clock: reads + set ---- */
    m_reset();
    M.clk_daytime = 123456;
    M.clk_gametime = 987654;
    check(run("on command(p, c) {\n"
              "  log(\"\" + time_daytime())\n"
              "  log(\"\" + time_day())\n"
              "  log(\"\" + time_gametime())\n"
              "  set_time(6000)\n"
              "  log(\"\" + time_daytime())\n"
              "}\n"),
          "clock script loads");
    slp_script_command(a, "time");
    check(M.nlog == 4 &&
          strcmp(M.logs[0], "123456") == 0 &&
          strcmp(M.logs[1], "5") == 0 &&      /* 123456 / 24000 truncated */
          strcmp(M.logs[2], "987654") == 0 &&
          strcmp(M.logs[3], "6000") == 0,
          "clock reads + set_time rides the host");
    check(M.nset == 1 && M.last_set == 6000, "set_time recorded");

    /* ---- apply_gamemode / give_item / max_players ---- */
    m_reset();
    check(run("on command(p, c) {\n"
              "  apply_gamemode(p, 1)\n"
              "  give_item(p, \"stone\", 64)\n"
              "  log(\"\" + max_players())\n"
              "}\n"),
          "give/gamemode script loads");
    slp_script_command(a, "gift");
    check(M.ngma == 1 && strcmp(M.gma[0].who, "ann") == 0 &&
          M.gma[0].gm == 1,
          "apply_gamemode passes player + mode");
    check(M.dgv == 1 && strcmp(M.gv[0].who, "ann") == 0 &&
          strcmp(M.gv[0].name, "stone") == 0 && M.gv[0].count == 64,
          "give_item passes player + name + count");
    check(M.nlog == 1 && strcmp(M.logs[0], "20") == 0,
          "max_players reports the host's cap");

    /* ---- M10: give()/gamemode() bounds + name mapping live in the
     * builtins now — the command's WIRE error shapes belong to the
     * script layer (scripts/commands.slp), the builtin rejects the
     * same bounds loudly as script errors ---- */
    m_reset();
    check(run("on command(p, c) { give(p, \"stone\", 0) }"),
          "bad-count give script loads");
    slp_script_command(a, "x");
    check(M.dgv == 0 && M.nlog >= 1 &&
              strstr(lastlog(), "1-6400") != NULL,
          "give rejects count 0 loudly, the core untouched");
    m_reset();
    check(run("on command(p, c) { gamemode(p, \"creative\") }"),
          "name-mode script loads");
    slp_script_command(a, "x");
    check(M.ngma == 1 && M.gma[0].gm == 1,
          "gamemode maps mode names to wire bytes");
    m_reset();
    check(run("on command(p, c) { gamemode(p, \"bogus\") }"),
          "bad-name script loads");
    slp_script_command(a, "x");
    check(M.ngma == 0 && M.nlog >= 1 &&
              strstr(lastlog(), "bogus") != NULL,
          "gamemode rejects unknown names loudly");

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

/* ------------------------------------------------------------------ */
/* M12: hot reload                                                     */
/* ------------------------------------------------------------------ */

static void test_m12_reload(void)
{
    /* --- reload with no file ever loaded: false + logged ---
     * (test_misc's file init FAILED, so g_cur_path is still unset —
     * the "nothing loaded" contract holds here) */
    m_reset();
    check(!slp_api_v1.reload(&SRV, &HOST),
          "reload with no script file loaded is false");
    check(strstr(lastlog(), "nothing to reload") != NULL,
          "reload-with-nothing logs a reason");

    /* --- the reload() builtin: defers to the host, returns true --- */
    m_reset();
    check(run("on join(p) { reload(); }"), "script with reload() loads");
    conn *a = mkconn("reloadr", 0, 64, 0, 0, 1);
    slp_script_join(a);
    check(M.nreload == 1, "reload() builtin asked the host once");

    /* return reload() from a command handler: true claims */
    check(run("on command(p, cmd) { return reload(); }"),
          "claiming script loads");
    check(slp_script_command(a, "anything"),
          "reload() returns true (claims the command)");
    check(M.nreload == 2, "second reload() also reached the host");

    /* --- the file transaction ---
     * (mkstemp needs the X's at the END of the template — no suffix;
     * the name itself is irrelevant to the engine) */
    char path[] = "/tmp/slp-m12-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        printf("[FAIL] mkstemp for the reload fixture\n");
        failures++;
        srv_clear();
        return;
    }
    close(fd);

    /* edit -> reload: the new script is live, globals fresh */
    m_reset();
    write_file(path, "on join(p) { say(\"hello v1\") }\n");
    check(slp_script_init(&SRV, path, &HOST), "file init loads v1");
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "hello v1") == 0,
          "join greets v1");

    write_file(path, "on join(p) { say(\"hello v2\") }\n");
    check(slp_api_v1.reload(&SRV, &HOST),
          "reload re-reads the edited file");
    m_reset();
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "hello v2") == 0,
          "after reload the join greets v2");

    /* broken edit -> reload fails; the previous script keeps running */
    m_reset();
    write_file(path, "on join(p) { say(\"unterminated }\n");
    check(!slp_api_v1.reload(&SRV, &HOST),
          "broken edit: reload is false");
    check(log_has("unterminated string"),
          "broken edit logs the parse error");
    check(log_has("reload failed — kept the previous script"),
          "broken edit logs the keep-previous outcome");
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "hello v2") == 0,
          "failed reload kept the previous script running");

    /* vanished file -> fails BEFORE any reset; v2 still there */
    m_reset();
    unlink(path);
    check(!slp_api_v1.reload(&SRV, &HOST), "vanished file: reload is false");
    check(strstr(lastlog(), "cannot open script file") != NULL,
          "vanished file logs the open failure");
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "hello v2") == 0,
          "vanished file kept the previous script running");

    srv_clear();
}

#ifdef SLP_VM_BACKEND
/* ------------------------------------------------------------------ */
/* M13 bytecode disk cache — VM-only.                                   */
/*                                                                      */
/* The cache lives next to the script: <path>.slpbc. It is written on   */
/* a from-source compile and read back on a matching-source load. It    */
/* NEVER logs (silent best-effort), so these checks observe the cache   */
/* FILE, not the host log. Every corruption path must be a MISS: the    */
/* script recompiles from source and keeps working. The tree-walker     */
/* has no bytecode, so this whole block compiles only into              */
/* tests/test_script_vm — every check shared with the tree walker stays */
/* identical (the tree-walker runs them all; this block is the VM's     */
/* only addition — verified by diffing the two suites' PASS lists).     */
/* ------------------------------------------------------------------ */

static bool cache_file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && st.st_size > 0;
}

static unsigned long cache_inode(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? (unsigned long)st.st_ino : 0;
}

/* read up to cap bytes; returns how many were read (0 on failure) */
static size_t cache_read(const char *path, uint8_t *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    size_t n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}

static bool cache_magic_ok(const uint8_t *buf, size_t n)
{
    return n >= 4 && memcmp(buf, "SLPBC", 4) == 0;
}

static void cache_put(const char *path, const uint8_t *buf, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f) {
        printf("[FAIL] cannot rewrite cache %s\n", path);
        failures++;
        return;
    }
    fwrite(buf, 1, n, f);
    fclose(f);
}

static void test_m13_cache(void)
{
    char path[] = "/tmp/slp-m13-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        printf("[FAIL] mkstemp for the cache fixture\n");
        failures++;
        return;
    }
    close(fd);

    char cpath[512];
    snprintf(cpath, sizeof cpath, "%s.slpbc", path);
    unlink(cpath); /* start clean */

    conn *a = mkconn("cachea", 0, 0, 0, 0, 1);
    uint8_t buf[4096];

    /* --- first file load: MISS -> compile -> cache written --- */
    m_reset();
    write_file(path, "on join(p) { say(\"cache v1\") }\n");
    check(slp_script_init(&SRV, path, &HOST), "cache: first file load");
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "cache v1") == 0,
          "cache: first load greets v1");
    check(cache_file_exists(cpath), "cache: first load wrote .slpbc");
    unsigned long ino1 = cache_inode(cpath);

    /* --- same-source reload: HIT -> inode unchanged (no rewrite) --- */
    check(slp_api_v1.reload(&SRV, &HOST), "cache: reload of same source");
    m_reset();
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "cache v1") == 0,
          "cache: reload greets v1 again");
    check(cache_inode(cpath) == ino1,
          "cache: same-source reload HIT (file not rewritten)");

    /* --- corrupt cache -> MISS -> recompile -> rewrite valid --- */
    const uint8_t junk[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0 };
    cache_put(cpath, junk, sizeof junk);
    check(slp_api_v1.reload(&SRV, &HOST), "cache: reload with corrupt cache");
    m_reset();
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "cache v1") == 0,
          "cache: corrupt cache fell back to source (greets v1)");
    size_t hn = cache_read(cpath, buf, sizeof buf);
    check(cache_magic_ok(buf, hn), "cache: corrupt cache was rewritten valid");

    /* --- truncated cache -> MISS -> recompile --- */
    cache_put(cpath, buf, 6); /* magic + 2 bytes: too short for a header */
    check(slp_api_v1.reload(&SRV, &HOST), "cache: reload with truncated cache");
    m_reset();
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "cache v1") == 0,
          "cache: truncated cache fell back to source");
    hn = cache_read(cpath, buf, sizeof buf);
    check(cache_magic_ok(buf, hn), "cache: truncated cache was rewritten valid");

    /* --- wrong version stamp -> MISS -> rewrite version 2 --- */
    size_t n = cache_read(cpath, buf, sizeof buf);
    check(n >= 8 && cache_magic_ok(buf, n), "cache: full header readable");
    buf[4] = 0xFF; buf[5] = 0xFF; buf[6] = 0xFF; buf[7] = 0xFF; /* version */
    cache_put(cpath, buf, n); /* whole file, only the version changed */
    check(slp_api_v1.reload(&SRV, &HOST), "cache: reload with wrong version");
    m_reset();
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "cache v1") == 0,
          "cache: wrong version fell back to source");
    size_t n2 = cache_read(cpath, buf, sizeof buf);
    check(n2 >= 8 && cache_magic_ok(buf, n2) &&
              buf[4] == 2 && buf[5] == 0 && buf[6] == 0 && buf[7] == 0,
          "cache: version rewritten back to 2");

    /* --- wrong BUILTINS-table stamp -> MISS -> rewrite valid (v2).
       The M19 incident class: source unchanged, table shape changed —
       a v1 cache would have been accepted and dispatched by stale
       index. Corrupting one table-stamp byte must be a MISS. --- */
    hn = cache_read(cpath, buf, sizeof buf);
    check(hn >= 17 && cache_magic_ok(buf, hn),
          "cache: full v2 header readable");
    size_t hlen2 = buf[8] == 0 ? 32u : 16u; /* alg: 0=sha256, 1=md5 */
    buf[9 + hlen2] ^= 0xFF; /* first byte of the table stamp */
    cache_put(cpath, buf, hn);
    check(slp_api_v1.reload(&SRV, &HOST),
          "cache: reload with wrong table stamp");
    m_reset();
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "cache v1") == 0,
          "cache: wrong table stamp fell back to source");
    size_t n4 = cache_read(cpath, buf, sizeof buf);
    check(n4 >= 8 && cache_magic_ok(buf, n4) && buf[4] == 2,
          "cache: wrong table stamp was rewritten valid (v2)");

    /* --- edited source -> MISS (hash differs) -> rewrite, then HIT --- */
    write_file(path, "on join(p) { say(\"cache v2\") }\n");
    check(slp_api_v1.reload(&SRV, &HOST), "cache: reload of edited source");
    m_reset();
    slp_script_join(a);
    check(M.nsay == 1 && strcmp(M.say[0], "cache v2") == 0,
          "cache: edited source greets v2");
    size_t n3 = cache_read(cpath, buf, sizeof buf);
    check(cache_magic_ok(buf, n3), "cache: edited source rewrote cache valid");
    unsigned long ino2 = cache_inode(cpath);
    check(slp_api_v1.reload(&SRV, &HOST), "cache: reload of edited source again");
    check(cache_inode(cpath) == ino2,
          "cache: edited-source reload HIT (not rewritten)");

    srv_clear();
    unlink(path);
    unlink(cpath);
}
#endif /* SLP_VM_BACKEND */

int main(void)
{
    memset(&SRV, 0, sizeof SRV);
    test_hooks_before_init();
    test_parse_errors();
    test_line_numbers();
    test_arith_strings();
    test_control_flow();
    test_nested_loops();
    test_large_call_args();
    test_functions();
    test_players_list();
    test_builtins();
    test_getblock(); /* M14: world query — both engines */
    test_m17_entity(); /* M17: entity registry + player control */
    test_m17b_spawn(); /* M17b: non-player entity spawning */
    test_m39_spawn_orb(); /* M39: XP orb spawning (roadmap #12) */
    test_m18_declare(); /* M18: command registration */
    test_m19_declare(); /* M19: recipe registration */
    test_events();
    test_chunk_load();
    test_m32_status(); /* M32: status claims — both engines */
    test_m8_commands();
    test_misc();
    test_m12_reload();
#ifdef SLP_VM_BACKEND
    test_m13_cache(); /* VM-only: the bytecode disk cache */
#endif
    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}