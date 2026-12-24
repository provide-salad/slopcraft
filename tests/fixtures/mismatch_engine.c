/* tests/fixtures/mismatch_engine.c — the M9 acceptance fixture: an
 * engine .so that LIES about its ABI on purpose. Build it with:
 *
 *   cc -std=c11 -D_GNU_SOURCE -shared -I src \
 *       -o /tmp/mismatch.so tests/fixtures/mismatch_engine.c
 *
 * tests/test_m9_plugin.py does exactly that and asserts the server
 * REFUSES it at startup: all three checks fire — abi, struct size,
 * and host-table size — and the log names every number. The hooks
 * are all NULL and the struct is deliberately one pointer short;
 * .host_size is left ZERO (the designated initializer fills the
 * rest) — a third lie. If the server ever accepted this, the first
 * event would jump through NULL. The startup check is what makes
 * that impossible — that is the whole point of the fixture. Never
 * link this into anything real. */
#include <stdbool.h>
#include <stdint.h>

#include "slp_api.h"

__attribute__((visibility("default"))) const slp_api slp_api_v1 = {
    .abi = SLP_ABI_VERSION + 100,                  /* a far future that isn't */
    .struct_size = (uint32_t)(sizeof(slp_api) - sizeof(void *)), /* drift */
    .init = 0,
    .init_mem = 0,
    .join = 0,
    .leave = 0,
    .chat = 0,
    .command = 0,
    .place = 0,
    .break_block = 0,
    /* .tick deliberately absent — the struct is "shorter" */
};