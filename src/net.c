// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * net.c — epoll event plumbing, per-connection buffers, packet framing.
 *
 * Framing rule (1.20.1): every packet is a VarInt byte-length followed by
 * exactly that many payload bytes. The payload starts with the packet ID
 * (another VarInt), but that's packets.c's business — here a "packet" is
 * just the length-delimited blob.
 *
 * Level-triggered epoll: EPOLLIN is always registered; EPOLLOUT is armed
 * only while the write queue has pending bytes and disarmed when flushed.
 */
#include "net.h"
#include "packets.h"
#include "protocol.h"
#include "config.h" /* slp_cfg — the compression threshold at accept */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

/* ---------------- logging ---------------- */

uint64_t slp_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000u);
}

void slp_log(const char *fmt, ...)
{
    static const char *prefix = "[slopcraft] ";
    char stamp[16];
    struct timespec ts;
    struct tm tm_buf;

    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &tm_buf);
    if (strftime(stamp, sizeof stamp, "%H:%M:%S", &tm_buf) == 0)
        snprintf(stamp, sizeof stamp, "??:??:??");

    fprintf(stderr, "%s%s ", prefix, stamp);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

/* ---------------- server ---------------- */

net_server *net_server_new(int port)
{
    net_server *s = calloc(1, sizeof *s);
    if (!s)
        return NULL;

    s->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (s->epoll_fd < 0) {
        slp_log("epoll_create1: %s", strerror(errno));
        free(s);
        return NULL;
    }

    s->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (s->listen_fd < 0) {
        slp_log("socket: %s", strerror(errno));
        close(s->epoll_fd);
        free(s);
        return NULL;
    }

    int one = 1;
    setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(s->listen_fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        slp_log("bind port %d: %s", port, strerror(errno));
        close(s->listen_fd);
        close(s->epoll_fd);
        free(s);
        return NULL;
    }

    if (listen(s->listen_fd, 128) < 0) {
        slp_log("listen: %s", strerror(errno));
        close(s->listen_fd);
        close(s->epoll_fd);
        free(s);
        return NULL;
    }

    int flags = fcntl(s->listen_fd, F_GETFL, 0);
    if (flags < 0 || fcntl(s->listen_fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        slp_log("fcntl(O_NONBLOCK): %s", strerror(errno));
        close(s->listen_fd);
        close(s->epoll_fd);
        free(s);
        return NULL;
    }

    struct epoll_event ev = {0};
    ev.events = EPOLLIN;
    ev.data.ptr = NULL; /* listener marker: conns always carry a real pointer */
    if (epoll_ctl(s->epoll_fd, EPOLL_CTL_ADD, s->listen_fd, &ev) < 0) {
        slp_log("epoll_ctl(listen): %s", strerror(errno));
        close(s->listen_fd);
        close(s->epoll_fd);
        free(s);
        return NULL;
    }

    return s;
}

void net_server_free(net_server *s)
{
    while (s->conns)
        net_conn_free(s->conns);
    close(s->listen_fd);
    close(s->epoll_fd);
    free(s);
}

conn *net_accept(net_server *s)
{
    struct sockaddr_in peer;
    socklen_t plen = sizeof peer;
    int fd = accept(s->listen_fd, (struct sockaddr *)&peer, &plen);
    if (fd < 0)
        return NULL;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);

    conn *c = calloc(1, sizeof *c);
    if (!c) {
        close(fd);
        errno = ENOMEM;
        return NULL;
    }
    c->srv = s;
    c->fd = fd;
    c->state = CONN_HANDSHAKE;
    c->spawn_slot = -1;   /* calloc zeroes it; 0 is a real slot */
    /* M11: compression state comes from the config, taken once at accept
     * (config_load_file ran before the server ever listened). compressed
     * stays false until Set Compression with threshold >= 0 goes out. */
    c->comp_threshold = slp_cfg.compression_threshold;
    /* Until the client's Client Information says otherwise, the streamed
     * chunk window is the default-radius island (see net.h). */
    c->view_radius = SLOPCRAFT_CHUNK_RADIUS_DEFAULT;
    c->next = s->conns;
    s->conns = c;
    s->nconns++;

    char ip[INET_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof ip);
    slp_log("connect: %s:%u (fd %d, %d live)",
            ip, (unsigned)ntohs(peer.sin_port), fd, s->nconns);
    return c;
}

/* ---------------- write side ---------------- */

static void conn_arm_out(conn *c, bool on)
{
    if (c->out_armed == on)
        return;
    c->out_armed = on;
    struct epoll_event ev = {0};
    ev.events = EPOLLIN | (on ? EPOLLOUT : 0);
    ev.data.ptr = c;
    if (epoll_ctl(c->srv->epoll_fd, EPOLL_CTL_MOD, c->fd, &ev) < 0)
        slp_log("epoll_ctl(mod fd %d): %s", c->fd, strerror(errno));
}

/* Write as much of the queue as the kernel will take. */
static void conn_try_flush(conn *c)
{
    while (c->woff < c->wlen) {
        ssize_t n = write(c->fd, c->wbuf + c->woff, c->wlen - c->woff);
        if (n > 0) {
            c->woff += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        slp_log("write fd %d: %s — dropping connection", c->fd, strerror(errno));
        c->dead = true;
        return;
    }
    if (c->dead)
        return;
    if (c->woff == c->wlen) {
        c->wlen = c->woff = 0;
        conn_arm_out(c, false);
        if (c->closing) {
            slp_log("fd %d: flush done, closing", c->fd);
            c->dead = true;
        }
    } else {
        conn_arm_out(c, true);
    }
}

void net_conn_send(conn *c, const void *data, size_t len)
{
    if (c->dead || len == 0)
        return;
    if (c->wlen + len > c->wcap) {
        size_t ncap = c->wcap ? c->wcap : 1024;
        while (ncap < c->wlen + len)
            ncap *= 2;
        uint8_t *p = realloc(c->wbuf, ncap);
        if (!p) {
            slp_log("OOM queueing %zu bytes for fd %d", len, c->fd);
            c->dead = true;
            return;
        }
        c->wbuf = p;
        c->wcap = ncap;
    }
    memcpy(c->wbuf + c->wlen, data, len);
    c->wlen += len;
    /*
     * M38 encryption chokepoint: once the shared secret is installed, every
     * byte queued here is wrapped by the server->client CFB8 stream. The
     * whole framed packet (outer length + id + body, compression already
     * applied by packet_block) is the stream's input, and the register
     * advances continuously across calls — batches are one call, so they
     * stay one continuous stream. In-place on the just-queued slice avoids
     * a second buffer.
     */
    if (c->encrypted)
        cfb8_encrypt(&c->enc_out, c->wbuf + c->wlen - len, len);
    conn_try_flush(c);
}

/*
 * M11: fill `blk` with the wire "block" of one packet — everything the
 * outer length VarInt covers:
 *   compression off:          the payload itself
 *   on, payload < threshold:  VarInt 0 (the "uncompressed" dataLen marker)
 *                             + the raw payload
 *   on, payload >= threshold: VarInt payloadLen + the zlib stream
 * The rule is vanilla's, decompiled from the 1.20.1 jar's compression
 * encoder (sc.class: `readable < threshold -> writeVarInt(0) + raw`) and
 * capture-proven against 25599 at thresholds 0 and 64 (zero framing
 * failures across 14,584 packets). compress2 into a compressBound-sized
 * scratch cannot overflow; any failure sets oom loudly.
 */
static void packet_block(conn *c, wbuf *blk, const uint8_t *payload, size_t len)
{
    if (!c->compressed) {
        wbuf_bytes(blk, payload, len);
        return;
    }
    if ((int)len < c->comp_threshold) {
        wbuf_varint(blk, 0);
        wbuf_bytes(blk, payload, len);
        return;
    }
    uLong bound = compressBound((uLong)len);
    if (c->ccap < bound) {
        uint8_t *p = realloc(c->cbuf, bound);
        if (!p) {
            slp_log("OOM compression scratch fd %d (%lu bytes)", c->fd,
                    (unsigned long)bound);
            blk->oom = true;
            return;
        }
        c->cbuf = p;
        c->ccap = (size_t)bound;
    }
    uLong clen = bound;
    if (compress2(c->cbuf, &clen, payload, len, Z_DEFAULT_COMPRESSION) != Z_OK) {
        /* Cannot happen with a compressBound-sized dest; loud anyway. */
        slp_log("fd %d: compress2 failed on %zu-byte packet — dropping",
                c->fd, len);
        blk->oom = true;
        return;
    }
    wbuf_varint(blk, (uint32_t)len);  /* dataLen = the ORIGINAL payload length */
    wbuf_bytes(blk, c->cbuf, (size_t)clen);
}

void net_conn_append_packet(conn *c, wbuf *out, const uint8_t *payload,
                            size_t len)
{
    if (len == 0)
        return;
    wbuf blk;
    wbuf_init(&blk);
    packet_block(c, &blk, payload, len);
    if (blk.oom) {
        out->oom = true;
        wbuf_free(&blk);
        return;
    }
    wbuf_varint(out, (uint32_t)blk.len);
    wbuf_bytes(out, blk.data, blk.len);
    wbuf_free(&blk);
}

void net_conn_send_packet(conn *c, const void *payload, size_t len)
{
    if (c->dead || len == 0)
        return;
    /* One block buffer + one framed buffer: the VarInt widths aren't known
     * until the block is built; a memcpy of a kilobyte is nobody's problem
     * here. Compression (M11) happens inside packet_block. */
    wbuf blk, w;
    wbuf_init(&blk);
    wbuf_init(&w);
    packet_block(c, &blk, payload, len);
    if (blk.oom) {
        slp_log("fd %d: OOM framing %zu-byte packet — dropping", c->fd, len);
        c->dead = true;
    } else {
        wbuf_varint(&w, (uint32_t)blk.len);
        wbuf_bytes(&w, blk.data, blk.len);
        if (w.oom) {
            slp_log("fd %d: OOM framing %zu-byte packet — dropping", c->fd, len);
            c->dead = true;
        } else {
            net_conn_send(c, w.data, w.len);
        }
    }
    wbuf_free(&blk);
    wbuf_free(&w);
}

void net_conn_flush(net_server *s, conn *c)
{
    (void)s;
    conn_try_flush(c);
}

/* ---------------- lifecycle ---------------- */

void net_conn_kill(conn *c)
{
    c->dead = true;
}

void net_conn_close(conn *c)
{
    if (c->dead)
        return;
    c->closing = true;
    if (c->wlen == c->woff) {
        slp_log("fd %d: nothing pending, closing", c->fd);
        c->dead = true;
    } else {
        conn_arm_out(c, true); /* flush, then die on completion */
    }
}

void net_conn_free(conn *c)
{
    net_server *s = c->srv;
    /*
     * M4a: the world hears goodbye here. net_conn_free is the single
     * teardown point (main.c's reaper and net_server_free both land
     * here), so the leave broadcast runs before the unlink — it still
     * walks the conn list and skips c itself. Sending to the other
     * conns can only queue bytes or inline-write their sockets; a
     * failed write marks THAT conn dead, it never re-enters free.
     */
    packets_player_leave(c);
    epoll_ctl(s->epoll_fd, EPOLL_CTL_DEL, c->fd, NULL);
    close(c->fd);

    conn **pp = &s->conns;
    while (*pp && *pp != c)
        pp = &(*pp)->next;
    if (*pp)
        *pp = c->next;
    s->nconns--;

    free(c->rbuf);
    free(c->wbuf);
    free(c->cbuf);   /* M11 compression scratch (never allocated if off) */
    free(c->dbuf);   /* M11 decompression scratch */
    free(c);
}

/* ---------------- read side ---------------- */

/* Slurp everything available into the read buffer. */
static void conn_drain_socket(conn *c)
{
    for (;;) {
        if (c->rlen + 8192 > c->rcap) {
            size_t ncap = c->rcap ? c->rcap : 4096;
            while (ncap < c->rlen + 8192)
                ncap *= 2;
            uint8_t *p = realloc(c->rbuf, ncap);
            if (!p) {
                slp_log("OOM read buffer fd %d", c->fd);
                c->dead = true;
                return;
            }
            c->rbuf = p;
            c->rcap = ncap;
        }
        ssize_t n = read(c->fd, c->rbuf + c->rlen, c->rcap - c->rlen);
        if (n > 0) {
            /*
             * M38 decryption chokepoint: once the secret is installed, the
             * client->server bytes are unwrapped by the inbound CFB8 stream
             * BEFORE conn_process_packets ever sees them. Each read chunk is
             * decrypted in order, so the register advances continuously
             * across reads (TCP fragmentation is irrelevant to CFB8). The
             * Encryption Response itself arrives while encrypted is still
             * false (plaintext), and the client sends nothing encrypted
             * until it has our Login Success — so plaintext and ciphertext
             * never share a read.
             */
            if (c->encrypted) {
                cfb8_decrypt(&c->enc_in, c->rbuf + c->rlen, (size_t)n);
            }
            c->rlen += (size_t)n;
            continue;
        }
        if (n == 0) {
            slp_log("fd %d: peer closed", c->fd);
            c->dead = true;
            return;
        }
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return; /* everything drained */
        slp_log("read fd %d: %s — dropping connection", c->fd, strerror(errno));
        c->dead = true;
        return;
    }
}

/*
 * M11: inflate one zlib stream into the connection's decompression
 * scratch (grown to `want`). Returns the buffer, or NULL when the stream
 * is corrupt, truncated, or inflated to a length OTHER than `want` —
 * vanilla's encoder writes the original payload length as dataLen and its
 * decoder trusts it, so a mismatch is a protocol violation, not a packet
 * to guess at. Trailing bytes inside the block are rejected too: one
 * stream, exactly, per packet.
 */
static uint8_t *conn_inflate(conn *c, const uint8_t *src, size_t srclen,
                             size_t want)
{
    if (c->dcap < want) {
        size_t ncap = c->dcap ? c->dcap : 4096;
        while (ncap < want)
            ncap *= 2;
        uint8_t *p = realloc(c->dbuf, ncap);
        if (!p) {
            slp_log("OOM decompression buffer fd %d (%zu bytes)", c->fd, want);
            return NULL;
        }
        c->dbuf = p;
        c->dcap = ncap;
    }
    z_stream zs;
    memset(&zs, 0, sizeof zs);
    if (inflateInit(&zs) != Z_OK)
        return NULL;
    zs.next_in = (Bytef *)src;
    zs.avail_in = (uInt)srclen;
    zs.next_out = c->dbuf;
    zs.avail_out = (uInt)want;
    int ret = inflate(&zs, Z_FINISH);
    bool ok = (ret == Z_STREAM_END &&
               zs.total_out == (uLong)want &&
               zs.avail_in == 0);
    inflateEnd(&zs);
    return ok ? c->dbuf : NULL;
}

/*
 * Peel complete packets off the read buffer and hand them to packets.c.
 * Incomplete packets just wait for more bytes — TCP is a stream, so a
 * packet can arrive split across any number of reads.
 */
static void conn_process_packets(conn *c)
{
    for (;;) {
        /* 1. decode the length VarInt prefix */
        size_t vpos = 0; /* bytes the length prefix occupies */
        uint64_t len = 0;
        int shift = 0;
        bool have_len = false;
        while (vpos < c->rlen) {
            uint8_t b = c->rbuf[vpos++];
            len |= (uint64_t)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                have_len = true;
                break;
            }
            shift += 7;
            if (shift >= 35)
                break; /* five continuation bytes: malformed */
        }
        if (shift >= 35) {
            slp_log("fd %d: oversized VarInt packet length — dropping", c->fd);
            c->dead = true;
            return;
        }
        if (!have_len)
            return; /* length prefix incomplete; wait for more bytes */

        /* 2. sanity-check the length before believing it */
        if (len == 0 || len > SLOPCRAFT_MAX_PACKET) {
            slp_log("fd %d: bogus packet length %llu — dropping", c->fd,
                    (unsigned long long)len);
            c->dead = true;
            return;
        }

        /* 3. wait for the full body */
        if (c->rlen < vpos + (size_t)len)
            return;

        /* 4. dispatch (packets.c may kill/close the connection).
         *
         * M11: once Set Compression (threshold >= 0) has gone out, every
         * inbound packet carries the compressed framing — VarInt dataLen,
         * then either the raw payload (dataLen 0: the marker) or a zlib
         * stream that MUST inflate to exactly dataLen bytes. */
        const uint8_t *payload = c->rbuf + vpos;
        size_t plen = (size_t)len;
        if (c->compressed) {
            size_t off = vpos;
            size_t end = vpos + (size_t)len;
            uint64_t dlen = 0;
            int shift = 0;
            bool have_dlen = false;
            while (off < end) {
                uint8_t b = c->rbuf[off++];
                dlen |= (uint64_t)(b & 0x7F) << shift;
                if ((b & 0x80) == 0) {
                    have_dlen = true;
                    break;
                }
                shift += 7;
                if (shift >= 35)
                    break; /* five continuation bytes: malformed */
            }
            if (!have_dlen) {
                slp_log("fd %d: compressed frame without a dataLen — dropping",
                        c->fd);
                c->dead = true;
                return;
            }
            if (dlen == 0) {
                /* raw marker: the rest of the block IS the packet */
                payload = c->rbuf + off;
                plen = end - off;
            } else {
                if (dlen > SLOPCRAFT_MAX_PACKET) {
                    slp_log("fd %d: decompression bomb (dataLen %llu) — dropping",
                            c->fd, (unsigned long long)dlen);
                    c->dead = true;
                    return;
                }
                uint8_t *out = conn_inflate(c, c->rbuf + off, end - off,
                                            (size_t)dlen);
                if (!out) {
                    slp_log("fd %d: bad zlib stream (dataLen %llu) — dropping",
                            c->fd, (unsigned long long)dlen);
                    c->dead = true;
                    return;
                }
                payload = out;
                plen = (size_t)dlen;
            }
        }
        packets_handle(c, payload, plen);
        if (c->dead || c->closing)
            return;

        /* 5. consume the packet */
        size_t consumed = vpos + (size_t)len;
        memmove(c->rbuf, c->rbuf + consumed, c->rlen - consumed);
        c->rlen -= consumed;
    }
}

void net_conn_read(net_server *s, conn *c)
{
    (void)s;
    conn_drain_socket(c);
    if (c->dead)
        return;
    conn_process_packets(c);
}