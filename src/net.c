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
    conn_try_flush(c);
}

void net_conn_send_packet(conn *c, const void *payload, size_t len)
{
    if (c->dead)
        return;
    /* Prepend the VarInt length prefix, then hand the whole thing to the
     * raw queue. Two buffers because VarInt widths aren't known until the
     * payload is built; a memcpy of a kilobyte is nobody's problem here. */
    wbuf w;
    wbuf_init(&w);
    wbuf_varint(&w, (uint32_t)len);
    wbuf_bytes(&w, payload, len);
    if (w.oom) {
        slp_log("fd %d: OOM framing %zu-byte packet — dropping", c->fd, len);
        c->dead = true;
    } else {
        net_conn_send(c, w.data, w.len);
    }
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

        /* 4. dispatch (packets.c may kill/close the connection) */
        packets_handle(c, c->rbuf + vpos, (size_t)len);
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