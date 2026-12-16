#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later

#
# run_testserver.sh — the reference vanilla 1.20.1 server, for cross-checking
# the wire tests against a known-good implementation.
#
# Lives in testserver/ (gitignored: 110 MB of jar + world + libraries).
# Config is pre-baked for testing:
#   - online-mode=false               (so the login flow is testable)
#   - network-compression-threshold=-1 (so packets are parseable without zlib)
#   - server-port=25599               (25565 belongs to slopcraft)
#
# usage: tools/run_testserver.sh {start|stop|status}
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$ROOT/testserver"
PORT=25599
LOG="$DIR/testserver.log"
PIDFILE="$DIR/testserver.pid"

die() { echo "run_testserver: $*" >&2; exit 1; }

is_up() {
    # Up = something is LISTENing on our port. The pidfile is a nicety,
    # the port is the truth.
    ss -ltn "sport = :$PORT" 2>/dev/null | grep -q LISTEN
}

require_down() {
    if is_up; then
        die "already running on port $PORT (tools/run_testserver.sh stop first)"
    fi
}

cmd_start() {
    require_down
    command -v java >/dev/null 2>&1 || die "java not found (pacman -S jdk-openjdk?)"
    [ -f "$DIR/server.jar" ] || die "no server.jar in $DIR — the testserver tree is gitignored; re-provision it (see PLAN.md)"

    cd "$DIR"
    : > "$LOG"
    nohup java -Xmx1G -jar server.jar nogui >>"$LOG" 2>&1 &
    echo $! > "$PIDFILE"

    # Wait for the port. Vanilla takes ~10-20 s; 90 s covers a slow disk.
    for _ in $(seq 1 90); do
        if is_up; then
            echo "testserver: up on port $PORT (pid $(cat "$PIDFILE"), log $LOG)"
            return 0
        fi
        if ! kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
            rm -f "$PIDFILE"
            die "java died during startup — tail $LOG"
        fi
        sleep 1
    done
    die "server did not open port $PORT within 90 s — tail $LOG"
}

cmd_stop() {
    if ! is_up; then
        echo "testserver: not running"
        rm -f "$PIDFILE"
        return 0
    fi
    local pid
    if [ -f "$PIDFILE" ]; then
        pid="$(cat "$PIDFILE")"
    else
        pid="$(ss -ltnp "sport = :$PORT" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2 || true)"
    fi
    [ -n "${pid:-}" ] || die "port $PORT is busy but I can't find the pid"
    kill "$pid"
    for _ in $(seq 1 30); do
        is_up || { echo "testserver: stopped"; rm -f "$PIDFILE"; return 0; }
        sleep 1
    done
    die "pid $pid ignored SIGTERM for 30 s"
}

cmd_status() {
    if is_up; then
        echo "testserver: UP on port $PORT (pid $(cat "$PIDFILE" 2>/dev/null || ss -ltnp "sport = :$PORT" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2))"
    else
        echo "testserver: down"
    fi
}

case "${1:-}" in
    start)  cmd_start ;;
    stop)   cmd_stop ;;
    status) cmd_status ;;
    *)      die "usage: $0 {start|stop|status}" ;;
esac
