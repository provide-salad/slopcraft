#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""
run_wire.py — run the self-spawning wire suites, in parallel by default.

WHAT THIS COVERS
    The wire suites that spawn their OWN scratch server and need no
    external server — the ones the README lists as "each spawns its own
    scratch server". This is the batch path that did not exist before:
    previously every suite had to be launched by hand, one at a time.

WHAT THIS DOES NOT COVER
    The suites that REQUIRE a manually-started server (`./slopcraft &`
    or `make run-scripted`): test_m1, test_faithful_ping, test_m2_*,
    test_m3_*, test_m4_*, test_m5_*, test_m6_*, test_reference. They
    need conf juggling and ordering care (block-placing mutates the
    world, and the chunk byte-exactness checks assume pristine terrain),
    so they stay manual — see the README's run order.

PARALLEL BY DEFAULT, PORT-AWARE
    The suites run CONCURRENTLY (up to PARALLEL at a time) because most
    bind unique scratch ports. A handful SHARE ports and must not
    overlap:
      - test_m12_reload and test_m21_persistence both bind 25586
      - test_m22_playerdata and test_m16_chunk_load both bind 25588
      - test_m11_compression binds 25590/25591/25592, which
        test_m17b_spawn (25590) and test_m18_declare (25591) also use
    The scheduler records the ports held by each RUNNING suite and only
    launches a suite once EVERY port it needs is free — suites that
    share a port serialize against each other while everything else runs
    in parallel. The scratch servers are tiny (a few MB, mostly idle on
    epoll), so the bound is CPU, not memory; PARALLEL defaults to 8 and
    is tunable via SLOPCRAFT_WIRE_PARALLEL. Pass --serial to force
    one-at-a-time (the historical behavior, useful for debugging a
    single collision).

TIMEOUT HYGIENE
    Each suite runs in its OWN process group (start_new_session). No
    suite detaches its scratch server from the suite's group, so one
    killpg takes down the suite AND every server it spawned. On a
    timeout the runner SIGTERMs the group, waits briefly (the servers
    have a graceful-shutdown contract), then SIGKILLs anything left, and
    finally waits for the suite's ports to be free before another suite
    rebinds them. Without this, a timed-out suite would leave its scratch
    server LISTENING on its port, and a peer suite would die with
    "address already in use". (Temp files the suite created are NOT swept
    on timeout — same as killing a suite by hand; only the process/port
    leak is the runner's to prevent.)

USAGE
    python3 tests/run_wire.py                              # all, parallel
    python3 tests/run_wire.py --serial                     # all, one at a time
    python3 tests/run_wire.py test_m20_feature_flags.py    # just one
    python3 tests/run_wire.py test_m11_compression.py test_m18_declare.py
    SLOPCRAFT_WIRE_PARALLEL=4 python3 tests/run_wire.py    # bound concurrency
"""
import os
import re
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

HERE = os.path.dirname(os.path.abspath(__file__))

# The self-spawning wire suites. The comment on each is the scratch
# port(s) it binds — the scheduler uses these to serialize collisions.
SUITES = [
    ("test_script.py",            "25571/25572"),
    ("test_m9_plugin.py",         "25584/25585"),
    ("test_m12_reload.py",        "25586"),
    ("test_m15_store.py",         "25587"),
    ("test_m22_playerdata.py",    "25588"),
    ("test_m16_chunk_load.py",    "25588"),
    ("test_m17_entity.py",        "25589"),
    ("test_m11_compression.py",   "25590/25591/25592"),
    ("test_m17b_spawn.py",        "25590"),
    ("test_m23_mobs.py",          "25596"),
    ("test_m24_wander.py",        "25598"),
    ("test_m25_latejoin.py",      "25600"),
    ("test_m26_companions.py",    "25601"),
    ("test_m27_resend_companions.py", "25602"),
    ("test_m28_health.py",        "25603"),
    ("test_m30_fall_damage.py",   "25605"),
    ("test_gamemode_edit_gate.py", "25606"),
    ("test_trackE_join_extras.py", "25607"),
    ("test_trackE_late_join.py",  "25608"),
    ("test_m31_death_respawn.py", "25609"),
    ("test_m32_status.py",        "25618"),
    ("test_m33_loot.py",          "25619"),
    ("test_m36_fake_players.py",  "25623"),
    ("test_m37_demo_recording.py", "25625"),
    ("test_m38_encryption.py",    "25628"),
    ("test_m39_orbs.py",          "25630"),
    ("test_m40_chase.py",         "25632"),
    ("test_fuzz_wire.py",         "25636"),
    ("test_m42_demo_cmds.py",     "25637"),
    ("test_crafting.py",          "25639"),
    ("test_item_drop.py",         "25620"),
    ("test_m18_declare.py",       "25591"),
    ("test_m19_recipes.py",       "25593"),
    ("test_m20_feature_flags.py", "25594"),
    ("test_trackA_spawn.py",      "25595"),
    ("test_m21_persistence.py",   "25586"),
]

# Seconds per suite. A hung suite is reported and skipped, not waited on
# forever; the generous bound keeps legitimately slow multi-scenario
# suites green — compression thresholds, feature-flag engines, spawn
# restarts, and the 11-scenario M42 demo suite (record/ghost/events/
# event-only + their VM twins, all with sleep-based TIMED-playback pins,
# ~153 s measured). 200 s leaves that suite comfortable headroom while
# still catching a genuine hang.
TIMEOUT = 200

# How many suites run at once. Each scratch server is tiny and mostly
# idle, so this is a CPU knob, not a memory one. 20 cores here; 8 leaves
# headroom for the test clients and the running reference servers.
PARALLEL = int(os.environ.get("SLOPCRAFT_WIRE_PARALLEL", "8"))


def _kill_tree(proc, grace=5):
    """SIGTERM the suite's whole process group, then SIGKILL what's left.

    The group leader is the suite itself (start_new_session=True), and
    the scratch servers it spawned share that group, so one killpg
    covers the whole tree. SIGTERM first gives the servers their
    graceful-shutdown window; SIGKILL is the backstop for a wedged
    server. ProcessLookupError means the group is already gone — fine.
    """
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        proc.wait()
        return
    try:
        proc.wait(timeout=grace)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def _port_busy(port):
    """True if something is LISTENING on port (ss -ltn). If ss itself is
    unavailable, assume not busy — the port sweep is best-effort."""
    try:
        out = subprocess.run(["ss", "-ltn"], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    for line in out.splitlines()[1:]:
        m = re.search(r":(\d+)\s", line)
        if m and int(m.group(1)) == port:
            return True
    return False


def _wait_ports_free(ports, deadline=15):
    """Wait until none of ports is still bound. The killed servers had a
    grace window to flush and close their sockets; this confirms it
    actually happened before a peer suite binds the same numbers."""
    busy = [p for p in ports if _port_busy(p)]
    end = time.monotonic() + deadline
    while busy and time.monotonic() < end:
        time.sleep(0.5)
        busy = [p for p in ports if _port_busy(p)]
    if busy:
        print("[WARN] port(s) still bound after timeout kill: %s"
              % ", ".join(str(p) for p in busy))
    return not busy


def _run_one(name, path, ports):
    """Run one suite in its own process group; capture its combined
    stdout/stderr; return (rc, output, timed_out). rc is None on
    timeout. The output is buffered so concurrent suites never
    interleave on the terminal — the runner prints it when the suite
    finishes."""
    proc = subprocess.Popen([sys.executable, path], start_new_session=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    chunks = []

    def _drain():
        try:
            for line in proc.stdout:
                chunks.append(line.decode("utf-8", errors="replace"))
        except (OSError, ValueError):
            pass

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()
    timed_out = False
    try:
        rc = proc.wait(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        rc = None
        timed_out = True
    reader.join(timeout=5)
    if timed_out:
        # let the killed servers' sockets close before a peer rebinds
        _wait_ports_free(ports)
    return rc, "".join(chunks), timed_out


def _report(name, rc, output, timed_out):
    """Print one suite's captured output + verdict marker."""
    print("\n=== %s ===" % name, flush=True)
    if output:
        print(output, end="")
    if timed_out:
        print("[FAIL] %s timed out after %ds (process group killed)"
              % (name, TIMEOUT), flush=True)
    elif rc == 0:
        print("[OK] %s" % name, flush=True)
    else:
        print("[FAIL] %s (exit %s)" % (name, rc), flush=True)


def _summary(passed, failed, targets):
    print("\n%d passed, %d failed (of %d)"
          % (len(passed), len(failed), len(targets)))
    if failed:
        print("failed: %s" % ", ".join(failed))


def _run_serial(targets, ports_of):
    """Historical one-at-a-time path (--serial), for debugging a
    collision or reading a suite's output live-ish."""
    passed, failed = [], []
    for name in targets:
        path = os.path.join(HERE, name)
        if not os.path.exists(path):
            print("\n=== %s ===\n[FAIL] missing file: %s" % (name, path))
            failed.append(name)
            continue
        ports = [int(p) for p in ports_of[name].split("/")]
        rc, output, timed_out = _run_one(name, path, ports)
        _report(name, rc, output, timed_out)
        (passed if rc == 0 and not timed_out else failed).append(name)
    _summary(passed, failed, targets)
    return 1 if failed else 0


def main():
    known = {name for name, _ in SUITES}
    args = sys.argv[1:]
    serial = "--serial" in args
    requested = [a for a in args if not a.startswith("--")]
    if requested:
        bad = [s for s in requested if s not in known]
        if bad:
            print("unknown suite(s): %s" % ", ".join(bad))
            print("known self-spawning suites: %s" % ", ".join(sorted(known)))
            return 2
        targets = requested
    else:
        targets = [name for name, _ in SUITES]

    ports_of = dict(SUITES)
    if serial:
        return _run_serial(targets, ports_of)

    # ---- parallel, port-aware scheduler ----
    busy = {}                 # port -> suite name currently holding it
    busy_lock = threading.Lock()
    results = {}              # name -> (rc, output, timed_out)

    def suite_ports(name):
        return [int(p) for p in ports_of[name].split("/")]

    def try_claim(name):
        """Atomically claim every port the suite needs, or None if any is
        already held. Called from the single scheduler thread, so claims
        never race; the worker releases in its finally."""
        ps = suite_ports(name)
        with busy_lock:
            if any(p in busy for p in ps):
                return None
            for p in ps:
                busy[p] = name
        return ps

    def worker(name, ps):
        path = os.path.join(HERE, name)
        try:
            rc, output, timed_out = _run_one(name, path, ps)
            return (name, rc, output, timed_out)
        except Exception as e:            # never let a worker raise
            return (name, None, "[ERROR] %r\n" % (e,), False)
        finally:
            with busy_lock:
                for p in ps:
                    busy.pop(p, None)

    print("running %d suite(s), up to %d at a time (--serial for one at a "
          "time)" % (len(targets), PARALLEL), flush=True)

    pool = ThreadPoolExecutor(max_workers=PARALLEL)
    pending = list(targets)
    running = {}

    try:
        while pending or running:
            deferred = []
            for name in pending:
                if len(running) >= PARALLEL:
                    deferred.append(name)
                    continue
                path = os.path.join(HERE, name)
                if not os.path.exists(path):
                    print("\n=== %s ===\n[FAIL] missing file: %s"
                          % (name, path), flush=True)
                    results[name] = (None, "", False)
                    continue
                ps = try_claim(name)
                if ps is None:
                    deferred.append(name)   # a peer holds one of its ports
                else:
                    running[pool.submit(worker, name, ps)] = name
            pending = deferred
            if not running:
                # nothing running and nothing startable: only reachable if
                # every pending suite is missing (handled above) — exit.
                break
            done, _ = wait(list(running), return_when=FIRST_COMPLETED)
            for fut in done:
                name, rc, output, timed_out = fut.result()
                results[name] = (rc, output, timed_out)
                del running[fut]
                _report(name, rc, output, timed_out)
    finally:
        pool.shutdown()

    passed = [n for n in targets if results.get(n, (None,))[0] == 0]
    failed = [n for n in targets if n not in passed]
    _summary(passed, failed, targets)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())