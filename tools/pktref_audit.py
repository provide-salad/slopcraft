#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""
pktref_audit.py — packet-reference consistency audit.

Scans docs/, protocol/, src/, tests/, scripts/, tools/ (node_modules
excluded) and PLAN.md for packet-name references in three forms —
"0xNN <name>", "<name> 0xNN", and the parenthesized heading form
"<name> (0xNN)" (the docs' dominant heading style) — and verifies each
claimed id against the authoritative protocol-763.json name->id mapping
(the repo's standing ground truth, protocol 763 = Minecraft 1.20.1). A
reference is CONSISTENT iff the hex id is one of the authoritative ids
for that packet name (in any state/direction). Names carrying hyphens
(docs' "keep-alive" vs the authoritative "keep_alive") are normalized
hyphen->underscore before the lookup.

This is the instrument that caught the 0x52 / 0x6a / 0x00 mislabels in
protocol/README.md + protocol/1.20.1-join-flow.md (fixed in commit
88a203b). It is a heuristic CANDIDATE-SURFACER, not a proof: it flags
every name/id pair that disagrees with the authoritative table, and a
human must investigate each flag before treating it as an error.

KNOWN FALSE-POSITIVE PATTERNS — investigated and dismissed, whitelisted
below (as (name, id) pairs) so the gate stays clean:

  * Loose shorthand for compound packet names:
      "disconnect 0x1a" / "0x1a disconnect"
          -> kick_disconnect (play.toClient 0x1a); the bare word
             "disconnect" is login.toClient 0x00.
      "difficulty 0x13"
          -> lock_difficulty (play.toServer 0x13, singleplayer
             pause-menu); the bare word "difficulty" is play.toClient
             0x0c.
  * Message-content words that happen to be packet names:
      "0x64 success"
          -> system_chat (0x64) carrying the gamemode success message;
             the bare word "success" is login.toClient 0x02.
  * State names that happen to be packet names:
      "login 0x03" / "login 0x02" / "login 0x01"
          -> the login STATE plus compress (0x03) / success (0x02) /
             encryption_begin (0x01 — M38: the Encryption Request S->C
             and the Encryption Response C->S share id 0x01 in the
             login state); the bare word "login" as a packet is
             play.toClient 0x28.
  * Bitmask / bit names that happen to be packet names:
      "0x02 flying"
          -> the abilities bitmask (0x02 = the flying BIT), not the
             c2s flying packet (play.toServer 0x17).

A mismatch whose (name, id) is whitelisted is reported as a KNOWN FALSE
POSITIVE (informational). Any OTHER mismatch is an ERROR and makes the
audit exit non-zero — so a NEW mislabel still trips the gate.

Four additional consistency checks run alongside the name->id scan:

- WHITELIST RELEVANCE (informational): every whitelisted (name, id)
  pair should still occur in the tree. A zero-occurrence entry is stale
  config; it is reported for cleanup but does NOT turn the gate red
  (fixing the loose prose an entry whitelists is a good thing).
- BARE-ID VALIDATION (enforcement): every standalone 0xNN hex token in
  docs/ + protocol/ markdown must be a valid packet id (any state) or a
  documented SCHEMA_CONSTANTS byte (0xff metadata terminator / chunk air
  fill, 0x80 varint -128). A bare id that is neither is an ERROR (exit
  1). This is a PROSE check — code files are full of hex literals that
  are not packet-id claims, so they are out of scope. Limitation: it
  checks existence only, so a non-packet value (e.g. a varint length)
  that happens to coincide with a valid packet id passes; it catches
  docs citing a NONEXISTENT bare id.
- CROSS-REFERENCE INTEGRITY (enforcement): every .md file reference in
  docs/ + protocol/ markdown must resolve to an existing file (repo root,
  the referencing file's dir, protocol/, docs/). An unresolvable ref is
  an ERROR (exit 1) — a broken doc link. Prose section references
  ("the entities doc's 0x2c section") are not file refs and are out of
  scope.
- PINNED-SUITE INTEGRITY (enforcement, protocol/ ONLY): every
  tests/test_*.py reference in the protocol/ pinning tables must resolve
  to an existing tests/*.py file. A pinning table asserting "shape X is
  pinned by suite Y" is a verification claim — if suite Y does not
  exist, the pin is unverifiable — so it is an ERROR (exit 1). SCOPE is
  protocol/ only, NOT docs/: docs/ROADMAP.md and docs/SCRIPTING.md are
  narrative/planning documents whose test refs include historical
  "**Test plan.**" planning artifacts (suite names that predate delivery,
  e.g. test_m12_mobs.py -> delivered test_m23_mobs.py); rewriting that
  planning text would be guesswork and would rewrite preserved planning
  history, so it is deliberately out of scope for this verification-claim
  check. (ROADMAP delivered-record refs and SCRIPTING verification claims
  all resolve today; they are not the authoritative pinning surface.)

LIMITATION: names that are NOT in the authoritative table are silently
skipped — the gate only checks references that use authoritative packet
names. This includes (a) colloquial docs names (e.g. "join_game" for
play.toClient 0x28, which the table calls "login") and (b) CamelCase /
display names in headings (e.g. "PlayerInfoUpdate (0x3a)", "SetEquipment
(0x55)", "RemoveEntities (0x3e)") — these headings carry the CORRECT id
but a display-name variant that is not the authoritative snake_case
name, so normalizing them would be guesswork and is deliberately not
done.

Usage:
    python3 tools/pktref_audit.py             (scan gate; or: make pktref)
    python3 tools/pktref_audit.py --selftest  (verify the gate's own logic)

Exit codes: 0 = no un-whitelisted mismatches (scan) / all checks passed
(selftest), 1 = at least one error (scan) / any selftest failure.
"""

import collections
import json
import os
import re
import sys

# repo root = parent of tools/ (this script lives in tools/)
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROTO = os.path.join(REPO_ROOT, 'protocol-763.json')
SCAN_ROOTS = [
    os.path.join(REPO_ROOT, 'docs'),
    os.path.join(REPO_ROOT, 'protocol'),
    os.path.join(REPO_ROOT, 'src'),
    os.path.join(REPO_ROOT, 'tests'),
    os.path.join(REPO_ROOT, 'scripts'),
    os.path.join(REPO_ROOT, 'tools'),
]
SCAN_EXTS = ('.md', '.c', '.h', '.py', '.js', '.slp')
EXCLUDED_DIRS = {'node_modules'}
# Root-level files scanned individually (not under a directory root).
SCAN_FILES = [os.path.join(REPO_ROOT, 'PLAN.md')]

# (name, bare-hex-id) pairs that are known false positives — see the
# module docstring for the full reasoning behind each.
KNOWN_FALSE_POSITIVES = {
    ('disconnect', '1a'): 'kick_disconnect shorthand (play.toClient 0x1a)',
    ('success', '64'): 'system_chat success-message content (0x64)',
    ('difficulty', '13'): 'lock_difficulty shorthand (play.toServer 0x13)',
    ('login', '03'): 'login state + compress packet (login.toClient 0x03)',
    ('login', '02'): 'login state + success packet (login.toClient 0x02)',
    ('login', '01'): 'login state + encryption_begin packet (login.toClient '
                     '0x01 Encryption Request S->C, login.toServer 0x01 '
                     'Encryption Response C->S; M38)',
    ('flying', '02'): 'ability-flags bitmask bit (flying), not packet 0x17',
}

# Bare 0xNN hex tokens in prose that are NOT packet ids but legitimate
# wire/schema constants (the bare-id validator allows these). Verified
# 2026-12-21 against the docs — every bare 0xNN in docs/ + protocol/ is
# either a valid packet id or one of these:
#   'ff' — the entityMetadataLoop terminator byte (0xff ends the entry
#          loop; chat-presence.md / entities.md) AND the chunk-data
#          air / full-sky-light fill byte (0xFF; chunk-data.md).
#   '80' — a varint byte that reads back as -128 (entities.md:64).
SCHEMA_CONSTANTS = {'ff', '80'}

# Bare-id validation is a PROSE check: only markdown docs carry bare
# packet-id references. Code files (src/*.c, tests/*.py, tools/*.js) are
# full of hex literals that are not packet-id claims, so they are out.
BARE_ID_ROOTS = [
    os.path.join(REPO_ROOT, 'docs'),
    os.path.join(REPO_ROOT, 'protocol'),
]
BARE_ID_EXT = '.md'
BARE_ID_PAT = re.compile(r'0x([0-9a-fA-F]{1,2})\b')

# Cross-reference (doc-link) integrity: .md file references in docs/ +
# protocol/ markdown must resolve to an existing file. A reference is
# checked against four candidate locations (repo-root-relative, the
# referencing file's own directory, and the protocol/ and docs/ prefixes
# for bare names), so "protocol/1.20.1-x.md", "1.20.1-x.md" (from a
# protocol doc) and "PLAN.md" all resolve. A reference that resolves
# nowhere is an ERROR (exit 1) — a broken doc link.
DOCREF_PAT = re.compile(
    r'`?((?:docs/|protocol/|src/|tests/|scripts/|tools/)?'
    r'[A-Za-z0-9][A-Za-z0-9._-]*\.md)`?')


def docref_errors(text, refdir):
    """Return (ref_count, [(lineno, ref), ...]) for .md file references in
    text; the list holds those that do NOT resolve to an existing file.
    refdir is the referencing file's directory (absolute). Resolution
    candidates: repo root, refdir, protocol/, docs/ (all under REPO_ROOT).
    """
    errors = []
    total = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in DOCREF_PAT.finditer(line):
            total += 1
            ref = m.group(1)
            candidates = [
                os.path.join(REPO_ROOT, ref),
                os.path.join(refdir, ref),
                os.path.join(REPO_ROOT, 'protocol', ref),
                os.path.join(REPO_ROOT, 'docs', ref),
            ]
            if not any(os.path.isfile(c) for c in candidates):
                errors.append((lineno, ref))
    return total, errors


# Pinned-suite integrity: the protocol docs' pinning tables cite wire
# suites ("tests/test_m4_chat.py" or bare "test_m4_chat.py"). A pinning
# table asserting "shape X is pinned by suite Y" is a VERIFICATION CLAIM:
# if suite Y does not exist, the pin it claims is unverifiable — a real
# doc-accuracy bug. Every such reference in protocol/ markdown must
# resolve to an existing tests/*.py file.
#
# SCOPE: protocol/ ONLY, not docs/. docs/ROADMAP.md and docs/SCRIPTING.md
# are narrative/planning documents, not pinning tables. Their test refs
# include forward-looking "**Test plan.**" sections whose suite names are
# historical PLANNING ARTIFACTS (e.g. ROADMAP's test_m12_mobs.py /
# test_m13_survival_depth.py / test_m14_persistence.py — the delivered
# suites are test_m23_mobs.py / test_m30_fall_damage.py /
# test_m21_persistence.py+test_m22_playerdata.py, named in the ROADMAP's
# own delivered records; ROADMAP:239 explicitly annotates the persistence
# plan names as "planning artifacts"). Rewriting that planning text would
# be guesswork (one plan -> several suites) and would rewrite preserved
# planning history, so narrative/planning test refs are deliberately out
# of scope for this verification-claim check. (Their delivered-record refs
# and SCRIPTING verification claims all resolve today; they are not the
# authoritative pinning surface the gate guards.)
TESTREF_ROOTS = [
    os.path.join(REPO_ROOT, 'protocol'),
]
TESTREF_EXT = '.md'
TESTREF_PAT = re.compile(
    r'(?<![A-Za-z0-9_])(?:tests/)?test_[A-Za-z0-9_]+\.py')


def testref_errors(text):
    """Return (ref_count, [(lineno, ref), ...]) for tests/test_*.py
    references in text; the list holds those that do NOT resolve to an
    existing file. Resolution candidates: repo root (tests/x.py) and
    tests/ (bare x.py), both under REPO_ROOT.
    """
    errors = []
    total = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in TESTREF_PAT.finditer(line):
            total += 1
            ref = m.group(0)
            candidates = [
                os.path.join(REPO_ROOT, ref),
                os.path.join(REPO_ROOT, 'tests', ref),
            ]
            if not any(os.path.isfile(c) for c in candidates):
                errors.append((lineno, ref))
    return total, errors


def build_name_map():
    """name -> set of authoritative bare-hex ids (any state/direction)."""
    with open(PROTO, encoding='utf-8') as f:
        d = json.load(f)
    name_map = collections.defaultdict(set)
    for state in ['handshaking', 'status', 'login', 'play']:
        for direction in ['toClient', 'toServer']:
            stream = d.get(state, {}).get(direction)
            if not stream:
                continue
            pk = stream['types'].get('packet')
            if not pk:
                continue

            def find_mapper(node):
                if isinstance(node, list) and len(node) == 2 and node[0] == 'mapper':
                    return node[1].get('mappings')
                return None

            mappings = None
            for field in pk[1]:
                m = find_mapper(field.get('type'))
                if m:
                    mappings = m
                    break
            if not mappings:
                continue
            for idkey, name in mappings.items():
                # store bare hex (no 0x prefix) so the regex-captured digits
                # compare directly
                name_map[name].add(idkey.lower().replace('0x', ''))
    return name_map


def scan_text(text, name_map):
    """Return list of (line_no, raw_ref, id_hex, name, ok) for text."""
    findings = []
    # pattern A: 0xNN <name>   (id then name)
    # pattern B: <name> 0xNN   (name then id)
    # pattern C: <name> (0xNN) (parenthesized heading form, e.g.
    #            "### chat_message (0x05)" — the docs' dominant heading
    #            style; the paren breaks patterns A/B's \s+0x adjacency)
    # Names may carry hyphens (docs write "keep-alive" where the
    # authoritative protocol-763.json name is "keep_alive"); captured
    # names are normalized hyphen->underscore before the lookup.
    pat_id_name = re.compile(r'0x([0-9a-fA-F]{1,2})\s+([a-z][a-z0-9_-]{2,})')
    pat_name_id = re.compile(r'\b([a-z][a-z0-9_-]{2,})\s+0x([0-9a-fA-F]{1,2})')
    pat_paren = re.compile(r'\b([a-z][a-z0-9_-]{2,})\s*\((0x[0-9a-fA-F]{1,2})\)')
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in pat_id_name.finditer(line):
            id_hex = m.group(1).lower()
            name = m.group(2).replace('-', '_')
            if name in name_map:
                findings.append((lineno, m.group(0), id_hex, name,
                                 id_hex in name_map[name]))
        for m in pat_name_id.finditer(line):
            name = m.group(1).replace('-', '_')
            id_hex = m.group(2).lower()
            if name in name_map:
                findings.append((lineno, m.group(0), id_hex, name,
                                 id_hex in name_map[name]))
        for m in pat_paren.finditer(line):
            name = m.group(1).replace('-', '_')
            id_hex = m.group(2).lower().replace('0x', '')
            if name in name_map:
                findings.append((lineno, m.group(0), id_hex, name,
                                 id_hex in name_map[name]))
    return findings


def scan(path, name_map):
    """Return scan_text findings for a file (missing file -> empty)."""
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            text = f.read()
    except OSError:
        return []
    return scan_text(text, name_map)


def bare_id_errors(text, valid_ids):
    """Return (token_count, [(lineno, raw), ...]) for bare 0xNN tokens in
    text that are neither a valid packet id nor a SCHEMA_CONSTANTS byte."""
    errors = []
    total = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in BARE_ID_PAT.finditer(line):
            total += 1
            id_hex = m.group(1).lower()
            if id_hex not in valid_ids and id_hex not in SCHEMA_CONSTANTS:
                errors.append((lineno, m.group(0)))
    return total, errors


def selftest():
    """Verify the gate's own logic: authoritative facts + scan behavior.

    Pins name->id facts straight from protocol-763.json (a drift in the
    authoritative table trips this), exercises scan_text on synthetic
    refs (correct / mismatched / hyphenated / whitelisted / colloquial),
    and sanity-checks the whitelist (every whitelisted pair must be a
    real mismatch, so a whitelist entry can never mask a consistent
    reference). No temp files.
    """
    nm = build_name_map()
    failures = []

    # 1. authoritative name->id facts (verified against protocol-763.json
    #    2026-12-21; direction-dependent names carry both ids)
    facts = {
        'entity_metadata': {'52'},
        'keep_alive': {'12', '23'},        # play.toServer 0x12 + toClient 0x23
        'bundle_delimiter': {'00'},
        'rel_entity_move': {'2b'},
        'entity_update_attributes': {'6a'},
        'kick_disconnect': {'1a'},
        'lock_difficulty': {'13'},
        'system_chat': {'64'},
        'spawn_entity': {'01'},
        'game_state_change': {'1f'},
        'abilities': {'1c', '34'},         # play.toServer 0x1c + toClient 0x34
        'difficulty': {'0c'},
        'flying': {'17'},
        'login': {'28'},                   # play.toClient (docs call it join_game)
        'success': {'02'},
        'disconnect': {'00'},
    }
    for name, expected in facts.items():
        got = nm.get(name)
        if got != expected:
            failures.append('fact %s: expected %s, got %s'
                            % (name, sorted(expected), sorted(got or [])))

    # 2. scan behavior on synthetic refs
    sample = ('0x52 entity_metadata\n'      # consistent
              '0x2b entity_metadata\n'      # mismatch (would be an error)
              'entity_metadata 0x52\n'      # consistent (name-then-id)
              '0x23 keep-alive\n'           # consistent (hyphen normalization)
              '0x64 success\n'              # mismatch, whitelisted FP
              '0x28 join_game\n'            # colloquial name -> skipped
              'chat_message (0x05)\n'       # consistent (paren heading form)
              'entity_metadata (0x2b)\n')   # mismatch (paren heading form)
    findings = scan_text(sample, nm)
    by_raw = {}
    for (_, raw, _, _, ok) in findings:
        by_raw[raw] = ok
    checks = [
        ('0x52 entity_metadata', True),
        ('0x2b entity_metadata', False),
        ('entity_metadata 0x52', True),
        ('0x23 keep-alive', True),
        ('0x64 success', False),
        ('chat_message (0x05)', True),
        ('entity_metadata (0x2b)', False),
    ]
    for raw, expected in checks:
        if raw not in by_raw:
            failures.append('scan: %r produced no finding' % raw)
        elif by_raw[raw] != expected:
            failures.append('scan: %r expected ok=%s, got %s'
                            % (raw, expected, by_raw[raw]))
    if '0x28 join_game' in by_raw:
        failures.append('scan: colloquial join_game should be skipped, '
                        'got a finding')

    # 3. whitelist sanity: every whitelisted pair must be a REAL mismatch
    #    (name authoritative, id NOT among its authoritative ids), so a
    #    whitelist entry can never mask a consistent reference.
    for (name, id_hex) in KNOWN_FALSE_POSITIVES:
        if name not in nm:
            failures.append('whitelist (%s, %s): name not authoritative'
                            % (name, id_hex))
        elif id_hex in nm[name]:
            failures.append('whitelist (%s, %s): id is authoritative for '
                            '%s — would mask nothing' % (name, id_hex, name))

    # 4. bare-id validation: valid ids + schema constants pass; a bare id
    #    that is neither is flagged. 0x99 is asserted NOT a packet id so
    #    the fixture stays honest if the table ever changes.
    valid_ids = set()
    for ids in nm.values():
        valid_ids.update(ids)
    if '99' in valid_ids:
        failures.append('bare-id selftest: 0x99 is now a valid packet id — '
                        'pick a different invalid fixture')
    bare_sample = ('the server sends 0x52\n'      # valid id -> no error
                   'terminator 0xff and 0x80\n'   # schema constants -> ok
                   'bogus 0x99\n')                # invalid -> 1 error
    btotal, berrs = bare_id_errors(bare_sample, valid_ids)
    if btotal != 4:
        failures.append('bare-id: expected 4 tokens, got %d' % btotal)
    if len(berrs) != 1 or berrs[0][1] != '0x99':
        failures.append('bare-id: expected exactly one error for 0x99, got '
                        '%s' % (berrs,))

    # 5. cross-reference (doc-link) integrity: a reference that resolves
    #    (PLAN.md) passes; a bogus one is flagged. Filesystem-dependent:
    #    PLAN.md must exist and the bogus name must not.
    if not os.path.isfile(os.path.join(REPO_ROOT, 'PLAN.md')):
        failures.append('docref selftest: PLAN.md missing — fixture broken')
    dref_sample = ('see PLAN.md for status\n'
                   'and zzz-nonexistent-xyz.md (bogus)\n')
    dtotal, derrs = docref_errors(dref_sample,
                                  os.path.join(REPO_ROOT, 'docs'))
    if dtotal != 2:
        failures.append('docref: expected 2 refs, got %d' % dtotal)
    if len(derrs) != 1 or derrs[0][1] != 'zzz-nonexistent-xyz.md':
        failures.append('docref: expected exactly one error for the bogus '
                        'ref, got %s' % (derrs,))

    # 6. pinned-suite integrity: a real suite ref (tests/test_m1.py) and a
    #    bare form (test_m1.py) resolve; a bogus suite is flagged; and the
    #    identifier lookbehind keeps "contest_x.py" from matching test_x.py.
    if not os.path.isfile(os.path.join(REPO_ROOT, 'tests', 'test_m1.py')):
        failures.append('testref selftest: tests/test_m1.py missing — '
                        'fixture broken')
    tref_sample = ('pinned by tests/test_m1.py\n'
                   'and bare test_m1.py\n'
                   'bogus tests/test_zzz_nonexistent_xyz.py\n'
                   'not a suite: contest_x.py\n')
    ttotal, terrs = testref_errors(tref_sample)
    if ttotal != 3:
        failures.append('testref: expected 3 refs (contest_x.py must NOT '
                        'match), got %d' % ttotal)
    if len(terrs) != 1 or terrs[0][1] != 'tests/test_zzz_nonexistent_xyz.py':
        failures.append('testref: expected exactly one error for the bogus '
                        'suite ref, got %s' % (terrs,))

    if failures:
        print('selftest: %d failure(s)' % len(failures))
        for f in failures:
            print('  FAIL ' + f)
        return 1
    print('selftest: all checks passed (%d facts, %d scan refs, %d whitelist '
          'pairs, bare-id + docref + testref fixtures)'
          % (len(facts), len(checks), len(KNOWN_FALSE_POSITIVES)))
    return 0


def main():
    name_map = build_name_map()
    print('authoritative names: %d' % len(name_map))

    files = []
    for root in SCAN_ROOTS:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
            for fn in filenames:
                if fn.endswith(SCAN_EXTS):
                    files.append(os.path.join(dirpath, fn))
    files.extend(SCAN_FILES)
    # The audit script's own source is excluded: it carries synthetic
    # selftest fixtures and illustrative FP examples, which are not doc
    # claims. The --selftest mode verifies the whitelist rigorously.
    self_path = os.path.abspath(__file__)
    files = [f for f in files if os.path.abspath(f) != self_path]

    total_refs = 0
    errors = []
    known_fps = []
    fp_occurrences = collections.Counter()
    for f in sorted(files):
        for (lineno, raw, id_hex, name, ok) in scan(f, name_map):
            total_refs += 1
            if not ok:
                if (name, id_hex) in KNOWN_FALSE_POSITIVES:
                    known_fps.append((f, lineno, raw, id_hex, name))
                    fp_occurrences[(name, id_hex)] += 1
                else:
                    errors.append((f, lineno, raw, id_hex, name,
                                   sorted(name_map[name])))

    print('scanned %d files, %d packet-name references' % (len(files), total_refs))
    print('errors: %d' % len(errors))
    for (f, lineno, raw, id_hex, name, auth) in errors:
        print('  ERROR %s:%d  "%s"  -> claimed 0x%s but authoritative '
              'ids for %s are %s' % (f, lineno, raw, id_hex, name, auth))
    print('known false positives (whitelisted, investigated+dismissed): %d'
          % len(known_fps))
    for (f, lineno, raw, id_hex, name) in known_fps:
        print('  FP    %s:%d  "%s"  (%s)'
              % (f, lineno, raw, KNOWN_FALSE_POSITIVES[(name, id_hex)]))

    # Whitelist relevance (informational): every whitelisted pair should
    # still occur in the tree. A zero-occurrence entry is stale config —
    # surfaced, not an error (fixing the loose prose it whitelists is a
    # good thing and must not turn the gate red).
    stale = [p for p in KNOWN_FALSE_POSITIVES if fp_occurrences.get(p, 0) == 0]
    print('stale whitelist entries (0 occurrences — clean up): %d' % len(stale))
    for p in stale:
        print('  STALE %s' % (p,))

    # Prose-doc consistency checks. bare-id + doc-link scan docs/ +
    # protocol/ markdown; pinned-suite scans protocol/ ONLY (the pinning
    # tables — the verification-claim surface; see TESTREF_ROOTS comment).
    # Each markdown file is read once; protocol/ files additionally feed
    # the pinned-suite check.
    valid_ids = set()
    for ids in name_map.values():
        valid_ids.update(ids)
    bare_errors = []
    bare_total = 0
    docref_errs = []
    docref_total = 0
    testref_errs = []
    testref_total = 0
    bare_files = []
    for root in BARE_ID_ROOTS:
        for dirpath, _, filenames in os.walk(root):
            for fn in filenames:
                if fn.endswith(BARE_ID_EXT):
                    bare_files.append(os.path.join(dirpath, fn))
    protocol_prefix = TESTREF_ROOTS[0] + os.sep
    for f in sorted(bare_files):
        try:
            with open(f, encoding='utf-8', errors='replace') as fh:
                text = fh.read()
        except OSError:
            continue
        refdir = os.path.dirname(os.path.abspath(f))

        total, errs = bare_id_errors(text, valid_ids)
        bare_total += total
        for (lineno, raw) in errs:
            bare_errors.append((f, lineno, raw))

        total, errs = docref_errors(text, refdir)
        docref_total += total
        for (lineno, ref) in errs:
            docref_errs.append((f, lineno, ref))

        # Pinned-suite check: protocol/ pinning tables only.
        if os.path.abspath(f).startswith(protocol_prefix):
            total, errs = testref_errors(text)
            testref_total += total
            for (lineno, ref) in errs:
                testref_errs.append((f, lineno, ref))

    print('bare 0xNN tokens in prose docs: %d (non-id, non-constant: %d)'
          % (bare_total, len(bare_errors)))
    for (f, lineno, raw) in bare_errors:
        print('  BARE-ERROR %s:%d  "%s" is not a packet id nor a schema '
              'constant' % (f, lineno, raw))

    print('doc file references in docs/+protocol: %d (unresolvable: %d)'
          % (docref_total, len(docref_errs)))
    for (f, lineno, ref) in docref_errs:
        print('  DOCREF-ERROR %s:%d  "%s" does not resolve to a file'
              % (f, lineno, ref))

    print('pinned wire-suite refs in protocol/ pinning tables: %d '
          '(nonexistent: %d)' % (testref_total, len(testref_errs)))
    for (f, lineno, ref) in testref_errs:
        print('  TESTREF-ERROR %s:%d  "%s" does not resolve to a tests/*.py '
              'file' % (f, lineno, ref))

    return 1 if (errors or bare_errors or docref_errs or testref_errs) else 0


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--selftest':
        sys.exit(selftest())
    sys.exit(main())