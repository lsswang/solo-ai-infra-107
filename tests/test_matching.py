"""Path 1: matching-core correctness against the pure-Python oracle.

Covers, per the brief:
  * exact recognition of fingerprints containing embedded NUL bytes;
  * fallback to the same fingerprint's remaining best rule after shielding the
    high-severity primary rule;
  * short (< 8 byte) frames -> no hits;
  * all-zero payloads;
  * overlapping adjacent hits;
  * the full 12,000-frame corpus in both forward and reverse frame-index slices,
    with per-frame native == reference agreement.
"""

import pytest

from reference import RefHit
from fp_core import FrameHit


def _t(h):
    return (h.total_hits, h.best_level, h.first_off, h.first_rule)


def _agree(a, b):
    return _t(a) == (b.total_hits, b.best_level, b.first_off, b.first_rule)


# --------------------------------------------------------------------------
# Targeted semantics
# --------------------------------------------------------------------------

def test_embedded_nul_fingerprint(fresh_pair):
    """An 8-byte fingerprint full of NUL / interior NUL bytes must match exactly."""
    fp = b"\x00\x01\x00\x02\x00\x03\x00\x04"
    core, ref = fresh_pair([(fp, 5, 11)])
    payload = b"AA" + fp + b"BB"
    a, b = core.scan(payload), ref.scan(payload)
    assert _t(a) == (1, 5, 2, 11)
    assert _agree(a, b)


def test_all_zero_fingerprint_and_payload(fresh_pair):
    """All-zero fingerprint over an all-zero payload: every window matches."""
    core, ref = fresh_pair([(b"\x00" * 8, 4, 7)])
    payload = b"\x00" * 20  # 13 windows
    a, b = core.scan(payload), ref.scan(payload)
    assert a.total_hits == 13
    assert a.best_level == 4 and a.first_off == 0 and a.first_rule == 7
    assert _agree(a, b)


def test_short_frame_no_hits(fresh_pair):
    core, ref = fresh_pair([(b"\x00" * 8, 9, 1)])
    for n in range(0, 8):
        payload = b"\x00" * n
        a, b = core.scan(payload), ref.scan(payload)
        assert a.total_hits == 0 and a.first_off == -1 and a.first_rule == 0
        assert _agree(a, b)


def test_exactly_one_window(fresh_pair):
    fp = b"12345678"
    core, ref = fresh_pair([(fp, 3, 99)])
    a = core.scan(fp)  # exactly 8 bytes -> one window
    assert _t(a) == (1, 3, 0, 99)


def test_overlapping_adjacent_hits(fresh_pair):
    """Windows p and p+1 can both match (different fingerprints overlapping)."""
    fp1 = b"ABCDEFGH"
    fp2 = b"BCDEFGHI"
    core, ref = fresh_pair([(fp1, 2, 1), (fp2, 2, 2)])
    payload = b"XABCDEFGHI"  # contains ABCDEFGH at 1 and BCDEFGHI at 2
    a, b = core.scan(payload), ref.scan(payload)
    assert a.total_hits == 2
    assert a.first_off == 1 and a.first_rule == 1
    assert _agree(a, b)


def test_multi_rule_fallback_after_shield(fresh_pair):
    """Shield the high-severity primary -> fall back to best remaining rule.

    Same fingerprint hosts rules with (level, id): (9, 100) primary, (5, 50),
    (5, 20).  With all active the winner is (9,100).  Disabling it must yield
    (5,20) -- max level among the remaining (tie -> min id), not (5,50).
    """
    fp = b"\xde\xad\xbe\xef\x00\x00\x00\x01"
    rules = [(fp, 9, 100), (fp, 5, 50), (fp, 5, 20)]
    core, ref = fresh_pair(rules)
    payload = b"____" + fp + b"____"

    a, b = core.scan(payload), ref.scan(payload)
    assert (a.best_level, a.first_rule) == (9, 100)
    assert _agree(a, b)

    assert core.set_rule_disabled(100, True)
    assert ref.set_rule_disabled(100, True)
    a, b = core.scan(payload), ref.scan(payload)
    assert (a.best_level, a.first_rule) == (5, 20)
    assert _agree(a, b)

    # also disable the (5,20) rule -> (5,50) wins
    core.set_rule_disabled(20, True)
    ref.set_rule_disabled(20, True)
    a, b = core.scan(payload), ref.scan(payload)
    assert (a.best_level, a.first_rule) == (5, 50)
    assert _agree(a, b)

    # disable everything -> no hit at all
    core.set_rule_disabled(50, True)
    ref.set_rule_disabled(50, True)
    a, b = core.scan(payload), ref.scan(payload)
    assert a.total_hits == 0 and a.first_off == -1
    assert _agree(a, b)


def test_remove_rule_fallback(fresh_pair):
    fp = b"removeme"
    rules = [(fp, 9, 100), (fp, 5, 50)]
    core, ref = fresh_pair(rules)
    payload = b".." + fp + b".."
    assert core.scan(payload).first_rule == 100
    assert core.remove_rule(100) and ref.remove_rule(100)
    a, b = core.scan(payload), ref.scan(payload)
    assert a.first_rule == 50 and a.best_level == 5
    assert _agree(a, b)
    # removing the last rule leaves no hit
    assert core.remove_rule(50) and ref.remove_rule(50)
    assert core.scan(payload).total_hits == 0
    assert _agree(core.scan(payload), ref.scan(payload))


def test_disable_and_enable_fp(fresh_pair):
    fp = b"wholedis"
    rules = [(fp, 7, 1), (fp, 3, 2)]
    core, ref = fresh_pair(rules)
    payload = fp
    assert core.disable_fp(fp) and ref.disable_fp(fp)
    assert core.scan(payload).total_hits == 0
    assert _agree(core.scan(payload), ref.scan(payload))
    assert core.enable_fp(fp) and ref.enable_fp(fp)
    a, b = core.scan(payload), ref.scan(payload)
    assert a.first_rule == 1 and a.best_level == 7
    assert _agree(a, b)


def test_first_hit_offsets_and_best_level_aggregate(fresh_pair):
    """best_level is the max over all matched offsets; first_* the smallest."""
    a_fp, b_fp = b"AAAAAAAA", b"BBBBBBBB"
    rules = [(a_fp, 3, 10), (b_fp, 8, 20)]
    core, ref = fresh_pair(rules)
    # B first (level 8) then A (level 3): first is B, best is 8
    payload = b".." + b_fp + b".." + a_fp + b"zz"
    a, b = core.scan(payload), ref.scan(payload)
    assert a.first_off == 2 and a.first_rule == 20
    assert a.best_level == 8
    assert a.total_hits == 2
    assert _agree(a, b)
    # reverse order: A first (level 3), B later (level 8)
    payload2 = b".." + a_fp + b".." + b_fp + b"zz"
    a2, b2 = core.scan(payload2), ref.scan(payload2)
    assert a2.first_off == 2 and a2.first_rule == 10 and a2.best_level == 8
    assert _agree(a2, b2)


def test_duplicate_rule_id_rejected(fresh_pair):
    core, ref = fresh_pair([(b"12345678", 1, 5)])
    assert core.add_rule(b"87654321", 2, 5) is False
    assert ref.add_rule(b"87654321", 2, 5) is False


def test_bulk_add_equals_single_add(scenario):
    """fp_add_rules_bulk must be observationally identical to per-rule adds."""
    from fp_core import MatchCore

    bulk = MatchCore()
    assert bulk.add_rules(scenario.rules) == len(scenario.rules)
    bulk.build()

    single = MatchCore()
    for fp, lvl, rid in scenario.rules:
        assert single.add_rule(fp, lvl, rid)
    single.build()

    assert bulk.fp_count == single.fp_count
    same = [
        (e1.key, e1.n_rules, e1.best_lvl, e1.best_rule)
        == (e2.key, e2.n_rules, e2.best_lvl, e2.best_rule)
        for (e1, e2) in zip(bulk.snapshot(), single.snapshot())
    ]
    assert all(same)
    for fr in scenario.frames[::97]:
        assert _t(bulk.scan(fr)) == _t(single.scan(fr))
    bulk.close()
    single.close()


# --------------------------------------------------------------------------
# Full corpus, both entry layouts
# --------------------------------------------------------------------------

def test_full_corpus_forward(scenario, cores):
    core, ref = cores
    mismatches = 0
    for i, fr in enumerate(scenario.forward_frames):
        if not _agree(core.scan(fr), ref.scan(fr)):
            mismatches += 1
    assert mismatches == 0, f"{mismatches} frames disagreed (forward)"


def test_full_corpus_reverse(scenario, cores):
    core, ref = cores
    mismatches = 0
    for i, fr in enumerate(scenario.reverse_frames):
        if not _agree(core.scan(fr), ref.scan(fr)):
            mismatches += 1
    assert mismatches == 0, f"{mismatches} frames disagreed (reverse)"


def test_bulk_scan_matches_per_frame_both_layouts(scenario, cores):
    """fp_scan_bulk over the packed buffers == per-frame fp_scan, both layouts."""
    core, ref = cores
    for payload, offsets, frames in (
        (scenario.payload_fwd, scenario.offsets_fwd, scenario.forward_frames),
        (scenario.payload_rev, scenario.offsets_rev, scenario.reverse_frames),
    ):
        bulk = core.scan_bulk(payload, offsets)
        assert len(bulk) == len(frames)
        for i, fr in enumerate(frames):
            assert _t(bulk[i]) == _t(core.scan(fr))
            assert _agree(bulk[i], ref.scan(fr))


def test_forward_reverse_same_frames_same_results(scenario, cores):
    """The same physical frame must give the same result in either layout."""
    core, _ = cores
    fwd = core.scan_bulk(scenario.payload_fwd, scenario.offsets_fwd)
    rev = core.scan_bulk(scenario.payload_rev, scenario.offsets_rev)
    # rev[i] corresponds to fwd[N-1-i] for the full-corpus index slices
    n = len(fwd)
    for i in range(n):
        assert _t(rev[i]) == _t(fwd[n - 1 - i])


def test_corpus_includes_edge_frames(scenario):
    assert any(len(f) < 8 for f in scenario.frames), "no short frames generated"
    assert any(len(f) >= 8 and f.count(0) == len(f) for f in scenario.frames), (
        "no all-zero payloads generated"
    )
