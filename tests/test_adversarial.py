"""Path 1 (cont.): adversarial / boundary correctness for the native core.

Targets the failure modes the brief explicitly warns about:
  * hash collisions must never forge a false hit (full-key verify);
  * degenerate keys (all-zero, repeated bytes) and a *high load* of many
    near-identical keys must not lose or duplicate matches;
  * frame-tail bounds: the last valid window is exactly at len-8, and no window
    may read past the buffer;
  * every-offset coverage: overlapping windows are all visited.
"""

import random


def _t(h):
    return (h.total_hits, h.best_level, h.first_off, h.first_rule)


def test_load_many_similar_keys_high_load(fresh_pair):
    """A large library of keys packed in the low bytes stresses probe chains."""
    rules = []
    for i in range(60_000):
        fp = i.to_bytes(8, "little")  # dense, clustered low-bit keys
        rules.append((fp, (i % 9) + 1, i + 1))
    core, ref = fresh_pair(rules)
    assert core.fp_count == 60_000
    # spot-check 500 random present keys: the bare 8-byte key is exactly one
    # window, so it must yield exactly its own rule (no alias from a colliding
    # key in the dense family).
    rng = random.Random(1)
    for _ in range(500):
        i = rng.randrange(60_000)
        fp = i.to_bytes(8, "little")
        a = core.scan(fp)  # single 8-byte window
        assert a.total_hits == 1 and a.first_rule == i + 1
        assert a.best_level == (i % 9) + 1
    # absent near-miss keys must not match
    for i in range(60_000, 60_500):
        fp = i.to_bytes(8, "little")
        assert core.scan(fp).total_hits == 0
    # and full differential agreement on embedded occurrences
    for _ in range(200):
        i = rng.randrange(60_000)
        fp = i.to_bytes(8, "little")
        payload = b"xx" + fp + b"yy"
        assert _t(core.scan(payload)) == _t(ref.scan(payload))


def test_degenerate_all_zero_and_repeat_keys(fresh_pair):
    rules = [
        (b"\x00" * 8, 9, 1),
        (b"\xff" * 8, 8, 2),
        (b"\xaa" * 8, 7, 3),
    ]
    core, ref = fresh_pair(rules)
    for fp, lvl, rid in rules:
        payload = b"\x55" * 3 + fp + b"\x55" * 3
        a, b = core.scan(payload), ref.scan(payload)
        assert _t(a) == _t(b)
        assert a.total_hits == 1 and a.first_rule == rid


def test_collision_style_keys_do_not_forge_hits(fresh_pair):
    """Construct keys and check no collision yields a false hit.

    We cannot force a 64-bit hash collision portably, but we can ensure that
    *distinct stored keys* that are highly similar never alias: scanning each
    stored key yields exactly its own rule id, and a one-bit-flipped variant
    (absent) yields no hit.
    """
    base = 0x1234_5678_9ABC_DEF0
    rules = []
    keys = []
    for b in range(64):
        k = base ^ (1 << b)
        keys.append(k)
        rules.append((k.to_bytes(8, "little"), 5, b + 1))
    core, ref = fresh_pair(rules)
    for b, k in enumerate(keys):
        fp = k.to_bytes(8, "little")
        a = core.scan(b".." + fp + b"..")
        assert a.total_hits == 1 and a.first_rule == b + 1
    # one-bit flip into a non-stored key near the family
    for b in range(64):
        k = base ^ (1 << b) ^ (1 << ((b + 3) % 64))
        fp = k.to_bytes(8, "little")
        if k in keys:
            continue
        assert core.scan(b".." + fp + b"..").total_hits == 0


def test_every_offset_scanned_no_skips(fresh_pair):
    """Place a fingerprint at every possible offset; each must be counted."""
    fp = b"PATTERN!"
    core, ref = fresh_pair([(fp, 1, 7)])
    for pos in range(0, 40):
        payload = bytearray(b"\x99" * (pos + 8 + 5))
        payload[pos : pos + 8] = fp
        # ensure uniqueness: only one occurrence
        a = core.scan(bytes(payload))
        assert a.total_hits == 1, f"offset {pos} missed"
        assert a.first_off == pos
        assert _t(a) == _t(ref.scan(bytes(payload)))


def test_tail_window_exact_boundary(fresh_pair):
    fp = b"TAILWIN!"
    core, ref = fresh_pair([(fp, 4, 8)])
    # exactly 8 bytes: single window at 0
    assert core.scan(fp).first_off == 0
    # fp at the very tail (last valid start = len-8)
    payload = b"ABCDE" + fp
    assert len(payload) == 13
    a = core.scan(payload)
    assert a.total_hits == 1 and a.first_off == 5
    # 7-byte suffix of a longer payload cannot match (len < 8 handled elsewhere)
    assert core.scan(b"ABCDE" + fp[:7]).total_hits == 0


def test_empty_and_none_payloads(fresh_pair):
    core, ref = fresh_pair([(b"\x00" * 8, 1, 1)])
    assert _t(core.scan(b"")) == (0, 0, -1, 0)
    assert _t(core.scan(b"\x00")) == (0, 0, -1, 0)


def test_random_stress_against_reference(fresh_pair):
    """Randomized rules/frames compared exhaustively with the oracle."""
    rng = random.Random(2024)
    rules = []
    seen = set()
    for rid in range(1, 3001):
        fp = bytes(rng.randrange(256) for _ in range(8))
        if fp in seen:
            continue
        seen.add(fp)
        rules.append((fp, rng.randrange(1, 10), rid))
    core, ref = fresh_pair(rules)
    fps = list(seen)
    for _ in range(400):
        n = rng.randrange(0, 80)
        body = bytearray(rng.randrange(256) for _ in range(n))
        for _ in range(rng.randrange(0, 4)):
            if len(body) >= 8:
                pos = rng.randrange(0, len(body) - 7)
                body[pos : pos + 8] = rng.choice(fps)
        a, b = core.scan(bytes(body)), ref.scan(bytes(body))
        assert _t(a) == _t(b), (bytes(body), a, b)


def test_idmap_stress_remove_and_toggle(fresh_pair):
    """Insert many distinct ids, remove half, then toggle the rest.

    Exercises the tombstone-free back-shift erase in the rule-id map plus
    win/lose fallback under a large live-mutation workload.
    """
    import random

    rng = random.Random(7)
    N = 20_000
    rules = [(i.to_bytes(8, "little"), (i % 9) + 1, i) for i in range(1, N + 1)]
    core, ref = fresh_pair(rules)

    removed = set(rng.sample(range(1, N + 1), N // 2))
    for i in removed:
        assert core.remove_rule(i)
        assert ref.remove_rule(i)

    for i in removed:  # gone: further ops must report failure
        assert core.set_rule_disabled(i, True) is False
        assert ref.set_rule_disabled(i, True) is False
    for i in range(1, N + 1):  # survivors: toggle round-trip
        if i in removed:
            continue
        assert core.set_rule_disabled(i, True) and ref.set_rule_disabled(i, True)
        assert core.get_rule_disabled(i) and ref.get_rule_disabled(i)
        assert core.set_rule_disabled(i, False) and ref.set_rule_disabled(i, False)

    assert core.live_rules == ref.live_rules == N - len(removed)
    survivors = [i for i in range(1, N + 1) if i not in removed]
    for i in survivors[:200]:
        a, b = core.scan(i.to_bytes(8, "little")), ref.scan(i.to_bytes(8, "little"))
        assert _t(a) == _t(b) and a.first_rule == i


def test_grow_after_churn(fresh_pair):
    """Add, remove, then add many more to force the index to grow post-build."""
    rules = [(i.to_bytes(8, "little"), (i % 5) + 1, i + 1) for i in range(2000)]
    core, ref = fresh_pair(rules)
    # remove most, then add a large fresh batch -> drives slot/id table growth
    for i in range(1500):
        core.remove_rule(i + 1)
        ref.remove_rule(i + 1)
    more = [
        (k.to_bytes(8, "little"), (k % 7) + 1, k + 1)
        for k in range(100_000, 110_000)
    ]
    for fp, lvl, rid in more:
        assert core.add_rule(fp, lvl, rid)
        assert ref.add_rule(fp, lvl, rid)
    assert core.fp_count == ref.fp_count
    assert core.live_rules == ref.live_rules
    for fp, lvl, rid in more[::333]:
        a, b = core.scan(fp), ref.scan(fp)
        assert _t(a) == _t(b) and a.total_hits == 1 and a.first_rule == rid
