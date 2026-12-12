"""Path 1 (cont.): eight dynamic-policy rounds stay consistent with the oracle.

The brief stresses that 8 rounds of "inject new features / shield false positives
/ unshield / permanently retire old rules" must not desynchronise the live
scanner or the same-fingerprint fallback.  After every round we compare native
results against the pure-Python reference on a fixed sample of frames, and at the
end we compare the full per-fingerprint aggregate snapshot.
"""


def _t(h):
    return (h.total_hits, h.best_level, h.first_off, h.first_rule)


def _ref_t(h):
    return (h.total_hits, h.best_level, h.first_off, h.first_rule)


def _apply(op, core, ref):
    if op.kind == "add":
        assert core.add_rule(op.fp, op.level, op.rule_id)
        assert ref.add_rule(op.fp, op.level, op.rule_id)
    elif op.kind == "shield":
        core.set_rule_disabled(op.rule_id, True)
        ref.set_rule_disabled(op.rule_id, True)
    elif op.kind == "unshield":
        core.set_rule_disabled(op.rule_id, False)
        ref.set_rule_disabled(op.rule_id, False)
    elif op.kind == "remove":
        core.remove_rule(op.rule_id)
        ref.remove_rule(op.rule_id)
    elif op.kind == "disable_fp":
        core.disable_fp(op.fp)
        ref.disable_fp(op.fp)
    elif op.kind == "enable_fp":
        core.enable_fp(op.fp)
        ref.enable_fp(op.fp)
    else:  # pragma: no cover
        raise AssertionError(f"unknown policy op {op.kind}")


def test_policy_rounds_match_reference(scenario, cores):
    core, ref = cores
    sample = [scenario.frames[i] for i in range(0, len(scenario.frames), 131)]

    for rnd, ops in enumerate(scenario.policy_rounds):
        for op in ops:
            _apply(op, core, ref)
        for fr in sample:
            assert _t(core.scan(fr)) == _ref_t(ref.scan(fr)), (
                f"round {rnd}: native/ref disagreed on a frame"
            )
        assert core.live_rules == ref.live_rules, f"round {rnd}: live rule count differs"
        assert core.fp_count == ref.fp_count, f"round {rnd}: fp count differs"


def test_policy_rounds_snapshot_agreement(scenario, cores):
    core, ref = cores
    for ops in scenario.policy_rounds:
        for op in ops:
            _apply(op, core, ref)
    native = {e.key: (e.n_rules, e.best_lvl, e.best_rule) for e in core.snapshot()}
    reference = {k: (n, bl, br) for (k, n, bl, br) in ref.snapshot()}
    assert native.keys() == reference.keys()
    assert native == reference


def test_shield_primary_falls_back_under_policy(scenario, cores):
    """End-to-end: a fingerprint with a shielded high-severity primary still
    reports the highest *remaining* active rule, not the shielded id."""
    core, ref = cores
    # find a fingerprint with >= 2 rules in the initial library
    from collections import Counter

    counts = Counter(fp for fp, _, _ in scenario.rules)
    multi_fp = next(fp for fp, c in counts.items() if c >= 2)
    rules_on_fp = [(lvl, rid) for (fp, lvl, rid) in scenario.rules if fp == multi_fp]
    rules_on_fp.sort(key=lambda x: (-x[0], x[1]))
    primary_lvl, primary_id = rules_on_fp[0]

    payload = b"zz" + multi_fp + b"zz"
    before = core.scan(payload)
    assert before.first_rule == primary_id

    core.set_rule_disabled(primary_id, True)
    ref.set_rule_disabled(primary_id, True)
    after = core.scan(payload)
    # expected winner among the remaining rules
    remaining = [(lvl, rid) for (lvl, rid) in rules_on_fp if rid != primary_id]
    exp_lvl, exp_rid = max(remaining, key=lambda x: (x[0], -x[1]))
    assert (after.best_level, after.first_rule) == (exp_lvl, exp_rid)
    assert _t(after) == _ref_t(ref.scan(payload))
