"""Performance harness for the native matching core + audit console.

Measures the full pipeline the brief cares about, on a single CPU, five times:

  build   : load 30,000 initial rules into the native core and build the index.
  policy  : apply the eight rounds of feature add / shield / unshield / remove.
  scan    : full 12,000-frame sliding-window scan over the whole ~9 MiB corpus,
            in *both* entry layouts (forward and reverse frame order).
  audit   : persist the audit decisions for one controller (relational DB).

For each layout we also verify the "native core faster than X" claims:

  * python dict sliding window  -- must be >10x slower than native;
  * brute-force per-rule scan   -- must be >100x slower than native.

Output is JSON so other tooling can consume it; the default ``main`` prints a
human table and asserts the hard budgets:

  * per-layout full-flow latency (build+policies+scan) <= 0.12 s  (5-run max)
  * peak RSS <= 128 MiB
  * native scan >= 10x faster than Python dict, >= 100x faster than brute force

The numbers are reported per phase (build / policy / scan / audit) as required.
"""

from __future__ import annotations

import argparse
import gc
import json
import resource
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fp_core import MatchCore  # noqa: E402
from scenario import build_scenario  # noqa: E402
from audit_console import AuditConsole  # noqa: E402


def _peak_rss_mib() -> float:
    """True peak resident set of *this* process, in MiB.

    ``resource.ru_maxrss`` is inherited across fork+exec on Linux, so a process
    launched from a large parent reports the parent's high-water mark.  The
    kernel's ``VmHWM`` in ``/proc/self/status`` is reset on exec and reflects
    this process's own peak; prefer it, falling back to ``ru_maxrss`` elsewhere.
    """
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024.0  # kB -> MiB
    except OSError:
        pass
    # Fallback: ru_maxrss is KiB on Linux, bytes on macOS.
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return rss / (1024.0 * 1024.0) if sys.platform == "darwin" else rss / 1024.0


def _load_core(scn) -> MatchCore:
    core = MatchCore()
    # One bulk FFI call models a device ingesting its whole feature library; the
    # per-rule add_rule path is also exercised by the correctness tests.
    added = core.add_rules(scn.rules)
    assert added == len(scn.rules), (added, len(scn.rules))
    core.build()
    return core


def _apply_policies(core: MatchCore, scn) -> None:
    for ops in scn.policy_rounds:
        for op in ops:
            if op.kind == "add":
                core.add_rule(op.fp, op.level, op.rule_id)
            elif op.kind == "shield":
                core.set_rule_disabled(op.rule_id, True)
            elif op.kind == "unshield":
                core.set_rule_disabled(op.rule_id, False)
            elif op.kind == "remove":
                core.remove_rule(op.rule_id)
            elif op.kind == "disable_fp":
                core.disable_fp(op.fp)
            elif op.kind == "enable_fp":
                core.enable_fp(op.fp)


def _time_once(scn, core_factory, *, with_audit: bool = False) -> dict:
    """One full flow; returns per-phase seconds and aggregate hit count.

    When ``with_audit`` is set, the forward scan's frames are also adjudicated
    and persisted for one controller -- this is the cross-language call plus
    audit persistence leg the brief includes in the timed full flow.
    """
    gc.collect()
    t0 = time.perf_counter()
    core = core_factory(scn)
    t_build = time.perf_counter() - t0

    t0 = time.perf_counter()
    _apply_policies(core, scn)
    t_policy = time.perf_counter() - t0

    t0 = time.perf_counter()
    res_fwd = core.scan_bulk(scn.payload_fwd, scn.offsets_fwd)
    t_scan_fwd = time.perf_counter() - t0

    t0 = time.perf_counter()
    res_rev = core.scan_bulk(scn.payload_rev, scn.offsets_rev)
    t_scan_rev = time.perf_counter() - t0

    t_audit = 0.0
    t_audit_rev = 0.0
    if with_audit:
        con = AuditConsole(core, db_path=":memory:")
        con.ensure_controller("plc-bench")
        con.publish_rule_set(1, "bench")
        t0 = time.perf_counter()
        con.adjudicate_frames("plc-bench", res_fwd)
        t_audit = time.perf_counter() - t0
        # reverse layout also persisted, so both full-flow figures include the
        # same audit-persistence cost (no asymmetry in the two layouts).
        t0 = time.perf_counter()
        con.adjudicate_frames("plc-bench", res_rev)
        t_audit_rev = time.perf_counter() - t0
        assert con.verify_ledger()
        con.close()

    hits_fwd = sum(r.total_hits for r in res_fwd)
    hits_rev = sum(r.total_hits for r in res_rev)
    core.close()
    return {
        "build_s": t_build,
        "policy_s": t_policy,
        "scan_fwd_s": t_scan_fwd,
        "scan_rev_s": t_scan_rev,
        "audit_s": t_audit,
        "audit_rev_s": t_audit_rev,
        "flow_fwd_s": t_build + t_policy + t_scan_fwd + t_audit,
        "flow_rev_s": t_build + t_policy + t_scan_rev + t_audit_rev,
        "hits_fwd": hits_fwd,
        "hits_rev": hits_rev,
    }


def _python_dict_scan(scn) -> float:
    """Reference Python dict sliding-window scan over the forward corpus.

    This models a straightforward dict lookup per window (the common Naive
    approach); it ignores multi-rule fallback (native does more work) so it is a
    *conservative* baseline that biases *against* native being faster.
    """
    d = {}
    for fp, lvl, rid in scn.rules:
        d[fp] = (lvl, rid)
    frames = scn.forward_frames
    t0 = time.perf_counter()
    total = 0
    for fr in frames:
        L = len(fr)
        for p in range(L - 7):
            v = d.get(fr[p:p + 8])
            if v is not None:
                total += 1
    return time.perf_counter() - t0


def _brute_force_scan(scn) -> float:
    """Brute force: for each offset, compare against every distinct fingerprint."""
    fpset = list({fp for fp, _, _ in scn.rules})
    frames = scn.forward_frames
    t0 = time.perf_counter()
    total = 0
    # Cap the work so the harness finishes in reasonable wall time; we scale the
    # measured time back up to the full corpus for a fair per-frame comparison.
    probe = frames[:200]
    for fr in probe:
        L = len(fr)
        for p in range(L - 7):
            w = fr[p:p + 8]
            for fp in fpset:
                if w == fp:
                    total += 1
                    break
    dt = time.perf_counter() - t0
    return dt * (len(frames) / len(probe))


def run(reps: int = 5, seed: int = 0xC0DE, with_audit: bool = True) -> dict:
    scn = build_scenario(seed)
    total_bytes = sum(len(f) for f in scn.frames)

    runs = [_time_once(scn, _load_core, with_audit=with_audit) for _ in range(reps)]

    flow_fwd = [r["flow_fwd_s"] for r in runs]
    flow_rev = [r["flow_rev_s"] for r in runs]
    scan_fwd = [r["scan_fwd_s"] for r in runs]
    scan_rev = [r["scan_rev_s"] for r in runs]
    audit = [r["audit_s"] for r in runs]

    # Baselines (timed once; they are stable enough).
    py_dict_s = _python_dict_scan(scn)
    brute_s = _brute_force_scan(scn)

    native_scan = min(min(scan_fwd), min(scan_rev))
    speedup_vs_dict = py_dict_s / native_scan
    speedup_vs_brute = brute_s / native_scan

    peak_mib = _peak_rss_mib()

    out = {
        "corpus": {
            "n_rules": len(scn.rules),
            "n_frames": len(scn.frames),
            "payload_mib": total_bytes / 1024 / 1024,
            "reps": reps,
            "with_audit": with_audit,
        },
        "phases_s": {
            "build": [r["build_s"] for r in runs],
            "policy": [r["policy_s"] for r in runs],
            "scan_fwd": scan_fwd,
            "scan_rev": scan_rev,
            "audit": audit,
        },
        "flow_fwd_s": flow_fwd,
        "flow_rev_s": flow_rev,
        "flow_fwd_max_s": max(flow_fwd),
        "flow_rev_max_s": max(flow_rev),
        "flow_fwd_mean_s": statistics.mean(flow_fwd),
        "flow_rev_mean_s": statistics.mean(flow_rev),
        "hits_fwd": runs[0]["hits_fwd"],
        "hits_rev": runs[0]["hits_rev"],
        "baselines": {
            "python_dict_s": py_dict_s,
            "brute_force_s": brute_s,
        },
        "speedup_vs_python_dict": speedup_vs_dict,
        "speedup_vs_brute_force": speedup_vs_brute,
        "peak_rss_mib": peak_mib,
    }
    return out


def _fmt_table(o: dict) -> str:
    lines = []
    c = o["corpus"]
    lines.append(
        f"corpus: {c['n_rules']} rules, {c['n_frames']} frames, "
        f"{c['payload_mib']:.2f} MiB, {c['reps']} reps (single CPU)"
    )
    ph = o["phases_s"]
    lines.append(
        "per-phase (min/mean/max s):  "
        f"build {min(ph['build']):.4f}/{statistics.mean(ph['build']):.4f}/{max(ph['build']):.4f}  "
        f"policy {min(ph['policy']):.4f}/{statistics.mean(ph['policy']):.4f}/{max(ph['policy']):.4f}"
    )
    lines.append(
        f"  scan fwd {min(ph['scan_fwd']):.4f}/{statistics.mean(ph['scan_fwd']):.4f}/{max(ph['scan_fwd']):.4f}  "
        f"scan rev {min(ph['scan_rev']):.4f}/{statistics.mean(ph['scan_rev']):.4f}/{max(ph['scan_rev']):.4f}  "
        f"audit {min(ph['audit']):.4f}/{statistics.mean(ph['audit']):.4f}/{max(ph['audit']):.4f}"
    )
    lines.append(
        f"full-flow fwd: max {o['flow_fwd_max_s']:.4f}s mean {o['flow_fwd_mean_s']:.4f}s   "
        f"rev: max {o['flow_rev_max_s']:.4f}s mean {o['flow_rev_mean_s']:.4f}s   "
        f"(budget 0.12s)"
    )
    lines.append(
        f"speedup vs python dict: {o['speedup_vs_python_dict']:.1f}x (need >10x); "
        f"vs brute force: {o['speedup_vs_brute_force']:.0f}x (need >100x)"
    )
    lines.append(f"peak RSS: {o['peak_rss_mib']:.1f} MiB (budget 128 MiB)")
    return "\n".join(lines)


def check_budgets(o: dict) -> list:
    """Return a list of failed budget assertions (empty == all good)."""
    fails = []
    if o["flow_fwd_max_s"] > 0.12:
        fails.append(f"forward full-flow max {o['flow_fwd_max_s']:.4f}s > 0.12s")
    if o["flow_rev_max_s"] > 0.12:
        fails.append(f"reverse full-flow max {o['flow_rev_max_s']:.4f}s > 0.12s")
    if o["speedup_vs_python_dict"] < 10:
        fails.append(f"speedup vs python dict {o['speedup_vs_python_dict']:.1f}x < 10x")
    if o["speedup_vs_brute_force"] < 100:
        fails.append(f"speedup vs brute force {o['speedup_vs_brute_force']:.0f}x < 100x")
    if o["peak_rss_mib"] > 128:
        fails.append(f"peak RSS {o['peak_rss_mib']:.1f} MiB > 128 MiB")
    return fails


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--json", action="store_true", help="emit JSON only")
    ap.add_argument("--no-check", action="store_true")
    args = ap.parse_args()

    o = run(reps=args.reps)
    if args.json:
        print(json.dumps(o, indent=2))
    else:
        print(_fmt_table(o))
    fails = check_budgets(o)
    if fails and not args.no_check:
        print("\nBUDGET FAILURES:", file=sys.stderr)
        for f in fails:
            print("  " + f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
