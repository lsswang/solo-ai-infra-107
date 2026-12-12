"""Path 3: performance budgets on a single CPU.

The brief's hard gates:
  * five consecutive full-flow runs (30k rules, 8 policy rounds, 12k-frame full
    sliding-window scan, cross-language call + audit persistence), in *both*
    input layouts, each run's latency <= 0.12 s;
  * >10x faster than a Python dict sliding-window scan;
  * >100x faster than brute-force per-rule comparison;
  * peak RSS <= 128 MiB;
  * per-phase timing (build / policy / scan) reported.

Marked ``slow``; run with ``-m slow`` (or the default full run).
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from bench import check_budgets, run

_PYDIR = Path(__file__).resolve().parent.parent / "python"


@pytest.fixture(scope="module")
def results():
    return run(reps=5)


@pytest.mark.slow
def test_full_flow_within_latency_budget(results):
    assert results["flow_fwd_max_s"] <= 0.12, results["flow_fwd_s"]
    assert results["flow_rev_max_s"] <= 0.12, results["flow_rev_s"]


@pytest.mark.slow
def test_faster_than_python_dict_baseline(results):
    assert results["speedup_vs_python_dict"] >= 10.0, results["baselines"]


@pytest.mark.slow
def test_much_faster_than_brute_force(results):
    assert results["speedup_vs_brute_force"] >= 100.0, results["baselines"]


@pytest.mark.slow
def test_peak_rss_budget():
    """Peak resident memory of the whole pipeline stays under 128 MiB.

    ``bench._peak_rss_mib`` reads the kernel's per-process ``VmHWM`` (reset on
    exec), so this is the pipeline's own peak rather than pytest's inherited
    high-water mark.  We still run it in a fresh interpreter for a clean history.
    """
    script = (
        f'PYTHONPATH={_PYDIR}:{_PYDIR.parent / "vendor"} '
        f'exec {sys.executable} {_PYDIR / "bench.py"} --json --reps 1 --no-check'
    )
    out = subprocess.run(
        ["env", "-i", "sh", "-c", script],
        capture_output=True,
        text=True,
        check=True,
        cwd=str(_PYDIR.parent),
    )
    data = json.loads(out.stdout)
    assert data["peak_rss_mib"] <= 128.0, data["peak_rss_mib"]


@pytest.mark.slow
def test_corpus_shape(results):
    c = results["corpus"]
    assert c["n_rules"] == 30000
    assert c["n_frames"] == 12000
    assert c["payload_mib"] >= 8.0
    assert results["hits_fwd"] == results["hits_rev"]  # same frames, both layouts


@pytest.mark.slow
def test_latency_and_speedup_budgets_combined(results):
    """Combined gate for everything measurable in-process (RSS is separate)."""
    assert results["flow_fwd_max_s"] <= 0.12
    assert results["flow_rev_max_s"] <= 0.12
    assert results["speedup_vs_python_dict"] >= 10.0
    assert results["speedup_vs_brute_force"] >= 100.0
