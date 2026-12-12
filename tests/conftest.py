"""Shared pytest fixtures: deterministic scenario + cores."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))

from fp_core import MatchCore  # noqa: E402
from reference import ReferenceCore  # noqa: E402
from scenario import build_scenario  # noqa: E402


@pytest.fixture(scope="session")
def scenario():
    return build_scenario()


@pytest.fixture(scope="session")
def scenario_rules(scenario):
    return scenario.rules


def _build_pair(rules):
    core = MatchCore()
    ref = ReferenceCore()
    # Exercise the single bulk FFI path (the realistic library-ingest call) and
    # assert every rule was accepted.
    added = core.add_rules(rules)
    assert added == len(rules)
    assert ref.add_rules(rules) == len(rules)
    core.build()
    ref.build()
    return core, ref


@pytest.fixture()
def cores(scenario):
    core, ref = _build_pair(scenario.rules)
    yield core, ref
    core.close()


@pytest.fixture()
def fresh_pair():
    """Factory building a matched (native, reference) pair from given rules."""

    def make(rules):
        return _build_pair(rules)

    return make
