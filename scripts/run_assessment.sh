#!/usr/bin/env bash
# Run the three assessment paths the task calls for, cold, from a clean tree.
#
#   path 1  matching-core correctness (embedded NUL, shield fallback, short
#           frames, forward+reverse 12k-frame slices) vs the Python oracle.
#   path 2  relational-DB audit flow (version upgrade->block, stale-version
#           refusal, fuse-only / whitelist-only switches, neighbour release,
#           immutable history) on SQLite and, if reachable, Postgres.
#   path 3  single-CPU, five-run full-flow latency + speedup + RSS budgets.
#
# Usage:  scripts/run_assessment.sh [--with-postgres]
set -euo pipefail

cd "$(dirname "$0")/.."

WITH_PG=0
if [ "${1:-}" = "--with-postgres" ]; then WITH_PG=1; fi

echo "== cold build =="
make clean >/dev/null
make lib

export PYTHONPATH="$PWD/python:$PWD/vendor:${PYTHONPATH:-}"

if [ "$WITH_PG" = "1" ]; then
  echo "== starting local postgres =="
  FP_PG_DSN="$(scripts/start_postgres.sh)"
  export FP_PG_DSN
  echo "FP_PG_DSN=$FP_PG_DSN"
fi

echo
echo "== path 1: matching correctness =="
python3 -m pytest tests/test_matching.py tests/test_policy_rounds.py \
    tests/test_adversarial.py -q

echo
echo "== path 2: audit console / relational DB =="
python3 -m pytest tests/test_audit.py -q

echo
echo "== path 3: performance budgets (single CPU) =="
python3 -m pytest tests/test_perf.py -q -m slow
python3 python/bench.py

echo
echo "ALL PATHS PASSED"
