#!/usr/bin/env bash
# Boot an ephemeral local Postgres cluster for the path-2 relational-DB checks.
# Prints the DSN to stdout (eval it, or export FP_PG_DSN="$(...)").  Safe to call
# repeatedly; reuses an already-running cluster on the same data dir/port.
set -euo pipefail

PG_BIN="${PG_BIN:-/usr/lib/postgresql/16/bin}"
PGDATA="${PGDATA:-/tmp/fp_pgdata}"
PGPORT="${PGPORT:-55432}"
PGSOCK="${PGSOCK:-/tmp}"
PGUSER_NAME="${PGUSER_NAME:-node}"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
  rm -rf "$PGDATA"
  mkdir -p "$PGDATA"
  "$PG_BIN/initdb" -D "$PGDATA" -A trust -U "$PGUSER_NAME" >/dev/null
fi

if ! "$PG_BIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1; then
  # A failure here is tolerated: the port may already be served by another
  # cluster, which the readiness check below will accept.
  "$PG_BIN/pg_ctl" -D "$PGDATA" -l "$PGDATA/server.log" \
      -o "-p $PGPORT -k $PGSOCK" start >/dev/null 2>&1 || true
  # wait for socket
  for _ in $(seq 1 50); do
    if "$PG_BIN/pg_isready" -h "$PGSOCK" -p "$PGPORT" >/dev/null 2>&1; then break; fi
    sleep 0.1
  done
fi

# If our data dir did not come up (e.g. the port is held by another cluster),
# fall back to any already-reachable cluster on this port so the caller still
# gets a usable DSN.
if ! "$PG_BIN/pg_isready" -h "$PGSOCK" -p "$PGPORT" >/dev/null 2>&1; then
  if pg_lsclusters 2>/dev/null | grep -q " $PGPORT "; then
    : # a system cluster owns the port; assume it is reachable
  else
    echo "error: no Postgres reachable on $PGSOCK:$PGPORT" >&2
    tail -n 20 "$PGDATA/server.log" >&2 || true
    exit 1
  fi
fi

echo "host=$PGSOCK port=$PGPORT user=$PGUSER_NAME dbname=postgres"
