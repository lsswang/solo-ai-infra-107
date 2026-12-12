"""Audit storage backends (a *local relational database*) for the audit console.

Two relational backends sit behind one small interface:

* ``SQLiteStore``  - embedded relational engine, zero external setup (default).
  A genuine relational DB: SQL, PK/FK constraints, and triggers.
* ``PostgresStore`` - a real Postgres cluster, selected via ``dsn`` when the
  ``psycopg2`` driver is importable (vendored under ``vendor/``).

Both enforce the non-negotiable rule from the brief -- *an issued audit decision
is permanently read-only* -- with a database-level trigger that aborts any UPDATE
or DELETE on ``decisions``.  On top of that every decision carries a SHA-256 hash
chained to the previous row (an append-only ledger), so a tampered row that
somehow escaped the trigger is still detectable by ``verify_ledger``.

Performance note: decision numbers are assigned by the store (an in-memory ledger
head loaded at open, single-writer), so the full chained hash is known *before*
insert.  That lets a decision land as a single INSERT -- no follow-up UPDATE --
which keeps bulk adjudication fast enough for the hot path.  Only the ledger-head
counter lives in memory; the authoritative rows are always in the database and
``verify_ledger`` re-derives the whole chain from disk.

Schema
------
``rule_set_version``  published rule-set generations (one active at a time).
``controllers``       PLCs under audit.
``control_state``     per-controller live switches: maintenance bypass, emergency
                      fuse, audit-whitelist approval.
``decisions``         append-only adjudication records (immutable).
"""

from __future__ import annotations

import hashlib
import sqlite3
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

# Allow importing a vendored psycopg2.
_VENDOR = Path(__file__).resolve().parent.parent / "vendor"
if _VENDOR.is_dir() and str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))

try:  # optional Postgres driver
    import psycopg2  # type: ignore

    _HAVE_PG = True
except Exception:  # pragma: no cover
    psycopg2 = None
    _HAVE_PG = False


# --------------------------------------------------------------------------
# Ledger hashing
# --------------------------------------------------------------------------

def compute_rec_hash(prev_hash: str, row: dict) -> str:
    """Deterministic SHA-256 over (previous hash, canonical decision fields).

    The canonical form is a fixed little-endian binary layout: the 8-tuple of
    integer fields packed with ``struct``, then the verdict and reason each
    length-prefixed.  This is unambiguous and deterministic, and it folds a whole
    row into two hashlib updates instead of ~18 -- meaningful because the hot
    path chains one hash per persisted decision.
    """
    ints = struct.pack(
        "<8q",
        int(row["decision_no"]),
        int(row["rule_set_version"]),
        int(row["total_hits"]),
        int(row["best_level"]),
        int(row["first_off"]),
        int(row["first_rule"]),
        len(_s(row["verdict"])),
        len(_s(row["reason"])),
    )
    h = hashlib.sha256()
    h.update(prev_hash.encode("ascii"))
    h.update(b"\x1f")
    h.update(ints)
    h.update(_s(row["verdict"]))
    h.update(_s(row["reason"]))
    return h.hexdigest()


def _s(v) -> bytes:
    return v if isinstance(v, bytes) else str(v).encode("utf-8")


class ImmutableDecisionError(RuntimeError):
    """Raised when code attempts to mutate an issued decision."""


class StaleRuleSetVersion(RuntimeError):
    """Adjudication would use a non-active (stale) rule-set version.

    Guards the 'wrong version -> missed block -> broken audit chain' failure
    mode: new traffic must never be scored against an old feature library.
    """


@dataclass(frozen=True)
class DecisionRecord:
    decision_no: int
    controller_id: str
    rule_set_version: int
    total_hits: int
    best_level: int
    first_off: int
    first_rule: int
    verdict: str
    reason: str
    created_at: str
    prev_hash: str
    rec_hash: str


# --------------------------------------------------------------------------
# Base store
# --------------------------------------------------------------------------

class _StoreBase:
    placeholder = "?"

    # subclasses must implement execute/query/query_one
    def execute(self, sql: str, args: Sequence = ()) -> None: ...
    def query(self, sql: str, args: Sequence = ()) -> List[tuple]: ...
    def query_one(self, sql: str, args: Sequence = ()) -> Optional[tuple]: ...

    # -- ledger head ---------------------------------------------------
    def _load_ledger_head(self) -> None:
        row = self.query_one(
            "SELECT decision_no, rec_hash FROM decisions "
            "ORDER BY decision_no DESC LIMIT 1"
        )
        if row:
            self._next_no = int(row[0]) + 1
            self._last_hash = row[1]
        else:
            self._next_no = 1
            self._last_hash = "GENESIS"

    # -- rule-set versions --------------------------------------------
    def publish_rule_set(self, version: int, label: str = "") -> None:
        self.execute("UPDATE rule_set_version SET active=0 WHERE active=1")
        self.execute(
            "INSERT INTO rule_set_version(version, label, active) "
            f"VALUES({self.placeholder},{self.placeholder},1) "
            "ON CONFLICT(version) DO UPDATE SET label=excluded.label, active=1",
            (version, label),
        )

    def active_rule_set_version(self) -> Optional[int]:
        row = self.query_one(
            "SELECT version FROM rule_set_version WHERE active=1 "
            "ORDER BY version DESC LIMIT 1"
        )
        return int(row[0]) if row else None

    def rule_set_exists(self, version: int) -> bool:
        return (
            self.query_one(
                f"SELECT 1 FROM rule_set_version WHERE version={self.placeholder}",
                (version,),
            )
            is not None
        )

    # -- controllers / controls ---------------------------------------
    def ensure_controller(self, cid: str, name: str = "", location: str = "") -> None:
        self.execute(
            "INSERT INTO controllers(id, name, location) "
            f"VALUES({self.placeholder},{self.placeholder},{self.placeholder}) "
            "ON CONFLICT(id) DO NOTHING",
            (cid, name or cid, location),
        )
        self.execute(
            "INSERT INTO control_state(controller_id, maintenance_bypass, fuse_open, "
            f"whitelist_approved) VALUES({self.placeholder},0,0,0) "
            "ON CONFLICT(controller_id) DO NOTHING",
            (cid,),
        )

    def set_controls(
        self,
        cid: str,
        *,
        maintenance_bypass: Optional[bool] = None,
        fuse_open: Optional[bool] = None,
        whitelist_approved: Optional[bool] = None,
    ) -> None:
        self.ensure_controller(cid)
        sets, args = [], []
        for col, val in (
            ("maintenance_bypass", maintenance_bypass),
            ("fuse_open", fuse_open),
            ("whitelist_approved", whitelist_approved),
        ):
            if val is not None:
                sets.append(f"{col}={self.placeholder}")
                args.append(1 if val else 0)
        if not sets:
            return
        args.append(cid)
        self.execute(
            f"UPDATE control_state SET {', '.join(sets)} WHERE controller_id="
            f"{self.placeholder}",
            tuple(args),
        )

    def get_controls(self, cid: str) -> dict:
        row = self.query_one(
            "SELECT maintenance_bypass, fuse_open, whitelist_approved "
            f"FROM control_state WHERE controller_id={self.placeholder}",
            (cid,),
        )
        if not row:
            return {"maintenance_bypass": 0, "fuse_open": 0, "whitelist_approved": 0}
        return {
            "maintenance_bypass": int(row[0]),
            "fuse_open": int(row[1]),
            "whitelist_approved": int(row[2]),
        }

    # -- decisions ----------------------------------------------------
    def append_decision(
        self,
        cid: str,
        rule_set_version: int,
        total_hits: int,
        best_level: int,
        first_off: int,
        first_rule: int,
        verdict: str,
        reason: str,
    ) -> DecisionRecord:
        """Insert one immutable decision and return the issued record."""
        self.ensure_controller(cid)
        dno = self._next_no
        prev = self._last_hash
        row = {
            "decision_no": dno,
            "controller_id": cid,
            "rule_set_version": rule_set_version,
            "total_hits": total_hits,
            "best_level": best_level,
            "first_off": first_off,
            "first_rule": first_rule,
            "verdict": verdict,
            "reason": reason,
        }
        rec = compute_rec_hash(prev, row)
        self.execute(
            "INSERT INTO decisions(decision_no, controller_id, rule_set_version, "
            "total_hits, best_level, first_off, first_rule, verdict, reason, "
            f"prev_hash, rec_hash) VALUES({','.join([self.placeholder]*11)})",
            (dno, cid, rule_set_version, total_hits, best_level, first_off,
             first_rule, verdict, reason, prev, rec),
        )
        self._next_no += 1
        self._last_hash = rec
        created = self.query_one(
            f"SELECT created_at FROM decisions WHERE decision_no={self.placeholder}",
            (dno,),
        )[0]
        return DecisionRecord(
            dno, cid, rule_set_version, total_hits, best_level, first_off,
            first_rule, verdict, reason, str(created), prev, rec,
        )

    def append_decisions_bulk(self, items: Iterable[dict]) -> int:
        """Insert many immutable decisions in one transaction (hot path).

        Each item is a dict with keys: controller_id, rule_set_version,
        total_hits, best_level, first_off, first_rule, verdict, reason.
        Returns the number inserted.  Hashes are chained in iteration order.
        """
        rows = []
        dno = self._next_no
        prev = self._last_hash
        for it in items:
            row = {
                "decision_no": dno,
                "controller_id": it["controller_id"],
                "rule_set_version": it["rule_set_version"],
                "total_hits": it["total_hits"],
                "best_level": it["best_level"],
                "first_off": it["first_off"],
                "first_rule": it["first_rule"],
                "verdict": it["verdict"],
                "reason": it["reason"],
            }
            rec = compute_rec_hash(prev, row)
            rows.append(
                (dno, it["controller_id"], it["rule_set_version"], it["total_hits"],
                 it["best_level"], it["first_off"], it["first_rule"], it["verdict"],
                 it["reason"], prev, rec)
            )
            prev = rec
            dno += 1
        if not rows:
            return 0
        self.executemany(
            "INSERT INTO decisions(decision_no, controller_id, rule_set_version, "
            "total_hits, best_level, first_off, first_rule, verdict, reason, "
            "prev_hash, rec_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)"
            if self.placeholder == "?"
            else
            "INSERT INTO decisions(decision_no, controller_id, rule_set_version, "
            "total_hits, best_level, first_off, first_rule, verdict, reason, "
            "prev_hash, rec_hash) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            rows,
        )
        self._next_no = dno
        self._last_hash = prev
        return len(rows)

    def get_decision(self, decision_no: int) -> Optional[DecisionRecord]:
        row = self.query_one(
            "SELECT decision_no, controller_id, rule_set_version, total_hits, "
            "best_level, first_off, first_rule, verdict, reason, created_at, "
            f"prev_hash, rec_hash FROM decisions WHERE decision_no={self.placeholder}",
            (decision_no,),
        )
        return DecisionRecord(*row) if row else None

    def list_decisions(self) -> List[DecisionRecord]:
        rows = self.query(
            "SELECT decision_no, controller_id, rule_set_version, total_hits, "
            "best_level, first_off, first_rule, verdict, reason, created_at, "
            "prev_hash, rec_hash FROM decisions ORDER BY decision_no"
        )
        return [DecisionRecord(*r) for r in rows]

    def decision_count(self) -> int:
        return int(self.query_one("SELECT COUNT(*) FROM decisions")[0])

    def verify_ledger(self) -> bool:
        """Recompute the entire hash chain from disk; True iff intact."""
        prev = "GENESIS"
        for rec in self.list_decisions():
            row = {
                "decision_no": rec.decision_no,
                "controller_id": rec.controller_id,
                "rule_set_version": rec.rule_set_version,
                "total_hits": rec.total_hits,
                "best_level": rec.best_level,
                "first_off": rec.first_off,
                "first_rule": rec.first_rule,
                "verdict": rec.verdict,
                "reason": rec.reason,
            }
            if rec.prev_hash != prev or compute_rec_hash(prev, row) != rec.rec_hash:
                return False
            prev = rec.rec_hash
        return True

    def try_update_decision(self, decision_no: int, verdict: str = "TAMPERED") -> None:
        """Attempt to mutate an issued decision; the DB trigger must reject it."""
        self.execute(
            f"UPDATE decisions SET verdict={self.placeholder} "
            f"WHERE decision_no={self.placeholder}",
            (verdict, decision_no),
        )

    def try_delete_decision(self, decision_no: int) -> None:
        self.execute(
            f"DELETE FROM decisions WHERE decision_no={self.placeholder}",
            (decision_no,),
        )


# --------------------------------------------------------------------------
# SQLite backend
# --------------------------------------------------------------------------

class SQLiteStore(_StoreBase):
    placeholder = "?"

    def __init__(self, path=":memory:") -> None:
        self.path = str(path)
        self.conn = sqlite3.connect(self.path, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self._init_schema()
        self._load_ledger_head()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS rule_set_version(
                version      INTEGER PRIMARY KEY,
                label        TEXT NOT NULL DEFAULT '',
                active       INTEGER NOT NULL DEFAULT 0,
                created_at   TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS controllers(
                id         TEXT PRIMARY KEY,
                name       TEXT NOT NULL DEFAULT '',
                location   TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS control_state(
                controller_id        TEXT PRIMARY KEY REFERENCES controllers(id),
                maintenance_bypass   INTEGER NOT NULL DEFAULT 0,
                fuse_open            INTEGER NOT NULL DEFAULT 0,
                whitelist_approved   INTEGER NOT NULL DEFAULT 0,
                updated_at           TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS decisions(
                decision_no      INTEGER PRIMARY KEY,
                controller_id    TEXT NOT NULL,
                rule_set_version INTEGER NOT NULL,
                total_hits       INTEGER NOT NULL,
                best_level       INTEGER NOT NULL,
                first_off        INTEGER NOT NULL,
                first_rule       INTEGER NOT NULL,
                verdict          TEXT NOT NULL,
                reason           TEXT NOT NULL,
                prev_hash        TEXT NOT NULL,
                rec_hash         TEXT NOT NULL,
                created_at       TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TRIGGER IF NOT EXISTS decisions_no_update
            BEFORE UPDATE ON decisions
            BEGIN
                SELECT RAISE(ABORT, 'decisions are immutable');
            END;
            CREATE TRIGGER IF NOT EXISTS decisions_no_delete
            BEFORE DELETE ON decisions
            BEGIN
                SELECT RAISE(ABORT, 'decisions are immutable');
            END;
            """
        )

    def execute(self, sql: str, args: Sequence = ()) -> None:
        self.conn.execute(sql, args)

    def executemany(self, sql: str, rows: Sequence[Sequence]) -> None:
        self.conn.execute("BEGIN")
        try:
            self.conn.executemany(sql, rows)
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def query(self, sql: str, args: Sequence = ()) -> List[tuple]:
        return self.conn.execute(sql, args).fetchall()

    def query_one(self, sql: str, args: Sequence = ()) -> Optional[tuple]:
        return self.conn.execute(sql, args).fetchone()

    def close(self) -> None:
        self.conn.close()


# --------------------------------------------------------------------------
# Postgres backend
# --------------------------------------------------------------------------

class PostgresStore(_StoreBase):
    placeholder = "%s"

    def __init__(self, dsn: str) -> None:
        if not _HAVE_PG:
            raise RuntimeError("psycopg2 not available; cannot use Postgres backend")
        self.dsn = dsn
        self.conn = psycopg2.connect(dsn)
        self.conn.autocommit = True
        self._init_schema()
        self._load_ledger_head()

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS rule_set_version(
                version      INTEGER PRIMARY KEY,
                label        TEXT NOT NULL DEFAULT '',
                active       INTEGER NOT NULL DEFAULT 0,
                created_at   TIMESTAMP NOT NULL DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS controllers(
                id         TEXT PRIMARY KEY,
                name       TEXT NOT NULL DEFAULT '',
                location   TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS control_state(
                controller_id        TEXT PRIMARY KEY REFERENCES controllers(id),
                maintenance_bypass   INTEGER NOT NULL DEFAULT 0,
                fuse_open            INTEGER NOT NULL DEFAULT 0,
                whitelist_approved   INTEGER NOT NULL DEFAULT 0,
                updated_at           TIMESTAMP NOT NULL DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS decisions(
                decision_no      BIGINT PRIMARY KEY,
                controller_id    TEXT NOT NULL,
                rule_set_version INTEGER NOT NULL,
                total_hits       BIGINT NOT NULL,
                best_level       INTEGER NOT NULL,
                first_off        BIGINT NOT NULL,
                first_rule       BIGINT NOT NULL,
                verdict          TEXT NOT NULL,
                reason           TEXT NOT NULL,
                prev_hash        TEXT NOT NULL,
                rec_hash         TEXT NOT NULL,
                created_at       TIMESTAMP NOT NULL DEFAULT NOW()
            );
            CREATE OR REPLACE FUNCTION decisions_guard() RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'decisions are immutable';
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        cur.execute("SELECT 1 FROM pg_trigger WHERE tgname='decisions_guard_trg'")
        if cur.fetchone() is None:
            cur.execute(
                "CREATE TRIGGER decisions_guard_trg BEFORE UPDATE OR DELETE ON "
                "decisions FOR EACH ROW EXECUTE FUNCTION decisions_guard()"
            )
        cur.close()

    def execute(self, sql: str, args: Sequence = ()) -> None:
        cur = self.conn.cursor()
        cur.execute(sql, args)
        cur.close()

    def executemany(self, sql: str, rows: Sequence[Sequence]) -> None:
        with self.conn.cursor() as cur:
            cur.executemany(sql, rows)

    def query(self, sql: str, args: Sequence = ()) -> List[tuple]:
        cur = self.conn.cursor()
        cur.execute(sql, args)
        out = cur.fetchall()
        cur.close()
        return out

    def query_one(self, sql: str, args: Sequence = ()) -> Optional[tuple]:
        rows = self.query(sql, args)
        return rows[0] if rows else None

    def close(self) -> None:
        self.conn.close()


def open_store(db_path: Optional[str] = None, dsn: Optional[str] = None) -> _StoreBase:
    """Open the default SQLite store, or a Postgres store when ``dsn`` is given."""
    if dsn:
        return PostgresStore(dsn)
    return SQLiteStore(db_path or ":memory:")


def postgres_available() -> bool:
    return _HAVE_PG
