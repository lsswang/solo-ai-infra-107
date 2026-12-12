"""Path 2: industrial release / audit console behaviour against a relational DB.

Exercises, per the brief's four-way field demonstration:
  * rule-set upgrade with a high-severity fingerprint flips a controller from
    clean release to intrusion block;
  * scoring new traffic against a *stale* rule-set version is refused (no silent
    old-version release that would break the audit chain);
  * flipping *only* the emergency fuse -> FUSE_TRIP; flipping *only* the audit
    whitelist -> WHITELIST_RELEASE (rule hits unchanged);
  * a neighbouring controller with no hits stays clean regardless;
  * issued decisions are permanently read-only (UPDATE/DELETE rejected at the DB
    level) and the hash-chain ledger verifies.

Runs against the embedded SQLite backend always, and the Postgres backend when a
reachable cluster is advertised via ``FP_PG_DSN``.
"""

import os

import pytest

from fp_core import MatchCore
from audit_console import (
    AuditConsole,
    BYPASS_MAINTENANCE,
    CLEAN_RELEASE,
    FUSE_TRIP,
    INTRUSION_BLOCK,
    WHITELIST_RELEASE,
)
from audit_db import StaleRuleSetVersion, open_store, postgres_available

HIGH_FP = b"\xca\xfe\xba\xbe\x00\x00\x00\x09"  # high-severity intrusion signature
BENIGN = b"\x11\x22\x33\x44\x55\x66\x77\x88"


def _hit_frame(core, fp):
    return core.scan(b"...." + fp + b"....")


def _clean_frame(core):
    return core.scan(b"\x00" * 4)  # short -> no hits


@pytest.fixture(params=["sqlite", "postgres"])
def store_kind(request):
    if request.param == "postgres":
        dsn = os.environ.get("FP_PG_DSN")
        if not (dsn and postgres_available()):
            pytest.skip("no reachable Postgres (set FP_PG_DSN)")
        return ("pg", dsn)
    return ("sqlite", None)


def _open(store_kind, tmp_path):
    kind, dsn = store_kind
    if kind == "pg":
        from audit_db import PostgresStore

        st = PostgresStore(dsn)
        # isolate: drop & recreate tables for a clean slate
        st.execute(
            "DROP TABLE IF EXISTS decisions, control_state, controllers, "
            "rule_set_version CASCADE"
        )
        st._init_schema()
        st._load_ledger_head()
        return st, None
    path = str(tmp_path / "audit.db")
    return open_store(db_path=path), path


def _console(core, store_kind, tmp_path):
    kind, dsn = store_kind
    if kind == "pg":
        from audit_db import PostgresStore

        # fresh schema per test so control/decision state never leaks between tests
        st = PostgresStore(dsn)
        st.execute(
            "DROP TABLE IF EXISTS decisions, control_state, controllers, "
            "rule_set_version CASCADE"
        )
        st._init_schema()
        st._load_ledger_head()
        st.close()
        return AuditConsole(core, dsn=dsn)
    return AuditConsole(core, db_path=str(tmp_path / "audit.db"))


def test_rule_set_upgrade_flips_clean_to_block(store_kind, tmp_path):
    # v1: only benign fingerprint known -> intrusion frame is clean
    core = MatchCore()
    core.add_rule(BENIGN, 1, 1)
    core.build()
    con = _console(core, store_kind, tmp_path)
    con.ensure_controller("plc-A")
    con.publish_rule_set(1, "v1")

    frame = b"...." + HIGH_FP + b"...."
    hit_v1 = core.scan(frame)
    assert hit_v1.total_hits == 0
    v = con.adjudicate("plc-A", hit_v1)
    assert v.verdict == CLEAN_RELEASE and v.released

    # v2: inject the high-severity signature; same frame now blocks immediately
    core.add_rule(HIGH_FP, 9, 5000)
    con.publish_rule_set(2, "v2-inject-high")
    hit_v2 = core.scan(frame)
    assert hit_v2.total_hits == 1 and hit_v2.best_level == 9
    v2 = con.adjudicate("plc-A", hit_v2)  # uses active version 2
    assert v2.verdict == INTRUSION_BLOCK and v2.blocked
    assert v2.rule_set_version == 2

    # ledger intact, decisions immutable
    assert con.verify_ledger()
    con.close()


def test_stale_version_refused(store_kind, tmp_path):
    core = MatchCore()
    core.add_rule(HIGH_FP, 9, 5000)
    core.build()
    con = _console(core, store_kind, tmp_path)
    con.ensure_controller("plc-A")
    con.publish_rule_set(1, "v1")
    con.adjudicate("plc-A", core.scan(b"zz" + HIGH_FP + b"zz"))

    con.publish_rule_set(2, "v2")
    hit = core.scan(b"zz" + HIGH_FP + b"zz")
    before = con.store.decision_count()
    with pytest.raises(StaleRuleSetVersion):
        con.adjudicate("plc-A", hit, rule_set_version=1)  # old version -> refuse
    # no phantom decision written
    assert con.store.decision_count() == before
    # current version still works
    v = con.adjudicate("plc-A", hit, rule_set_version=2)
    assert v.verdict == INTRUSION_BLOCK
    con.close()


def test_only_fuse_switch_changes_verdict(store_kind, tmp_path):
    core = MatchCore()
    core.add_rule(HIGH_FP, 9, 5000)
    core.build()
    con = _console(core, store_kind, tmp_path)
    con.ensure_controller("plc-A")
    con.publish_rule_set(1, "v1")

    hit = core.scan(b"zz" + HIGH_FP + b"zz")  # rule hits unchanged throughout
    base = con.adjudicate("plc-A", hit)
    assert base.verdict == INTRUSION_BLOCK

    con.set_controls("plc-A", fuse_open=True)  # ONLY the fuse
    fused = con.adjudicate("plc-A", hit)
    assert fused.verdict == FUSE_TRIP and fused.blocked
    assert fused.total_hits == base.total_hits  # hits truly unchanged

    con.set_controls("plc-A", fuse_open=False)
    back = con.adjudicate("plc-A", hit)
    assert back.verdict == INTRUSION_BLOCK
    con.close()


def test_only_whitelist_switch_changes_verdict(store_kind, tmp_path):
    core = MatchCore()
    core.add_rule(HIGH_FP, 9, 5000)
    core.build()
    con = _console(core, store_kind, tmp_path)
    con.ensure_controller("plc-A")
    con.publish_rule_set(1, "v1")

    hit = core.scan(b"zz" + HIGH_FP + b"zz")
    assert con.adjudicate("plc-A", hit).verdict == INTRUSION_BLOCK

    con.set_controls("plc-A", whitelist_approved=True)  # ONLY the whitelist
    wl = con.adjudicate("plc-A", hit)
    assert wl.verdict == WHITELIST_RELEASE and wl.released
    assert wl.total_hits == hit.total_hits
    con.close()


def test_neighbor_controller_stays_clean(store_kind, tmp_path):
    core = MatchCore()
    core.add_rule(HIGH_FP, 9, 5000)
    core.build()
    con = _console(core, store_kind, tmp_path)
    con.ensure_controller("plc-A")
    con.ensure_controller("plc-B")
    con.publish_rule_set(1, "v1")

    dirty = core.scan(b"zz" + HIGH_FP + b"zz")
    clean = _clean_frame(core)
    assert con.adjudicate("plc-A", dirty).verdict == INTRUSION_BLOCK
    assert con.adjudicate("plc-B", clean).verdict == CLEAN_RELEASE

    # switches on A must not leak to B
    con.set_controls("plc-A", whitelist_approved=True, fuse_open=True)
    assert con.adjudicate("plc-B", clean).verdict == CLEAN_RELEASE
    assert con.adjudicate("plc-A", dirty).verdict == FUSE_TRIP
    con.close()


def test_maintenance_bypass_releases(store_kind, tmp_path):
    core = MatchCore()
    core.add_rule(HIGH_FP, 9, 5000)
    core.build()
    con = _console(core, store_kind, tmp_path)
    con.ensure_controller("plc-A")
    con.publish_rule_set(1, "v1")
    hit = core.scan(b"zz" + HIGH_FP + b"zz")
    con.set_controls("plc-A", maintenance_bypass=True)
    v = con.adjudicate("plc-A", hit)
    assert v.verdict == BYPASS_MAINTENANCE and v.released
    con.close()


def test_issued_decisions_are_immutable(store_kind, tmp_path):
    core = MatchCore()
    core.add_rule(HIGH_FP, 9, 5000)
    core.build()
    con = _console(core, store_kind, tmp_path)
    con.ensure_controller("plc-A")
    con.publish_rule_set(1, "v1")
    rec = con.store.append_decision("plc-A", 1, 1, 9, 2, 5000, INTRUSION_BLOCK, "hit")
    assert con.store.get_decision(rec.decision_no) is not None

    with pytest.raises(Exception):
        con.store.try_update_decision(rec.decision_no, "CLEAN_RELEASE")
    with pytest.raises(Exception):
        con.store.try_delete_decision(rec.decision_no)

    # row is unchanged and ledger still verifies
    got = con.store.get_decision(rec.decision_no)
    assert got.verdict == INTRUSION_BLOCK
    assert con.verify_ledger()
    con.close()


def test_ledger_detects_out_of_band_tamper(store_kind, tmp_path):
    """Even if the trigger were bypassed, the hash chain flags an edit."""
    kind, _ = store_kind
    if kind != "sqlite":
        pytest.skip("row-level tamper simulation uses the sqlite file directly")
    core = MatchCore()
    core.add_rule(HIGH_FP, 9, 5000)
    core.build()
    con = _console(core, store_kind, tmp_path)
    con.ensure_controller("plc-A")
    con.publish_rule_set(1, "v1")
    for _ in range(3):
        con.adjudicate("plc-A", core.scan(b"zz" + HIGH_FP + b"zz"))
    assert con.verify_ledger()
    path = str(tmp_path / "audit.db")
    con.close()

    # Tamper with the raw file, disabling the trigger for the edit.
    import sqlite3

    raw = sqlite3.connect(path)
    raw.execute("DROP TRIGGER decisions_no_update")
    raw.execute("UPDATE decisions SET verdict='CLEAN_RELEASE' WHERE decision_no=2")
    raw.commit()
    raw.close()

    con2 = AuditConsole(core, db_path=path)
    assert con2.verify_ledger() is False  # chain broken -> detected
    con2.close()


def test_full_audit_flow_with_scenario(scenario, tmp_path):
    """Adjudicate real scenario frames for multiple controllers; ledger verifies."""
    core = MatchCore()
    for fp, lvl, rid in scenario.rules:
        core.add_rule(fp, lvl, rid)
    core.build()
    con = AuditConsole(core, db_path=str(tmp_path / "flow.db"))
    con.ensure_controller("plc-1")
    con.ensure_controller("plc-2")
    for v in (1, 2):
        con.publish_rule_set(v, f"v{v}")

    hits = core.scan_bulk(scenario.payload_fwd[:0], [0]) if False else None
    hits = [core.scan(fr) for fr in scenario.forward_frames[:500]]
    verdicts = con.adjudicate_frames("plc-1", hits)
    assert len(verdicts) == 500
    assert con.store.decision_count() == 500
    assert con.verify_ledger()
    # plc-2 clean frames release
    clean = [core.scan(b"\x01") for _ in range(10)]
    cv = con.adjudicate_frames("plc-2", clean)
    assert all(v.verdict == CLEAN_RELEASE for v in cv)
    assert con.verify_ledger()
    con.close()
