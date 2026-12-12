"""End-to-end demonstration of the audit console's four-way field behaviour.

Runs the exact field scenario from the brief on real generated frames, printing
each verdict transition and asserting the relational ledger stays intact:

  1. clean release  -> after a rule-set upgrade implants a high-severity
     fingerprint, the same controller flips to intrusion block;
  2. with the rule-hit count unchanged, closing *only* the emergency fuse drives
     the controller to fuse-trip drop;
  3. opening *only* the audit whitelist drives it to whitelist release;
  4. a neighbouring controller with no hits stays cleanly released throughout.

Exit code is non-zero if any expected transition does not occur or the immutable
ledger fails to verify.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_console import (  # noqa: E402
    AuditConsole,
    BYPASS_MAINTENANCE,
    CLEAN_RELEASE,
    FUSE_TRIP,
    INTRUSION_BLOCK,
    WHITELIST_RELEASE,
)
from fp_core import MatchCore  # noqa: E402

HIGH_FP = b"\x5a\x5a\x00\x00\xc0\xde\x00\x07"  # high-severity, embedded NULs
BENIGN_FP = b"\x10\x20\x30\x40\x50\x60\x70\x80"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=":memory:", help="SQLite path (default in-memory)")
    ap.add_argument("--dsn", default=None, help="Postgres DSN (overrides --db)")
    args = ap.parse_args()

    core = MatchCore()
    core.add_rule(BENIGN_FP, 1, 1)  # v1 knows only a benign feature
    core.build()

    con = AuditConsole(core, db_path=args.db, dsn=args.dsn)
    con.ensure_controller("plc-A", "reactor feed pump", "line-1")
    con.ensure_controller("plc-B", "compressor", "line-2")
    con.publish_rule_set(1, "baseline")

    frame = b"HEAD" + HIGH_FP + b"TAIL"  # an intrusion frame
    clean = b"\x00\x00\x00"  # short -> no hits

    ok = True

    def expect(label, verdict, want):
        nonlocal ok
        good = verdict.verdict == want
        ok = ok and good
        print(f"  [{'OK' if good else 'FAIL'}] {label}: {verdict.verdict} "
              f"(hits={verdict.total_hits}, lvl={verdict.best_level}, "
              f"rule={verdict.first_rule}, v={verdict.rule_set_version})")
        return verdict

    print("1) rule-set upgrade flips clean -> block")
    v = expect("v1 intrusion frame", con.adjudicate("plc-A", core.scan(frame)), CLEAN_RELEASE)
    # v2 implants the high-severity fingerprint
    core.add_rule(HIGH_FP, 9, 5000)
    con.publish_rule_set(2, "v2-high-severity")
    expect("v2 intrusion frame", con.adjudicate("plc-A", core.scan(frame)), INTRUSION_BLOCK)

    print("2) rule hits unchanged; only the emergency fuse closes")
    con.set_controls("plc-A", fuse_open=True)
    expect("fuse open", con.adjudicate("plc-A", core.scan(frame)), FUSE_TRIP)
    con.set_controls("plc-A", fuse_open=False)

    print("3) only the audit whitelist is approved")
    con.set_controls("plc-A", whitelist_approved=True)
    expect("whitelisted", con.adjudicate("plc-A", core.scan(frame)), WHITELIST_RELEASE)
    con.set_controls("plc-A", whitelist_approved=False)

    print("4) neighbouring controller with no hits stays clean")
    expect("plc-B clean frame", con.adjudicate("plc-B", core.scan(clean)), CLEAN_RELEASE)
    # switches on A never leak to B
    con.set_controls("plc-A", fuse_open=True)
    expect("plc-B clean under A's fuse", con.adjudicate("plc-B", core.scan(clean)), CLEAN_RELEASE)
    expect("plc-A blocked under its fuse", con.adjudicate("plc-A", core.scan(frame)), FUSE_TRIP)
    con.set_controls("plc-A", fuse_open=False)

    print("5) maintenance bypass releases a hit controller")
    con.set_controls("plc-A", maintenance_bypass=True)
    expect("maintenance bypass", con.adjudicate("plc-A", core.scan(frame)), BYPASS_MAINTENANCE)
    con.set_controls("plc-A", maintenance_bypass=False)

    print("6) issued decisions are immutable + ledger verifies")
    ledger_ok = con.verify_ledger()
    print(f"  [{'OK' if ledger_ok else 'FAIL'}] ledger intact: {ledger_ok}")
    ok = ok and ledger_ok
    first_no = con.decisions()[0].decision_no
    try:
        con.store.try_update_decision(first_no, "HACKED")
        print("  [FAIL] tamper UPDATE unexpectedly succeeded")
        ok = False
    except Exception as exc:
        print(f"  [OK] tamper UPDATE rejected ({type(exc).__name__})")
    got = con.store.get_decision(first_no)
    print(f"  [{'OK' if got.verdict == CLEAN_RELEASE else 'FAIL'}] "
          f"decision #{first_no} still reads {got.verdict}")
    ok = ok and got.verdict == CLEAN_RELEASE

    print(f"\n{'PASS' if ok else 'FAIL'}: "
          f"{con.store.decision_count()} immutable decisions recorded")
    con.close()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
