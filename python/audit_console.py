"""Industrial-control release / audit console (放行审计台).

Sits downstream of the native matching core.  For each controller it reads the
core's per-frame result (total hit count, best alert level, first offset, first
rule) and combines it with the controller's live field switches to issue a
*release verdict*:

  Priority (highest first)
  ------------------------
  1. maintenance bypass  -> BYPASS_MAINTENANCE  (PLC 检修旁路: always release)
  2. emergency fuse open -> FUSE_TRIP           (产线紧急熔断: always drop)
  3. no active hit       -> CLEAN_RELEASE       (clean release)
  4. whitelist approved  -> WHITELIST_RELEASE   (audit 白名单特批: release hits)
  5. otherwise           -> INTRUSION_BLOCK     (intrusion block)

The order encodes the plant's operational semantics: maintenance bypass is a
deliberate bench state that must never be auto-blocked; the fuse is a hard
safety trip that drops even whitelisted traffic; a clean controller releases
regardless of the switches; and the whitelist only relaxes *hit* traffic.

Every adjudication is written as an immutable decision record carrying the
rule-set version that produced it.  ``adjudicate(..., rule_set_version=...)``
refuses to score against a version that is not the active one, so new traffic is
never silently judged by an old feature library (which would miss new blocks and
tear the audit chain).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence

from audit_db import (
    DecisionRecord,
    StaleRuleSetVersion,
    _StoreBase,
    open_store,
)
from fp_core import FrameHit, MatchCore

# Verdict vocabulary.
BYPASS_MAINTENANCE = "BYPASS_MAINTENANCE"
FUSE_TRIP = "FUSE_TRIP"
CLEAN_RELEASE = "CLEAN_RELEASE"
WHITELIST_RELEASE = "WHITELIST_RELEASE"
INTRUSION_BLOCK = "INTRUSION_BLOCK"

_RELEASE_VERDICTS = {BYPASS_MAINTENANCE, CLEAN_RELEASE, WHITELIST_RELEASE}
_BLOCK_VERDICTS = {FUSE_TRIP, INTRUSION_BLOCK}


@dataclass(frozen=True)
class Verdict:
    controller_id: str
    verdict: str
    reason: str
    total_hits: int
    best_level: int
    first_off: int
    first_rule: int
    rule_set_version: int

    @property
    def released(self) -> bool:
        return self.verdict in _RELEASE_VERDICTS

    @property
    def blocked(self) -> bool:
        return self.verdict in _BLOCK_VERDICTS


def decide(*, total_hits: int, controls: dict) -> tuple[str, str]:
    """Pure adjudication function: returns (verdict, reason).

    Priority: maintenance bypass > emergency fuse > clean > whitelist > block.
    """
    maintenance = bool(controls.get("maintenance_bypass", 0))
    fuse = bool(controls.get("fuse_open", 0))
    whitelist = bool(controls.get("whitelist_approved", 0))

    if maintenance:
        return BYPASS_MAINTENANCE, "maintenance bypass engaged"
    if fuse:
        return FUSE_TRIP, "emergency fuse open"
    if total_hits == 0:
        return CLEAN_RELEASE, "no active rule hit"
    if whitelist:
        return WHITELIST_RELEASE, "audit whitelist approved"
    return INTRUSION_BLOCK, "active rule hit"


class AuditConsole:
    """Adjudication front end over a ``MatchCore`` + relational store."""

    def __init__(
        self,
        core: MatchCore,
        *,
        db_path: Optional[str] = None,
        dsn: Optional[str] = None,
    ) -> None:
        self.core = core
        self.store: _StoreBase = open_store(db_path=db_path, dsn=dsn)

    # -- versions ------------------------------------------------------
    def publish_rule_set(self, version: int, label: str = "") -> None:
        self.store.publish_rule_set(version, label)

    def active_rule_set_version(self) -> Optional[int]:
        return self.store.active_rule_set_version()

    # -- controllers ---------------------------------------------------
    def ensure_controller(self, cid: str, name: str = "", location: str = "") -> None:
        self.store.ensure_controller(cid, name, location)

    def set_controls(self, cid: str, **kwargs) -> None:
        self.store.set_controls(cid, **kwargs)

    def controls(self, cid: str) -> dict:
        return self.store.get_controls(cid)

    # -- adjudication --------------------------------------------------
    def adjudicate(
        self,
        controller_id: str,
        hit: FrameHit,
        *,
        rule_set_version: Optional[int] = None,
        record: bool = True,
    ) -> Verdict:
        """Adjudicate one controller frame; optionally persist the decision.

        If ``rule_set_version`` is given it must equal the active published
        version, otherwise ``StaleRuleSetVersion`` is raised (no row written).
        If omitted, the active version is used and must exist.
        """
        active = self.active_rule_set_version()
        if active is None:
            raise StaleRuleSetVersion("no active rule-set version published")
        if rule_set_version is not None and rule_set_version != active:
            raise StaleRuleSetVersion(
                f"adjudication requested version {rule_set_version} but active is {active}"
            )
        version = active

        controls = self.controls(controller_id)
        verdict, reason = decide(total_hits=hit.total_hits, controls=controls)
        v = Verdict(
            controller_id=controller_id,
            verdict=verdict,
            reason=reason,
            total_hits=hit.total_hits,
            best_level=hit.best_level,
            first_off=hit.first_off,
            first_rule=hit.first_rule,
            rule_set_version=version,
        )
        if record:
            self.store.append_decision(
                controller_id, version, hit.total_hits, hit.best_level,
                hit.first_off, hit.first_rule, verdict, reason,
            )
        return v

    def adjudicate_frames(
        self,
        controller_id: str,
        hits: Sequence[FrameHit],
        *,
        rule_set_version: Optional[int] = None,
        record: bool = True,
    ) -> List[Verdict]:
        """Adjudicate a batch of frames for one controller."""
        active = self.active_rule_set_version()
        if active is None:
            raise StaleRuleSetVersion("no active rule-set version published")
        if rule_set_version is not None and rule_set_version != active:
            raise StaleRuleSetVersion(
                f"adjudication requested version {rule_set_version} but active is {active}"
            )
        controls = self.controls(controller_id)
        out: List[Verdict] = []
        rows: List[dict] = []
        for hit in hits:
            verdict, reason = decide(total_hits=hit.total_hits, controls=controls)
            out.append(
                Verdict(
                    controller_id=controller_id,
                    verdict=verdict,
                    reason=reason,
                    total_hits=hit.total_hits,
                    best_level=hit.best_level,
                    first_off=hit.first_off,
                    first_rule=hit.first_rule,
                    rule_set_version=active,
                )
            )
            if record:
                rows.append(
                    {
                        "controller_id": controller_id,
                        "rule_set_version": active,
                        "total_hits": hit.total_hits,
                        "best_level": hit.best_level,
                        "first_off": hit.first_off,
                        "first_rule": hit.first_rule,
                        "verdict": verdict,
                        "reason": reason,
                    }
                )
        if rows:
            self.store.append_decisions_bulk(rows)
        return out

    # -- passthroughs --------------------------------------------------
    def decide_for(self, controller_id: str, hit: FrameHit) -> Verdict:
        """Pure (non-persisted) verdict, using current controls + active version."""
        active = self.active_rule_set_version() or 0
        controls = self.controls(controller_id)
        verdict, reason = decide(total_hits=hit.total_hits, controls=controls)
        return Verdict(
            controller_id, verdict, reason, hit.total_hits, hit.best_level,
            hit.first_off, hit.first_rule, active,
        )

    def decisions(self) -> List[DecisionRecord]:
        return self.store.list_decisions()

    def decision(self, no: int) -> Optional[DecisionRecord]:
        return self.store.get_decision(no)

    def verify_ledger(self) -> bool:
        return self.store.verify_ledger()

    def close(self) -> None:
        self.store.close()
