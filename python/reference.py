"""Pure-Python reference implementation of the matching contract.

This is the *oracle*: a deliberately simple, obviously-correct model that the
native core and its ctypes binding are differential-tested against.  It is never
used on the hot path -- it exists to pin down the semantics.

Semantics reproduced
--------------------
* Fingerprint = exactly 8 raw bytes, arbitrary NUL included.
* A frame is scanned at every adjacent 8-byte offset ``p`` in ``[0, len-8]``.
* A rule is (fp, level, rule_id); many rules may hang off one fingerprint.
* Rules are active by default; they can be disabled (shield) or removed.
* At an offset whose 8-byte window equals a fingerprint that has >= 1 active
  rule, that fingerprint contributes one hit, and the "winning" rule at that
  offset is the active rule with max level, tie-broken by min rule id.
* Per frame:
    - total_hits = number of matching offsets (overlapping windows each count);
    - best_level = max winning level across matches (0 if none);
    - first_off  = smallest matching offset (-1 if none);
    - first_rule = winning rule id at first_off (0 if none).

The reference intentionally uses plain dicts and Python slicing so it is
transparent and impossible to "accidentally match" the native bugs.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class _Rule:
    level: int
    disabled: bool = False
    removed: bool = False


@dataclass(frozen=True)
class RefHit:
    total_hits: int
    best_level: int
    first_off: int
    first_rule: int


@dataclass
class ReferenceCore:
    """Same public behaviour as ``fp_core.MatchCore`` but in pure Python."""

    # fp(bytes) -> {rule_id: _Rule}
    _rules: dict = field(default_factory=dict)
    _built: bool = False

    # -- loading -------------------------------------------------------
    def add_rule(self, fp: bytes, level: int, rule_id: int) -> bool:
        if len(fp) != 8:
            raise ValueError("fingerprint must be exactly 8 bytes")
        if rule_id == 0:
            return False
        if self._find(rule_id) is not None:
            return False
        self._rules.setdefault(fp, {})[rule_id] = _Rule(level=level)
        return True

    def add_rules(self, rules) -> int:
        n = 0
        for fp, level, rule_id in rules:
            if self.add_rule(fp, level, rule_id):
                n += 1
        return n

    def build(self) -> None:
        self._built = True

    # -- helpers -------------------------------------------------------
    def _find(self, rule_id: int):
        for fp, rules in self._rules.items():
            if rule_id in rules:
                return fp
        return None

    def _winner(self, fp: bytes):
        """Return (level, rule_id) of the best active rule, or None."""
        best = None
        for rid, r in self._rules.get(fp, {}).items():
            if r.removed or r.disabled:
                continue
            if best is None or r.level > best[0] or (r.level == best[0] and rid < best[1]):
                best = (r.level, rid)
        return best

    # -- scanning ------------------------------------------------------
    def scan(self, payload: bytes) -> RefHit:
        total = 0
        best_level = 0
        first_off = -1
        first_rule = 0
        if len(payload) < 8:
            return RefHit(0, 0, -1, 0)
        for p in range(len(payload) - 7):
            window = payload[p : p + 8]
            w = self._winner(window)
            if w is None:
                continue
            level, rid = w
            total += 1
            if first_off < 0:
                first_off = p
                first_rule = rid
            if level > best_level:
                best_level = level
        return RefHit(total, best_level, first_off, first_rule)

    def scan_bulk(self, payload: bytes, offsets) -> list[RefHit]:
        out = []
        for i in range(len(offsets) - 1):
            out.append(self.scan(payload[offsets[i] : offsets[i + 1]]))
        return out

    # -- dynamic shields ----------------------------------------------
    def set_rule_disabled(self, rule_id: int, disabled: bool) -> bool:
        r = self._lookup_rule(rule_id)
        if r is None:
            return False
        r.disabled = bool(disabled)
        return True

    def get_rule_disabled(self, rule_id: int) -> bool:
        r = self._lookup_rule(rule_id)
        return bool(r.disabled) if r is not None else False

    def remove_rule(self, rule_id: int) -> bool:
        fp = self._find(rule_id)
        if fp is None:
            return False
        r = self._rules[fp].get(rule_id)
        if r is None or r.removed:
            return False
        r.removed = True
        r.disabled = False
        del self._rules[fp][rule_id]
        # Keep the (now possibly empty) fingerprint bucket so that fp_count
        # bookkeeping matches the native core, which retains emptied entries.
        self._rules.setdefault(fp, {})
        return True

    def disable_fp(self, fp: bytes) -> bool:
        rules = self._rules.get(fp)
        if rules is None:
            return False
        for r in rules.values():
            if not r.removed:
                r.disabled = True
        return True

    def enable_fp(self, fp: bytes) -> bool:
        rules = self._rules.get(fp)
        if rules is None:
            return False
        for r in rules.values():
            if not r.removed:
                r.disabled = False
        return True

    def _lookup_rule(self, rule_id: int):
        fp = self._find(rule_id)
        if fp is None:
            return None
        return self._rules[fp][rule_id]

    # -- introspection -------------------------------------------------
    @property
    def fp_count(self) -> int:
        return len(self._rules)

    @property
    def rule_count(self) -> int:
        return sum(len(r) for r in self._rules.values())

    @property
    def live_rules(self) -> int:
        return self.rule_count

    def snapshot(self):
        """Return list of (key, n_rules, best_lvl, best_rule) matching native."""
        out = []
        for fp, rules in self._rules.items():
            key = int.from_bytes(fp, "little")
            best = self._winner(fp)
            if best is None:
                out.append((key, len(rules), 0, 0))
            else:
                out.append((key, len(rules), best[0], best[1]))
        out.sort()
        return out

    @staticmethod
    def key_of(fp: bytes) -> int:
        return int.from_bytes(fp, "little")

    @staticmethod
    def bytes_of(key: int) -> bytes:
        return key.to_bytes(8, "little")
