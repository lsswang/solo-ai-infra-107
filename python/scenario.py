"""Deterministic scenario generator for the industrial-control frame audit.

Everything here is seeded, so the native core, the Python reference, and the
audit console all see byte-identical inputs across runs and across languages.

What is produced
----------------
``Scenario`` bundles:
  * ``rules``       : list[(fp: bytes8, level, rule_id)] -- the 30,000-rule
                      initial feature library.  Some fingerprints host several
                      rules (multi-rule fingerprints), some fingerprints contain
                      embedded NUL bytes, and some are all-zero.
  * ``policy_rounds``: eight rounds of {add_rule, shield, unshield, remove}
                      operations modelling the high-frequency feature churn.
  * ``frames``      : 12,000 control frames (~9 MiB total) with:
                        - embedded-NUL hits,
                        - multi-rule fingerprints,
                        - overlapping adjacent hits,
                        - short (< 8 byte) frames,
                        - all-zero payloads,
                        - and both "forward" and "reverse" frame index slices
                          (the reverse slice is the frames in reverse order, so
                          the scanner sees continuous and reversed cross-stride
                          frame indexing).
  * ``offsets_fwd`` / ``offsets_rev`` : packed-buffer offset arrays for the two
                      input layouts ("两种入参排布").

The generator is pure and does not touch the native library.  ``write_files``
serialises a scenario to the ``data/`` directory in a simple, documented binary
format so a cold run can reload without regenerating.
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Tuple

# ---- constants tying the generator to the task brief ---------------------
N_INITIAL_RULES = 30_000
N_FRAMES = 12_000
TARGET_PAYLOAD_BYTES = 9 * 1024 * 1024  # ~9 MiB total frame payload
N_POLICY_ROUNDS = 8


@dataclass
class PolicyOp:
    """One dynamic-policy action applied between scan rounds."""

    kind: str            # "add" | "shield" | "unshield" | "remove" | "disable_fp" | "enable_fp"
    rule_id: int = 0     # for rule-level ops
    fp: bytes = b""      # for fingerprint-level ops
    level: int = 0       # for add


@dataclass
class Scenario:
    rules: List[Tuple[bytes, int, int]]
    frames: List[bytes]
    forward_index: List[int]
    reverse_index: List[int]
    policy_rounds: List[List[PolicyOp]]
    # packed buffers for the two entry layouts
    payload_fwd: bytes = b""
    offsets_fwd: List[int] = field(default_factory=list)
    payload_rev: bytes = b""
    offsets_rev: List[int] = field(default_factory=list)

    @property
    def forward_frames(self) -> List[bytes]:
        return [self.frames[i] for i in self.forward_index]

    @property
    def reverse_frames(self) -> List[bytes]:
        return [self.frames[i] for i in self.reverse_index]


def _mk_fp(rng: random.Random, *, allow_nul: bool, all_zero: bool = False) -> bytes:
    if all_zero:
        return b"\x00" * 8
    if allow_nul:
        return bytes(rng.randrange(256) for _ in range(8))
    # printable-ish, but still binary-safe
    return bytes(rng.randrange(0x20, 0x7F) for _ in range(8))


def build_scenario(seed: int = 0xC0DE) -> Scenario:
    rng = random.Random(seed)

    # ------------------------------------------------------------------
    # 1) Initial rule library: 30,000 rules over a mix of fingerprints.
    #    We build ~24,000 distinct fingerprints; ~5,000 of them host a second
    #    (or third) rule to exercise the same-fingerprint fallback contract.
    # ------------------------------------------------------------------
    rules: List[Tuple[bytes, int, int]] = []
    used_rule_ids: set = set()

    def next_rule_id() -> int:
        while True:
            rid = rng.randrange(1, 2_000_000_000)
            if rid not in used_rule_ids:
                used_rule_ids.add(rid)
                return rid

    fps: List[bytes] = []
    seen_fps: set = set()

    def next_fp() -> bytes:
        while True:
            r = rng.random()
            if r < 0.02:
                fp = b"\x00" * 8  # all-zero fingerprint
            elif r < 0.55:
                fp = _mk_fp(rng, allow_nul=True)
            else:
                fp = _mk_fp(rng, allow_nul=False)
            if fp not in seen_fps:
                seen_fps.add(fp)
                return fp

    # distinct base fingerprints
    n_distinct = 24_000
    while len(fps) < n_distinct:
        fps.append(next_fp())

    # one primary rule per distinct fingerprint
    for fp in fps:
        level = rng.randrange(1, 10)
        rules.append((fp, level, next_rule_id()))

    # multi-rule fingerprints: add extra rules with varied levels/ids so the
    # "max level, tie -> min id" fallback has something to do.
    multi_targets = rng.sample(fps, 5_000)
    extra = N_INITIAL_RULES - len(rules)  # 6,000 extra rules
    i = 0
    while extra > 0:
        fp = multi_targets[i % len(multi_targets)]
        # deliberately create ties: sometimes same level, smaller/larger id
        if rng.random() < 0.4:
            # copy an existing level on this fp to force a tie
            existing_levels = [lvl for (f, lvl, _) in rules if f == fp]
            level = rng.choice(existing_levels) if existing_levels else rng.randrange(1, 10)
        else:
            level = rng.randrange(1, 10)
        rules.append((fp, level, next_rule_id()))
        extra -= 1
        i += 1

    assert len(rules) == N_INITIAL_RULES

    # ------------------------------------------------------------------
    # 2) Frames: 12,000 frames, target ~9 MiB.
    # ------------------------------------------------------------------
    # choose an average frame size near the target
    avg = TARGET_PAYLOAD_BYTES // N_FRAMES  # ~786 bytes
    fps_for_hits = [f for f in fps if f != b"\x00" * 8]
    zero_fp = b"\x00" * 8

    frames: List[bytes] = []
    for fi in range(N_FRAMES):
        kind = rng.random()
        # Base noise (guaranteed NUL bytes sprinkled in most frames).
        blen = max(1, int(rng.gauss(avg, avg * 0.35)))
        blen = min(blen, 4096)
        body = bytearray(rng.randrange(256) for _ in range(blen))

        if kind < 0.01:
            # short frame (< 8 bytes): must yield no hits
            frames.append(bytes(rng.randrange(256) for _ in range(rng.randrange(0, 8))))
            continue

        if kind < 0.04:
            # all-zero payload
            frames.append(b"\x00" * max(8, blen))
            continue

        # Plant hits:
        # (a) embedded-NUL fingerprint hits (the all-zero fp and NUL-bearing fps)
        n_plant = rng.randrange(1, 5)
        for _ in range(n_plant):
            if rng.random() < 0.5:
                fp = zero_fp
            else:
                fp = rng.choice(fps_for_hits)
            if len(body) < 8:
                body.extend(b"\x00" * (8 - len(body)))
            pos = rng.randrange(0, len(body) - 7)
            body[pos : pos + 8] = fp

        # (b) overlapping adjacent hits: copy a fingerprint to p and a shifted
        #     overlapping variant to p+1 to force overlapping windows.
        if rng.random() < 0.2 and len(body) >= 16:
            fp = rng.choice(fps_for_hits)
            pos = rng.randrange(0, len(body) - 15)
            body[pos : pos + 8] = fp
            fp2 = bytearray(fp)
            fp2[0] = (fp2[0] + 1) % 256  # ensure it is the same tail overlap
            body[pos + 1 : pos + 9] = bytes(fp2)

        frames.append(bytes(body))

    assert len(frames) == N_FRAMES

    # ------------------------------------------------------------------
    # 3) Frame index slices: continuous forward + reversed (cross-stride).
    # ------------------------------------------------------------------
    forward_index = list(range(N_FRAMES))
    reverse_index = list(reversed(range(N_FRAMES)))

    def pack(indices: List[int]) -> Tuple[bytes, List[int]]:
        payload = bytearray()
        offsets = [0]
        for idx in indices:
            payload.extend(frames[idx])
            offsets.append(len(payload))
        return bytes(payload), offsets

    payload_fwd, offsets_fwd = pack(forward_index)
    payload_rev, offsets_rev = pack(reverse_index)

    # ------------------------------------------------------------------
    # 4) Eight policy rounds: add high-severity features, shield false
    #    positives, unshield, and retire old rules.  IDs/fps chosen from the
    #    existing library plus freshly injected ones so the fallback path is
    #    actually exercised.
    # ------------------------------------------------------------------
    # Pre-compute fp -> rule ids for shield/unshield/remove targeting.
    fp_rules: dict = {}
    for fp, lvl, rid in rules:
        fp_rules.setdefault(fp, []).append(rid)

    pool_fps = list(fp_rules.keys())
    policy_rounds: List[List[PolicyOp]] = []
    for rnd in range(N_POLICY_ROUNDS):
        ops: List[PolicyOp] = []

        # (a) inject new high-severity features on a few *existing* fingerprints
        #     so that shielding the primary rule must fall back to these, plus
        #     a couple of brand-new fingerprints.
        for _ in range(200):
            fp = rng.choice(pool_fps)
            rid = next_rule_id()
            ops.append(PolicyOp("add", rule_id=rid, fp=fp, level=rng.randrange(8, 10)))
        for _ in range(50):
            fp = next_fp()
            rid = next_rule_id()
            ops.append(PolicyOp("add", rule_id=rid, fp=fp, level=rng.randrange(1, 10)))

        # (b) shield some primary rules (false-positive suppression)
        for _ in range(300):
            fp = rng.choice(pool_fps)
            rid = rng.choice(fp_rules[fp])
            ops.append(PolicyOp("shield", rule_id=rid, fp=fp))

        # (c) unshield a subset
        for _ in range(150):
            fp = rng.choice(pool_fps)
            rid = rng.choice(fp_rules[fp])
            ops.append(PolicyOp("unshield", rule_id=rid, fp=fp))

        # (d) remove some old rules permanently
        for _ in range(200):
            fp = rng.choice(pool_fps)
            rid = rng.choice(fp_rules[fp])
            ops.append(PolicyOp("remove", rule_id=rid, fp=fp))

        # (e) fingerprint-level shield / enable toggles
        for _ in range(20):
            fp = rng.choice(pool_fps)
            ops.append(PolicyOp("disable_fp", fp=fp))
        for _ in range(10):
            fp = rng.choice(pool_fps)
            ops.append(PolicyOp("enable_fp", fp=fp))

        policy_rounds.append(ops)

    return Scenario(
        rules=rules,
        frames=frames,
        forward_index=forward_index,
        reverse_index=reverse_index,
        policy_rounds=policy_rounds,
        payload_fwd=payload_fwd,
        offsets_fwd=offsets_fwd,
        payload_rev=payload_rev,
        offsets_rev=offsets_rev,
    )


# --------------------------------------------------------------------------
# Binary serialisation (documented, little-endian).
#
#   magic  "FPSC" * 4 bytes
#   u32    version
#   u32    n_rules
#   for each rule: 8 bytes fp, u32 level, u32 rule_id
#   u32    n_frames
#   for each frame: u32 length, then bytes
#   The policy rounds are regenerated deterministically (they are RNG-driven and
#   only used for the middleware audit tests), so they are not serialised.
# --------------------------------------------------------------------------
_MAGIC = b"FPSC"
_VERSION = 1


def write_files(scn: Scenario, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "scenario.bin", "wb") as fh:
        fh.write(_MAGIC)
        fh.write(struct.pack("<II", _VERSION, len(scn.rules)))
        for fp, level, rid in scn.rules:
            fh.write(fp)
            fh.write(struct.pack("<II", level, rid))
        fh.write(struct.pack("<I", len(scn.frames)))
        for fr in scn.frames:
            fh.write(struct.pack("<I", len(fr)))
            fh.write(fr)


def read_files(in_dir: Path) -> Tuple[List[Tuple[bytes, int, int]], List[bytes]]:
    with open(in_dir / "scenario.bin", "rb") as fh:
        magic = fh.read(4)
        if magic != _MAGIC:
            raise ValueError("bad scenario magic")
        version, n_rules = struct.unpack("<II", fh.read(8))
        if version != _VERSION:
            raise ValueError(f"unsupported scenario version {version}")
        rules = []
        for _ in range(n_rules):
            fp = fh.read(8)
            level, rid = struct.unpack("<II", fh.read(8))
            rules.append((fp, level, rid))
        (n_frames,) = struct.unpack("<I", fh.read(4))
        frames = []
        for _ in range(n_frames):
            (n,) = struct.unpack("<I", fh.read(4))
            frames.append(fh.read(n))
    return rules, frames


if __name__ == "__main__":
    import time

    t0 = time.perf_counter()
    scn = build_scenario()
    dt = time.perf_counter() - t0
    total = sum(len(f) for f in scn.frames)
    print(f"rules={len(scn.rules)} frames={len(scn.frames)} "
          f"payload={total/1024/1024:.2f} MiB gen={dt:.2f}s")
    print(f"rounds={len(scn.policy_rounds)} ops/round={[len(r) for r in scn.policy_rounds]}")
    print(f"short_frames={sum(1 for f in scn.frames if len(f) < 8)} "
          f"zero_frames={sum(1 for f in scn.frames if len(f)>0 and f.count(0)==len(f))}")
    write_files(scn, Path(__file__).resolve().parent.parent / "data")
    print("wrote data/scenario.bin")
