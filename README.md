# 工控协议二进制报文高频定长指纹匹配与动态屏蔽 · 原生引擎守护放行审计台

Fixed-length (8-byte) binary fingerprint matching core for industrial-control
frame audit, plus a downstream release/audit console with immutable decision
records.

The **match core is native** (C11, `native/fp.c`), loaded from Python via
`ctypes`.  The Python layer is a thin binding (`python/fp_core.py`), a pure-Python
oracle for differential testing (`python/reference.py`), the policy/audit console
(`python/audit_console.py`, `python/audit_db.py`), and the benchmark harness
(`python/bench.py`).  No Python is on the matching hot path.

---

## 1. Matching contract

* A **fingerprint** is exactly **8 raw bytes**, arbitrary `0x00` included.  No
  string APIs are ever used, so embedded NULs are fully supported.
* A **rule** = `(fingerprint, level, rule_id)`.  Many rules may hang off one
  fingerprint.  `level` is alert severity (higher = worse); `rule_id` is the
  shield handle.
* A **frame** of `L` bytes is scanned at **every** adjacent 8-byte window
  `p ∈ [0, L-8]`.  Frames shorter than 8 bytes yield no hits.  Overlapping
  windows each count.
* A window matches when its 8 bytes equal a stored fingerprint that owns **at
  least one active rule**.  At that offset the **winner** is the active rule with
  **max level, tie → min rule_id**.
* Per-frame output:
  | field        | meaning                                                        |
  |--------------|----------------------------------------------------------------|
  | `total_hits` | number of matching offsets (overlaps counted)                  |
  | `best_level` | max winner level over all matches (`0` if none)                |
  | `first_off`  | smallest matching offset (`-1` if none)                        |
  | `first_rule` | winner rule_id at `first_off` (`0` if none)                    |
* **Dynamic shields**: a rule can be `disable`d (false-positive suppression),
  re-`enable`d, or permanently `remove`d; a whole fingerprint can be
  `disable_fp`/`enable_fp`'d.  After any change the scanner immediately reflects
  the fingerprint's best **remaining active** rule — this is the same-fingerprint
  fallback the brief requires.

## 2. Native engine design (the traded-off lanes)

**Index — open-addressing hash table (NOT Aho-Corasick).**  Keys are the packed
64-bit fingerprint value; the table uses linear probing, load factor ≤ 0.5, and
a build-time *probe-length guard* (a pathological clustering triggers a table
grow-and-rehash).  Critically, **every probe re-compares the full 64-bit key**, so
a crafted colliding key can never forge a hit — we never trust the hash alone.
The eight rounds of add/shield/unshield/remove are then O(1) flag flips plus an
O(rules-on-fingerprint) winner recompute, with **no whole-structure rebuild**.  An
AC automaton was rejected: with uniform 8-byte patterns it would only re-derive
the same direct compare while paying a full fail-link rebuild on every policy
generation — exactly the churn hotspot the brief warns about.

**Sliding window — unaligned fixed-size load + compact presence filter.**
Each window is an unaligned 8-byte `memcpy` (a single unaligned load; normalised
to little-endian so it is byte-order independent).  Before the main table is
touched, a **2^20-bit (128 KiB) Bloom-style presence bitmap with 3 probes**
rejects ~99.9% of irrelevant offsets; the filter and hot table stay cache
resident.  Every read is bounds-checked against `L-8`, so the tail window is
never over-read.

**Why this beats the alternatives here:** the 8-byte direct compare plus full-key
verify gives collision-free exactness at ~17 ms for the full corpus; the O(1)
shield model avoids the AC rebuild stall; the presence filter converts the
"99% unrelated offsets" into a single cache-line test.

### Native C ABI (`native/fp.h`)
Lifecycle (`fp_create/fp_destroy`), loading (`fp_add_rule`, `fp_add_rules_bulk`,
`fp_build`), scanning (`fp_scan`, `fp_scan_bulk`), shields
(`fp_set_rule_disabled`, `fp_remove_rule`, `fp_disable_fp`, `fp_enable_fp`),
introspection (`fp_snapshot`, `fp_rule_count`, …).

## 3. Release / audit console

For each controller the console reads the core's per-frame result and combines it
with live field switches into a verdict, **priority highest-first**:

1. `maintenance_bypass` → `BYPASS_MAINTENANCE` (PLC 检修旁路: always release)
2. `fuse_open` → `FUSE_TRIP` (产线紧急熔断: always drop, even whitelisted)
3. no active hit → `CLEAN_RELEASE`
4. `whitelist_approved` → `WHITELIST_RELEASE` (审计白名单特批: release hits)
5. otherwise → `INTRUSION_BLOCK`

Rules of engagement implemented and tested:

* **Rule-set upgrade**: publishing a new version that implants a high-severity
  fingerprint flips the same controller from `CLEAN_RELEASE` to
  `INTRUSION_BLOCK` immediately.
* **Stale-version refusal**: `adjudicate(..., rule_set_version=k)` raises
  `StaleRuleSetVersion` unless `k` is the active version — new traffic is never
  silently judged by an old library (which would miss blocks and tear the audit
  chain).
* **Switch isolation**: closing *only* the fuse → `FUSE_TRIP`; approving *only*
  the whitelist → `WHITELIST_RELEASE`, with the hit count unchanged.  Switches on
  one controller never leak to a neighbour, which stays `CLEAN_RELEASE`.
* **Immutable decisions**: every issued decision is **permanently read-only**.
  Enforced at the **database level** by a trigger that aborts any `UPDATE`/`DELETE`
  on `decisions` (SQLite and Postgres), and additionally by a SHA-256 **hash
  chain** (`prev_hash` → `rec_hash`) so even an out-of-band edit that bypassed the
  trigger is detectable via `verify_ledger()`.  Decision numbers are assigned by
  the store so the full chained hash is known before insert (one INSERT per row,
  fast enough for the hot path).

Relational backends (`python/audit_db.py`): embedded **SQLite** (default,
zero-setup) and **Postgres** (`dsn=`, driver vendored under `vendor/`).

## 4. Build & run

```bash
make                      # build/libfp.so (auto-built on first import too)

# the three assessment paths, cold, from a clean tree:
scripts/run_assessment.sh --with-postgres

# or individually:
python3 -m pytest tests/test_matching.py tests/test_policy_rounds.py tests/test_adversarial.py -q   # path 1
python3 -m pytest tests/test_audit.py -q                                                          # path 2
python3 -m pytest tests/test_perf.py -q -m slow                                                   # path 3
python3 python/bench.py                       # per-phase timings + budgets
python3 python/demo_audit.py                  # four-way field demonstration
```

`scripts/start_postgres.sh` boots an ephemeral local cluster and prints a DSN;
`run_assessment.sh --with-postgres` wires it into `FP_PG_DSN` automatically.  If
no Postgres is reachable the audit tests run on SQLite only (Postgres cases are
skipped, not failed).

## 5. Performance (single CPU, 5 runs, both input layouts)

Corpus: **30,000 rules**, **12,000 frames**, **~8.95 MiB** payload, plus 8 rounds
of policy churn.  Representative result:

| phase                      | time (min/mean/max s)        |
|----------------------------|------------------------------|
| build (30k rules + index)  | 0.0111 / 0.0112 / 0.0114     |
| policy (8 rounds)          | 0.0030 / 0.0031 / 0.0033     |
| scan forward (12k frames)  | 0.0165 / 0.0167 / 0.0167     |
| scan reverse (12k frames)  | 0.0164 / 0.0167 / 0.0171     |
| audit persist (12k rows)   | 0.0278 / 0.0285 / 0.0296     |

* **Full-flow latency (build+policy+scan+audit), per layout ≤ 0.12 s:**
  forward max **0.061 s**, reverse max **0.063 s** (≈49% headroom).
* **vs Python dict sliding window: ~24× faster** (requirement > 10×).
* **vs brute-force per-rule scan: ~110,000× faster** (requirement > 100×).
* **Peak RSS ~104 MiB** (requirement ≤ 128 MiB), measured in a fresh process.

## 6. Layout

```
native/fp.h, native/fp.c      native matching core (C11, ctypes ABI)
python/fp_core.py             ctypes binding (MatchCore)
python/reference.py           pure-Python oracle for differential tests
python/scenario.py            deterministic 30k-rule / 12k-frame generator
python/audit_db.py            relational store + immutable decision ledger
python/audit_console.py       verdict adjudication
python/bench.py               5-run timing harness + budget gates
python/demo_audit.py          four-way field demonstration
tests/                        path 1 / path 2 / path 3 test suites
scripts/run_assessment.sh     cold three-path runner
scripts/start_postgres.sh     ephemeral local Postgres
```
