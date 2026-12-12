/*
 * fp.h - Fixed-length fingerprint matching core (industrial control frame audit).
 *
 * Public C ABI.  The whole library is deliberately dependency free so it can be
 * loaded from Python through ctypes as a single shared object.
 *
 * Model
 * -----
 *   - A *fingerprint* is exactly 8 bytes of raw payload, arbitrary 0x00 allowed.
 *   - A *rule* is hung off one fingerprint.  Rules carry an alert level
 *     (higher == more severe) and a rule id (smaller == preferred).
 *     Many rules may share one fingerprint.
 *   - Rules are globally *active* / *disabled* (dynamic shield).  Disabling a
 *     high-severity rule on a fingerprint must make the scanner fall back to the
 *     fingerprint's best *remaining active* rule: max(level), tie -> min(rule id).
 *   - A frame is a byte blob of any length.  Every adjacent 8-byte window at
 *     byte offset p (0 <= p <= len-8) is compared exactly.  Frames shorter than
 *     8 bytes yield no hits.
 *
 * Per-frame output (all computed against the live rule state):
 *   - total_hits : number of offsets p that matched a fingerprint that owns at
 *                  least one *active* rule.  Overlapping windows each count.
 *   - best_level : maximum over matched offsets of that offset's winning rule
 *                  level, or 0 when no active match.
 *   - first_off  : smallest matched offset (with an active rule), or -1.
 *   - first_rule : the winning (min id among max level) active rule id at
 *                  first_off, or 0 when no match.
 *
 * Native failure modes handled here: fingerprint keys are packed little endian
 * into a uint64 (byte order safe across architectures), the open addressing
 * table guards against degenerate probe chains by *bounded* probing plus a
 * verified full-key comparison (never hash-only), and the scan path bounds
 * every read by the frame length so the 8-byte tail window is never over-read.
 */

#ifndef FP_H
#define FP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct fp_db fp_db;

/* ---- lifecycle ------------------------------------------------------- */
/* Create an empty database.  seed==0 selects a fixed default seed. */
fp_db *fp_create(uint64_t seed);
void   fp_destroy(fp_db *db);

/* ---- rule loading ---------------------------------------------------- */
/* Append a rule.  Returns 1 on success, 0 on allocation failure.  Fingerprint
 * bytes are copied; callers may free their buffer immediately.  Duplicate
 * (fp, rule_id) pairs are rejected: returns 0 and leaves the db untouched. */
int fp_add_rule(fp_db *db, const uint8_t fp[8], uint32_t level, uint32_t rule_id);

/* Bulk append of `n` rules.  `fps` is n*8 contiguous bytes; `levels` and
 * `rule_ids` are n-element arrays.  Equivalent to calling fp_add_rule n times,
 * but amortises the cross-language call cost.  Rules with a duplicate id are
 * skipped (as fp_add_rule would reject); returns the number added. */
size_t fp_add_rules_bulk(fp_db *db, const uint8_t *fps, const uint32_t *levels,
                         const uint32_t *rule_ids, size_t n);

/* Finalise the load phase: build the hash index and per-fingerprint winner
 * aggregates.  Must be called once after all rules for this generation are
 * added.  Returns 1 on success, 0 on failure. */
int fp_build(fp_db *db);

/* ---- live scanner (scan as rules change) ----------------------------- */
/* All three scanner calls operate on the current, potentially mid-mutation,
 * rule state and always reflect the latest shields applied. */
typedef struct {
    uint64_t total_hits;
    uint32_t best_level;
    int64_t  first_off;
    uint32_t first_rule;
} fp_frame_result;

void fp_scan(const fp_db *db, const uint8_t *payload, size_t len,
             fp_frame_result *out);

/* Bulk scan of `nframes` frames.  Frame i lives at payload+offsets[i] and is
 * offsets[i+1]-offsets[i] bytes long.  results[i] receives frame i's result.
 * Return 0 on success, negative on bad arguments. */
int fp_scan_bulk(const fp_db *db, const uint8_t *payload,
                 const size_t *offsets, size_t nframes,
                 fp_frame_result *results);

/* ---- dynamic shields ------------------------------------------------ */
/* Returns 1 if the rule exists and its state now equals `disabled`, else 0. */
int fp_set_rule_disabled(fp_db *db, uint32_t rule_id, int disabled);
int fp_get_rule_disabled(const fp_db *db, uint32_t rule_id);

/* Permanently remove a rule (old feature retirement).  Its handle is freed and
 * it no longer contributes hits or winner aggregation.  Returns 1 if removed. */
int fp_remove_rule(fp_db *db, uint32_t rule_id);

/* Disable every rule whose fingerprint equals `fp` (all-rule shield). */
int fp_disable_fp(fp_db *db, const uint8_t fp[8]);
int fp_enable_fp(fp_db *db, const uint8_t fp[8]);

/* Decompose a packed key back into its 8 raw bytes. */
void fp_key_to_bytes(uint64_t key, uint8_t out[8]);
uint64_t fp_bytes_to_key(const uint8_t fp[8]);

/* ---- introspection (for audit / tests) ------------------------------ */
typedef struct {
    uint64_t key;       /* packed fingerprint */
    uint32_t n_rules;   /* rules hung off this fingerprint */
    uint32_t best_lvl;  /* current best active level (0 if all disabled) */
    uint32_t best_rule; /* current winning rule id (0 if none active) */
} fp_entry_info;

size_t fp_rule_count(const fp_db *db);
size_t fp_live_rules(const fp_db *db);
size_t fp_fp_count(const fp_db *db);
/* Fill up to cap entries, returns number written. */
size_t fp_snapshot(const fp_db *db, fp_entry_info *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* FP_H */
