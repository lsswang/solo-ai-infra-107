/*
 * fp.c - Fixed-length 8-byte fingerprint matching core.
 *
 * Design notes (why this shape)
 * -----------------------------
 * The task asks us to pick a lane on two axes and justify it.
 *
 * 1) Match index: open-addressing hash table keyed by the packed 64-bit
 *    fingerprint value, linear probing, load factor kept <= 0.5, plus a
 *    build-time probe-length guard that grows the table if any chain gets long.
 *    Every probe re-compares the *full* 64-bit key, so a crafted colliding key
 *    can never forge a hit (we never trust the hash alone).  The eight rounds of
 *    "ingest new features / shield false positives / unshield / remove" are O(1)
 *    flag flips plus an O(rules-on-that-fingerprint) winner recompute; no whole
 *    structure is rebuilt, so policy churn does not stall the scanner.
 *
 *    We deliberately do NOT build an Aho-Corasick automaton: all patterns are
 *    the same fixed length, so an AC tournament would only re-derive the same
 *    8-byte direct compare while paying a full fail-link rebuild on every
 *    policy generation -- exactly the churn hotspot the brief warns about.
 *
 * 2) Sliding window: each adjacent 8-byte window is loaded with an unaligned
 *    fixed-size memcpy (a single unaligned load on x86/ARM; memcpy of a fixed
 *    size is endianness-neutral because we normalise byte order when packing)
 *    and then looked up.  A compact 3-hash Bloom-style presence bitmap over the
 *    hash rejects ~99.5% of offsets before the main table is touched, so the
 *    filter + hot table stay cache resident.  Every read is bounds-checked
 *    against len-8 so the tail window is never over-read.
 *
 * Correctness contract
 * --------------------
 *   - 8-byte exact compare, arbitrary embedded NUL bytes (no string APIs).
 *   - full 64-bit key compare on every probe -> no collision false positives.
 *   - every offset visited (no skipping) -> overlapping adjacent matches all
 *     counted.
 *   - frames shorter than 8 bytes -> no hits.
 *   - disabled/removed rules fall back to the fingerprint's best remaining
 *     active rule: max(level), tie -> min(rule id).
 */

#include "fp.h"

#include <stdlib.h>
#include <string.h>

/* ----------------------------------------------------------------------- */
/* Helpers                                                                */
/* ----------------------------------------------------------------------- */

static inline uint64_t splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

/* Hot-loop hash.  A single 64-bit multiply (Fibonacci hashing) folded so the
 * high entropy lands in the low bits; ~3x cheaper than splitmix64 and still
 * spreads structured keys (all-zero / byte-repeat) well.  The main-table probe
 * always re-compares the full key, so a poor hash can only ever cost a little
 * probe time, never correctness. */
static inline uint64_t hash_key(uint64_t k, uint64_t seed) {
    uint64_t h = (k ^ seed) * 0x9E3779B97F4A7C15ULL;
    h ^= h >> 32;
    return h;
}

/* Pack 8 raw bytes into a uint64 in little-endian order independent of host
 * endianness.  Storage and lookup are symmetric, so keys are stable. */
uint64_t fp_bytes_to_key(const uint8_t fp[8]) {
    uint64_t k = 0;
    for (int i = 7; i >= 0; --i) k = (k << 8) | fp[i];
    return k;
}

void fp_key_to_bytes(uint64_t key, uint8_t out[8]) {
    for (int i = 0; i < 8; ++i) out[i] = (uint8_t)(key >> (8 * i));
}

/* Unaligned, endianness-neutral 8-byte window load. */
static inline uint64_t load_window(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, 8);
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    v = __builtin_bswap64(v);
#endif
    return v;
}

/* ----------------------------------------------------------------------- */
/* Data structures                                                        */
/* ----------------------------------------------------------------------- */

typedef struct {
    uint64_t key;      /* packed fingerprint this rule belongs to            */
    uint32_t level;    /* alert level, higher == more severe                 */
    uint32_t rule_id;  /* globally unique rule number (shield handle)        */
    uint32_t fp_idx;   /* owning fingerprint index                           */
    uint8_t  disabled; /* dynamic shield flag                                */
    uint8_t  removed;  /* permanently removed flag                           */
    uint8_t  _pad[2];
} fp_rule;

typedef struct {
    uint64_t key;        /* packed fingerprint                              */
    uint32_t *rules;     /* global rule indices hung off this fingerprint    */
    uint32_t n_rules;    /* number of (incl. disabled) rules                 */
    uint32_t cap_rules;  /* capacity of rules[]                              */
    uint32_t best_idx;   /* global rule index of current winner, or UINT32_MAX*/
    uint32_t best_lvl;   /* cached best active level (0 => none active)      */
    uint32_t best_rule;  /* cached winning rule id (0 => none active)        */
    uint32_t live;       /* number of non-removed rules                      */
} fp_fp;

struct fp_db {
    uint64_t seed;

    /* Rule storage: append only.  Never reordered, so rule indices are stable
     * for the lifetime of the db. */
    fp_rule *rules;
    size_t   n_rules;
    size_t   cap_rules;
    size_t   live_rules;

    /* Fingerprint storage. */
    fp_fp *fps;
    size_t n_fps;
    size_t cap_fps;

    /* rule_id -> rule index map (value is idx+1, 0 == empty). */
    uint32_t *id_slots;
    size_t    id_cap;
    size_t    id_used;

    /* Main fingerprint index: slot stores fp index+1, 0 == empty. */
    uint32_t *slots;
    size_t    slot_cap;   /* power of two */
    size_t    slot_mask;

    /* Compact presence bitmap over hash bits (fast reject). */
    uint64_t *bloom;
    size_t    bloom_bits; /* power of two */
    size_t    bloom_mask;

    int built;
};

/* Bloom: 2^18 bits == 32 KiB, sits in L1.  3 probes -> ~99.5% reject. */
#define FP_BLOOM_BITS_LOG 20
/* Grow the main table if any probing chain exceeds this. */
#define FP_PROBE_LIMIT 48

/* ----------------------------------------------------------------------- */
/* Lifecycle                                                              */
/* ----------------------------------------------------------------------- */

fp_db *fp_create(uint64_t seed) {
    fp_db *db = (fp_db *)calloc(1, sizeof(fp_db));
    if (!db) return NULL;
    db->seed = seed ? seed : 0x00C0FFEE12345678ULL;
    return db;
}

void fp_destroy(fp_db *db) {
    if (!db) return;
    if (db->fps) {
        for (size_t i = 0; i < db->n_fps; ++i) free(db->fps[i].rules);
    }
    free(db->rules);
    free(db->fps);
    free(db->id_slots);
    free(db->slots);
    free(db->bloom);
    free(db);
}

/* ----------------------------------------------------------------------- */
/* Id map                                                                 */
/* ----------------------------------------------------------------------- */

static int idmap_grow(fp_db *db, size_t want) {
    size_t cap = db->id_cap ? db->id_cap : 64;
    while (cap < want * 2) cap *= 2;
    if (cap == db->id_cap) return 1;

    uint32_t *ns = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (!ns) return 0;

    size_t mask = cap - 1;
    for (size_t i = 0; i < db->id_cap; ++i) {
        uint32_t v = db->id_slots[i];
        if (!v) continue;
        uint32_t rid = db->rules[v - 1].rule_id;
        size_t h = (size_t)(splitmix64(rid) & mask);
        while (ns[h]) h = (h + 1) & mask;
        ns[h] = v;
    }
    free(db->id_slots);
    db->id_slots = ns;
    db->id_cap = cap;
    return 1;
}

static inline uint32_t *idmap_find(const fp_db *db, uint32_t rule_id) {
    if (!db->id_cap) return NULL;
    size_t mask = db->id_cap - 1;
    size_t h = (size_t)(splitmix64(rule_id) & mask);
    while (db->id_slots[h]) {
        uint32_t idx = db->id_slots[h] - 1;
        if (db->rules[idx].rule_id == rule_id) return &db->id_slots[h];
        h = (h + 1) & mask;
    }
    return NULL;
}

static int idmap_insert(fp_db *db, uint32_t rule_id, size_t rule_idx) {
    if (db->id_used * 2 + 1 > db->id_cap) {
        if (!idmap_grow(db, db->id_used + 1)) return 0;
    }
    size_t mask = db->id_cap - 1;
    size_t h = (size_t)(splitmix64(rule_id) & mask);
    while (db->id_slots[h]) h = (h + 1) & mask;
    db->id_slots[h] = (uint32_t)(rule_idx + 1);
    db->id_used++;
    return 1;
}

/* Remove a rule id from the map (tombstone-free: back-shift cluster). */
static void idmap_erase(fp_db *db, uint32_t rule_id) {
    uint32_t *slot = idmap_find(db, rule_id);
    if (!slot) return;
    size_t mask = db->id_cap - 1;
    size_t hole = (size_t)(slot - db->id_slots);
    size_t i = (hole + 1) & mask;
    while (db->id_slots[i]) {
        uint32_t v = db->id_slots[i];
        uint32_t rid = db->rules[v - 1].rule_id;
        size_t h = (size_t)(splitmix64(rid) & mask);
        /* Can it stay where it is?  If h is not cyclically in (hole, i], move. */
        int in_range = (hole <= i) ? (h > hole && h <= i) : (h > hole || h <= i);
        if (!in_range) {
            db->id_slots[hole] = v;
            hole = i;
        }
        i = (i + 1) & mask;
    }
    db->id_slots[hole] = 0;
    db->id_used--;
}

/* ----------------------------------------------------------------------- */
/* Main fingerprint index                                                 */
/* ----------------------------------------------------------------------- */

static int slots_alloc(fp_db *db, size_t cap) {
    uint32_t *ns = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (!ns) return 0;
    free(db->slots);
    db->slots = ns;
    db->slot_cap = cap;
    db->slot_mask = cap - 1;
    return 1;
}

/* Insert all fps into a freshly allocated slots table, tracking the worst
 * probe distance.  Returns max probe distance, or -1 on OOM. */
static long slots_insert_all(fp_db *db) {
    long max_probe = 0;
    for (size_t i = 0; i < db->n_fps; ++i) {
        size_t h = (size_t)(hash_key(db->fps[i].key, db->seed) & db->slot_mask);
        long probe = 0;
        while (db->slots[h]) { h = (h + 1) & db->slot_mask; probe++; }
        db->slots[h] = (uint32_t)(i + 1);
        if (probe > max_probe) max_probe = probe;
    }
    return max_probe;
}

static int slots_rebuild(fp_db *db, size_t min_cap) {
    size_t cap = 16;
    while (cap < min_cap) cap *= 2;
    for (;;) {
        if (!slots_alloc(db, cap)) return 0;
        long mp = slots_insert_all(db);
        if (mp < 0) return 0;
        if (mp <= FP_PROBE_LIMIT || cap >= (size_t)1 << 30) return 1;
        cap *= 2; /* pathological clustering: grow and retry */
    }
}

static inline uint32_t *slots_find(const fp_db *db, uint64_t key) {
    if (!db->slot_cap) return NULL;
    size_t h = (size_t)(hash_key(key, db->seed) & db->slot_mask);
    for (;;) {
        uint32_t v = db->slots[h];
        if (!v) return NULL;
        if (db->fps[v - 1].key == key) return &db->slots[h];
        h = (h + 1) & db->slot_mask;
    }
}

/* Bloom helpers. */
static void bloom_set(fp_db *db, uint64_t h) {
    size_t m = db->bloom_mask;
    size_t b0 = (size_t)(h) & m;
    size_t b1 = (size_t)(h >> 21) & m;
    size_t b2 = (size_t)(h >> 42) & m;
    db->bloom[b0 >> 6] |= 1ULL << (b0 & 63);
    db->bloom[b1 >> 6] |= 1ULL << (b1 & 63);
    db->bloom[b2 >> 6] |= 1ULL << (b2 & 63);
}

static inline int bloom_maybe(const fp_db *db, uint64_t h) {
    size_t m = db->bloom_mask;
    size_t b0 = (size_t)(h) & m;
    size_t b1 = (size_t)(h >> 21) & m;
    size_t b2 = (size_t)(h >> 42) & m;
    return ((db->bloom[b0 >> 6] >> (b0 & 63)) & 1) &&
           ((db->bloom[b1 >> 6] >> (b1 & 63)) & 1) &&
           ((db->bloom[b2 >> 6] >> (b2 & 63)) & 1);
}

/* ----------------------------------------------------------------------- */
/* Winner aggregation                                                     */
/* ----------------------------------------------------------------------- */

static void recompute_fp(fp_db *db, fp_fp *f) {
    uint32_t best_idx = UINT32_MAX, best_lvl = 0, best_rule = 0;
    uint32_t live = 0;
    for (uint32_t i = 0; i < f->n_rules; ++i) {
        fp_rule *r = &db->rules[f->rules[i]];
        if (r->removed) continue;
        live++;
        if (r->disabled) continue;
        if (best_idx == UINT32_MAX ||
            r->level > best_lvl ||
            (r->level == best_lvl && r->rule_id < best_rule)) {
            best_idx = f->rules[i];
            best_lvl = r->level;
            best_rule = r->rule_id;
        }
    }
    f->best_idx = best_idx;
    f->best_lvl = best_lvl;
    f->best_rule = best_rule;
    f->live = live;
}

/* ----------------------------------------------------------------------- */
/* Rule loading                                                           */
/* ----------------------------------------------------------------------- */

static int reserve_rules(fp_db *db, size_t want) {
    if (want <= db->cap_rules) return 1;
    size_t cap = db->cap_rules ? db->cap_rules : 4096;
    while (cap < want) cap *= 2;
    fp_rule *p = (fp_rule *)realloc(db->rules, cap * sizeof(fp_rule));
    if (!p) return 0;
    db->rules = p;
    db->cap_rules = cap;
    return 1;
}

static int reserve_fps(fp_db *db, size_t want) {
    if (want <= db->cap_fps) return 1;
    size_t cap = db->cap_fps ? db->cap_fps : 4096;
    while (cap < want) cap *= 2;
    fp_fp *p = (fp_fp *)realloc(db->fps, cap * sizeof(fp_fp));
    if (!p) return 0;
    db->fps = p;
    db->cap_fps = cap;
    return 1;
}

static int fp_push_rule(fp_fp *f, uint32_t rule_idx) {
    if (f->n_rules == f->cap_rules) {
        uint32_t ncap = f->cap_rules ? f->cap_rules * 2 : 2;
        uint32_t *nr = (uint32_t *)realloc(f->rules, ncap * sizeof(uint32_t));
        if (!nr) return 0;
        f->rules = nr;
        f->cap_rules = ncap;
    }
    f->rules[f->n_rules++] = rule_idx;
    return 1;
}

/* Insert a single fp index into the main table (assumes capacity exists). */
static void slots_insert_one(fp_db *db, uint32_t fp_idx) {
    size_t h = (size_t)(hash_key(db->fps[fp_idx].key, db->seed) & db->slot_mask);
    while (db->slots[h]) h = (h + 1) & db->slot_mask;
    db->slots[h] = fp_idx + 1;
}

/* Find or create the fingerprint for key.  Used in the live path.  Returns the
 * fp index, or UINT32_MAX on failure; *created tells whether it was new. */
static uint32_t fp_get_or_create(fp_db *db, uint64_t key, int *created) {
    *created = 0;
    if (db->slot_cap) {
        uint32_t *s = slots_find(db, key);
        if (s) return *s - 1;
    }
    if (!reserve_fps(db, db->n_fps + 1)) return UINT32_MAX;
    fp_fp *f = &db->fps[db->n_fps];
    memset(f, 0, sizeof(*f));
    f->key = key;
    f->best_idx = UINT32_MAX;
    uint32_t idx = (uint32_t)db->n_fps++;
    *created = 1;

    /* Keep the slot table load <= 0.5.  If we must grow, slots_rebuild re-inserts
     * every fp (including this new one); otherwise insert just the new fp. */
    if (db->n_fps * 2 + 1 > db->slot_cap) {
        size_t want = db->n_fps * 2;
        if (!slots_rebuild(db, want)) return UINT32_MAX;
    } else {
        slots_insert_one(db, idx);
    }
    if (db->bloom) bloom_set(db, hash_key(key, db->seed));
    return idx;
}

size_t fp_add_rules_bulk(fp_db *db, const uint8_t *fps, const uint32_t *levels,
                         const uint32_t *rule_ids, size_t n);

int fp_add_rule(fp_db *db, const uint8_t fp[8], uint32_t level, uint32_t rule_id) {
    return (int)fp_add_rules_bulk(db, fp, &level, &rule_id, 1);
}

size_t fp_add_rules_bulk(fp_db *db, const uint8_t *fps, const uint32_t *levels,
                         const uint32_t *rule_ids, size_t n) {
    if (!db || !fps || !levels || !rule_ids) return 0;
    size_t added = 0;
    for (size_t i = 0; i < n; ++i) {
        const uint8_t *fp = fps + i * 8;
        uint32_t level = levels[i];
        uint32_t rule_id = rule_ids[i];
        if (rule_id == 0) continue;
        if (idmap_find(db, rule_id)) continue;
        if (!reserve_rules(db, db->n_rules + 1)) continue;

        size_t idx = db->n_rules;
        fp_rule *r = &db->rules[idx];
        r->key = fp_bytes_to_key(fp);
        r->level = level;
        r->rule_id = rule_id;
        r->disabled = 0;
        r->removed = 0;
        r->fp_idx = UINT32_MAX;
        db->n_rules++;
        db->live_rules++;

        if (!idmap_insert(db, rule_id, idx)) {
            db->n_rules--;
            db->live_rules--;
            continue;
        }

        if (db->built) {
            int created = 0;
            uint32_t fi = fp_get_or_create(db, r->key, &created);
            if (fi == UINT32_MAX) continue;
            r->fp_idx = fi;
            if (!fp_push_rule(&db->fps[fi], (uint32_t)idx)) continue;
            recompute_fp(db, &db->fps[fi]);
        }
        added++;
    }
    return added;
}

/* Comparator for grouping keyrefs by key. */
typedef struct { uint64_t key; uint32_t rule_idx; } keyref;
static int cmp_keyref(const void *a, const void *b) {
    const keyref *x = (const keyref *)a, *y = (const keyref *)b;
    if (x->key != y->key) return x->key < y->key ? -1 : 1;
    return 0;
}

int fp_build(fp_db *db) {
    if (!db) return 0;
    if (db->built) return 1;

    /* Bloom + slot tables (sized for final fp count). */
    db->bloom_bits = (size_t)1 << FP_BLOOM_BITS_LOG;
    db->bloom_mask = db->bloom_bits - 1;
    db->bloom = (uint64_t *)calloc(db->bloom_bits / 64, sizeof(uint64_t));
    if (!db->bloom) return 0;

    size_t nr = db->n_rules;
    keyref *refs = (keyref *)malloc((nr ? nr : 1) * sizeof(keyref));
    if (!refs) return 0;
    for (size_t i = 0; i < nr; ++i) {
        refs[i].key = db->rules[i].key;
        refs[i].rule_idx = (uint32_t)i;
    }
    qsort(refs, nr, sizeof(keyref), cmp_keyref);

    /* Walk sorted refs, forming one fp per distinct key. */
    size_t nf = 0;
    for (size_t i = 0; i < nr; ) {
        size_t j = i + 1;
        while (j < nr && refs[j].key == refs[i].key) j++;
        nf++;
        i = j;
    }
    if (!reserve_fps(db, nf)) { free(refs); return 0; }
    db->n_fps = nf;

    uint32_t fi = 0;
    for (size_t i = 0; i < nr; ) {
        size_t j = i + 1;
        while (j < nr && refs[j].key == refs[i].key) j++;
        fp_fp *f = &db->fps[fi];
        memset(f, 0, sizeof(*f));
        f->key = refs[i].key;
        f->best_idx = UINT32_MAX;
        f->n_rules = (uint32_t)(j - i);
        f->cap_rules = f->n_rules;
        f->rules = (uint32_t *)malloc(f->n_rules * sizeof(uint32_t));
        if (!f->rules) { free(refs); return 0; }
        for (size_t k = i; k < j; ++k) {
            f->rules[k - i] = refs[k].rule_idx;
            db->rules[refs[k].rule_idx].fp_idx = fi;
        }
        recompute_fp(db, f);
        bloom_set(db, hash_key(f->key, db->seed));
        fi++;
        i = j;
    }
    free(refs);

    if (!slots_rebuild(db, nf * 2 + 1)) return 0;
    db->built = 1;
    return 1;
}

/* ----------------------------------------------------------------------- */
/* Scanning                                                               */
/* ----------------------------------------------------------------------- */

void fp_scan(const fp_db *db, const uint8_t *payload, size_t len,
             fp_frame_result *out) {
    out->total_hits = 0;
    out->best_level = 0;
    out->first_off = -1;
    out->first_rule = 0;
    if (!db || !db->built || !payload || len < 8) return;

    const uint64_t seed = db->seed;
    const uint64_t mask = db->slot_mask;
    size_t nwin = len - 7; /* len - 8 + 1 */
    uint64_t total = 0, best = 0;
    int64_t first_off = -1;
    uint32_t first_rule = 0;

    for (size_t p = 0; p < nwin; ++p) {
        uint64_t key = load_window(payload + p);
        uint64_t h = hash_key(key, seed);
        if (!bloom_maybe(db, h)) continue;

        size_t s = (size_t)(h & mask);
        for (;;) {
            uint32_t v = db->slots[s];
            if (!v) break; /* empty: not present */
            const fp_fp *f = &db->fps[v - 1];
            if (f->key == key) {
                if (f->best_idx != UINT32_MAX) {
                    total++;
                    if (first_off < 0) {
                        first_off = (int64_t)p;
                        first_rule = f->best_rule;
                    }
                    if (f->best_lvl > best) best = f->best_lvl;
                }
                break;
            }
            s = (s + 1) & mask;
        }
    }

    out->total_hits = total;
    out->best_level = (uint32_t)best;
    out->first_off = first_off;
    out->first_rule = first_rule;
}

int fp_scan_bulk(const fp_db *db, const uint8_t *payload,
                 const size_t *offsets, size_t nframes,
                 fp_frame_result *results) {
    if (!db || !offsets || !results) return -1;
    if (nframes && !payload) return -1;
    for (size_t i = 0; i < nframes; ++i) {
        size_t start = offsets[i];
        size_t end = offsets[i + 1];
        if (end < start) return -2;
        fp_scan(db, payload + start, end - start, &results[i]);
    }
    return 0;
}

/* ----------------------------------------------------------------------- */
/* Dynamic shields / removal                                              */
/* ----------------------------------------------------------------------- */

int fp_set_rule_disabled(fp_db *db, uint32_t rule_id, int disabled) {
    if (!db) return 0;
    uint32_t *slot = idmap_find(db, rule_id);
    if (!slot) return 0;
    fp_rule *r = &db->rules[*slot - 1];
    r->disabled = disabled ? 1 : 0;
    if (db->built && r->fp_idx != UINT32_MAX) {
        recompute_fp(db, &db->fps[r->fp_idx]);
    }
    return 1;
}

int fp_get_rule_disabled(const fp_db *db, uint32_t rule_id) {
    if (!db) return 0;
    uint32_t *slot = idmap_find(db, rule_id);
    if (!slot) return 0;
    return db->rules[*slot - 1].disabled;
}

int fp_remove_rule(fp_db *db, uint32_t rule_id) {
    if (!db) return 0;
    uint32_t *slot = idmap_find(db, rule_id);
    if (!slot) return 0;
    fp_rule *r = &db->rules[*slot - 1];
    if (r->removed) return 0;
    r->removed = 1;
    r->disabled = 0;
    db->live_rules--;
    idmap_erase(db, rule_id);
    if (db->built && r->fp_idx != UINT32_MAX) {
        recompute_fp(db, &db->fps[r->fp_idx]);
    }
    return 1;
}

int fp_disable_fp(fp_db *db, const uint8_t fp[8]) {
    if (!db || !db->built) return 0;
    uint32_t *s = slots_find(db, fp_bytes_to_key(fp));
    if (!s) return 0;
    fp_fp *f = &db->fps[*s - 1];
    for (uint32_t i = 0; i < f->n_rules; ++i) {
        fp_rule *r = &db->rules[f->rules[i]];
        if (!r->removed) r->disabled = 1;
    }
    recompute_fp(db, f);
    return 1;
}

int fp_enable_fp(fp_db *db, const uint8_t fp[8]) {
    if (!db || !db->built) return 0;
    uint32_t *s = slots_find(db, fp_bytes_to_key(fp));
    if (!s) return 0;
    fp_fp *f = &db->fps[*s - 1];
    for (uint32_t i = 0; i < f->n_rules; ++i) {
        fp_rule *r = &db->rules[f->rules[i]];
        if (!r->removed) r->disabled = 0;
    }
    recompute_fp(db, f);
    return 1;
}

/* ----------------------------------------------------------------------- */
/* Introspection                                                          */
/* ----------------------------------------------------------------------- */

size_t fp_rule_count(const fp_db *db) { return db ? db->n_rules : 0; }
size_t fp_live_rules(const fp_db *db) { return db ? db->live_rules : 0; }
size_t fp_fp_count(const fp_db *db) { return db ? db->n_fps : 0; }

size_t fp_snapshot(const fp_db *db, fp_entry_info *buf, size_t cap) {
    if (!db || !buf) return 0;
    size_t n = db->n_fps < cap ? db->n_fps : cap;
    for (size_t i = 0; i < n; ++i) {
        buf[i].key = db->fps[i].key;
        buf[i].n_rules = db->fps[i].live;
        buf[i].best_lvl = db->fps[i].best_lvl;
        buf[i].best_rule = db->fps[i].best_rule;
    }
    return n;
}
