"""ctypes binding for the native fixed-length fingerprint matching core.

This wraps ``native/fp.c`` (``build/libfp.so``).  The native core is the single
source of truth for matching: it does the exact 8-byte sliding-window compare
over raw payloads (NUL bytes fully supported), owns the open-addressing index,
and applies dynamic shield / unshield / removal to the live rule set with the
"max level, tie -> min rule id" fallback contract.

Public surface
--------------
``MatchCore`` mirrors the C ABI.  A pure-Python reference implementation lives in
``python/reference.py`` and is used by the tests to prove byte-for-byte
agreement; it is never on the hot path.

The module auto-builds the shared library on first import if ``make`` has not
been run, so a cold checkout just works.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Sequence

_ROOT = Path(__file__).resolve().parent.parent
_BUILD = _ROOT / "build"


def _lib_name() -> str:
    if sys.platform == "darwin":
        return "libfp.dylib"
    return "libfp.so"


def _ensure_built() -> Path:
    path = _BUILD / _lib_name()
    if path.exists():
        return path
    # Try to build; if `make` is unavailable the error below is informative.
    try:
        subprocess.run(
            ["make", "lib"],
            cwd=str(_ROOT),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
    except (OSError, subprocess.CalledProcessError) as exc:  # pragma: no cover
        detail = getattr(exc, "output", b"")
        if detail:
            detail = detail.decode(errors="replace")
        raise RuntimeError(
            f"native core not built and auto-build failed: {exc}\n{detail}"
        ) from exc
    return path


class FrameResult(ctypes.Structure):
    _fields_ = [
        ("total_hits", ctypes.c_uint64),
        ("best_level", ctypes.c_uint32),
        ("first_off", ctypes.c_int64),
        ("first_rule", ctypes.c_uint32),
    ]


class EntryInfo(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_uint64),
        ("n_rules", ctypes.c_uint32),
        ("best_lvl", ctypes.c_uint32),
        ("best_rule", ctypes.c_uint32),
    ]


def _bind(lib: ctypes.CDLL) -> None:
    u8p = ctypes.POINTER(ctypes.c_uint8)
    u64p = ctypes.POINTER(ctypes.c_uint64)
    szp = ctypes.POINTER(ctypes.c_size_t)

    lib.fp_create.argtypes = [ctypes.c_uint64]
    lib.fp_create.restype = ctypes.c_void_p
    lib.fp_destroy.argtypes = [ctypes.c_void_p]
    lib.fp_destroy.restype = None

    lib.fp_add_rule.argtypes = [ctypes.c_void_p, u8p, ctypes.c_uint32, ctypes.c_uint32]
    lib.fp_add_rule.restype = ctypes.c_int
    lib.fp_add_rules_bulk.argtypes = [
        ctypes.c_void_p, u8p, ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32), ctypes.c_size_t,
    ]
    lib.fp_add_rules_bulk.restype = ctypes.c_size_t

    lib.fp_build.argtypes = [ctypes.c_void_p]
    lib.fp_build.restype = ctypes.c_int

    lib.fp_scan.argtypes = [ctypes.c_void_p, u8p, ctypes.c_size_t, ctypes.POINTER(FrameResult)]
    lib.fp_scan.restype = None

    lib.fp_scan_bulk.argtypes = [
        ctypes.c_void_p,
        u8p,
        szp,
        ctypes.c_size_t,
        ctypes.POINTER(FrameResult),
    ]
    lib.fp_scan_bulk.restype = ctypes.c_int

    lib.fp_set_rule_disabled.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int]
    lib.fp_set_rule_disabled.restype = ctypes.c_int
    lib.fp_get_rule_disabled.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.fp_get_rule_disabled.restype = ctypes.c_int

    lib.fp_remove_rule.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.fp_remove_rule.restype = ctypes.c_int

    lib.fp_disable_fp.argtypes = [ctypes.c_void_p, u8p]
    lib.fp_disable_fp.restype = ctypes.c_int
    lib.fp_enable_fp.argtypes = [ctypes.c_void_p, u8p]
    lib.fp_enable_fp.restype = ctypes.c_int

    lib.fp_bytes_to_key.argtypes = [u8p]
    lib.fp_bytes_to_key.restype = ctypes.c_uint64
    lib.fp_key_to_bytes.argtypes = [ctypes.c_uint64, u8p]
    lib.fp_key_to_bytes.restype = None

    lib.fp_rule_count.argtypes = [ctypes.c_void_p]
    lib.fp_rule_count.restype = ctypes.c_size_t
    lib.fp_live_rules.argtypes = [ctypes.c_void_p]
    lib.fp_live_rules.restype = ctypes.c_size_t
    lib.fp_fp_count.argtypes = [ctypes.c_void_p]
    lib.fp_fp_count.restype = ctypes.c_size_t

    lib.fp_snapshot.argtypes = [ctypes.c_void_p, ctypes.POINTER(EntryInfo), ctypes.c_size_t]
    lib.fp_snapshot.restype = ctypes.c_size_t


def load_library() -> ctypes.CDLL:
    path = _ensure_built()
    lib = ctypes.CDLL(str(path))
    _bind(lib)
    return lib


_LIB: Optional[ctypes.CDLL] = None


def _lib() -> ctypes.CDLL:
    global _LIB
    if _LIB is None:
        _LIB = load_library()
    return _LIB


@dataclass(frozen=True)
class FrameHit:
    """Pure-Python view of a frame match result."""

    total_hits: int
    best_level: int
    first_off: int
    first_rule: int

    @classmethod
    def from_c(cls, r: FrameResult) -> "FrameHit":
        return cls(
            total_hits=int(r.total_hits),
            best_level=int(r.best_level),
            first_off=int(r.first_off),
            first_rule=int(r.first_rule),
        )


def _as_u8buf(data: bytes) -> ctypes.Array:
    """Return a writable ctypes uint8 array that owns a copy of *data*."""
    n = len(data)
    buf = (ctypes.c_uint8 * (n if n else 1))()
    if n:
        ctypes.memmove(buf, data, n)
    return buf


class MatchCore:
    """Owns one native ``fp_db``.  Not thread safe (single-CPU hot path)."""

    def __init__(self, seed: int = 0) -> None:
        self._lib = _lib()
        self._db = self._lib.fp_create(ctypes.c_uint64(seed))
        if not self._db:
            raise MemoryError("fp_create failed")

    # -- lifecycle -----------------------------------------------------
    def close(self) -> None:
        if getattr(self, "_db", None):
            self._lib.fp_destroy(self._db)
            self._db = None

    def __del__(self) -> None:  # pragma: no cover - best effort
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self) -> "MatchCore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- loading -------------------------------------------------------
    def add_rule(self, fp: bytes, level: int, rule_id: int) -> bool:
        if len(fp) != 8:
            raise ValueError(f"fingerprint must be exactly 8 bytes, got {len(fp)}")
        buf = (ctypes.c_uint8 * 8)(*fp)
        return bool(self._lib.fp_add_rule(self._db, buf, level, rule_id))

    def add_rules(self, rules: Iterable[tuple[bytes, int, int]]) -> int:
        """Bulk-add ``(fp, level, rule_id)`` triples in a single FFI call."""
        rules = list(rules)
        n = len(rules)
        if n == 0:
            return 0
        fps = (ctypes.c_uint8 * (n * 8))()
        levels = (ctypes.c_uint32 * n)()
        rids = (ctypes.c_uint32 * n)()
        for i, (fp, level, rule_id) in enumerate(rules):
            if len(fp) != 8:
                raise ValueError(f"fingerprint must be exactly 8 bytes, got {len(fp)}")
            ctypes.memmove(ctypes.byref(fps, i * 8), fp, 8)
            levels[i] = level
            rids[i] = rule_id
        return int(self._lib.fp_add_rules_bulk(self._db, fps, levels, rids, n))

    def build(self) -> None:
        if not self._lib.fp_build(self._db):
            raise RuntimeError("fp_build failed")

    # -- scanning ------------------------------------------------------
    def scan(self, payload: bytes) -> FrameHit:
        buf = _as_u8buf(payload)
        res = FrameResult()
        self._lib.fp_scan(self._db, buf, len(payload), ctypes.byref(res))
        return FrameHit.from_c(res)

    def scan_bulk(self, payload: bytes, offsets: Sequence[int]) -> list[FrameHit]:
        """Scan many frames packed in one buffer.

        ``offsets`` has ``nframes + 1`` entries; frame i is
        ``payload[offsets[i]:offsets[i+1]]``.
        """
        if len(offsets) < 1:
            raise ValueError("offsets must have at least one entry")
        nframes = len(offsets) - 1
        buf = _as_u8buf(payload)
        off_arr = (ctypes.c_size_t * len(offsets))(*offsets)
        results = (FrameResult * (nframes if nframes else 1))()
        rc = self._lib.fp_scan_bulk(self._db, buf, off_arr, nframes, results)
        if rc != 0:
            raise RuntimeError(f"fp_scan_bulk failed rc={rc}")
        return [FrameHit.from_c(results[i]) for i in range(nframes)]

    # -- dynamic shields ----------------------------------------------
    def set_rule_disabled(self, rule_id: int, disabled: bool) -> bool:
        return bool(self._lib.fp_set_rule_disabled(self._db, rule_id, 1 if disabled else 0))

    def get_rule_disabled(self, rule_id: int) -> bool:
        return bool(self._lib.fp_get_rule_disabled(self._db, rule_id))

    def remove_rule(self, rule_id: int) -> bool:
        return bool(self._lib.fp_remove_rule(self._db, rule_id))

    def disable_fp(self, fp: bytes) -> bool:
        if len(fp) != 8:
            raise ValueError("fingerprint must be exactly 8 bytes")
        buf = (ctypes.c_uint8 * 8)(*fp)
        return bool(self._lib.fp_disable_fp(self._db, buf))

    def enable_fp(self, fp: bytes) -> bool:
        if len(fp) != 8:
            raise ValueError("fingerprint must be exactly 8 bytes")
        buf = (ctypes.c_uint8 * 8)(*fp)
        return bool(self._lib.fp_enable_fp(self._db, buf))

    # -- introspection -------------------------------------------------
    @property
    def rule_count(self) -> int:
        return int(self._lib.fp_rule_count(self._db))

    @property
    def live_rules(self) -> int:
        return int(self._lib.fp_live_rules(self._db))

    @property
    def fp_count(self) -> int:
        return int(self._lib.fp_fp_count(self._db))

    def snapshot(self) -> list[EntryInfo]:
        cap = self.fp_count
        arr = (EntryInfo * (cap if cap else 1))()
        n = self._lib.fp_snapshot(self._db, arr, cap)
        return [arr[i] for i in range(n)]

    @staticmethod
    def key_of(fp: bytes) -> int:
        buf = (ctypes.c_uint8 * 8)(*fp)
        return int(_lib().fp_bytes_to_key(buf))

    @staticmethod
    def bytes_of(key: int) -> bytes:
        buf = (ctypes.c_uint8 * 8)()
        _lib().fp_key_to_bytes(ctypes.c_uint64(key), buf)
        return bytes(buf)


if __name__ == "__main__":  # tiny smoke test
    with MatchCore() as core:
        core.add_rule(b"\x00\x01\x02\x03\x04\x05\x06\x07", 5, 42)
        core.add_rule(b"\x00\x00\x00\x00\x00\x00\x00\x00", 3, 7)
        core.build()
        print("fp_count", core.fp_count)
        print(core.scan(b"AA\x00\x01\x02\x03\x04\x05\x06\x07ZZ"))
        print(core.scan(b"AAAA"))
        print(core.scan(b"xx\x00\x00\x00\x00\x00\x00\x00\x00yy"))
        core.set_rule_disabled(42, True)
        print(core.scan(b"AA\x00\x01\x02\x03\x04\x05\x06\x07ZZ"))
