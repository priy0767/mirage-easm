"""core/evidence_store.py — append-only evidence writer + SHA-256 replay cache (Phase 0 §4).

Every claim in Phases 1–5 must cite one or more ``evidence_id`` rows written here.

    eid = add_evidence(
        conn,
        scan_id=scan_id,
        source_name="certspotter",
        source_group="ct_logs",                 # independence family (see SOURCE_GROUPS)
        raw_payload=response_bytes,             # bytes | str | JSON-serializable object
        excerpt={"dns_names": ["au.bank.in"], "issuer": "..."},   # minimal cited snippet
        asset_id=asset_id,
        source_url="https://api.certspotter.com/v1/issuances?...",
        source_observed_at="2026-12-01T08:30:00Z",
        cache_dir="data/replay_cache",          # optional: content-addressed raw copy for replay
    )

Design notes
------------
* ``raw_payload_sha256`` is the SHA-256 of the exact payload bytes (JSON objects are
  canonicalized first: sorted keys, no whitespace), giving deterministic replay.
* ``evidence_id`` is deterministic (hash of scan, source, group, asset, url, payload
  and excerpt), so re-ingesting identical evidence in the same scan is idempotent.
* Unknown ``source_group`` values are rejected: a typo would silently create a new
  "independent" family and inflate Belief Engine confidence.
* The table itself is append-only (SQLite triggers in db/schema.sql).
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence, Union

SOURCE_GROUPS: frozenset[str] = frozenset(
    {
        "ct_logs",
        "dns_records",
        "urlscan_render",
        "wayback_archive",
        "ip_asn",
        "visual:phash",
        "vuln_db",
        "offline_capture",
        "cti_feed",
        "darkweb_cti",
    }
)

MAX_EXCERPT_BYTES = 16_384  # excerpts are cited by the UI and fed to an 8K-context local SLM
PayloadLike = Union[bytes, bytearray, memoryview, str, dict, list, tuple, int, float, bool, None]
TimeLike = Union[str, int, float, datetime, None]


class EvidenceError(ValueError):
    """Invalid evidence input, missing citation, or corrupted replay cache."""


# --------------------------------------------------------------------------- primitives


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    if isinstance(obj, (set, frozenset)):
        return sorted(obj, key=str)
    raise TypeError(f"{type(obj).__name__} is not JSON serializable")


def canonical_json(obj: Any) -> str:
    """Deterministic JSON text (sorted keys, compact separators, NaN rejected)."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False, default=_json_default)
    except (TypeError, ValueError) as exc:
        raise EvidenceError(f"value is not canonical-JSON serializable: {exc}") from exc


def payload_bytes(raw: PayloadLike) -> bytes:
    """Exact bytes that get hashed: bytes as-is, str as UTF-8, everything else canonical JSON."""
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    if isinstance(raw, str):
        return raw.encode("utf-8")
    return canonical_json(raw).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_iso_utc(value: TimeLike) -> Optional[str]:
    """Coerce datetime / ISO string / epoch seconds to ``YYYY-MM-DDTHH:MM:SSZ`` (UTC)."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise EvidenceError(f"unparseable timestamp {value!r}") from exc
    else:
        raise EvidenceError(f"unsupported timestamp type {type(value).__name__}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_evidence_id(
    *,
    scan_id: str,
    source_name: str,
    source_group: str,
    asset_id: Optional[str],
    source_url: Optional[str],
    raw_sha256: str,
    excerpt_sha256: str,
) -> str:
    material = "\x1f".join([scan_id, source_name, source_group, asset_id or "", source_url or "", raw_sha256, excerpt_sha256])
    return "ev_" + sha256_hex(material.encode("utf-8"))[:24]


# --------------------------------------------------------------------------- replay cache


def _cache_path(cache_dir: Union[str, Path], sha: str) -> Path:
    return Path(cache_dir) / sha[:2] / f"{sha}.bin"


def cache_payload(cache_dir: Union[str, Path], raw: bytes) -> Path:
    """Write ``raw`` to the content-addressed replay cache (no-op if already present)."""
    sha = sha256_hex(raw)
    path = _cache_path(cache_dir, sha)
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def load_cached_payload(cache_dir: Union[str, Path], sha: str) -> bytes:
    """Read a cached payload back, verifying it still hashes to ``sha`` (tamper / corruption check)."""
    path = _cache_path(cache_dir, sha)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise EvidenceError(f"replay cache miss for sha256={sha}") from exc
    if sha256_hex(data) != sha:
        raise EvidenceError(f"replay cache entry {path} is corrupted (hash mismatch)")
    return data


# --------------------------------------------------------------------------- write API


def add_evidence(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    source_name: str,
    source_group: str,
    raw_payload: PayloadLike,
    excerpt: Union[dict, list],
    asset_id: Optional[str] = None,
    source_url: Optional[str] = None,
    source_observed_at: TimeLike = None,
    collected_at: TimeLike = None,
    cache_dir: Union[str, Path, None] = None,
    allow_unknown_group: bool = False,
    commit: bool = True,
) -> str:
    """Insert one immutable evidence row and return its ``evidence_id``.

    Idempotent: identical evidence in the same scan returns the existing id.
    Raises :class:`EvidenceError` on invalid input or a foreign-key violation
    (unknown scan_id / asset_id).
    """
    for label, value in (("scan_id", scan_id), ("source_name", source_name), ("source_group", source_group)):
        if not isinstance(value, str) or not value.strip():
            raise EvidenceError(f"{label} must be a non-empty string")
    if source_group not in SOURCE_GROUPS and not allow_unknown_group:
        raise EvidenceError(
            f"unknown source_group {source_group!r}; known groups: {sorted(SOURCE_GROUPS)} "
            f"(pass allow_unknown_group=True only for a deliberately new independence family)"
        )
    if not isinstance(excerpt, (dict, list)) or not excerpt:
        raise EvidenceError("excerpt must be a non-empty JSON object or array (the minimal cited snippet)")

    raw = payload_bytes(raw_payload)
    raw_sha = sha256_hex(raw)
    excerpt_json = canonical_json(excerpt)
    if len(excerpt_json.encode("utf-8")) > MAX_EXCERPT_BYTES:
        raise EvidenceError(f"excerpt exceeds {MAX_EXCERPT_BYTES} bytes; store a smaller snippet and keep the rest in the replay cache")

    evidence_id = make_evidence_id(
        scan_id=scan_id, source_name=source_name, source_group=source_group, asset_id=asset_id,
        source_url=source_url, raw_sha256=raw_sha, excerpt_sha256=sha256_hex(excerpt_json.encode("utf-8")),
    )
    observed = to_iso_utc(source_observed_at)
    collected = to_iso_utc(collected_at) or utc_now_iso()

    if conn.execute("SELECT 1 FROM evidence WHERE evidence_id = ?", (evidence_id,)).fetchone():
        return evidence_id

    if cache_dir is not None:
        cache_payload(cache_dir, raw)
    try:
        conn.execute(
            "INSERT INTO evidence (evidence_id, scan_id, asset_id, source_name, source_group, source_url, "
            "source_observed_at, collected_at, raw_payload_sha256, excerpt_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (evidence_id, scan_id, asset_id, source_name, source_group, source_url, observed, collected, raw_sha, excerpt_json),
        )
        if commit:
            conn.commit()
    except sqlite3.IntegrityError as exc:
        raise EvidenceError(f"evidence rejected by database constraints (unknown scan_id/asset_id?): {exc}") from exc
    return evidence_id


# --------------------------------------------------------------------------- read / audit API


def get_evidence(conn: sqlite3.Connection, evidence_id: str) -> Optional[dict]:
    cur = conn.execute("SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,))
    row = cur.fetchone()
    if row is None:
        return None
    data = dict(zip([c[0] for c in cur.description], tuple(row)))  # works with or without sqlite3.Row
    data["excerpt"] = json.loads(data["excerpt_json"])
    return data


def missing_evidence_ids(conn: sqlite3.Connection, ids: Iterable[str]) -> list[str]:
    """Return the subset of ``ids`` that does not exist in ``evidence`` (order preserved, deduplicated)."""
    seen: dict[str, None] = {}
    for evidence_id in ids:
        seen.setdefault(evidence_id, None)
    unique = list(seen)
    if not unique:
        return []
    found: set[str] = set()
    for start in range(0, len(unique), 500):  # stay under SQLite's variable limit
        chunk = unique[start:start + 500]
        marks = ",".join("?" * len(chunk))
        found.update(r[0] for r in conn.execute(f"SELECT evidence_id FROM evidence WHERE evidence_id IN ({marks})", chunk))
    return [i for i in unique if i not in found]


def require_evidence(conn: sqlite3.Connection, ids: Sequence[str]) -> list[str]:
    """Enforce "Zero Uncited Claims": at least one id, and every id must exist. Returns the ids as a list."""
    ids = list(ids)
    if not ids:
        raise EvidenceError("a finding, edge or Owner Question must cite at least one evidence_id")
    missing = missing_evidence_ids(conn, ids)
    if missing:
        raise EvidenceError(f"unknown evidence_id(s): {missing}")
    return ids
