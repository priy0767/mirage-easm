"""Turn Phase 1 evidence rows + replay-cache payloads into typed captures.

Phase 1 is not part of the Phase 0 zip, so these payload shapes are an ASSUMED contract:
  http        {"url", "status", "headers": {...}, "body"}      (or a URLScan result JSON)
  js / html   raw text, with evidence.source_url set
  internetdb  {"ip", "ports", "cpes", ...}
  dns         {"name", "rcode", "records": {"TXT": [...], "CNAME": [...]}, "dmarc": [...], "cname_rcode"}
  tls         {"not_after", "key_type", "key_bits", "signature_algorithm"}
  cti         list/dict of feed entries, source_group cti_feed | darkweb_cti
Any dict may carry absent_modules / disabled_config / blocked_endpoints (explicit negative evidence).
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Optional
from urllib.parse import urlsplit

from core.evidence_store import EvidenceError, load_cached_payload, to_iso_utc
from core.identity import IdentityError, split_host_port

OWN_PREFIX = "mirage2:"              # evidence written by Phase 2 itself is never re-ingested
UNDATED_AGE = timedelta(days=180)    # a capture with no observation time is treated as stale


@dataclass
class Capture:
    evidence_id: str
    asset_id: Optional[str]
    group: str
    url: str
    observed_at: datetime
    kind: str
    data: Any
    host: str = ""      # hostname of the owning asset
    first_party: bool = False


def host_of(value: str) -> str:
    try:
        return split_host_port(value)[0]
    except IdentityError:
        return ""


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(to_iso_utc(value).replace("Z", "+00:00"))


def _headers(raw: Any) -> dict[str, str]:
    h = {str(k).lower(): str(v) for k, v in (raw or {}).items()}
    # Wayback replays carry the origin server's headers under x-archive-orig-*; the rest are archive.org's.
    orig = {k[len("x-archive-orig-"):]: v for k, v in h.items() if k.startswith("x-archive-orig-")}
    return orig or h


def _shape(payload: bytes, url: str, group: str) -> list[tuple[str, str, Any]]:
    """Return (kind, url, data) triples for one payload."""
    text = payload.decode("utf-8", "replace")
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    if group in ("cti_feed", "darkweb_cti"):
        items = doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else [{"text": text}]
        return [("cti", url, [i for i in items if isinstance(i, dict)])]
    if isinstance(doc, dict):
        requests = doc.get("data", {}).get("requests") if isinstance(doc.get("data"), dict) else None
        if requests:
            out = []
            for item in requests:
                wrapper = item.get("response") or {}
                resp = wrapper.get("response") or {}
                if resp.get("url"):
                    out.append(("http", resp["url"], {
                        "status": resp.get("status"), "headers": _headers(resp.get("headers")),
                        "body": wrapper.get("body", ""), "type": wrapper.get("type", "")}))
            return out
        if "headers" in doc:
            return [("http", doc.get("url") or url, {**doc, "headers": _headers(doc["headers"])})]
        if "cpes" in doc and "ip" in doc:
            return [("internetdb", url, doc)]
        if "records" in doc:
            return [("dns", url, doc)]
        if "not_after" in doc:
            return [("tls", url, doc)]
        return [("other", url, doc)]
    path = urlsplit(url).path.lower()
    if path.endswith(".js"):
        return [("js", url, {"body": text})]
    if text.lstrip().startswith("<"):
        return [("html", url, {"body": text})]
    return []


def load_captures(conn: sqlite3.Connection, scan_id: str, cache_dir, now: datetime) -> tuple[list[Capture], list[str]]:
    rows = conn.execute(
        "SELECT e.*, a.entity_type, a.canonical_key FROM evidence e LEFT JOIN assets a ON a.asset_id = e.asset_id "
        "WHERE e.scan_id = ? AND e.source_name NOT LIKE ? ORDER BY e.evidence_id", (scan_id, OWN_PREFIX + "%")).fetchall()
    captures, problems = [], []
    for row in rows:
        try:
            payload = load_cached_payload(cache_dir, row["raw_payload_sha256"])
        except EvidenceError as exc:
            problems.append(f"{row['evidence_id']}: {exc}")
            continue
        observed = parse_time(row["source_observed_at"]) if row["source_observed_at"] else now - UNDATED_AGE
        key = row["canonical_key"] or ""
        host = host_of(key) if row["entity_type"] in ("fqdn", "ip", "url_endpoint") else ""
        for kind, url, data in _shape(payload, row["source_url"] or "", row["source_group"]):
            captures.append(Capture(row["evidence_id"], row["asset_id"], row["source_group"], url, observed,
                                    kind, data, host, bool(host) and host_of(url) == host))
    return captures, problems
