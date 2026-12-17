"""Phase 1 — Scan-to-scan snapshot drift detection (populates `drift_events`)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Optional

from core.evidence_store import canonical_json, require_evidence, utc_now_iso


def _drift_id(scan_id: str, asset_id: Optional[str], event_type: str, key: str = "") -> str:
    h = hashlib.sha256(f"{scan_id}:{asset_id or ''}:{event_type}:{key}".encode("utf-8")).hexdigest()[:20]
    return f"dr_{h}"


def find_previous_scan(conn: sqlite3.Connection, scope_id: str, current_scan_id: str) -> Optional[str]:
    row = conn.execute(
        "SELECT scan_id FROM scans WHERE scope_id = ? AND scan_id != ? "
        "ORDER BY started_at DESC, scan_id DESC LIMIT 1",
        (scope_id, current_scan_id),
    ).fetchone()
    return row["scan_id"] if row else None


def _scan_asset_snapshot(conn: sqlite3.Connection, scan_id: str) -> dict[str, dict[str, Any]]:
    rows = conn.execute(
        "SELECT n.id, n.label, n.metadata_json, a.asset_id, a.ownership_status, a.environment, a.apex_domain "
        "FROM graph_nodes n "
        "JOIN assets a ON a.asset_id = json_extract(n.metadata_json, '$.asset_id') "
        "WHERE n.scan_id = ? AND n.node_type = 'BankAsset'",
        (scan_id,),
    ).fetchall()
    snap: dict[str, dict[str, Any]] = {}
    for r in rows:
        meta = json.loads(r["metadata_json"] or "{}")
        snap[r["asset_id"]] = {
            "hostname": r["label"],
            "ownership_status": meta.get("ownership_status", r["ownership_status"]),
            "environment": meta.get("environment", r["environment"]),
            "apex_domain": r["apex_domain"],
            "dns_ips": sorted(meta.get("ips") or []),
            "cert_not_after": meta.get("cert_not_after"),
            "redirect_target": meta.get("redirect_target"),
            "evidence_ids": list(meta.get("evidence_ids") or []),
        }
    return snap


def detect_drift(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    scope_id: str,
    prev_scan_id: Optional[str] = None,
    fallback_evidence_ids: Optional[list[str]] = None,
) -> list[dict[str, Any]]:
    prev_id = prev_scan_id or find_previous_scan(conn, scope_id, scan_id)
    if not prev_id:
        return []

    prev_snap = _scan_asset_snapshot(conn, prev_id)
    curr_snap = _scan_asset_snapshot(conn, scan_id)
    now_iso = utc_now_iso()
    events: list[dict[str, Any]] = []

    def record(asset_id: str, event_type: str, old_val: Any, new_val: Any, ev_ids: list[str]) -> None:
        cited = [e for e in ev_ids if e] or list(fallback_evidence_ids or [])
        if not cited:
            return
        require_evidence(conn, cited)
        did = _drift_id(scan_id, asset_id, event_type)
        conn.execute(
            "INSERT OR REPLACE INTO drift_events "
            "(id, scan_id, prev_scan_id, asset_id, event_type, old_value_json, new_value_json, detected_at, evidence_ids) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                did, scan_id, prev_id, asset_id, event_type,
                canonical_json(old_val) if old_val is not None else None,
                canonical_json(new_val) if new_val is not None else None,
                now_iso, canonical_json(cited),
            ),
        )
        events.append({"id": did, "asset_id": asset_id, "event_type": event_type})

    for aid, curr in curr_snap.items():
        ev_ids = curr["evidence_ids"]
        if aid not in prev_snap:
            record(aid, "asset_added", None, {
                "hostname": curr["hostname"],
                "ownership_status": curr["ownership_status"],
                "environment": curr["environment"],
            }, ev_ids)
            continue
        prev = prev_snap[aid]
        if prev["ownership_status"] != curr["ownership_status"]:
            record(aid, "ownership_changed", prev["ownership_status"], curr["ownership_status"], ev_ids)
        if prev["environment"] != curr["environment"]:
            record(aid, "environment_changed", prev["environment"], curr["environment"], ev_ids)
        if prev["dns_ips"] != curr["dns_ips"]:
            record(aid, "dns_changed", prev["dns_ips"], curr["dns_ips"], ev_ids)
        if prev["cert_not_after"] != curr["cert_not_after"]:
            record(aid, "cert_changed", prev["cert_not_after"], curr["cert_not_after"], ev_ids)
        if prev["redirect_target"] != curr["redirect_target"]:
            record(aid, "redirect_changed", prev["redirect_target"], curr["redirect_target"], ev_ids)

    for aid, prev in prev_snap.items():
        if aid not in curr_snap:
            ev_ids = prev["evidence_ids"]
            record(aid, "asset_removed", {
                "hostname": prev["hostname"],
                "ownership_status": prev["ownership_status"],
            }, None, ev_ids)

    conn.commit()
    return events
