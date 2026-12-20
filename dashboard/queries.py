"""Read-only SQLite telemetry queries powering Mirage Phase 1–6 Dashboards (v5).

Covers every AU Bank Hackathon Roadmap workstream:
  * Workstream A/B: Scan-isolated Asset Inventory, Deduplication Rate, Web & API Intelligence
                    (REST/SOAP/GraphQL/OpenAPI, version, auth indicator).
  * Workstream C:   Tech Stack, Conflict-Aware CVE Belief Engine, Applicability Prerequisites.
  * Workstream D:   Open-Source Supply Chain (`oss_dependencies`: OSV MAL-* malicious packages,
                    transitive dependencies, outdated flags, SPDX license risk).
  * Workstream E:   Per-Vendor Security Intelligence Scorecard (`vendor_scorecard`: criticality,
                    vendor CVEs, IOCs, breach claims, infostealers, risk score, remediation status).
  * Workstream F:   Multi-feed CTI, Dark-Web AI Triage, Public Code Leak Mentions & Zero-PII Stealers.
  * Workstream G/H: SSVC Decision Queue, Finding Deduplication, RBAC Governance & 100% Grounding Audit.
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from dashboard.rbac import ensure_v5_tables
from phase6.audit import run_coverage_audit, run_freshness_audit, run_grounding_audit

CTI_DRIFT_KEYWORDS = ("ioc", "phishing", "darkweb", "breach", "infostealer", "ransomware", "code_leak")
API_VER_RE = re.compile(r"/(v\d+(?:\.\d+)?)(?:/|$)", re.IGNORECASE)


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (list, dict)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def _scan_asset_ids(conn: sqlite3.Connection, scan_id: str, scope_id: str) -> set[str]:
    ids: set[str] = set()
    for tbl in (
        "evidence",
        "technologies",
        "vulnerabilities",
        "misconfigurations",
        "visual_fingerprints",
        "apis",
        "script_inventory",
        "prioritized_findings",
    ):
        try:
            for (aid,) in conn.execute(
                f"SELECT DISTINCT asset_id FROM {tbl} WHERE scan_id = ? AND asset_id IS NOT NULL",
                (scan_id,),
            ).fetchall():
                ids.add(aid)
        except sqlite3.OperationalError:
            pass
    try:
        for src_id, dst_id in conn.execute(
            """
            SELECT al.src_asset_id, al.dst_asset_id
            FROM asset_aliases al
            JOIN evidence e ON e.evidence_id = al.evidence_id
            WHERE e.scan_id = ?
            """,
            (scan_id,),
        ).fetchall():
            ids.add(src_id)
            ids.add(dst_id)
    except sqlite3.OperationalError:
        pass
    if not ids:
        ids = {r[0] for r in conn.execute("SELECT asset_id FROM assets WHERE scope_id = ?", (scope_id,)).fetchall()}
    return ids


def _infer_scan_target(conn: sqlite3.Connection, scan_id: str, scope_id: str) -> str:
    if scope_id == "mock_bank_sandbox":
        return "mockbank.local (Sandbox)"
    rows = conn.execute(
        """
        SELECT a.apex_domain, COUNT(*) AS cnt
        FROM assets a
        JOIN (SELECT DISTINCT asset_id FROM evidence WHERE scan_id = ? AND asset_id IS NOT NULL) e
          ON e.asset_id = a.asset_id
        WHERE a.entity_type = 'fqdn' AND a.apex_domain IS NOT NULL
        GROUP BY a.apex_domain
        ORDER BY cnt DESC
        LIMIT 2
        """,
        (scan_id,),
    ).fetchall()
    if rows:
        return ", ".join(r[0] for r in rows)
    if scan_id.startswith("au-"):
        return "au.bank.in, aubank.in"
    return scope_id


def _scan_meta(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    ensure_v5_tables(conn)
    row = conn.execute(
        "SELECT scan_id, scope_id, scope_mode, policy_hash, replay_mode, started_at, completed_at "
        "FROM scans WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()
    if not row:
        raise KeyError(f"Scan {scan_id!r} not found in database")

    audit_rows = conn.execute(
        "SELECT action_type, decision, COUNT(*) FROM policy_audit_log "
        "WHERE scan_id = ? GROUP BY action_type, decision",
        (scan_id,),
    ).fetchall()
    active_allowed = sum(
        c for a, d, c in audit_rows
        if d == "ALLOWED" and a in (
            "active_probe", "active_validate", "remediate_target",
            "sandbox_rescan", "ticket_push", "live_ticket_push",
        )
    )
    blocked = sum(c for _a, d, c in audit_rows if d == "BLOCKED_BY_POLICY")
    total_audit = sum(c for _a, _d, c in audit_rows)

    return {
        "scan_id": row[0],
        "scope_id": row[1],
        "scope_mode": row[2],
        "target_label": _infer_scan_target(conn, row[0], row[1]),
        "policy_hash": row[3],
        "replay_mode": bool(row[4]),
        "started_at": row[5],
        "completed_at": row[6],
        "policy_proof": {
            "total_audit_entries": int(total_audit),
            "active_actions_allowed": int(active_allowed),
            "blocked_attempts": int(blocked),
            "zero_active_packets": (active_allowed == 0),
        },
    }


def list_scans(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    ensure_v5_tables(conn)
    rows = conn.execute(
        "SELECT scan_id, scope_id, scope_mode, replay_mode, started_at, completed_at "
        "FROM scans ORDER BY started_at DESC"
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        sid, scope_id = r[0], r[1]
        asset_ids = _scan_asset_ids(conn, sid, scope_id)
        counts = {
            "assets": len(asset_ids),
            "vulnerabilities": conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = ?", (sid,)).fetchone()[0],
            "misconfigurations": conn.execute("SELECT COUNT(*) FROM misconfigurations WHERE scan_id = ?", (sid,)).fetchone()[0],
            "vendors": conn.execute("SELECT COUNT(*) FROM vendors WHERE scan_id = ?", (sid,)).fetchone()[0],
            "darkweb_mentions": conn.execute("SELECT COUNT(*) FROM darkweb_mentions WHERE scan_id = ?", (sid,)).fetchone()[0],
            "prioritized_findings": conn.execute("SELECT COUNT(*) FROM prioritized_findings WHERE scan_id = ?", (sid,)).fetchone()[0],
            "evidence": conn.execute("SELECT COUNT(*) FROM evidence WHERE scan_id = ?", (sid,)).fetchone()[0],
        }
        out.append({
            "scan_id": sid,
            "scope_id": scope_id,
            "scope_mode": r[2],
            "target_label": _infer_scan_target(conn, sid, scope_id),
            "replay_mode": bool(r[3]),
            "started_at": r[4],
            "completed_at": r[5],
            "counts": counts,
        })
    return out


def get_evidence_detail(conn: sqlite3.Connection, evidence_id: str) -> dict[str, Any]:
    row = conn.execute(
        """
        SELECT e.evidence_id, e.scan_id, e.asset_id, a.canonical_key,
               e.source_name, e.source_group, e.source_url,
               e.source_observed_at, e.collected_at, e.raw_payload_sha256, e.excerpt_json
        FROM evidence e
        LEFT JOIN assets a ON a.asset_id = e.asset_id
        WHERE e.evidence_id = ?
        """,
        (evidence_id,),
    ).fetchone()
    if not row:
        raise KeyError(f"Evidence {evidence_id!r} not found")
    return {
        "evidence_id": row[0],
        "scan_id": row[1],
        "asset_id": row[2],
        "asset_key": row[3],
        "source_name": row[4],
        "source_group": row[5],
        "source_url": row[6],
        "source_observed_at": row[7],
        "collected_at": row[8],
        "raw_payload_sha256": row[9],
        "excerpt": _parse_json(row[10], {}),
    }


def _read_optional_brief(paths: list[Path]) -> Optional[str]:
    for p in paths:
        if p.exists() and p.is_file():
            try:
                return p.read_text(encoding="utf-8")
            except Exception:
                return None
    return None


def _infer_api_metadata(route: str, style: str, methods_raw: Any) -> dict[str, Any]:
    """Extract API version, documentation flag, and passive auth indicator cleanly."""
    parsed_m = _parse_json(methods_raw, [])
    methods: list[str] = []
    auth_ind = None
    if isinstance(parsed_m, dict):
        methods = list(parsed_m.get("methods") or ["GET"])
        auth_ind = parsed_m.get("auth_indicator")
    elif isinstance(parsed_m, list):
        for item in parsed_m:
            s = str(item)
            if s.startswith("auth:"):
                auth_ind = s.split(":", 1)[1]
            else:
                methods.append(s)

    rl = route.lower()
    m_ver = API_VER_RE.search(route)
    api_ver = m_ver.group(1).lower() if m_ver else "unversioned"
    is_docs = any(k in rl for k in ("swagger", "openapi", "api-docs", "wsdl", "redoc"))
    if not auth_ind:
        if any(k in rl for k in ("oauth", "oidc", "token", "authorize", "sso")):
            auth_ind = "OAuth / OIDC"
        elif any(k in rl for k in ("login", "signin", "auth", "session")):
            auth_ind = "Session / Auth Endpoint"
        elif any(k in rl for k in ("admin", "internal", "private", "account", "payment", "transfer", "kyc")):
            auth_ind = "Bearer / Token Expected"
        elif is_docs:
            auth_ind = "Public Documentation"
        else:
            auth_ind = "Passive / Unverified"
    return {
        "http_methods": methods or ["GET"],
        "api_version": api_ver,
        "is_docs": is_docs,
        "auth_indicator": auth_ind,
    }


# =============================================================================
# PHASE 1: EXTERNAL ASSET DISCOVERY & WEB/API INTELLIGENCE (WORKSTREAMS A & B)
# =============================================================================

def get_phase1_dashboard(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    meta = _scan_meta(conn, scan_id)
    scope_id = meta["scope_id"]
    scan_aids = _scan_asset_ids(conn, scan_id, scope_id)

    ev_by_asset: dict[str, list[str]] = {}
    groups_by_asset: dict[str, set[str]] = {}
    group_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    asset_linked_observations = 0

    for eid, aid, sname, sgrp in conn.execute(
        "SELECT evidence_id, asset_id, source_name, source_group FROM evidence WHERE scan_id = ?",
        (scan_id,),
    ).fetchall():
        group_counts[sgrp] += 1
        source_counts[sname] += 1
        if aid:
            asset_linked_observations += 1
            ev_by_asset.setdefault(aid, []).append(eid)
            groups_by_asset.setdefault(aid, set()).add(sgrp)

    raw_assets = []
    if scan_aids:
        placeholders = ",".join("?" for _ in scan_aids)
        raw_assets = conn.execute(
            f"""
            SELECT asset_id, entity_type, canonical_key, apex_domain,
                   ownership_status, environment, first_seen_at, last_seen_at
            FROM assets
            WHERE asset_id IN ({placeholders})
            ORDER BY
              CASE ownership_status
                WHEN 'CONFIRMED_OWNED' THEN 0 WHEN 'SHADOW_CANDIDATE' THEN 1
                WHEN 'LOOKALIKE' THEN 2 WHEN 'THIRD_PARTY' THEN 3 ELSE 4
              END,
              entity_type, canonical_key
            """,
            tuple(scan_aids),
        ).fetchall()

    assets_by_id: dict[str, str] = {r[0]: r[2] for r in raw_assets}
    assets: list[dict[str, Any]] = []
    ownership_counts: Counter[str] = Counter()
    entity_type_counts: Counter[str] = Counter()
    env_counts: Counter[str] = Counter()
    apex_counts: Counter[str] = Counter()

    bank_fqdns = 0
    bank_corroborated = 0

    for r in raw_assets:
        aid, etype, ckey, apex, own, env, first_seen, last_seen = r
        grps = sorted(groups_by_asset.get(aid, set()))
        eids = ev_by_asset.get(aid, [])
        ownership_counts[own] += 1
        entity_type_counts[etype] += 1
        env_counts[env or "unknown"] += 1
        if etype == "fqdn" and own in ("CONFIRMED_OWNED", "SHADOW_CANDIDATE"):
            bank_fqdns += 1
            if len(grps) >= 2:
                bank_corroborated += 1
            apex_counts[(apex or "other").lower()] += 1
        assets.append({
            "asset_id": aid,
            "entity_type": etype,
            "canonical_key": ckey,
            "apex_domain": apex,
            "ownership_status": own,
            "environment": env or "unknown",
            "source_groups": grps,
            "corroborated": len(grps) >= 2,
            "evidence_ids": eids[:12],
            "evidence_count": len(eids),
            "first_seen_at": first_seen,
            "last_seen_at": last_seen,
        })

    # Core Success Measure #3: Deduplication rate (raw observations collapsed into canonical assets)
    raw_obs = max(len(assets), asset_linked_observations)
    dedup_rate_pct = round(((raw_obs - len(assets)) / raw_obs * 100.0), 1) if raw_obs > 0 else 0.0

    aliases = [
        {
            "src_asset_id": r[0],
            "src_key": assets_by_id.get(r[0], r[0]),
            "dst_asset_id": r[1],
            "dst_key": assets_by_id.get(r[1], r[1]),
            "relation_type": r[2],
            "evidence_id": r[3],
        }
        for r in conn.execute(
            """
            SELECT al.src_asset_id, al.dst_asset_id, al.relation_type, al.evidence_id
            FROM asset_aliases al
            JOIN evidence e ON e.evidence_id = al.evidence_id
            WHERE e.scan_id = ?
            ORDER BY al.relation_type, al.src_asset_id
            """,
            (scan_id,),
        ).fetchall()
    ]
    alias_type_counts = Counter(a["relation_type"] for a in aliases)

    visual_fps = [
        {
            "id": r[0],
            "asset_id": r[1],
            "asset_key": assets_by_id.get(r[1], r[1]),
            "urlscan_uuid": r[2],
            "screenshot_path": r[3],
            "page_title": r[4],
            "phash": r[5],
            "dhash": r[6],
            "favicon_mmh3": r[7],
            "baseline_hamming_distance": r[8],
            "similarity_score": r[9],
            "captured_at": r[10],
            "evidence_ids": _parse_json(r[11], []),
        }
        for r in conn.execute(
            "SELECT id, asset_id, urlscan_uuid, screenshot_path, page_title, phash, dhash, "
            "favicon_mmh3, baseline_hamming_distance, similarity_score, captured_at, evidence_ids "
            "FROM visual_fingerprints WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()
    ]

    apis = []
    for r in conn.execute(
        "SELECT id, asset_id, route, api_style, http_methods_json, discovery_source, confidence, evidence_ids "
        "FROM apis WHERE scan_id = ? ORDER BY confidence DESC, route ASC",
        (scan_id,),
    ).fetchall():
        enriched = _infer_api_metadata(r[2], r[3], r[4])
        apis.append({
            "id": r[0],
            "asset_id": r[1],
            "asset_key": assets_by_id.get(r[1], r[1]),
            "route": r[2],
            "api_style": r[3],
            "http_methods": enriched["http_methods"],
            "api_version": enriched["api_version"],
            "is_docs": enriched["is_docs"],
            "auth_indicator": enriched["auth_indicator"],
            "discovery_source": r[5],
            "confidence": r[6],
            "evidence_ids": _parse_json(r[7], []),
        })

    drift_events = []
    for r in conn.execute(
        "SELECT id, asset_id, event_type, old_value_json, new_value_json, detected_at, evidence_ids "
        "FROM drift_events WHERE scan_id = ? ORDER BY detected_at DESC",
        (scan_id,),
    ).fetchall():
        et = (r[2] or "").lower()
        if any(k in et for k in CTI_DRIFT_KEYWORDS):
            continue
        drift_events.append({
            "id": r[0],
            "asset_id": r[1],
            "asset_key": assets_by_id.get(r[1], r[1]) if r[1] else None,
            "event_type": r[2],
            "old_value": _parse_json(r[3], None),
            "new_value": _parse_json(r[4], None),
            "detected_at": r[5],
            "evidence_ids": _parse_json(r[6], []),
        })

    policy_breakdown = [
        {"phase": r[0], "action_type": r[1], "decision": r[2], "count": r[3]}
        for r in conn.execute(
            "SELECT phase, action_type, decision, COUNT(*) FROM policy_audit_log "
            "WHERE scan_id = ? GROUP BY phase, action_type, decision ORDER BY phase, decision",
            (scan_id,),
        ).fetchall()
    ]

    return {
        "scan": meta,
        "kpis": {
            "total_assets": len(assets),
            "bank_fqdns": bank_fqdns,
            "confirmed_owned": ownership_counts.get("CONFIRMED_OWNED", 0),
            "shadow_candidates": ownership_counts.get("SHADOW_CANDIDATE", 0),
            "lookalikes": ownership_counts.get("LOOKALIKE", 0),
            "third_party_assets": ownership_counts.get("THIRD_PARTY", 0),
            "corroboration_ratio": round(bank_corroborated / bank_fqdns, 4) if bank_fqdns else 0.0,
            "bank_corroborated_count": bank_corroborated,
            "dedup_rate_pct": dedup_rate_pct,
            "raw_observations": raw_obs,
            "aliases_count": len(aliases),
            "visual_fingerprints_count": len(visual_fps),
            "apis_count": len(apis),
            "total_evidence": sum(group_counts.values()),
        },
        "charts": {
            "dual_apex": [{"name": k, "value": v} for k, v in sorted(apex_counts.items())],
            "ownership": [{"name": k, "value": v} for k, v in ownership_counts.most_common()],
            "entity_types": [{"name": k, "value": v} for k, v in entity_type_counts.most_common()],
            "environments": [{"name": k, "value": v} for k, v in env_counts.most_common()],
            "evidence_groups": [{"name": k, "value": v} for k, v in group_counts.most_common()],
            "evidence_sources": [{"name": k, "value": v} for k, v in source_counts.most_common()],
            "alias_relations": [{"name": k, "value": v} for k, v in alias_type_counts.most_common()],
        },
        "assets": assets,
        "aliases": aliases,
        "visual_fingerprints": visual_fps,
        "apis": apis,
        "drift_events": drift_events,
        "policy_audit_breakdown": policy_breakdown,
    }


# =============================================================================
# PHASE 2: TECH STACK, CVE BELIEF ENGINE & MISCONFIGURATIONS (WORKSTREAM C)
# =============================================================================

def get_phase2_dashboard(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    meta = _scan_meta(conn, scan_id)
    scope_id = meta["scope_id"]
    assets_map = {
        r[0]: {"canonical_key": r[1], "ownership_status": r[2], "environment": r[3] or "unknown"}
        for r in conn.execute("SELECT asset_id, canonical_key, ownership_status, environment FROM assets WHERE scope_id = ?", (scope_id,)).fetchall()
    }

    tech_rows = conn.execute(
        "SELECT id, asset_id, product, cpe, purl, version, distro_tag, detection_source, confidence, evidence_ids "
        "FROM technologies WHERE scan_id = ? ORDER BY product, version",
        (scan_id,),
    ).fetchall()
    tech_by_id: dict[str, dict[str, Any]] = {}
    technologies: list[dict[str, Any]] = []
    product_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()

    for r in tech_rows:
        ai = assets_map.get(r[1], {"canonical_key": r[1], "environment": "unknown"})
        rec = {
            "id": r[0], "asset_id": r[1], "asset_key": ai["canonical_key"], "environment": ai["environment"],
            "product": r[2], "cpe": r[3], "purl": r[4], "version": r[5], "distro_tag": r[6],
            "detection_source": r[7], "confidence": round(float(r[8]), 4), "evidence_ids": _parse_json(r[9], []),
        }
        tech_by_id[r[0]] = rec
        technologies.append(rec)
        product_counts[r[2]] += 1
        source_counts[r[7]] += 1

    vuln_rows = conn.execute(
        "SELECT id, asset_id, tech_id, cve_id, grype_match_type, cvss_base, epss, kev, "
        "distro_backport_status, prerequisites_json, verdict, p_belief, p_lo, p_hi, conflict, evidence_ids "
        "FROM vulnerabilities WHERE scan_id = ? ORDER BY kev DESC, p_belief DESC, cvss_base DESC",
        (scan_id,),
    ).fetchall()
    vulnerabilities: list[dict[str, Any]] = []
    verdict_counts: Counter[str] = Counter()
    vuln_ids: set[str] = set()

    for r in vuln_rows:
        vuln_ids.add(r[0])
        ai = assets_map.get(r[1], {"canonical_key": r[1], "environment": "unknown"})
        tech = tech_by_id.get(r[2], {})
        verdict_counts[r[10]] += 1
        vulnerabilities.append({
            "id": r[0], "asset_id": r[1], "asset_key": ai["canonical_key"], "environment": ai["environment"],
            "tech_id": r[2], "product": tech.get("product", "unknown"), "version": tech.get("version"),
            "distro_tag": tech.get("distro_tag"), "cve_id": r[3], "grype_match_type": r[4],
            "cvss_base": float(r[5]) if r[5] is not None else None,
            "epss": round(float(r[6]), 4) if r[6] is not None else 0.0,
            "kev": bool(r[7]), "distro_backport_status": r[8] or "unknown",
            "prerequisites": _parse_json(r[9], {}), "verdict": r[10],
            "p_belief": round(float(r[11]), 4), "p_lo": round(float(r[12]), 4),
            "p_hi": round(float(r[13]), 4), "conflict": round(float(r[14]), 4),
            "evidence_ids": _parse_json(r[15], []),
        })

    mis_rows = conn.execute(
        "SELECT id, asset_id, category, scanner_source, rule_id, severity, ai_triage_verdict, summary, evidence_ids, observed_at "
        "FROM misconfigurations WHERE scan_id = ? ORDER BY CASE lower(severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, category",
        (scan_id,),
    ).fetchall()
    misconfigurations: list[dict[str, Any]] = []
    cat_counts: Counter[str] = Counter()
    sev_counts: Counter[str] = Counter()
    triage_counts: Counter[str] = Counter()
    mis_ids: set[str] = set()

    for r in mis_rows:
        mis_ids.add(r[0])
        ai = assets_map.get(r[1], {"canonical_key": r[1], "environment": "unknown"})
        sev_l = (r[5] or "unknown").lower()
        triage_v = r[6] or "unreviewed"
        cat_counts[r[2]] += 1
        sev_counts[sev_l] += 1
        triage_counts[triage_v] += 1
        misconfigurations.append({
            "id": r[0], "asset_id": r[1], "asset_key": ai["canonical_key"], "environment": ai["environment"],
            "category": r[2], "scanner_source": r[3], "rule_id": r[4], "severity": sev_l,
            "ai_triage_verdict": triage_v, "summary": r[7], "evidence_ids": _parse_json(r[8], []), "observed_at": r[9],
        })

    owner_questions = []
    for r in conn.execute(
        "SELECT id, finding_id, question_text, supporting_evidence_ids, opposing_evidence_ids, owner_response, resolved, updated_at "
        "FROM owner_questions WHERE scan_id = ?",
        (scan_id,),
    ).fetchall():
        if r[1] in vuln_ids or r[1] in mis_ids or r[0].startswith("oq2_"):
            owner_questions.append({
                "id": r[0], "finding_id": r[1], "question_text": r[2],
                "supporting_evidence_ids": _parse_json(r[3], []), "opposing_evidence_ids": _parse_json(r[4], []),
                "owner_response": r[5], "resolved": bool(r[6]), "updated_at": r[7],
            })

    return {
        "scan": meta,
        "kpis": {
            "technologies_detected": len(technologies),
            "unique_products": len(product_counts),
            "cves_total": len(vulnerabilities),
            "kev_cves": sum(1 for v in vulnerabilities if v["kev"]),
            "high_epss_cves": sum(1 for v in vulnerabilities if (v["epss"] or 0.0) >= 0.5),
            "conflict_unresolved_cves": sum(1 for v in vulnerabilities if v["verdict"] == "CONFLICT_UNRESOLVED"),
            "misconfigurations_total": len(misconfigurations),
            "verified_misconfigurations": sum(1 for m in misconfigurations if m["ai_triage_verdict"] == "verified_risk"),
            "owner_questions_count": len(owner_questions),
        },
        "charts": {
            "cve_verdicts": [{"name": k, "value": v} for k, v in verdict_counts.most_common()],
            "misconfig_categories": [{"name": k, "value": v} for k, v in cat_counts.most_common()],
            "misconfig_severities": [{"name": s, "value": sev_counts.get(s, 0)} for s in ("critical", "high", "medium", "low", "info") if sev_counts.get(s, 0) > 0],
            "misconfig_triage": [{"name": k, "value": v} for k, v in triage_counts.most_common()],
            "top_products": [{"name": k, "value": v} for k, v in product_counts.most_common(10)],
            "detection_sources": [{"name": k, "value": v} for k, v in source_counts.most_common()],
            "cve_belief_series": [
                {
                    "label": f"{v['cve_id']} ({v['asset_key'][:18]})",
                    "cve_id": v["cve_id"],
                    "p_belief": round(v["p_belief"] * 100, 1),
                    "epss_pct": round((v["epss"] or 0.0) * 100, 1),
                    "cvss_pct": round(((v["cvss_base"] or 0.0) / 10.0) * 100, 1),
                    "kev": v["kev"],
                }
                for v in vulnerabilities
            ],
        },
        "technologies": technologies,
        "vulnerabilities": vulnerabilities,
        "misconfigurations": misconfigurations,
        "owner_questions": owner_questions,
    }


# =============================================================================
# PHASE 3: SUPPLY CHAIN, OSS DEPENDENCIES (WORKSTREAM D) & VENDOR SCORECARD (E)
# =============================================================================

_LAYER_X = {
    "BankingJourney": 40,
    "BankAsset": 360,
    "ThirdPartyVendor": 700,
    "ExternalScript": 700,
    "Vulnerability": 700,
    "FourthPartyProvider": 1040,
}

CRITICAL_VENDOR_CATS = {"payment", "cdn_waf", "kyc", "cloud"}
HIGH_VENDOR_CATS = {"email", "saas"}


def _build_vendor_scorecard(
    conn: sqlite3.Connection,
    scan_id: str,
    vendors: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Compute/merge real Per-Vendor Security Scorecard (Workstream E) from SQLite tables."""
    # Saved operator assessments / remediation statuses
    saved: dict[str, dict[str, Any]] = {}
    for r in conn.execute(
        "SELECT vendor_id, business_criticality, vendor_cve_count, vendor_cves_json, vendor_ioc_count, "
        "vendor_breach_claims, vendor_stealer_exposure, risk_score, remediation_status, remediation_notes, updated_by_role, updated_at "
        "FROM vendor_assessments WHERE scan_id = ?",
        (scan_id,),
    ).fetchall():
        saved[r[0]] = {
            "business_criticality": r[1],
            "vendor_cve_count": int(r[2] or 0),
            "vendor_cves": _parse_json(r[3], []),
            "vendor_ioc_count": int(r[4] or 0),
            "vendor_breach_claims": int(r[5] or 0),
            "vendor_stealer_exposure": int(r[6] or 0),
            "risk_score": float(r[7] or 0.0),
            "remediation_status": r[8] or "monitoring",
            "remediation_notes": r[9],
            "updated_by_role": r[10],
            "updated_at": r[11],
        }

    # Live correlation from Phase 4 tables (IOCs, Dark-web claims, Infostealers)
    ioc_by_dom: Counter[str] = Counter()
    for (ioc_val, tcat) in conn.execute(
        "SELECT ioc_value, threat_category FROM ioc_enrichments WHERE scan_id = ?", (scan_id,)
    ).fetchall():
        if tcat not in ("benign_riot", "scanner_noise") and ioc_val:
            ioc_by_dom[str(ioc_val).lower()] += 1

    dw_by_dom: Counter[str] = Counter()
    for (sel, st) in conn.execute(
        "SELECT selector_matched, claim_status FROM darkweb_mentions WHERE scan_id = ?", (scan_id,)
    ).fetchall():
        if st != "FALSE_POSITIVE" and sel:
            dw_by_dom[str(sel).lower()] += 1

    stealer_by_dom: dict[str, int] = {}
    for (dom, emp, usr) in conn.execute(
        "SELECT domain, compromised_employees, compromised_users FROM infostealer_telemetry WHERE scan_id = ?", (scan_id,)
    ).fetchall():
        if dom:
            stealer_by_dom[str(dom).lower()] = int(emp or 0) + int(usr or 0)

    scorecard: list[dict[str, Any]] = []
    seen_domains: set[str] = set()
    for v in vendors:
        vdom = v["vendor_domain"].lower()
        if vdom in seen_domains:
            continue
        seen_domains.add(vdom)
        sv = saved.get(v["id"])

        cat = v["category"]
        crit = (sv["business_criticality"] if sv else None) or (
            "CRITICAL" if cat in CRITICAL_VENDOR_CATS else ("HIGH" if cat in HIGH_VENDOR_CATS else "MEDIUM")
        )
        iocs = max(sv["vendor_ioc_count"] if sv else 0, sum(cnt for k, cnt in ioc_by_dom.items() if vdom in k))
        breaches = max(sv["vendor_breach_claims"] if sv else 0, sum(cnt for k, cnt in dw_by_dom.items() if vdom in k))
        stealers = max(sv["vendor_stealer_exposure"] if sv else 0, sum(cnt for k, cnt in stealer_by_dom.items() if vdom in k))
        vcves = sv["vendor_cves"] if sv else []
        vcve_cnt = sv["vendor_cve_count"] if sv else len(vcves)

        crit_base = {"CRITICAL": 35.0, "HIGH": 24.0, "MEDIUM": 14.0, "LOW": 8.0}.get(crit, 15.0)
        tier_bonus = 6.0 if v["tier"] == 4 else 0.0
        calc_score = min(
            100.0,
            round(
                crit_base
                + tier_bonus
                + min(25.0, vcve_cnt * 8.0)
                + min(20.0, iocs * 10.0)
                + min(20.0, breaches * 12.0)
                + (10.0 if stealers > 0 else 0.0),
                1,
            ),
        )
        rem_status = sv["remediation_status"] if sv else ("review_required" if calc_score >= 55.0 else "monitoring")

        scorecard.append({
            "vendor_id": v["id"],
            "vendor_domain": v["vendor_domain"],
            "vendor_name": v["vendor_name"],
            "tier": v["tier"],
            "category": cat,
            "anchor_type": v["anchor_type"],
            "business_criticality": crit,
            "vendor_cve_count": vcve_cnt,
            "vendor_cves": vcves[:6],
            "vendor_ioc_count": iocs,
            "vendor_breach_claims": breaches,
            "vendor_stealer_exposure": stealers,
            "risk_score": calc_score,
            "remediation_status": rem_status,
            "remediation_notes": sv["remediation_notes"] if sv else None,
            "updated_by_role": sv["updated_by_role"] if sv else None,
            "evidence_ids": v["evidence_ids"],
        })

    scorecard.sort(key=lambda x: x["risk_score"], reverse=True)
    return scorecard


def get_phase3_dashboard(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    meta = _scan_meta(conn, scan_id)
    scope_id = meta["scope_id"]
    assets_map = {r[0]: r[1] for r in conn.execute("SELECT asset_id, canonical_key FROM assets WHERE scope_id = ?", (scope_id,)).fetchall()}

    raw_nodes = conn.execute("SELECT id, node_type, label, journey_weight, metadata_json FROM graph_nodes WHERE scan_id = ? ORDER BY node_type, label", (scan_id,)).fetchall()
    raw_cps = conn.execute(
        "SELECT id, target_node_id, intervention_type, propagation_mode, baseline_loss, mitigated_loss, leverage_delta, affected_journeys_json "
        "FROM chokepoint_rankings WHERE scan_id = ? ORDER BY leverage_delta DESC",
        (scan_id,),
    ).fetchall()
    cp_by_node: dict[str, dict[str, Any]] = {}
    for r in raw_cps:
        if r[1] not in cp_by_node or float(r[6]) > cp_by_node[r[1]]["leverage_delta"]:
            cp_by_node[r[1]] = {"intervention_type": r[2], "propagation_mode": r[3], "leverage_delta": round(float(r[6]), 4)}

    y_counters: Counter[int] = Counter()
    nodes_by_id: dict[str, dict[str, Any]] = {}
    rf_nodes: list[dict[str, Any]] = []
    node_type_counts: Counter[str] = Counter()

    for r in raw_nodes:
        nid, ntype, label, jw, meta_raw = r
        node_type_counts[ntype] += 1
        x = _LAYER_X.get(ntype, 700)
        idx = y_counters[x]
        y_counters[x] += 1
        y = 35 + idx * 102
        rf_nodes.append({
            "id": nid, "type": "mirageNode", "position": {"x": x, "y": y},
            "data": {"label": label, "nodeType": ntype, "journeyWeight": round(float(jw or 0.0), 3), "metadata": _parse_json(meta_raw, {}), "chokepoint": cp_by_node.get(nid)},
        })
        nodes_by_id[nid] = {"id": nid, "node_type": ntype, "label": label, "journey_weight": float(jw or 0.0)}

    rf_edges = [
        {
            "id": r[0], "source": r[1], "target": r[2], "label": f"{r[3]} ({round(float(r[5]) * 100)}%)",
            "animated": r[4] in ("compromise", "both"),
            "data": {"edgeKind": r[3], "propagationMode": r[4], "probability": round(float(r[5]), 4), "evidenceIds": _parse_json(r[6], [])},
        }
        for r in conn.execute("SELECT id, src_node_id, dst_node_id, edge_kind, propagation_mode, probability, evidence_ids FROM graph_edges WHERE scan_id = ?", (scan_id,)).fetchall()
    ]

    chokepoints = [
        {
            "id": r[0], "target_node_id": r[1], "target_label": nodes_by_id.get(r[1], {}).get("label", r[1]),
            "target_type": nodes_by_id.get(r[1], {}).get("node_type", "unknown"), "intervention_type": r[2],
            "propagation_mode": r[3], "baseline_loss": round(float(r[4]), 4), "mitigated_loss": round(float(r[5]), 4),
            "leverage_delta": round(float(r[6]), 4), "affected_journeys": _parse_json(r[7], []),
        }
        for r in raw_cps
    ]

    raw_vendors = conn.execute(
        "SELECT id, vendor_domain, vendor_name, tier, category, origin_asset_id, anchor_type, hop_chain_json, confidence, evidence_ids "
        "FROM vendors WHERE scan_id = ? ORDER BY tier ASC, confidence DESC, vendor_domain ASC",
        (scan_id,),
    ).fetchall()
    vendors: list[dict[str, Any]] = []
    tier_counts: Counter[str] = Counter()
    cat_counts: Counter[str] = Counter()
    anchor_counts: Counter[str] = Counter()
    for r in raw_vendors:
        tier_counts[f"Tier {r[3]}"] += 1
        cat_counts[r[4]] += 1
        anchor_counts[r[6]] += 1
        vendors.append({
            "id": r[0], "vendor_domain": r[1], "vendor_name": r[2] or r[1], "tier": int(r[3]), "category": r[4],
            "origin_asset_id": r[5], "origin_asset_key": assets_map.get(r[5], r[5]), "anchor_type": r[6],
            "hop_chain": _parse_json(r[7], []), "confidence": round(float(r[8]), 4), "evidence_ids": _parse_json(r[9], []),
        })

    scripts = [
        {
            "id": r[0], "asset_id": r[1], "asset_key": assets_map.get(r[1], r[1]), "vendor_id": r[2],
            "script_url": r[3], "sha256_hash": r[4], "has_sri": bool(r[5]), "csp_covered": bool(r[6]),
            "hash_changed": bool(r[7]), "behavior_risk_signal": r[8] or "none", "h_script_verdict": r[9],
            "evidence_ids": _parse_json(r[10], []),
        }
        for r in conn.execute(
            "SELECT id, asset_id, vendor_id, script_url, sha256_hash, has_sri, csp_covered, "
            "hash_changed, behavior_risk_signal, h_script_verdict, evidence_ids FROM script_inventory WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()
    ]

    # Workstream D: Open-Source Dependencies (OSV MAL-* + deps.dev License & Transitive Tree)
    oss_dependencies = [
        {
            "id": r[0],
            "asset_key": assets_map.get(r[1], r[1]) if r[1] else "—",
            "ecosystem": r[2],
            "package_name": r[3],
            "detected_version": r[4],
            "latest_version": r[5],
            "is_outdated": bool(r[6]),
            "is_deprecated": bool(r[7]),
            "spdx_license": r[8] or "UNKNOWN",
            "license_risk": r[9] or "UNKNOWN",
            "transitive_count": int(r[10] or 0),
            "transitive_sample": _parse_json(r[11], []),
            "osv_vuln_ids": _parse_json(r[12], []),
            "malicious_ids": _parse_json(r[13], []),
            "detection_source": r[14],
            "evidence_ids": _parse_json(r[15], []),
        }
        for r in conn.execute(
            "SELECT id, asset_id, ecosystem, package_name, detected_version, latest_version, "
            "is_outdated, is_deprecated, spdx_license, license_risk, transitive_count, transitive_sample_json, "
            "osv_vuln_ids_json, malicious_ids_json, detection_source, evidence_ids "
            "FROM oss_dependencies WHERE scan_id = ? ORDER BY length(malicious_ids_json) DESC, is_outdated DESC, package_name ASC",
            (scan_id,),
        ).fetchall()
    ]

    # Workstream E: Third-Party Vendor Security Scorecard
    vendor_scorecard = _build_vendor_scorecard(conn, scan_id, vendors)

    brief_md = _read_optional_brief([
        Path(f"data/{scan_id}_phase3_brief.md"),
        Path("data/au_phase3_brief.md") if scan_id.startswith("au-") else Path("__none__"),
    ])

    return {
        "scan": meta,
        "kpis": {
            "total_vendors": len(vendors),
            "tier3_vendors": sum(1 for v in vendors if v["tier"] == 3),
            "tier4_providers": sum(1 for v in vendors if v["tier"] == 4),
            "graph_nodes": len(rf_nodes),
            "graph_edges": len(rf_edges),
            "banking_journeys": node_type_counts.get("BankingJourney", 0),
            "chokepoints_count": len(chokepoints),
            "max_leverage_delta": chokepoints[0]["leverage_delta"] if chokepoints else 0.0,
            "scripts_count": len(scripts),
            "oss_packages_count": len(oss_dependencies),
            "oss_malicious_count": sum(len(d["malicious_ids"]) for d in oss_dependencies),
            "oss_high_license_risk": sum(1 for d in oss_dependencies if d["license_risk"] == "HIGH_COPYLEFT"),
            "high_risk_vendors": sum(1 for v in vendor_scorecard if v["risk_score"] >= 55.0),
        },
        "charts": {
            "vendor_tiers": [{"name": k, "value": v} for k, v in sorted(tier_counts.items())],
            "vendor_categories": [{"name": k, "value": v} for k, v in cat_counts.most_common()],
            "anchor_types": [{"name": k, "value": v} for k, v in anchor_counts.most_common()],
            "node_types": [{"name": k, "value": v} for k, v in node_type_counts.most_common()],
            "chokepoint_leverage": [
                {"name": c["target_label"], "baseline_loss": round(c["baseline_loss"] * 100, 1), "mitigated_loss": round(c["mitigated_loss"] * 100, 1), "leverage_pct": round(c["leverage_delta"] * 100, 1)}
                for c in chokepoints
            ],
        },
        "graph": {"nodes": rf_nodes, "edges": rf_edges},
        "chokepoints": chokepoints,
        "vendors": vendors,
        "vendor_scorecard": vendor_scorecard,
        "oss_dependencies": oss_dependencies,
        "scripts": scripts,
        "brief_markdown": brief_md,
    }


# =============================================================================
# PHASE 4: THREAT INTELLIGENCE, DARK-WEB, CODE LEAKS & INFOSTEALERS (WORKSTREAM F)
# =============================================================================

def get_phase4_dashboard(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    meta = _scan_meta(conn, scan_id)

    raw_iocs = conn.execute(
        "SELECT id, target_type, target_id, feed_source, ioc_value, threat_category, malware_family, first_seen, last_seen, confidence, evidence_ids "
        "FROM ioc_enrichments WHERE scan_id = ? ORDER BY confidence DESC, ioc_value",
        (scan_id,),
    ).fetchall()
    iocs: list[dict[str, Any]] = []
    ioc_cat_counts: Counter[str] = Counter()
    active_iocs = riot_suppressed = 0
    for r in raw_iocs:
        cat = r[5]
        ioc_cat_counts[cat] += 1
        if cat in ("benign_riot", "scanner_noise"):
            riot_suppressed += 1
        else:
            active_iocs += 1
        iocs.append({
            "id": r[0], "target_type": r[1], "target_id": r[2], "feed_source": r[3], "ioc_value": r[4],
            "threat_category": cat, "malware_family": r[6], "first_seen": r[7], "last_seen": r[8],
            "confidence": round(float(r[9]), 4), "evidence_ids": _parse_json(r[10], []),
        })

    raw_dw = conn.execute(
        "SELECT id, linked_node_id, source, selector_matched, threat_actor, mention_type, claim_status, ai_triage_json, p_belief, discovered_at, evidence_ids "
        "FROM darkweb_mentions WHERE scan_id = ? ORDER BY CASE claim_status WHEN 'CORROBORATED_SIGNAL' THEN 0 WHEN 'UNVERIFIED_CLAIM' THEN 1 ELSE 2 END, p_belief DESC",
        (scan_id,),
    ).fetchall()
    darkweb_mentions: list[dict[str, Any]] = []
    claim_status_counts: Counter[str] = Counter()
    dw_source_counts: Counter[str] = Counter()
    dw_ids: set[str] = set()
    for r in raw_dw:
        dw_ids.add(r[0])
        claim_status_counts[r[6]] += 1
        dw_source_counts[r[2]] += 1
        darkweb_mentions.append({
            "id": r[0], "linked_node_id": r[1], "source": r[2], "selector_matched": r[3],
            "threat_actor": r[4] or "unattributed", "mention_type": r[5], "claim_status": r[6],
            "ai_triage": _parse_json(r[7], None), "p_belief": round(float(r[8]), 4),
            "discovered_at": r[9], "evidence_ids": _parse_json(r[10], []),
        })

    total_dw = len(darkweb_mentions)
    fp_dw = claim_status_counts.get("FALSE_POSITIVE", 0)
    noise_reduction_pct = round((fp_dw / total_dw * 100.0) if total_dw else 0.0, 1)

    infostealers = [
        {
            "id": r[0], "domain": r[1], "source": r[2], "compromised_employees": int(r[3] or 0),
            "compromised_users": int(r[4] or 0), "third_party_domains_count": int(r[5] or 0),
            "last_stealer_seen": r[6], "delta_since_prev_scan": int(r[7] or 0), "observed_at": r[8],
            "evidence_ids": _parse_json(r[9], []),
        }
        for r in conn.execute(
            "SELECT id, domain, source, compromised_employees, compromised_users, third_party_domains_count, "
            "last_stealer_seen, delta_since_prev_scan, observed_at, evidence_ids "
            "FROM infostealer_telemetry WHERE scan_id = ? ORDER BY (compromised_employees + compromised_users) DESC, domain ASC",
            (scan_id,),
        ).fetchall()
    ]

    cti_drift_alerts = []
    for r in conn.execute("SELECT id, event_type, old_value_json, new_value_json, detected_at, evidence_ids FROM drift_events WHERE scan_id = ? ORDER BY detected_at DESC", (scan_id,)).fetchall():
        if any(k in (r[1] or "").lower() for k in CTI_DRIFT_KEYWORDS):
            cti_drift_alerts.append({"id": r[0], "event_type": r[1], "old_value": _parse_json(r[2], None), "new_value": _parse_json(r[3], None), "detected_at": r[4], "evidence_ids": _parse_json(r[5], [])})

    owner_questions = []
    for r in conn.execute("SELECT id, finding_id, question_text, supporting_evidence_ids, opposing_evidence_ids, owner_response, resolved, updated_at FROM owner_questions WHERE scan_id = ?", (scan_id,)).fetchall():
        if r[1] in dw_ids or r[0].startswith("oq4_"):
            owner_questions.append({"id": r[0], "finding_id": r[1], "question_text": r[2], "supporting_evidence_ids": _parse_json(r[3], []), "opposing_evidence_ids": _parse_json(r[4], []), "owner_response": r[5], "resolved": bool(r[6]), "updated_at": r[7]})

    brief_md = _read_optional_brief([
        Path(f"data/{scan_id}_phase4_brief.md"),
        Path("data/au_phase4_brief.md") if scan_id.startswith("au-") else Path("__none__"),
    ])

    return {
        "scan": meta,
        "kpis": {
            "active_threat_iocs": active_iocs,
            "riot_suppressed_ips": riot_suppressed,
            "darkweb_mentions_total": total_dw,
            "corroborated_signals": claim_status_counts.get("CORROBORATED_SIGNAL", 0),
            "unverified_claims": claim_status_counts.get("UNVERIFIED_CLAIM", 0),
            "filtered_false_positives": fp_dw,
            "noise_reduction_pct": noise_reduction_pct,
            "code_leak_mentions": sum(
                1 for m in darkweb_mentions
                if m["claim_status"] != "FALSE_POSITIVE"
                and (m["source"] == "github_public_code" or (isinstance(m.get("ai_triage"), dict) and m["ai_triage"].get("sub_source") == "github_public_code"))
            ),
            "infostealer_domains": len(infostealers),
            "total_stealer_employees": sum(x["compromised_employees"] for x in infostealers),
            "total_stealer_users": sum(x["compromised_users"] for x in infostealers),
            "cert_in_6h_alerts": len(cti_drift_alerts),
        },
        "charts": {
            "darkweb_triage": [
                {"name": "Corroborated", "value": claim_status_counts.get("CORROBORATED_SIGNAL", 0), "key": "CORROBORATED_SIGNAL"},
                {"name": "Unverified Claim", "value": claim_status_counts.get("UNVERIFIED_CLAIM", 0), "key": "UNVERIFIED_CLAIM"},
                {"name": "Filtered Noise (FP)", "value": fp_dw, "key": "FALSE_POSITIVE"},
            ],
            "ioc_categories": [{"name": k, "value": v} for k, v in ioc_cat_counts.most_common()],
            "darkweb_sources": [{"name": k, "value": v} for k, v in dw_source_counts.most_common()],
            "infostealer_exposure": [{"domain": x["domain"], "employees": x["compromised_employees"], "users": x["compromised_users"], "third_party": x["third_party_domains_count"]} for x in infostealers],
        },
        "iocs": iocs,
        "darkweb_mentions": darkweb_mentions,
        "infostealers": infostealers,
        "cert_in_drift_alerts": cti_drift_alerts,
        "owner_questions": owner_questions,
        "brief_markdown": brief_md,
    }


# =============================================================================
# PHASE 5: SSVC PRIORITIZATION, DEDUPLICATION, COMPLIANCE & SANDBOX (WORKSTREAM G)
# =============================================================================

def get_phase5_dashboard(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    meta = _scan_meta(conn, scan_id)
    scope_id = meta["scope_id"]
    assets_map = {r[0]: r[1] for r in conn.execute("SELECT asset_id, canonical_key FROM assets WHERE scope_id = ?", (scope_id,)).fetchall()}

    raw_pf = conn.execute(
        "SELECT id, scope_mode, finding_type, source_finding_id, asset_id, composite_score, ssvc_decision, "
        "score_breakdown_json, remediation_playbook_json, status, evidence_ids "
        "FROM prioritized_findings WHERE scan_id = ? ORDER BY composite_score DESC",
        (scan_id,),
    ).fetchall()
    findings: list[dict[str, Any]] = []
    ssvc_counts: Counter[str] = Counter()
    type_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    for r in raw_pf:
        ssvc_counts[r[6]] += 1
        type_counts[r[2]] += 1
        status_counts[r[9]] += 1
        findings.append({
            "id": r[0], "scope_mode": r[1], "finding_type": r[2], "source_finding_id": r[3],
            "asset_id": r[4], "asset_key": assets_map.get(r[4], r[4]), "composite_score": round(float(r[5]), 2),
            "ssvc_decision": r[6], "score_breakdown": _parse_json(r[7], {}),
            "remediation_playbook": _parse_json(r[8], None), "status": r[9], "evidence_ids": _parse_json(r[10], []),
        })

    # Finding deduplication & noise collapse KPI (raw multi-phase signals -> prioritized queue)
    raw_signals = (
        conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = ?", (scan_id,)).fetchone()[0]
        + conn.execute("SELECT COUNT(*) FROM misconfigurations WHERE scan_id = ?", (scan_id,)).fetchone()[0]
        + conn.execute("SELECT COUNT(*) FROM darkweb_mentions WHERE scan_id = ?", (scan_id,)).fetchone()[0]
        + conn.execute("SELECT COUNT(*) FROM ioc_enrichments WHERE scan_id = ?", (scan_id,)).fetchone()[0]
    )
    raw_total = max(len(findings), int(raw_signals))
    dedup_pct = round(((raw_total - len(findings)) / raw_total * 100.0), 1) if raw_total > 0 else 0.0

    owner_questions = [
        {"id": r[0], "finding_id": r[1], "question_text": r[2], "supporting_evidence_ids": _parse_json(r[3], []), "opposing_evidence_ids": _parse_json(r[4], []), "owner_response": r[5], "resolved": bool(r[6]), "updated_at": r[7]}
        for r in conn.execute("SELECT id, finding_id, question_text, supporting_evidence_ids, opposing_evidence_ids, owner_response, resolved, updated_at FROM owner_questions WHERE scan_id = ? ORDER BY resolved ASC, updated_at DESC", (scan_id,)).fetchall()
    ]
    deliveries = [
        {"id": r[0], "finding_id": r[1], "target_system": r[2], "external_ref_id": r[3], "delivery_status": r[4], "payload_hash": r[5], "delivered_at": r[6]}
        for r in conn.execute("SELECT d.id, d.finding_id, d.target_system, d.external_ref_id, d.delivery_status, d.payload_hash, d.delivered_at FROM integration_deliveries d JOIN prioritized_findings pf ON pf.id = d.finding_id WHERE pf.scan_id = ? ORDER BY d.delivered_at DESC", (scan_id,)).fetchall()
    ]
    delivery_sys_counts = Counter(d["target_system"] for d in deliveries)

    sandbox_before = conn.execute("SELECT COUNT(*), COALESCE(SUM(composite_score), 0), SUM(CASE WHEN ssvc_decision='Act' THEN 1 ELSE 0 END) FROM prioritized_findings WHERE scan_id = 'mock-demo-before'").fetchone()
    sandbox_after = conn.execute("SELECT COUNT(*), COALESCE(SUM(composite_score), 0), SUM(CASE WHEN ssvc_decision='Act' THEN 1 ELSE 0 END) FROM prioritized_findings WHERE scan_id = 'mock-demo-after'").fetchone()
    closed_cnt = conn.execute("SELECT COUNT(*) FROM integration_deliveries d JOIN prioritized_findings pf ON pf.id = d.finding_id WHERE pf.scan_id = 'mock-demo-before' AND d.delivery_status = 'closed'").fetchone()[0]

    sandbox_summary = None
    if sandbox_before and sandbox_before[0] > 0:
        b_idx = round(float(sandbox_before[1]), 2)
        a_idx = round(float(sandbox_after[1] if sandbox_after else 0.0), 2)
        sandbox_summary = {
            "before_findings": int(sandbox_before[0]), "after_findings": int(sandbox_after[0] if sandbox_after else 0),
            "before_act": int(sandbox_before[2] or 0), "after_act": int(sandbox_after[2] or 0 if sandbox_after else 0),
            "before_blast_radius": b_idx, "after_blast_radius": a_idx,
            "blast_radius_reduction_pct": round(((b_idx - a_idx) / b_idx * 100.0) if b_idx > 0 else 0.0, 1),
            "tickets_verified_closed": int(closed_cnt),
        }

    brief_md = _read_optional_brief([Path(f"data/{scan_id}_phase5_brief.md"), Path("data/au_phase5_brief.md") if scan_id.startswith("au-") else Path("__none__")])

    return {
        "scan": meta,
        "kpis": {
            "total_prioritized": len(findings),
            "raw_signals_ingested": raw_total,
            "dedup_reduction_pct": dedup_pct,
            "ssvc_act": ssvc_counts.get("Act", 0),
            "ssvc_attend": ssvc_counts.get("Attend", 0),
            "ssvc_track_star": ssvc_counts.get("Track*", 0),
            "ssvc_track": ssvc_counts.get("Track", 0),
            "owner_questions_open": sum(1 for q in owner_questions if not q["resolved"]),
            "owner_questions_total": len(owner_questions),
            "deliveries_count": len(deliveries),
            "max_composite_score": findings[0]["composite_score"] if findings else 0.0,
        },
        "charts": {
            "ssvc_distribution": [{"name": k, "value": ssvc_counts.get(k, 0)} for k in ("Act", "Attend", "Track*", "Track")],
            "finding_types": [{"name": k, "value": v} for k, v in type_counts.most_common()],
            "status_breakdown": [{"name": k, "value": v} for k, v in status_counts.most_common()],
            "delivery_systems": [{"name": k, "value": v} for k, v in delivery_sys_counts.most_common()],
            "top_scores": [{"label": f"{f['finding_type']}:{f['asset_key'][:14]}", "score": f["composite_score"], "ssvc": f["ssvc_decision"]} for f in findings[:10]],
        },
        "findings": findings,
        "owner_questions": owner_questions,
        "deliveries": deliveries,
        "sandbox_summary": sandbox_summary,
        "brief_markdown": brief_md,
    }


# =============================================================================
# PHASE 6: BENCHMARKS, CALIBRATION, GROUNDING & GOVERNANCE AUDIT (WORKSTREAM H)
# =============================================================================

def get_phase6_dashboard(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    meta = _scan_meta(conn, scan_id)
    scope_id = meta["scope_id"]
    coverage = run_coverage_audit(conn, scan_id=scan_id, scope_id=scope_id)
    freshness = run_freshness_audit(conn, scan_id=scan_id)
    grounding = run_grounding_audit(conn, scan_id=scan_id)

    rbac_denials = conn.execute("SELECT COUNT(*) FROM policy_audit_log WHERE action_type = 'rbac_denied'").fetchone()[0]
    scope_auths = conn.execute("SELECT COUNT(*) FROM policy_audit_log WHERE action_type = 'scope_authorization'").fetchone()[0]

    eval_runs = []
    latest_by_mode: dict[str, dict[str, Any]] = {}
    for r in conn.execute("SELECT id, eval_mode, dataset_version, model_config_json, wall_clock_sec, peak_ram_mb, executed_at FROM eval_runs ORDER BY executed_at DESC LIMIT 20").fetchall():
        metrics = [
            {"id": m[0], "module": m[1], "metric_name": m[2], "metric_value": m[3], "baseline_value": m[4], "notes": m[5]}
            for m in conn.execute("SELECT id, module, metric_name, metric_value, baseline_value, notes FROM eval_metrics WHERE eval_run_id = ? ORDER BY module, metric_name", (r[0],)).fetchall()
        ]
        run_obj = {"id": r[0], "eval_mode": r[1], "dataset_version": r[2], "model_config": _parse_json(r[3], {}), "wall_clock_sec": round(float(r[4]), 3), "peak_ram_mb": round(float(r[5]), 2), "executed_at": r[6], "metrics": metrics}
        eval_runs.append(run_obj)
        if r[1] not in latest_by_mode:
            latest_by_mode[r[1]] = run_obj

    track_a_run = latest_by_mode.get("benchmark_sandbox")
    usability_run = latest_by_mode.get("usability_trial")
    fp_comparison = []
    module_precision_recall = []
    brier_score = None
    if track_a_run:
        m_map = {(m["module"], m["metric_name"]): m for m in track_a_run["metrics"]}
        for mod, label in [("phase1_discovery", "P1 Discovery"), ("phase2_cve", "P2 CVE Belief"), ("phase3_graph", "P3 Supply Chain"), ("phase4_cti", "P4 CTI Noise"), ("phase5_ssvc", "P5 SSVC Act")]:
            prec = m_map.get((mod, "precision"))
            rec = m_map.get((mod, "recall"))
            if prec or rec:
                module_precision_recall.append({"module": label, "precision": round((prec["metric_value"] if prec else 0.0) * 100, 1), "recall": round((rec["metric_value"] if rec else 0.0) * 100, 1)})
        for mod, label in [("phase2_cve", "CVE Backport / Pattern FPR"), ("phase4_cti", "Dark-Web 'AU' Noise FPR")]:
            fpr = m_map.get((mod, "fpr"))
            if fpr:
                fp_comparison.append({"category": label, "mirage_fpr": round(fpr["metric_value"] * 100, 1), "naive_fpr": round((fpr["baseline_value"] or 0.0) * 100, 1)})
        bs = m_map.get(("phase2_cve", "brier_score"))
        if bs:
            brier_score = round(float(bs["metric_value"]), 4)

    usability_kpis = {"mttt_reduction_pct": None, "sus_score": None}
    if usability_run:
        for m in usability_run["metrics"]:
            if m["metric_name"] == "mttt_reduction_pct":
                usability_kpis["mttt_reduction_pct"] = round(float(m["metric_value"]), 1)
            elif m["metric_name"] == "sus_score":
                usability_kpis["sus_score"] = round(float(m["metric_value"]), 1)

    bundle_path = Path(f"data/phase6_exports/{scan_id}_replay_bundle.json")
    runbook_path = Path(f"data/phase6_exports/{scan_id}_judge_demo_runbook.md")
    runbook_md = _read_optional_brief([runbook_path])

    return {
        "scan": meta,
        "kpis": {
            "grounding_rate": round(grounding["citation_grounding_rate"] * 100, 2),
            "grounding_valid": grounding["valid_citations"],
            "grounding_total": grounding["total_citations_checked"],
            "grounding_passed": grounding["passed_100pct_grounding"],
            "coverage_pct": round(coverage["coverage_ratio"] * 100, 1),
            "capture_p50_hrs": freshness["capture_p50_hours"],
            "zero_active_packets": coverage["policy_compliance_proof"]["zero_active_packets_proven"],
            "brier_score": brier_score,
            "mttt_reduction_pct": usability_kpis["mttt_reduction_pct"],
            "sus_score": usability_kpis["sus_score"],
            "eval_runs_count": len(eval_runs),
            "rbac_denials_logged": int(rbac_denials),
            "scope_authorizations_logged": int(scope_auths),
        },
        "charts": {
            "module_precision_recall": module_precision_recall,
            "fp_comparison": fp_comparison,
            "freshness_by_group": [{"group": grp, "p50_hours": vals["p50_hours"], "count": vals["count"]} for grp, vals in freshness["by_source_group"].items()],
            "grounding_by_table": [{"table": tbl, "rows": vals["rows"], "citations": vals["citations"], "valid": vals["valid_citations"]} for tbl, vals in grounding["table_summary"].items() if vals["rows"] > 0 or vals["citations"] > 0],
        },
        "coverage": coverage,
        "freshness": freshness,
        "grounding": grounding,
        "eval_runs": eval_runs[:10],
        "replay_status": {"bundle_exists": bundle_path.exists(), "bundle_path": str(bundle_path), "runbook_exists": runbook_path.exists(), "runbook_markdown": runbook_md},
    }
