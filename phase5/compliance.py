"""Regulatory Compliance Audit Pack Generator for Banking Governance.

Produces evidence-cited JSON + Markdown audit packs aligned to:
  1. RBI Master Direction on Outsourcing of IT Services (2023)
  2. PCI DSS v4.0.1 (Requirements 6.4.3 & 11.6.1 — Payment Page Script & Header Integrity)
  3. CERT-In Directions (2022) — 6-Hour Cyber Incident Reporting Brief
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Optional, Sequence

from core.policy_guard import utc_now_iso
from phase5.scoring import ScoredFinding


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (list, dict)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def build_compliance_packs(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    scope_id: str,
    scope_mode: str,
    findings: Sequence[ScoredFinding],
    input_scan_ids: Optional[Sequence[str]] = None,
    export_dir: Optional[Path] = None,
) -> dict[str, Any]:
    scan_ids = list(dict.fromkeys(input_scan_ids or [scan_id]))
    ph = ",".join("?" for _ in scan_ids)
    generated_at = utc_now_iso()

    vendors = [
        {
            "vendor_domain": r[0], "vendor_name": r[1] or r[0], "tier": r[2],
            "category": r[3], "anchor_type": r[4], "confidence": r[5],
            "evidence_ids": _parse_json(r[6], []),
        }
        for r in conn.execute(
            f"SELECT vendor_domain, vendor_name, tier, category, anchor_type, confidence, evidence_ids "
            f"FROM vendors WHERE scan_id IN ({ph}) ORDER BY tier ASC, vendor_domain ASC",
            scan_ids,
        ).fetchall()
    ]
    vendor_findings = [
        {
            "finding_id": f.id, "title": f.title, "ssvc_decision": f.ssvc_decision,
            "composite_score": f.composite_score, "sla": f.sla,
            "affected_journeys": list(f.breakdown.affected_journeys),
            "evidence_ids": list(f.evidence_ids),
        }
        for f in findings if f.finding_type == "vendor_risk"
    ]
    rbi_pack = {
        "standard": "RBI Master Direction on Outsourcing of Information Technology Services (2023)",
        "scan_id": scan_id,
        "scope_id": scope_id,
        "scope_mode": scope_mode,
        "generated_at": generated_at,
        "summary": {
            "total_vendor_links": len(vendors),
            "tier3_direct_vendors": sum(1 for v in vendors if v["tier"] == 3),
            "tier4_fourth_parties": sum(1 for v in vendors if v["tier"] == 4),
            "prioritized_vendor_risks": len(vendor_findings),
        },
        "vendor_register": vendors,
        "prioritized_vendor_risks": vendor_findings,
    }

    scripts = [
        {
            "script_url": r[0], "sha256_hash": r[1],
            "has_sri": bool(r[2]), "csp_covered": bool(r[3]),
            "hash_changed": bool(r[4]), "behavior_risk_signal": r[5],
            "verdict": r[6], "evidence_ids": _parse_json(r[7], []),
        }
        for r in conn.execute(
            f"SELECT script_url, sha256_hash, has_sri, csp_covered, hash_changed, "
            f"behavior_risk_signal, h_script_verdict, evidence_ids "
            f"FROM script_inventory WHERE scan_id IN ({ph})",
            scan_ids,
        ).fetchall()
    ]
    pci_findings = [
        {
            "finding_id": f.id, "finding_type": f.finding_type, "asset": f.asset_key,
            "title": f.title, "ssvc_decision": f.ssvc_decision,
            "composite_score": f.composite_score, "evidence_ids": list(f.evidence_ids),
        }
        for f in findings
        if f.finding_type == "script_drift"
        or (f.finding_type == "misconfiguration" and f.metadata.get("category") == "http_header")
    ]
    pci_pack = {
        "standard": "PCI DSS v4.0.1 — Requirements 6.4.3 (Script Integrity) & 11.6.1 (HTTP Header & Tamper Detection)",
        "scan_id": scan_id,
        "scope_id": scope_id,
        "generated_at": generated_at,
        "summary": {
            "observed_external_scripts": len(scripts),
            "scripts_missing_sri": sum(1 for s in scripts if not s["has_sri"]),
            "scripts_missing_csp": sum(1 for s in scripts if not s["csp_covered"]),
            "scripts_with_hash_drift": sum(1 for s in scripts if s["hash_changed"]),
            "pci_relevant_findings": len(pci_findings),
        },
        "script_inventory": scripts,
        "controls_gaps": pci_findings,
    }

    active_iocs = [
        {
            "feed_source": r[0], "ioc_value": r[1], "threat_category": r[2],
            "malware_family": r[3], "confidence": r[4], "evidence_ids": _parse_json(r[5], []),
        }
        for r in conn.execute(
            f"SELECT feed_source, ioc_value, threat_category, malware_family, confidence, evidence_ids "
            f"FROM ioc_enrichments WHERE scan_id IN ({ph}) AND threat_category NOT IN ('benign_riot', 'scanner_noise')",
            scan_ids,
        ).fetchall()
    ]
    stealers = [
        {
            "domain": r[0], "compromised_employees": r[1], "compromised_users": r[2],
            "third_party_domains_count": r[3], "delta_since_prev_scan": r[4],
            "evidence_ids": _parse_json(r[5], []),
        }
        for r in conn.execute(
            f"SELECT domain, compromised_employees, compromised_users, third_party_domains_count, "
            f"delta_since_prev_scan, evidence_ids FROM infostealer_telemetry WHERE scan_id IN ({ph})",
            scan_ids,
        ).fetchall()
    ]
    threat_findings = [
        {
            "finding_id": f.id, "title": f.title, "ssvc_decision": f.ssvc_decision,
            "status": f.status, "composite_score": f.composite_score,
            "evidence_ids": list(f.evidence_ids),
        }
        for f in findings
        if f.finding_type == "darkweb_threat" or f.ssvc_decision == "Act"
    ]
    cert_in_pack = {
        "standard": "CERT-In Cyber Security Directions (28 April 2022) — 6-Hour Reporting Triage Brief",
        "scan_id": scan_id,
        "scope_id": scope_id,
        "generated_at": generated_at,
        "reporting_caveat": (
            "Passive external telemetry only. Unverified leak-site claims MUST be corroborated against "
            "internal SIEM/EDR logs before formal CERT-In incident submission. Zero PII stored."
        ),
        "summary": {
            "active_threat_iocs": len(active_iocs),
            "ssvc_act_findings": sum(1 for f in findings if f.ssvc_decision == "Act"),
            "unverified_darkweb_claims_pending_owner_review": sum(
                1 for f in findings if f.finding_type == "darkweb_threat" and f.status == "owner_review"
            ),
            "infostealer_domains_monitored": len(stealers),
        },
        "active_iocs": active_iocs,
        "infostealer_aggregates_no_pii": stealers,
        "priority_6h_review_items": threat_findings,
    }

    pack = {
        "scan_id": scan_id,
        "scope_id": scope_id,
        "scope_mode": scope_mode,
        "generated_at": generated_at,
        "rbi_it_outsourcing": rbi_pack,
        "pci_dss_v4_0_1": pci_pack,
        "cert_in_6h_brief": cert_in_pack,
    }

    if export_dir is not None:
        out_dir = Path(export_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path = out_dir / f"{scan_id}_compliance_pack.json"
        md_path = out_dir / f"{scan_id}_compliance_pack.md"
        json_path.write_text(json.dumps(pack, indent=2), encoding="utf-8")
        md_path.write_text(render_compliance_markdown(pack), encoding="utf-8")
        pack["export_paths"] = {"json": str(json_path), "markdown": str(md_path)}

    return pack


def render_compliance_markdown(pack: dict[str, Any]) -> str:
    rbi = pack["rbi_it_outsourcing"]
    pci = pack["pci_dss_v4_0_1"]
    cert = pack["cert_in_6h_brief"]
    lines = [
        f"# Mirage Regulatory Compliance Pack (`{pack['scan_id']}`)",
        "",
        f"- **Scope:** `{pack['scope_id']}` (`{pack['scope_mode']}`)",
        f"- **Generated (UTC):** {pack['generated_at']}",
        "",
        "## 1. RBI IT Outsourcing (2023)",
        f"- Vendor links discovered: **{rbi['summary']['total_vendor_links']}** "
        f"(Tier-3: {rbi['summary']['tier3_direct_vendors']}, Tier-4: {rbi['summary']['tier4_fourth_parties']})",
        f"- Prioritized vendor risks: **{rbi['summary']['prioritized_vendor_risks']}**",
    ]
    for vf in rbi["prioritized_vendor_risks"][:10]:
        lines.append(
            f"  - [{vf['ssvc_decision']}] {vf['title']} (score={vf['composite_score']}, SLA={vf['sla']}) "
            f"[{', '.join(vf['evidence_ids'][:3])}]"
        )

    lines += [
        "",
        "## 2. PCI DSS v4.0.1 (Req 6.4.3 & 11.6.1)",
        f"- External scripts inventoried: **{pci['summary']['observed_external_scripts']}** "
        f"(missing SRI: {pci['summary']['scripts_missing_sri']}, missing CSP: {pci['summary']['scripts_missing_csp']}, "
        f"hash drift: {pci['summary']['scripts_with_hash_drift']})",
        f"- HTTP header & script integrity gaps: **{pci['summary']['pci_relevant_findings']}**",
    ]
    for gap in pci["controls_gaps"][:10]:
        lines.append(
            f"  - [{gap['ssvc_decision']}] {gap['title']} (score={gap['composite_score']}) "
            f"[{', '.join(gap['evidence_ids'][:3])}]"
        )

    lines += [
        "",
        "## 3. CERT-In 6-Hour Incident Reporting Triage Brief",
        f"> {cert['reporting_caveat']}",
        f"- Active threat IOCs: **{cert['summary']['active_threat_iocs']}**",
        f"- SSVC `Act` items: **{cert['summary']['ssvc_act_findings']}**",
        f"- Unverified dark-web claims pending SOC review: **{cert['summary']['unverified_darkweb_claims_pending_owner_review']}**",
    ]
    for item in cert["priority_6h_review_items"][:10]:
        lines.append(
            f"  - [{item['ssvc_decision']} / {item['status']}] {item['title']} "
            f"[{', '.join(item['evidence_ids'][:3])}]"
        )
    return "\n".join(lines) + "\n"
