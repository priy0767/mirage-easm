"""Enterprise ITSM, ChatOps, OASIS SARIF 2.1.0, and SIEM CEF Integrations.

Guarantees:
  * Hash-based deduplication (`payload_hash` SHA-256) prevents duplicate ticket spam
    across recurring scheduled scans.
  * Dual-Scope enforcement: on `au_bank_real` (`passive_readonly`), Jira/ServiceNow/Slack
    deliveries are ALWAYS written as `simulated_readonly` previews (zero live outbound
    pushes). Attempting `live_dispatch=True` on `au_bank_real` is hard-blocked by
    DualScopeGuardrail.
  * On `mock_bank_sandbox` (`sandbox_operational`), dispatches operational tickets
    (`sent` with external ref ID like `SEC-1042`) and supports automatic closure
    (`closed`) upon closed-loop rescan verification.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional, Sequence

from core.evidence_store import canonical_json
from core.policy_guard import utc_now_iso
from phase5.config import Phase5Config, SSVC_SLA_MAP
from phase5.guardrail import DualScopeGuardrail
from phase5.scoring import ScoredFinding


def _payload_hash(payload: Any) -> str:
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _make_delivery_id(finding_id: str, target_system: str, payload_hash: str) -> str:
    digest = hashlib.sha256(f"{finding_id}:{target_system}:{payload_hash}".encode("utf-8")).hexdigest()[:16]
    return f"del_{digest}"


def _make_external_ref(target_system: str, finding_id: str) -> str:
    num = int(hashlib.sha256(finding_id.encode("utf-8")).hexdigest()[:4], 16) % 9000 + 1000
    prefix = {
        "jira": "SEC",
        "servicenow": "INC",
        "slack": "SLK",
        "defectdojo_sarif": "SARIF",
        "siem_cef": "CEF",
    }.get(target_system, "MRG")
    return f"{prefix}-{num}"


def build_jira_payload(finding: ScoredFinding, playbook: dict[str, Any]) -> dict[str, Any]:
    sla_info = SSVC_SLA_MAP.get(finding.ssvc_decision, SSVC_SLA_MAP["Track"])
    return {
        "project": "SEC",
        "issuetype": "Security Finding",
        "priority": sla_info["jira_priority"],
        "summary": f"[Mirage][{finding.ssvc_decision}] {finding.title}",
        "labels": ["mirage", finding.finding_type, f"ssvc-{finding.ssvc_decision.lower().replace('*', 'star')}"],
        "fields": {
            "scan_id": finding.scan_id,
            "scope_mode": finding.scope_mode,
            "finding_id": finding.id,
            "asset": finding.asset_key,
            "composite_score": finding.composite_score,
            "ssvc_decision": finding.ssvc_decision,
            "sla": finding.sla,
            "affected_journeys": list(finding.breakdown.affected_journeys),
            "evidence_ids": list(finding.evidence_ids),
            "remediation_steps": playbook.get("steps", []),
            "config_snippet": playbook.get("config_snippet", ""),
            "rollback_note": playbook.get("rollback_note", ""),
        },
    }


def build_servicenow_payload(finding: ScoredFinding, playbook: dict[str, Any]) -> dict[str, Any]:
    sla_info = SSVC_SLA_MAP.get(finding.ssvc_decision, SSVC_SLA_MAP["Track"])
    return {
        "table": "sn_si_incident",
        "urgency": sla_info["servicenow_urgency"],
        "short_description": f"Mirage {finding.ssvc_decision} ({finding.composite_score}/100): {finding.title}",
        "assignment_group": playbook.get("owner_team", "Security Operations"),
        "cmdb_ci": finding.asset_key,
        "u_mirage_finding_id": finding.id,
        "u_ssvc_decision": finding.ssvc_decision,
        "u_sla": finding.sla,
        "u_evidence_ids": list(finding.evidence_ids),
        "work_notes": "\n".join(playbook.get("steps", [])),
    }


def build_slack_payload(finding: ScoredFinding, playbook: dict[str, Any]) -> dict[str, Any]:
    journeys = ", ".join(finding.breakdown.affected_journeys) or "Perimeter"
    return {
        "text": f"[Mirage {finding.ssvc_decision}] {finding.title} (score={finding.composite_score}, SLA={finding.sla})",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"Mirage SOC Alert — SSVC {finding.ssvc_decision}"},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Asset:* `{finding.asset_key}`"},
                    {"type": "mrkdwn", "text": f"*Score / SLA:* `{finding.composite_score}/100` ({finding.sla})"},
                    {"type": "mrkdwn", "text": f"*Journeys:* {journeys}"},
                    {"type": "mrkdwn", "text": f"*Evidence:* `{', '.join(finding.evidence_ids[:4])}`"},
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Recommended Action:* {playbook.get('steps', ['Review finding'])[0]}",
                },
            },
        ],
    }


def build_sarif_export(
    scan_id: str,
    findings: Sequence[ScoredFinding],
    playbooks: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Generate an OASIS SARIF v2.1.0 document ingestible by DefectDojo and AppSec pipelines."""
    level_map = {"Act": "error", "Attend": "warning", "Track*": "note", "Track": "note"}
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rule_id = f"MIRAGE-{f.finding_type.upper()}-{f.ssvc_decision.replace('*', 'STAR').upper()}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f"Mirage {f.finding_type} ({f.ssvc_decision})",
                "shortDescription": {"text": f"Mirage deterministic {f.finding_type} finding classified SSVC {f.ssvc_decision}"},
                "defaultConfiguration": {"level": level_map.get(f.ssvc_decision, "note")},
                "properties": {"tags": ["security", "mirage", "ssvc", f.finding_type]},
            }
        pb = playbooks.get(f.id, {})
        results.append({
            "ruleId": rule_id,
            "level": level_map.get(f.ssvc_decision, "note"),
            "message": {"text": f"{f.title} — {f.summary}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f"asset://{f.asset_key}"},
                },
                "logicalLocations": [{
                    "name": f.asset_key,
                    "kind": "asset",
                    "fullyQualifiedName": f"{f.scope_mode}/{f.asset_key}",
                }],
            }],
            "partialFingerprints": {"mirageFindingId": f.id},
            "properties": {
                "scan_id": scan_id,
                "finding_id": f.id,
                "source_finding_id": f.source_finding_id,
                "composite_score": f.composite_score,
                "ssvc_decision": f.ssvc_decision,
                "sla": f.sla,
                "status": f.status,
                "score_breakdown": f.breakdown.to_dict(),
                "evidence_ids": list(f.evidence_ids),
                "remediation_steps": pb.get("steps", []),
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Mirage EASM",
                    "version": "1.0.0",
                    "informationUri": "https://mirage.local/phase5",
                    "rules": list(rules_by_id.values()),
                }
            },
            "results": results,
        }],
    }


def _cef_escape(text: str) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def build_siem_cef_lines(findings: Sequence[ScoredFinding]) -> list[str]:
    sev_map = {"Act": 10, "Attend": 7, "Track*": 4, "Track": 2}
    lines: list[str] = []
    for f in findings:
        sev = sev_map.get(f.ssvc_decision, 3)
        ext = (
            f"dhost={f.asset_key} "
            f"cs1Label=SSVC cs1={f.ssvc_decision} "
            f"cn1Label=CompositeScore cn1={int(round(f.composite_score))} "
            f"cs2Label=FindingId cs2={f.id} "
            f"cs3Label=EvidenceIDs cs3={','.join(f.evidence_ids[:6])} "
            f"cs4Label=ScopeMode cs4={f.scope_mode}"
        )
        lines.append(
            f"CEF:0|Mirage|ExternalAttackSurface|1.0|{_cef_escape(f.finding_type)}|"
            f"{_cef_escape(f.title)}|{sev}|{ext}"
        )
    return lines


def _post_webhook(url: str, payload: dict[str, Any], timeout_s: float) -> tuple[bool, Optional[str]]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "Mirage-Phase5/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = resp.read().decode("utf-8", errors="replace")[:200]
            return (200 <= resp.status < 300), body
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, str(exc)


def dispatch_integrations(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    scope_id: str,
    findings: Sequence[ScoredFinding],
    playbooks: dict[str, dict[str, Any]],
    guardrail: DualScopeGuardrail,
    config: Phase5Config,
    export_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Deduplicate and record/dispatch ITSM, ChatOps, SARIF, and SIEM CEF deliveries."""
    scope_status = guardrail.scope_status(scope_id)
    out_dir = Path(export_dir or config.export_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if config.live_dispatch:
        guardrail.enforce(
            conn,
            scan_id=scan_id,
            scope_id=scope_id,
            action_type="ticket_push",
            target=f"itsm:{scope_id}",
            module_name="phase5.integrations",
        )
    else:
        guardrail.enforce(
            conn,
            scan_id=scan_id,
            scope_id=scope_id,
            action_type="simulate_ticket_preview",
            target=f"itsm:{scope_id}",
            module_name="phase5.integrations",
        )

    is_operational_send = bool(config.live_dispatch and scope_status.scope_mode == "sandbox_operational")
    now = utc_now_iso()

    counts = {
        "new_deliveries": 0,
        "deduplicated_skipped": 0,
        "sent": 0,
        "simulated_readonly": 0,
        "failed": 0,
    }
    ticket_outbox: list[dict[str, Any]] = []

    def record_delivery(
        *,
        finding_id: str,
        target_system: str,
        payload: Any,
        webhook_url: Optional[str] = None,
        allow_live: bool = False,
    ) -> dict[str, Any]:
        p_hash = _payload_hash(payload)
        existing = conn.execute(
            """
            SELECT id, external_ref_id, delivery_status
            FROM integration_deliveries
            WHERE finding_id = ? AND target_system = ? AND payload_hash = ?
            """,
            (finding_id, target_system, p_hash),
        ).fetchone()
        if existing:
            counts["deduplicated_skipped"] += 1
            return {
                "id": existing[0],
                "finding_id": finding_id,
                "target_system": target_system,
                "external_ref_id": existing[1],
                "delivery_status": existing[2],
                "deduplicated": True,
                "payload_hash": p_hash,
            }

        del_id = _make_delivery_id(finding_id, target_system, p_hash)
        ext_ref = _make_external_ref(target_system, finding_id)

        if allow_live and is_operational_send:
            if webhook_url:
                ok, _ = _post_webhook(webhook_url, payload, config.http_timeout_s)
                d_status = "sent" if ok else "failed"
            else:
                d_status = "sent"
        else:
            d_status = "simulated_readonly"

        conn.execute(
            """
            INSERT OR REPLACE INTO integration_deliveries
                (id, finding_id, target_system, external_ref_id, delivery_status, payload_hash, delivered_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (del_id, finding_id, target_system, ext_ref, d_status, p_hash, now),
        )
        counts["new_deliveries"] += 1
        counts[d_status] = counts.get(d_status, 0) + 1
        return {
            "id": del_id,
            "finding_id": finding_id,
            "target_system": target_system,
            "external_ref_id": ext_ref,
            "delivery_status": d_status,
            "deduplicated": False,
            "payload_hash": p_hash,
        }

    for f in findings:
        if f.ssvc_decision not in ("Act", "Attend"):
            continue
        pb = playbooks.get(f.id, {})
        if "jira" in config.dispatch_targets:
            jp = build_jira_payload(f, pb)
            rec = record_delivery(
                finding_id=f.id, target_system="jira", payload=jp,
                webhook_url=config.jira_webhook_url, allow_live=True,
            )
            ticket_outbox.append({**rec, "payload": jp})
            if rec["delivery_status"] == "sent":
                conn.execute("UPDATE prioritized_findings SET status = 'ticketed' WHERE id = ? AND status = 'open'", (f.id,))

        if "servicenow" in config.dispatch_targets and f.ssvc_decision == "Act":
            sp = build_servicenow_payload(f, pb)
            rec = record_delivery(
                finding_id=f.id, target_system="servicenow", payload=sp,
                webhook_url=config.servicenow_webhook_url, allow_live=True,
            )
            ticket_outbox.append({**rec, "payload": sp})

        if "slack" in config.dispatch_targets and f.ssvc_decision == "Act":
            sl = build_slack_payload(f, pb)
            rec = record_delivery(
                finding_id=f.id, target_system="slack", payload=sl,
                webhook_url=config.slack_webhook_url, allow_live=True,
            )
            ticket_outbox.append({**rec, "payload": sl})

    guardrail.enforce(
        conn, scan_id=scan_id, scope_id=scope_id,
        action_type="export_sarif", target=f"sarif:{scan_id}",
        module_name="phase5.integrations",
    )
    sarif_doc = build_sarif_export(scan_id, findings, playbooks)
    sarif_path = out_dir / f"{scan_id}_defectdojo.sarif.json"
    sarif_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    if "defectdojo_sarif" in config.dispatch_targets and findings:
        record_delivery(
            finding_id=findings[0].id, target_system="defectdojo_sarif",
            payload={"scan_id": scan_id, "results_count": len(findings), "sarif_version": "2.1.0"},
            allow_live=False,
        )

    guardrail.enforce(
        conn, scan_id=scan_id, scope_id=scope_id,
        action_type="export_cef", target=f"cef:{scan_id}",
        module_name="phase5.integrations",
    )
    cef_lines = build_siem_cef_lines(findings)
    cef_path = out_dir / f"{scan_id}_siem.cef"
    cef_path.write_text("\n".join(cef_lines) + ("\n" if cef_lines else ""), encoding="utf-8")
    ndjson_path = out_dir / f"{scan_id}_siem.ndjson"
    ndjson_path.write_text(
        "\n".join(
            json.dumps({
                "scan_id": f.scan_id, "finding_id": f.id, "asset": f.asset_key,
                "finding_type": f.finding_type, "ssvc_decision": f.ssvc_decision,
                "composite_score": f.composite_score, "evidence_ids": list(f.evidence_ids),
            })
            for f in findings
        ) + ("\n" if findings else ""),
        encoding="utf-8",
    )
    if "siem_cef" in config.dispatch_targets and findings:
        record_delivery(
            finding_id=findings[0].id, target_system="siem_cef",
            payload={"scan_id": scan_id, "events_count": len(cef_lines)},
            allow_live=False,
        )

    outbox_path = out_dir / f"{scan_id}_ticket_outbox.json"
    outbox_path.write_text(json.dumps(ticket_outbox, indent=2), encoding="utf-8")
    conn.commit()

    return {
        "counts": counts,
        "sarif_path": str(sarif_path),
        "cef_path": str(cef_path),
        "ndjson_path": str(ndjson_path),
        "ticket_outbox_path": str(outbox_path),
        "deliveries": ticket_outbox,
    }


def close_remediated_deliveries(
    conn: sqlite3.Connection,
    *,
    finding_ids: Sequence[str],
) -> list[dict[str, Any]]:
    closed: list[dict[str, Any]] = []
    now = utc_now_iso()
    for fid in finding_ids:
        conn.execute("UPDATE prioritized_findings SET status = 'verified_closed' WHERE id = ?", (fid,))
        rows = conn.execute(
            "SELECT id, target_system, external_ref_id FROM integration_deliveries WHERE finding_id = ?",
            (fid,),
        ).fetchall()
        for did, sys_name, ext_ref in rows:
            conn.execute(
                "UPDATE integration_deliveries SET delivery_status = 'closed', delivered_at = ? WHERE id = ?",
                (now, did),
            )
            closed.append({
                "delivery_id": did,
                "finding_id": fid,
                "target_system": sys_name,
                "external_ref_id": ext_ref,
                "delivery_status": "closed",
            })
    conn.commit()
    return closed
