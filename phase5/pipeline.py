"""End-to-End Orchestrator for Mirage Phase 5 — Prioritize & Operationalize."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Optional, Sequence

from core.local_ai import LocalAI, load_local_ai
from core.policy_guard import utc_now_iso
from phase5.compliance import build_compliance_packs
from phase5.config import Phase5Config
from phase5.guardrail import DualScopeGuardrail
from phase5.integrations import dispatch_integrations
from phase5.playbooks import build_owner_question, build_remediation_playbook
from phase5.scoring import ScoredFinding, score_all_findings


def _persist_prioritized_findings(
    conn: sqlite3.Connection,
    findings: Sequence[ScoredFinding],
    playbooks: dict[str, dict[str, Any]],
) -> None:
    for f in findings:
        existing = conn.execute(
            "SELECT status FROM prioritized_findings WHERE id = ?",
            (f.id,),
        ).fetchone()
        status = f.status
        if existing and existing[0] in ("ticketed", "remediated", "verified_closed") and f.status == "open":
            status = existing[0]

        conn.execute(
            """
            INSERT INTO prioritized_findings (
                id, scan_id, scope_mode, finding_type, source_finding_id,
                asset_id, composite_score, ssvc_decision, score_breakdown_json,
                remediation_playbook_json, status, evidence_ids
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                scope_mode = excluded.scope_mode,
                composite_score = excluded.composite_score,
                ssvc_decision = excluded.ssvc_decision,
                score_breakdown_json = excluded.score_breakdown_json,
                remediation_playbook_json = excluded.remediation_playbook_json,
                status = excluded.status,
                evidence_ids = excluded.evidence_ids
            """,
            (
                f.id,
                f.scan_id,
                f.scope_mode,
                f.finding_type,
                f.source_finding_id,
                f.asset_id,
                f.composite_score,
                f.ssvc_decision,
                json.dumps(f.breakdown.to_dict()),
                json.dumps(playbooks.get(f.id)),
                status,
                json.dumps(list(f.evidence_ids)),
            ),
        )
    conn.commit()


def _persist_owner_questions(
    conn: sqlite3.Connection,
    scan_id: str,
    questions: Sequence[dict[str, Any]],
) -> None:
    for q in questions:
        existing = conn.execute(
            "SELECT owner_response, resolved FROM owner_questions WHERE id = ?",
            (q["id"],),
        ).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE owner_questions
                SET question_text = ?, supporting_evidence_ids = ?, opposing_evidence_ids = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    q["question_text"],
                    json.dumps(q["supporting_evidence_ids"]),
                    json.dumps(q["opposing_evidence_ids"]),
                    q["updated_at"],
                    q["id"],
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO owner_questions (
                    id, scan_id, finding_id, question_text,
                    supporting_evidence_ids, opposing_evidence_ids,
                    owner_response, resolved, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    q["id"],
                    scan_id,
                    q["finding_id"],
                    q["question_text"],
                    json.dumps(q["supporting_evidence_ids"]),
                    json.dumps(q["opposing_evidence_ids"]),
                    q["owner_response"],
                    q["resolved"],
                    q["updated_at"],
                ),
            )
    conn.commit()


def render_phase5_brief(report: dict[str, Any]) -> str:
    ssvc = report["ssvc_counts"]
    lines = [
        f"# Phase 5 Prioritization & Operationalization Brief (`{report['scan_id']}`)",
        "",
        f"- **Scope:** `{report['scope_id']}` (`{report['scope_mode']}`)",
        f"- **Dual-Scope Guardrail:** `allow_active_probes={report['policy']['allow_active_probes']}`, "
        f"`allow_live_ticketing={report['policy']['allow_live_ticketing']}`",
        f"- **AI Engine:** mode=`{report['ai_status'].get('mode')}`, llm=`{report['ai_status'].get('llm')}`, "
        f"is_mock=`{report['ai_status'].get('is_mock')}` (Zero LLM risk scoring; deterministic CISA SSVC)",
        "",
        "## CISA SSVC Decision Summary",
        f"- **Act (24–72 hrs):** {ssvc.get('Act', 0)}",
        f"- **Attend (7–14 days):** {ssvc.get('Attend', 0)}",
        f"- **Track* (30 days / Owner Verification):** {ssvc.get('Track*', 0)}",
        f"- **Track (Standard cycle):** {ssvc.get('Track', 0)}",
        f"- **Total Prioritized Findings:** {report['total_findings']}",
        "",
        "## Top Prioritized Findings",
    ]
    for item in report["top_findings"][:15]:
        journeys = ", ".join(item["affected_journeys"]) or "Perimeter"
        lines.append(
            f"- **[{item['ssvc_decision']}] {item['composite_score']:.1f}/100** (`{item['finding_type']}` | "
            f"status=`{item['status']}` | SLA=`{item['sla']}`) — {item['title']} "
            f"(Journeys: {journeys}) [{', '.join(item['evidence_ids'][:3])}]"
        )

    lines += [
        "",
        f"## Dual-Sided Owner Verification Queue ({len(report['owner_questions'])} Phase 5 questions)",
    ]
    if not report["owner_questions"]:
        lines.append("- None emitted in Phase 5.")
    else:
        for q in report["owner_questions"][:10]:
            lines.append(
                f"- `{q['id']}` (finding `{q['finding_id']}`): {q['question_text']} "
                f"[supporting: {', '.join(q['supporting_evidence_ids'][:3])}]"
            )

    integ = report["integrations"]
    lines += [
        "",
        "## Enterprise Integrations & Compliance Exports",
        f"- Deliveries recorded: `{integ['counts']}`",
        f"- OASIS SARIF 2.1.0 (DefectDojo): `{integ['sarif_path']}`",
        f"- SIEM CEF / NDJSON: `{integ['cef_path']}`",
        f"- Compliance Audit Pack (RBI / PCI DSS v4.0.1 / CERT-In 6h): "
        f"`{report['compliance'].get('export_paths', {}).get('markdown', 'in-memory')}`",
    ]
    return "\n".join(lines) + "\n"


def run_phase5(
    conn: sqlite3.Connection,
    scan_id: str,
    *,
    input_scan_ids: Optional[Sequence[str]] = None,
    ai: Optional[LocalAI] = None,
    ai_mode: str = "auto",
    config: Optional[Phase5Config] = None,
    brief_path: Optional[Path] = None,
) -> dict[str, Any]:
    cfg = config or Phase5Config.from_env()
    guardrail = DualScopeGuardrail(policy_path=cfg.policy_path)
    scope_status = guardrail.resolve_scan_scope(conn, scan_id)

    guardrail.enforce(
        conn,
        scan_id=scan_id,
        scope_id=scope_status.scope_id,
        action_type="offline_prioritize",
        target=f"scan:{scan_id}",
        module_name="phase5.pipeline",
    )

    local_ai = ai if ai is not None else load_local_ai(mode=ai_mode)

    findings = score_all_findings(
        conn,
        scan_id=scan_id,
        scope_id=scope_status.scope_id,
        scope_mode=scope_status.scope_mode,
        input_scan_ids=input_scan_ids,
    )

    playbooks: dict[str, dict[str, Any]] = {}
    llm_used = 0
    for f in findings:
        use_llm = (
            cfg.enable_llm_playbooks
            and llm_used < cfg.max_llm_playbooks
            and (f.ssvc_decision in ("Act", "Attend") or f.status == "owner_review")
        )
        pb = build_remediation_playbook(f, ai=local_ai, enable_llm=use_llm)
        if pb.get("tailored_by_llm"):
            llm_used += 1
        playbooks[f.id] = pb

    _persist_prioritized_findings(conn, findings, playbooks)

    owner_questions: list[dict[str, Any]] = []
    oq_findings = [f for f in findings if f.status == "owner_review"]
    if oq_findings:
        guardrail.enforce(
            conn,
            scan_id=scan_id,
            scope_id=scope_status.scope_id,
            action_type="owner_question_emit",
            target=f"scan:{scan_id}",
            module_name="phase5.playbooks",
        )
        for f in oq_findings:
            owner_questions.append(
                build_owner_question(
                    f,
                    ai=local_ai,
                    enable_llm=cfg.enable_llm_playbooks,
                )
            )
        _persist_owner_questions(conn, scan_id, owner_questions)

    integrations = dispatch_integrations(
        conn,
        scan_id=scan_id,
        scope_id=scope_status.scope_id,
        findings=findings,
        playbooks=playbooks,
        guardrail=guardrail,
        config=cfg,
        export_dir=cfg.export_dir,
    )

    guardrail.enforce(
        conn,
        scan_id=scan_id,
        scope_id=scope_status.scope_id,
        action_type="export_compliance",
        target=f"compliance:{scan_id}",
        module_name="phase5.compliance",
    )
    compliance = build_compliance_packs(
        conn,
        scan_id=scan_id,
        scope_id=scope_status.scope_id,
        scope_mode=scope_status.scope_mode,
        findings=findings,
        input_scan_ids=input_scan_ids,
        export_dir=cfg.export_dir,
    )

    ssvc_counts = {"Act": 0, "Attend": 0, "Track*": 0, "Track": 0}
    type_counts: dict[str, int] = {}
    for f in findings:
        ssvc_counts[f.ssvc_decision] = ssvc_counts.get(f.ssvc_decision, 0) + 1
        type_counts[f.finding_type] = type_counts.get(f.finding_type, 0) + 1

    blast_radius_index = round(
        sum(f.composite_score for f in findings if f.ssvc_decision in ("Act", "Attend")),
        2,
    )

    report = {
        "scan_id": scan_id,
        "scope_id": scope_status.scope_id,
        "scope_mode": scope_status.scope_mode,
        "policy": {
            "allow_active_probes": scope_status.allow_active_probes,
            "allow_live_ticketing": scope_status.allow_live_ticketing,
            "policy_sha256": scope_status.policy_sha256,
        },
        "total_findings": len(findings),
        "ssvc_counts": ssvc_counts,
        "finding_type_counts": type_counts,
        "blast_radius_index": blast_radius_index,
        "llm_tailored_playbooks": llm_used,
        "owner_questions_emitted": len(owner_questions),
        "owner_questions": owner_questions,
        "top_findings": [
            {
                "id": f.id,
                "finding_type": f.finding_type,
                "source_finding_id": f.source_finding_id,
                "asset_id": f.asset_id,
                "asset_key": f.asset_key,
                "title": f.title,
                "composite_score": f.composite_score,
                "ssvc_decision": f.ssvc_decision,
                "sla": f.sla,
                "status": f.status,
                "affected_journeys": list(f.breakdown.affected_journeys),
                "score_breakdown": f.breakdown.to_dict(),
                "evidence_ids": list(f.evidence_ids),
                "tailored_by_llm": bool(playbooks[f.id].get("tailored_by_llm")),
            }
            for f in findings[:25]
        ],
        "integrations": {
            "counts": integrations["counts"],
            "sarif_path": integrations["sarif_path"],
            "cef_path": integrations["cef_path"],
            "ndjson_path": integrations["ndjson_path"],
            "ticket_outbox_path": integrations["ticket_outbox_path"],
        },
        "compliance": {
            "rbi_summary": compliance["rbi_it_outsourcing"]["summary"],
            "pci_summary": compliance["pci_dss_v4_0_1"]["summary"],
            "cert_in_summary": compliance["cert_in_6h_brief"]["summary"],
            "export_paths": compliance.get("export_paths", {}),
        },
        "ai_status": local_ai.status(),
        "executed_at": utc_now_iso(),
    }

    brief_md = render_phase5_brief(report)
    report["brief"] = brief_md
    if brief_path is not None:
        bp = Path(brief_path)
        bp.parent.mkdir(parents=True, exist_ok=True)
        bp.write_text(brief_md, encoding="utf-8")

    return report
