"""FastAPI Operational Layer with Hard Dual-Scope Execution Guardrail.

Ready for direct consumption by the Phase 6 React + TypeScript Investigation Dashboard.
Hard-blocks active validation and live ticket pushes on `au_bank_real` (`HTTP 403`)
while logging every blocked attempt to `policy_audit_log`.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Optional

from pydantic import AliasChoices, BaseModel, Field

from db import DEFAULT_DB_PATH, open_db
from phase5.compliance import build_compliance_packs
from phase5.config import Phase5Config
from phase5.guardrail import DualScopeGuardrail, ScopeBoundaryViolation
from phase5.integrations import build_sarif_export, build_siem_cef_lines
from phase5.pipeline import run_phase5
from phase5.playbooks import resolve_owner_question
from phase5.sandbox import run_closed_loop_demo
from phase5.scoring import score_all_findings

try:
    from fastapi import FastAPI, HTTPException, Query
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import PlainTextResponse
except ImportError as _exc:  # pragma: no cover
    FastAPI = None  # type: ignore[assignment]
    HTTPException = Exception  # type: ignore[assignment]
    Query = None  # type: ignore[assignment]
    CORSMiddleware = None  # type: ignore[assignment]
    PlainTextResponse = None  # type: ignore[assignment]
    _FASTAPI_IMPORT_ERROR = _exc
else:
    _FASTAPI_IMPORT_ERROR = None


class OwnerQuestionResolveRequest(BaseModel):
    owner_response: str = Field(
        validation_alias=AliasChoices("owner_response", "response")
    )
    new_finding_status: Optional[str] = None


class DispatchRequest(BaseModel):
    live_dispatch: bool = False
    ai_mode: str = "mock"


class ActiveValidateRequest(BaseModel):
    target: str


class ClosedLoopDemoRequest(BaseModel):
    target: str = "127.0.0.1:8080"
    ai_mode: str = "mock"


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (list, dict)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def create_phase5_app(
    *,
    db_path: Path | str = DEFAULT_DB_PATH,
    policy_path: Optional[Path] = None,
    export_dir: Optional[Path] = None,
) -> Any:
    if FastAPI is None:  # pragma: no cover
        raise RuntimeError(
            f"FastAPI is not installed ({_FASTAPI_IMPORT_ERROR}). Run: pip install fastapi uvicorn"
        )

    app = FastAPI(title="Mirage Phase 5 — Prioritize & Operationalize API", version="1.0.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:3000"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    guardrail = DualScopeGuardrail(policy_path=policy_path)

    def _conn() -> sqlite3.Connection:
        return open_db(db_path)

    @app.get("/api/v1/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "service": "mirage-phase5", "db_path": str(db_path)}

    @app.get("/api/v1/scans/{scan_id}/policy")
    def get_scan_policy(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            st = guardrail.resolve_scan_scope(conn, scan_id)
            return {
                "scan_id": scan_id,
                "scope_id": st.scope_id,
                "scope_mode": st.scope_mode,
                "allow_active_probes": st.allow_active_probes,
                "allow_live_ticketing": st.allow_live_ticketing,
                "allowed_phases": list(st.allowed_phases),
                "allowed_targets": list(st.allowed_targets),
                "policy_sha256": st.policy_sha256,
            }
        except ScopeBoundaryViolation as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/prioritized")
    def list_prioritized(
        scan_id: str,
        ssvc_decision: Optional[str] = Query(default=None),
        finding_type: Optional[str] = Query(default=None),
        status: Optional[str] = Query(default=None),
    ) -> dict[str, Any]:
        conn = _conn()
        try:
            sql = (
                "SELECT id, scan_id, scope_mode, finding_type, source_finding_id, asset_id, "
                "composite_score, ssvc_decision, score_breakdown_json, remediation_playbook_json, "
                "status, evidence_ids FROM prioritized_findings WHERE scan_id = ?"
            )
            params: list[Any] = [scan_id]
            if ssvc_decision:
                sql += " AND ssvc_decision = ?"
                params.append(ssvc_decision)
            if finding_type:
                sql += " AND finding_type = ?"
                params.append(finding_type)
            if status:
                sql += " AND status = ?"
                params.append(status)
            sql += " ORDER BY composite_score DESC, id ASC"

            items = []
            for r in conn.execute(sql, params).fetchall():
                items.append({
                    "id": r[0], "scan_id": r[1], "scope_mode": r[2], "finding_type": r[3],
                    "source_finding_id": r[4], "asset_id": r[5], "composite_score": r[6],
                    "ssvc_decision": r[7], "score_breakdown": _parse_json(r[8], {}),
                    "remediation_playbook": _parse_json(r[9], None), "status": r[10],
                    "evidence_ids": _parse_json(r[11], []),
                })
            return {"scan_id": scan_id, "count": len(items), "findings": items}
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/owner-questions")
    def list_owner_questions(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            rows = conn.execute(
                "SELECT id, scan_id, finding_id, question_text, supporting_evidence_ids, "
                "opposing_evidence_ids, owner_response, resolved, updated_at "
                "FROM owner_questions WHERE scan_id = ? ORDER BY resolved ASC, updated_at DESC",
                (scan_id,),
            ).fetchall()
            items = [
                {
                    "id": r[0], "scan_id": r[1], "finding_id": r[2], "question_text": r[3],
                    "supporting_evidence_ids": _parse_json(r[4], []),
                    "opposing_evidence_ids": _parse_json(r[5], []),
                    "owner_response": r[6], "resolved": bool(r[7]), "updated_at": r[8],
                }
                for r in rows
            ]
            return {"scan_id": scan_id, "count": len(items), "owner_questions": items}
        finally:
            conn.close()

    @app.post("/api/v1/scans/{scan_id}/owner-questions/{question_id}/resolve")
    def resolve_question(scan_id: str, question_id: str, req: OwnerQuestionResolveRequest) -> dict[str, Any]:
        conn = _conn()
        try:
            st = guardrail.resolve_scan_scope(conn, scan_id)
            guardrail.enforce(
                conn, scan_id=scan_id, scope_id=st.scope_id,
                action_type="owner_question_resolve", target=question_id,
                module_name="phase5.api",
            )
            return resolve_owner_question(
                conn, question_id=question_id,
                owner_response=req.owner_response,
                new_finding_status=req.new_finding_status,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ScopeBoundaryViolation as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.post("/api/v1/scans/{scan_id}/dispatch")
    def dispatch_scan(scan_id: str, req: DispatchRequest) -> dict[str, Any]:
        conn = _conn()
        try:
            cfg = Phase5Config(
                export_dir=export_dir or Path("data/phase5_exports"),
                policy_path=policy_path,
                live_dispatch=req.live_dispatch,
                enable_llm_playbooks=(req.ai_mode != "mock"),
            )
            return run_phase5(conn, scan_id, ai_mode=req.ai_mode, config=cfg)
        except ScopeBoundaryViolation as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.post("/api/v1/scans/{scan_id}/active-validate")
    def active_validate(scan_id: str, req: ActiveValidateRequest) -> dict[str, Any]:
        conn = _conn()
        try:
            st = guardrail.resolve_scan_scope(conn, scan_id)
            guardrail.enforce(
                conn, scan_id=scan_id, scope_id=st.scope_id,
                action_type="active_validate", target=req.target,
                module_name="phase5.api",
            )
            return {
                "scan_id": scan_id,
                "scope_id": st.scope_id,
                "scope_mode": st.scope_mode,
                "target": req.target,
                "decision": "ALLOWED",
            }
        except ScopeBoundaryViolation as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/exports/sarif")
    def export_sarif(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            st = guardrail.resolve_scan_scope(conn, scan_id)
            findings = score_all_findings(conn, scan_id=scan_id, scope_id=st.scope_id, scope_mode=st.scope_mode)
            return build_sarif_export(scan_id, findings, {})
        except ScopeBoundaryViolation as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/exports/cef")
    def export_cef(scan_id: str) -> Any:
        conn = _conn()
        try:
            st = guardrail.resolve_scan_scope(conn, scan_id)
            findings = score_all_findings(conn, scan_id=scan_id, scope_id=st.scope_id, scope_mode=st.scope_mode)
            lines = build_siem_cef_lines(findings)
            return PlainTextResponse("\n".join(lines) + ("\n" if lines else ""))
        except ScopeBoundaryViolation as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/exports/compliance")
    def export_compliance(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            st = guardrail.resolve_scan_scope(conn, scan_id)
            findings = score_all_findings(conn, scan_id=scan_id, scope_id=st.scope_id, scope_mode=st.scope_mode)
            return build_compliance_packs(
                conn, scan_id=scan_id, scope_id=st.scope_id,
                scope_mode=st.scope_mode, findings=findings,
            )
        except ScopeBoundaryViolation as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.post("/api/v1/sandbox/closed-loop-demo")
    def sandbox_demo(req: Optional[ClosedLoopDemoRequest] = None) -> dict[str, Any]:
        req = req or ClosedLoopDemoRequest()
        conn = _conn()
        try:
            return run_closed_loop_demo(
                conn,
                target=req.target,
                ai_mode=req.ai_mode,
                export_dir=(export_dir or Path("data/sandbox_demo")),
                policy_path=policy_path,
            )
        except ScopeBoundaryViolation as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        finally:
            conn.close()

    return app