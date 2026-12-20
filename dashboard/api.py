"""Unified FastAPI Server (v5) — Phase 1–6 Dashboards, Enterprise RBAC, Guardrail #1 & AI Analyst."""
from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel

from core.policy_guard import utc_now_iso
from dashboard.chatbot import answer_mirage_chat
from dashboard.live_scanner import (
    ScanJobManager,
    get_ai_runtime_status,
    get_configured_connectors,
    probe_live_ai,
)
from dashboard.queries import (
    get_evidence_detail,
    get_phase1_dashboard,
    get_phase2_dashboard,
    get_phase3_dashboard,
    get_phase4_dashboard,
    get_phase5_dashboard,
    get_phase6_dashboard,
    list_scans,
)
from dashboard.rbac import (
    RBAC_ROLES,
    RBACDeniedError,
    ScopeAuthorizationError,
    enforce_rbac,
    ensure_v5_tables,
    get_authorized_domains,
    log_governance_event,
)
from db import DEFAULT_DB_PATH, open_db
from phase6.api import create_mirage_app

try:
    from fastapi import Header, HTTPException, Request
    from fastapi.responses import FileResponse, JSONResponse
    from fastapi.staticfiles import StaticFiles
except ImportError:  # pragma: no cover
    Header = lambda default=None: default  # type: ignore[assignment]
    HTTPException = Exception  # type: ignore[assignment]
    Request = Any  # type: ignore[assignment]
    FileResponse = None  # type: ignore[assignment]
    JSONResponse = None  # type: ignore[assignment]
    StaticFiles = None  # type: ignore[assignment]


class LiveScanRequest(BaseModel):
    target_domain: str = "au.bank.in"
    pipeline_mode: str = "any_domain"
    phases: list[int] = [1, 2, 3, 4, 5, 6]
    ai_mode: str = "auto"
    replay_mode: bool = False
    run_track_a: bool = False
    authorized_attestation: bool = True
    allow_custom_authorized: bool = False
    scan_id: Optional[str] = None
    llama_url: Optional[str] = None


class AIProbeRequest(BaseModel):
    sample_text: str = "Exposed Apache httpd 2.4.52 on netbanking.au.bank.in with CVE-2023-25690 and unverified Scarlettgroup leak claim"
    llama_url: Optional[str] = None


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    scan_id: str
    question: str
    history: list[ChatMessage] = []
    llama_url: Optional[str] = None


class VendorStatusUpdateRequest(BaseModel):
    remediation_status: str  # monitoring | review_required | remediation_requested | mitigated
    remediation_notes: Optional[str] = None


def create_dashboard_app(
    *,
    db_path: Path | str = DEFAULT_DB_PATH,
    policy_path: Optional[Path] = None,
    export_dir: Optional[Path] = None,
    frontend_dist: Optional[Path] = None,
) -> Any:
    out_dir = Path(export_dir or Path("data/phase6_exports"))
    app = create_mirage_app(db_path=db_path, policy_path=policy_path, export_dir=out_dir)
    job_mgr = ScanJobManager(db_path=db_path, export_dir=out_dir)

    def _conn() -> sqlite3.Connection:
        c = open_db(db_path)
        ensure_v5_tables(c)
        return c

    # Real Enterprise RBAC middleware covering inherited Phase 5/6 mutating endpoints too!
    @app.middleware("http")
    async def rbac_governance_middleware(request: Request, call_next: Any) -> Any:
        if request.method == "POST":
            path = request.url.path
            role_hdr = request.headers.get("X-Mirage-Role", "SOC_ANALYST")
            perm: Optional[str] = None
            if path.endswith("/owner-questions/resolve") or "/owner-questions/" in path:
                perm = "resolve_owner_question"
            elif path == "/api/v1/sandbox/closed-loop-demo":
                perm = "run_sandbox_remediation"
            elif path == "/api/v1/eval/run-benchmarks":
                perm = "run_benchmarks"
            if perm is not None:
                conn = _conn()
                try:
                    enforce_rbac(conn, role=role_hdr, permission=perm, target=path, scan_id="governance")
                except RBACDeniedError as exc:
                    return JSONResponse(status_code=403, content={"detail": exc.detail, "role": exc.role, "required_permission": exc.permission})
                finally:
                    conn.close()
        return await call_next(request)

    @app.get("/api/v1/rbac/roles")
    def api_rbac_roles() -> dict[str, Any]:
        return {
            "roles": {
                k: {"label": v["label"], "permissions": sorted(v["permissions"]), "description": v["description"]}
                for k, v in RBAC_ROLES.items()
            },
            "authorized_domains": get_authorized_domains(),
        }

    @app.get("/api/v1/scans")
    def api_list_scans() -> dict[str, Any]:
        conn = _conn()
        try:
            scans = list_scans(conn)
            return {"count": len(scans), "scans": scans}
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/phase1")
    def api_phase1(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return get_phase1_dashboard(conn, scan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/phase2")
    def api_phase2(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return get_phase2_dashboard(conn, scan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/phase3")
    def api_phase3(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return get_phase3_dashboard(conn, scan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.post("/api/v1/scans/{scan_id}/vendors/{vendor_id}/status")
    def api_update_vendor_status(
        scan_id: str,
        vendor_id: str,
        req: VendorStatusUpdateRequest,
        x_mirage_role: Optional[str] = Header(default="SOC_ANALYST"),
    ) -> dict[str, Any]:
        valid_statuses = {"monitoring", "review_required", "remediation_requested", "mitigated"}
        if req.remediation_status not in valid_statuses:
            raise HTTPException(status_code=400, detail=f"Invalid status; choose one of {sorted(valid_statuses)}")
        conn = _conn()
        try:
            role = enforce_rbac(conn, role=x_mirage_role, permission="update_vendor_status", target=f"vendor:{vendor_id}", scan_id=scan_id)
            vrow = conn.execute("SELECT vendor_domain, category FROM vendors WHERE id = ? AND scan_id = ?", (vendor_id, scan_id)).fetchone()
            if not vrow:
                raise HTTPException(status_code=404, detail=f"Vendor {vendor_id!r} not found in scan {scan_id!r}")
            vdom, vcat = vrow[0], vrow[1]
            crit = "CRITICAL" if vcat in ("payment", "cdn_waf", "kyc", "cloud") else ("HIGH" if vcat in ("email", "saas") else "MEDIUM")
            now = utc_now_iso()
            va_id = "va_" + hashlib.sha256(f"{scan_id}:{vendor_id}".encode()).hexdigest()[:14]
            conn.execute(
                """
                INSERT INTO vendor_assessments (
                    id, scan_id, vendor_id, vendor_domain, business_criticality,
                    remediation_status, remediation_notes, updated_by_role, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id, vendor_id) DO UPDATE SET
                    remediation_status = excluded.remediation_status,
                    remediation_notes = excluded.remediation_notes,
                    updated_by_role = excluded.updated_by_role,
                    updated_at = excluded.updated_at
                """,
                (va_id, scan_id, vendor_id, vdom, crit, req.remediation_status, req.remediation_notes, role, now),
            )
            log_governance_event(
                conn, scan_id=scan_id, phase=3, module_name="vendor_scorecard",
                target=vdom, action_type="vendor_remediation_update", decision="ALLOWED",
                reason=f"Role {role} set vendor {vdom} status -> {req.remediation_status}",
            )
            conn.commit()
            return {"ok": True, "scan_id": scan_id, "vendor_id": vendor_id, "remediation_status": req.remediation_status, "updated_by_role": role}
        except RBACDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.detail) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/phase4")
    def api_phase4(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return get_phase4_dashboard(conn, scan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/phase5")
    def api_phase5(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return get_phase5_dashboard(conn, scan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/phase6")
    def api_phase6(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return get_phase6_dashboard(conn, scan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/evidence/{evidence_id}")
    def api_evidence(evidence_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return get_evidence_detail(conn, evidence_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/connectors")
    def api_connectors() -> dict[str, Any]:
        return get_configured_connectors()

    @app.get("/api/v1/ai/status")
    def api_ai_status(llama_url: Optional[str] = None) -> dict[str, Any]:
        return get_ai_runtime_status(llama_url=llama_url)

    @app.post("/api/v1/ai/probe")
    def api_ai_probe(req: AIProbeRequest) -> dict[str, Any]:
        return probe_live_ai(sample_text=req.sample_text, llama_url=req.llama_url)

    @app.post("/api/v1/chat")
    def api_chat(req: ChatRequest) -> dict[str, Any]:
        conn = _conn()
        try:
            return answer_mirage_chat(
                conn,
                scan_id=req.scan_id,
                question=req.question,
                history=[{"role": m.role, "content": m.content} for m in req.history],
                llama_url=req.llama_url,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/jobs")
    def api_list_jobs() -> dict[str, Any]:
        jobs = job_mgr.list_jobs()
        return {"count": len(jobs), "jobs": jobs}

    @app.post("/api/v1/jobs/scan")
    def api_start_scan(
        req: LiveScanRequest,
        x_mirage_role: Optional[str] = Header(default="SOC_ANALYST"),
    ) -> dict[str, Any]:
        conn = _conn()
        try:
            role = enforce_rbac(conn, role=x_mirage_role, permission="launch_passive_scan", target=req.target_domain)
        except RBACDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.detail) from exc
        finally:
            conn.close()

        try:
            return job_mgr.start_live_scan(
                target_domain=req.target_domain,
                pipeline_mode=req.pipeline_mode,
                phases=req.phases,
                ai_mode=req.ai_mode,
                replay_mode=req.replay_mode,
                run_track_a=req.run_track_a,
                authorized_attestation=req.authorized_attestation,
                allow_custom_authorized=req.allow_custom_authorized,
                role=role,
                scan_id=req.scan_id,
                llama_url=req.llama_url,
            )
        except ScopeAuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/jobs/{job_id}")
    def api_get_job(job_id: str) -> dict[str, Any]:
        job = job_mgr.get_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail=f"Job {job_id!r} not found")
        return job

    dist_dir = Path(frontend_dist or Path("frontend/dist"))
    if dist_dir.exists() and (dist_dir / "index.html").exists() and StaticFiles is not None and FileResponse is not None:
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

        @app.get("/")
        @app.get("/phase1")
        @app.get("/phase2")
        @app.get("/phase3")
        @app.get("/phase4")
        @app.get("/phase5")
        @app.get("/phase6")
        @app.get("/operations")
        @app.get("/assistant")
        def serve_spa() -> Any:
            return FileResponse(str(dist_dir / "index.html"))

    return app
