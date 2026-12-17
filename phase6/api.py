"""Unified FastAPI Backend combining Phase 5 Operational + Phase 6 Validation & Replay APIs."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel

from db import DEFAULT_DB_PATH, open_db
from phase5.api import create_phase5_app
from phase6.audit import run_grounding_audit, run_track_b_audit
from phase6.benchmarks import run_track_a_benchmarks
from phase6.config import DEFAULT_EXPORT_DIR, Phase6Config
from phase6.pipeline import run_phase6
from phase6.replay import _load_react_flow_graph, export_replay_bundle

try:
    from fastapi import HTTPException
except ImportError:  # pragma: no cover
    HTTPException = Exception  # type: ignore[assignment]


class BenchmarkRunRequest(BaseModel):
    ai_mode: str = "mock"
    run_sandbox_demo: bool = True


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (list, dict)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def create_mirage_app(
    *,
    db_path: Path | str = DEFAULT_DB_PATH,
    policy_path: Optional[Path] = None,
    export_dir: Optional[Path] = None,
) -> Any:
    """Create the full Mirage Phase 5 + Phase 6 FastAPI application."""
    out_dir = Path(export_dir or DEFAULT_EXPORT_DIR)
    app = create_phase5_app(db_path=db_path, policy_path=policy_path, export_dir=out_dir)

    def _conn() -> sqlite3.Connection:
        return open_db(db_path)

    @app.get("/api/v1/eval/runs")
    def list_eval_runs() -> dict[str, Any]:
        conn = _conn()
        try:
            runs = []
            for r in conn.execute(
                "SELECT id, eval_mode, dataset_version, model_config_json, wall_clock_sec, peak_ram_mb, executed_at "
                "FROM eval_runs ORDER BY executed_at DESC LIMIT 50"
            ).fetchall():
                metrics = [
                    {
                        "id": m[0], "module": m[1], "metric_name": m[2],
                        "metric_value": m[3], "baseline_value": m[4], "notes": m[5],
                    }
                    for m in conn.execute(
                        "SELECT id, module, metric_name, metric_value, baseline_value, notes "
                        "FROM eval_metrics WHERE eval_run_id = ? ORDER BY module, metric_name",
                        (r[0],),
                    ).fetchall()
                ]
                runs.append({
                    "id": r[0], "eval_mode": r[1], "dataset_version": r[2],
                    "model_config": _parse_json(r[3], {}),
                    "wall_clock_sec": r[4], "peak_ram_mb": r[5],
                    "executed_at": r[6], "metrics": metrics,
                })
            return {"count": len(runs), "eval_runs": runs}
        finally:
            conn.close()

    @app.post("/api/v1/eval/run-benchmarks")
    def trigger_track_a(req: BenchmarkRunRequest) -> dict[str, Any]:
        conn = _conn()
        try:
            cfg = Phase6Config(
                export_dir=out_dir,
                policy_path=policy_path,
                run_sandbox_demo_in_track_a=req.run_sandbox_demo,
            )
            return run_track_a_benchmarks(conn, ai_mode=req.ai_mode, config=cfg, export_dir=out_dir)
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/audit")
    def get_scan_audit(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return run_track_b_audit(
                conn,
                scan_id=scan_id,
                ai_mode="mock",
                config=Phase6Config(export_dir=out_dir, policy_path=policy_path, benchmark_llm_tps=False),
                db_path=db_path,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/grounding")
    def get_scan_grounding(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return run_grounding_audit(conn, scan_id=scan_id)
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/graph")
    def get_scan_graph(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            return {"scan_id": scan_id, **_load_react_flow_graph(conn, scan_id)}
        finally:
            conn.close()

    @app.get("/api/v1/scans/{scan_id}/replay-bundle")
    def get_replay_bundle(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            info = export_replay_bundle(conn, scan_id=scan_id, export_dir=out_dir)
            return json.loads(Path(info["bundle_path"]).read_text(encoding="utf-8"))
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    @app.post("/api/v1/scans/{scan_id}/validate")
    def validate_full(scan_id: str) -> dict[str, Any]:
        conn = _conn()
        try:
            cfg = Phase6Config(export_dir=out_dir, policy_path=policy_path, benchmark_llm_tps=False)
            return run_phase6(conn, scan_id=scan_id, ai_mode="mock", config=cfg, db_path=db_path)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            conn.close()

    return app
