"""CLI entry point for Mirage Phase 6 — Validate & Demonstrate.

Examples:
    # 1. Full Phase 6 validation (Track A Benchmarks + Track B AU Bank Audit + Usability + Offline Replay Pack):
    python -m phase6 --scan-id au-live-02 --ai live --brief data\au_phase6_report.md --export-dir data\phase6_exports

    # 2. Run Track A ground-truth sandbox benchmarks only:
    python -m phase6 --track-a-only --ai mock

    # 3. Verify an offline replay bundle (zero network calls):
    python -m phase6 --verify-bundle data\phase6_exports\au-live-02_replay_bundle.json

    # 4. Launch unified Phase 5 + Phase 6 FastAPI server:
    python -m phase6 --serve --port 8000
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Optional

from core.local_ai import load_local_ai
from db import DEFAULT_DB_PATH, open_db
from phase6.config import DEFAULT_EXPORT_DIR, Phase6Config
from phase6.pipeline import run_phase6
from phase6.replay import verify_replay_bundle


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m phase6",
        description="Mirage Phase 6 — Validate & Demonstrate (Track A Benchmarks, Track B Audit, Grounding, Calibration & Replay)",
    )
    ap.add_argument("--scan-id", help="Scan ID to audit for Track B & Replay Bundle (e.g., au-live-02)")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--export-dir", default=str(DEFAULT_EXPORT_DIR))
    ap.add_argument("--ai", choices=["auto", "live", "mock"], default="auto")
    ap.add_argument("--brief", help="Write Markdown validation report to this path")
    ap.add_argument("--usability-input", help="Optional recorded analyst usability trial JSON file")
    ap.add_argument("--track-a-only", action="store_true", help="Run Track A ground-truth benchmarks only")
    ap.add_argument("--track-b-only", action="store_true", help="Run Track B real-bank passive audit only")
    ap.add_argument("--skip-sandbox-demo", action="store_true", help="Skip closed-loop Mock Bank run during Track A")
    ap.add_argument("--verify-bundle", help="Verify an exported offline Snapshot Replay Bundle JSON file")
    ap.add_argument("--serve", action="store_true", help="Start unified Mirage Phase 5+6 FastAPI server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args(argv)

    if args.verify_bundle:
        res = verify_replay_bundle(args.verify_bundle)
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1

    if args.serve:
        import uvicorn
        from phase6.api import create_mirage_app
        app = create_mirage_app(db_path=args.db, export_dir=Path(args.export_dir))
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    if args.track_b_only and not args.scan_id:
        ap.error("--scan-id is required when --track-b-only is set")

    conn = open_db(args.db)
    try:
        cfg = Phase6Config(
            export_dir=Path(args.export_dir),
            run_sandbox_demo_in_track_a=not args.skip_sandbox_demo,
        )
        ai = load_local_ai(mode=args.ai)
        report = run_phase6(
            conn,
            scan_id=args.scan_id,
            ai=ai,
            config=cfg,
            db_path=args.db,
            usability_input=Path(args.usability_input) if args.usability_input else None,
            run_track_a=not args.track_b_only,
            run_track_b=bool(args.scan_id) and not args.track_a_only,
            run_usability=not args.track_a_only and not args.track_b_only,
            export_replay=bool(args.scan_id) and not args.track_a_only,
            brief_path=Path(args.brief) if args.brief else None,
        )
        print(json.dumps(report, indent=2))
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
