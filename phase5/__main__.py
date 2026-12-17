"""CLI entry point for Mirage Phase 5 — Prioritize & Operationalize.

Examples:
    # 1. Read-only deterministic prioritization + local Qwen3-4B playbooks on real AU Bank scan:
    python -m phase5 --scan-id au-live-02 --ai live --brief data\au_phase5_brief.md --export-dir data\phase5_exports

    # 2. Run sanctioned Mock Bank Sandbox closed-loop demo (Before -> Patch -> Rescan -> Ticket Close):
    python -m phase5 --closed-loop-demo --ai live --export-dir data\sandbox_demo

    # 3. Start the Dual-Scope Phase 5 FastAPI server (for Phase 6 React dashboard):
    python -m phase5 --serve --port 8000
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Optional

from core.local_ai import load_local_ai
from db import DEFAULT_DB_PATH, open_db
from phase5.config import DEFAULT_EXPORT_DIR, DEFAULT_SANDBOX_TARGET, Phase5Config
from phase5.pipeline import run_phase5
from phase5.sandbox import run_closed_loop_demo


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m phase5",
        description="Mirage Phase 5 — Prioritize & Operationalize (Dual-Scope CISA SSVC + Playbooks + ITSM/SARIF/Compliance)",
    )
    ap.add_argument("--scan-id", help="Existing scan_id to prioritize (e.g., au-live-02)")
    ap.add_argument("--input-scan-id", action="append", help="Additional prior scan_id(s) to pull Phase 1-4 data from")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--export-dir", default=str(DEFAULT_EXPORT_DIR))
    ap.add_argument("--ai", choices=["auto", "live", "mock"], default="auto")
    ap.add_argument("--max-llm-playbooks", type=int, default=12)
    ap.add_argument("--no-llm-playbooks", action="store_true", help="Use deterministic playbook templates only")
    ap.add_argument("--live-dispatch", action="store_true", help="Attempt live ITSM/Slack ticket push (sandbox_operational only; hard-blocked on au_bank_real)")
    ap.add_argument("--brief", help="Write Phase 5 executive brief (Markdown) to this path")
    ap.add_argument("--closed-loop-demo", action="store_true", help="Run sanctioned Mock Bank Sandbox Before/After verification demo")
    ap.add_argument("--sandbox-target", default=DEFAULT_SANDBOX_TARGET)
    ap.add_argument("--try-live-http", action="store_true", help="Probe local sandbox target HTTP headers if running")
    ap.add_argument("--serve", action="store_true", help="Start FastAPI server on --host:--port")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args(argv)

    if args.serve:
        import uvicorn
        from phase5.api import create_phase5_app
        app = create_phase5_app(db_path=args.db, export_dir=Path(args.export_dir))
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    conn = open_db(args.db)
    try:
        if args.closed_loop_demo:
            ai = load_local_ai(mode=args.ai)
            result = run_closed_loop_demo(
                conn,
                target=args.sandbox_target,
                ai=ai,
                export_dir=Path(args.export_dir),
                try_live_http=args.try_live_http,
            )
            print(json.dumps(result, indent=2))
            return 0

        if not args.scan_id:
            ap.error("--scan-id is required unless --closed-loop-demo or --serve is passed")

        cfg = Phase5Config.from_env(
            export_dir=Path(args.export_dir),
            live_dispatch=args.live_dispatch,
            max_llm_playbooks=args.max_llm_playbooks,
            enable_llm_playbooks=not args.no_llm_playbooks,
        )
        ai = load_local_ai(mode=args.ai)
        report = run_phase5(
            conn,
            args.scan_id,
            input_scan_ids=args.input_scan_id,
            ai=ai,
            config=cfg,
            brief_path=Path(args.brief) if args.brief else None,
        )
        print(json.dumps(report, indent=2))
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
