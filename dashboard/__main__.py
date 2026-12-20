"""CLI entry point for Mirage Phase 1–6 Unified Full-Pipeline Server.

Usage:
    python -m dashboard --port 8000
"""
from __future__ import annotations

import argparse
from pathlib import Path

from db import DEFAULT_DB_PATH


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m dashboard", description="Mirage Phase 1–6 Full-Pipeline Server")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--frontend-dist", default="frontend/dist")
    args = ap.parse_args()

    import uvicorn
    from dashboard.api import create_dashboard_app

    app = create_dashboard_app(db_path=args.db, frontend_dist=Path(args.frontend_dist))
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
