"""CLI entry point for Mirage Phase 4 — Passive Threat Intelligence.

Examples:
    # Run live passive Phase 4 enrichment on your existing real AU Bank scan (au-live-02):
    python -m phase4 --scan-id au-live-02 --ai auto --brief data\au_phase4_brief.md

    # Run 100% offline replay demo with bundled AU Bank CTI fixtures:
    python -m phase4 --scan-id au-p4-demo --replay --bundled-fixtures --brief data\au_phase4_demo_brief.md
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from core.local_ai import load_local_ai
from core.policy_guard import start_scan
from db import DEFAULT_DB_PATH, open_db
from phase4.config import DEFAULT_CACHE_DIR, Phase4Config
from phase4.fixtures import build_phase4_replay_fixtures
from phase4.pipeline import run_phase4


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m phase4", description="Mirage Phase 4 — Passive & Lawful Threat Intelligence")
    ap.add_argument("--scan-id", required=True)
    ap.add_argument("--input-scan-id", action="append", help="Prior scan_id(s) holding Phase 1-3 assets/vendors/graph (default: --scan-id)")
    ap.add_argument("--scope", default="au_bank_real", choices=["au_bank_real", "mock_bank_sandbox"])
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    ap.add_argument("--replay", action="store_true", help="Offline replay mode (zero live network calls)")
    ap.add_argument("--bundled-fixtures", action="store_true", help="Use bundled AU Bank Phase 4 CTI fixtures")
    ap.add_argument("--ai", choices=["auto", "live", "mock"], default="auto")
    ap.add_argument("--brief", help="Write evidence-cited SOC threat brief (Markdown) to this path")
    args = ap.parse_args(argv)

    conn = open_db(args.db)
    if not conn.execute("SELECT 1 FROM scans WHERE scan_id = ?", (args.scan_id,)).fetchone():
        start_scan(conn, args.scan_id, args.scope, replay_mode=args.replay)

    cfg = Phase4Config(
        cache_dir=Path(args.cache_dir),
        disable_rate_limit_sleep=bool(args.replay or args.bundled_fixtures),
    )
    ai = load_local_ai(mode=args.ai)
    fixtures = build_phase4_replay_fixtures() if args.bundled_fixtures else None

    report = run_phase4(
        conn,
        args.scan_id,
        input_scan_ids=args.input_scan_id,
        replay_mode=args.replay,
        config=cfg,
        ai=ai,
        fixtures=fixtures,
    )
    if args.brief:
        Path(args.brief).parent.mkdir(parents=True, exist_ok=True)
        Path(args.brief).write_text(report.brief, encoding="utf-8")

    print(json.dumps(report.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
