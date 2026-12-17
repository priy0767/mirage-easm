"""CLI entry point for Mirage Phase 1 passive discovery.

Examples:
    # Offline demo replay (zero network calls, uses bundled AU Bank dual-apex fixtures):
    python -m phase1 --scan-id au-demo-01 --scope au_bank_real --replay --bundled-fixtures

    # Live 100% passive discovery against real AU Small Finance Bank (au.bank.in + aubank.in):
    python -m phase1 --scan-id au-live-01 --scope au_bank_real

    # Emit reviewed strictly passive BBOT preset YAML:
    python -m phase1 --print-bbot-preset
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
from phase1.config import DEFAULT_CACHE_DIR, Phase1Config, bbot_passive_preset_yaml
from phase1.fixtures import build_au_bank_replay_fixtures
from phase1.pipeline import run_phase1


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m phase1", description="Mirage Phase 1 — Passive Seed-to-Inventory Discovery")
    ap.add_argument("--scan-id", default="p1-au-scan-001")
    ap.add_argument("--scope", default="au_bank_real", choices=["au_bank_real", "mock_bank_sandbox"])
    ap.add_argument("--seed", default=None, help="Optional primary seed domain override")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    ap.add_argument("--replay", action="store_true", help="Run offline from replay_cache / fixtures only (zero network)")
    ap.add_argument("--bundled-fixtures", action="store_true", help="Use bundled dual-apex AU Bank replay fixtures")
    ap.add_argument("--bbot-jsonl", default=None, help="Optional offline BBOT passive JSONL export to ingest")
    ap.add_argument("--ai-mode", default="auto", choices=["auto", "live", "mock"])
    ap.add_argument("--max-subdomains", type=int, default=80)
    ap.add_argument("--max-urlscan", type=int, default=25)
    ap.add_argument("--print-bbot-preset", action="store_true", help="Print strictly passive BBOT preset YAML and exit")
    args = ap.parse_args(argv)

    if args.print_bbot_preset:
        print(bbot_passive_preset_yaml(["au.bank.in", "aubank.in"]))
        return 0

    conn = open_db(args.db)
    exists = conn.execute("SELECT 1 FROM scans WHERE scan_id = ?", (args.scan_id,)).fetchone()
    if not exists:
        start_scan(conn, args.scan_id, args.scope, replay_mode=args.replay)

    cfg = Phase1Config(
        cache_dir=Path(args.cache_dir),
        max_subdomains=args.max_subdomains,
        max_urlscan_results=args.max_urlscan,
        bbot_jsonl_path=Path(args.bbot_jsonl) if args.bbot_jsonl else None,
        disable_rate_limit_sleep=bool(args.replay or args.bundled_fixtures),
    )
    ai = load_local_ai(mode=args.ai_mode)
    fixtures = build_au_bank_replay_fixtures() if args.bundled_fixtures else None

    report = run_phase1(
        args.scan_id,
        conn,
        replay_mode=args.replay,
        seed_domain=args.seed,
        config=cfg,
        ai=ai,
        fixtures=fixtures,
        mark_complete=True,
    )
    print(json.dumps(report.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
