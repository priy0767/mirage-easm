"""CLI:  python -m phase3 --scan-id SCAN [--db data/mirage.db] [--cache-dir data/replay_cache]"""
import argparse
import json
import sys
from pathlib import Path

from core.local_ai import load_local_ai
from db import DEFAULT_DB_PATH, PROJECT_ROOT, open_db
from phase3.pipeline import run_phase3


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m phase3", description="Mirage Phase 3: ecosystem correlation")
    ap.add_argument("--scan-id", required=True)
    ap.add_argument("--input-scan-id", action="append", help="scan(s) holding Phase 1/2 evidence (default: --scan-id)")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--cache-dir", default=str(PROJECT_ROOT / "data" / "replay_cache"))
    ap.add_argument("--ai", choices=["auto", "live", "mock"], default=None)
    ap.add_argument("--brief", help="write the executive brief (markdown) to this path")
    args = ap.parse_args(argv)
    report = run_phase3(open_db(args.db), args.scan_id, input_scan_ids=args.input_scan_id,
                        cache_dir=args.cache_dir, ai=load_local_ai(args.ai))
    if args.brief:
        Path(args.brief).write_text(report.brief, encoding="utf-8")
    print(json.dumps(report.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
