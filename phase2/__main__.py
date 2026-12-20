"""CLI entry point for Mirage Phase 2 (Tech Stack, CVE Belief Engine & Misconfigs).

Allows `python -m phase2 --scan-id <id> --ai live` just like Phases 1, 3, 4, 5, 6.
Auto-discovers the exact `run_phase2` / `run` signature inside `phase2/` so it works
seamlessly with your existing Phase 2 package without modifying your core Phase 2 logic.
"""
from __future__ import annotations

import argparse
import importlib
import inspect
import json
import os
import pkgutil
import sys
from pathlib import Path

import phase2
from db import DEFAULT_DB_PATH, open_db


def _find_runner():
    candidates = ["phase2.pipeline", "phase2.runner", "phase2.cli", "phase2"]
    candidates += [f"phase2.{m.name}" for m in pkgutil.iter_modules(phase2.__path__) if m.name != "__main__"]
    seen = set()
    for modname in candidates:
        if modname in seen:
            continue
        seen.add(modname)
        try:
            mod = importlib.import_module(modname)
        except Exception:
            continue
        for attr in ("run_phase2", "run_pipeline", "run"):
            fn = getattr(mod, attr, None)
            if callable(fn):
                return fn
    raise RuntimeError(f"No callable run_phase2/run found inside phase2/ ({[m.name for m in pkgutil.iter_modules(phase2.__path__)]})")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m phase2", description="Mirage Phase 2 CLI Runner")
    ap.add_argument("--scan-id", required=True)
    ap.add_argument("--scope", "--scope-id", dest="scope_id", default="au_bank_real")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--ai", dest="ai_mode", default="auto", choices=["auto", "live", "mock"])
    ap.add_argument("--replay", action="store_true", default=False)
    args = ap.parse_args(argv)

    os.environ["MIRAGE_AI_MODE"] = args.ai_mode
    fn = _find_runner()
    sig = inspect.signature(fn)

    conn = open_db(Path(args.db))
    try:
        kwargs = {}
        for pname, param in sig.parameters.items():
            if pname in ("conn", "db", "connection"):
                kwargs[pname] = conn
            elif pname == "db_path":
                kwargs[pname] = Path(args.db)
            elif pname == "scan_id":
                kwargs[pname] = args.scan_id
            elif pname in ("scope_id", "scope"):
                kwargs[pname] = args.scope_id
            elif pname in ("ai_mode", "mode"):
                kwargs[pname] = args.ai_mode
            elif pname in ("replay_mode", "replay"):
                kwargs[pname] = args.replay
            elif pname == "ai":
                from core.local_ai import load_local_ai
                kwargs[pname] = load_local_ai(mode=args.ai_mode)

        res = fn(**kwargs)
        print(json.dumps(res, indent=2, default=str))
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
