"""Mirage Phase 1 — Seed-to-Inventory Passive Discovery.

Entry point:
    from phase1 import run_phase1, Phase1Config, Phase1Report
"""
from __future__ import annotations

from phase1.config import Phase1Config
from phase1.pipeline import Phase1Report, run_phase1

__all__ = ["Phase1Config", "Phase1Report", "run_phase1"]
