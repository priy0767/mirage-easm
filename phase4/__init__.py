"""Mirage Phase 4 — Threat Intelligence (100% Passive & Lawful).

Entry point:
    from phase4 import run_phase4, Phase4Config, Phase4Report
"""
from __future__ import annotations

from phase4.config import Phase4Config
from phase4.pipeline import Phase4Report, run_phase4
from phase4.providers import CTIProvider, CommunityCTIProvider

__all__ = [
    "CTIProvider",
    "CommunityCTIProvider",
    "Phase4Config",
    "Phase4Report",
    "run_phase4",
]
