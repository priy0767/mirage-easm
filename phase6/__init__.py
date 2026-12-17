"""Mirage Phase 6 — Validate & Demonstrate.

Provides two-track, bank-compliant validation and offline-resilient live demo packaging:
  * Track A — Ground-Truth Sandbox Benchmark (Precision, Recall, F1, FP taxonomy,
              FNR, Naive vs. Belief Engine comparison, Brier score & calibration)
  * Track B — Real AU Bank Passive Telemetry Audit (Dual-apex & multi-source coverage,
              freshness SLA p50/p95, 100% SQLite evidence grounding audit, psutil profiling)
  * Analyst Usability Trial Harness (MTTT reduction & SUS score)
  * Offline-Resilient Snapshot Replay Harness & 5-Minute Live Judge Demo Runbook
"""
from phase6.audit import run_grounding_audit, run_track_b_audit
from phase6.benchmarks import run_track_a_benchmarks
from phase6.config import Phase6Config
from phase6.pipeline import run_phase6
from phase6.replay import export_replay_bundle, verify_replay_bundle
from phase6.usability import run_usability_trial

__all__ = [
    "Phase6Config",
    "export_replay_bundle",
    "run_grounding_audit",
    "run_phase6",
    "run_track_a_benchmarks",
    "run_track_b_audit",
    "run_usability_trial",
    "verify_replay_bundle",
]
