"""Configuration and target benchmark thresholds for Mirage Phase 6."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

DEFAULT_EXPORT_DIR = Path("data/phase6_exports")
DATASET_VERSION = "mirage-gt-v1.0.0"

# Target engineering benchmarks from Mirage Phase 6 specification
BENCHMARK_TARGETS: dict[str, dict[str, object]] = {
    "precision": {"op": ">=", "target": 0.90, "label": "Precision >= 0.90 on Confirmed/Act"},
    "recall": {"op": ">=", "target": 0.85, "label": "Recall >= 0.85 on seeded test cases"},
    "fpr": {"op": "<", "target": 0.05, "label": "FPR < 5% on CONFIRMED_AFFECTED"},
    "fnr": {"op": "<", "target": 0.15, "label": "FNR < 15% on seeded critical issues"},
    "coverage_ratio": {"op": ">=", "target": 0.80, "label": "Coverage >= 80% multi-source corroborated"},
    "freshness_p50_hrs": {"op": "<=", "target": 168.0, "label": "Median capture age <= 7 days (168h)"},
    "freshness_feed_p50_hrs": {"op": "<=", "target": 24.0, "label": "KEV/EPSS/CTI median age <= 24h"},
    "citation_grounding_rate": {"op": ">=", "target": 1.0, "label": "100% valid SQLite evidence_id citations"},
    "brier_score": {"op": "<=", "target": 0.12, "label": "Brier score <= 0.12"},
    "wall_clock_sec": {"op": "<=", "target": 480.0, "label": "Full passive sweep <= 8 min"},
    "peak_ram_mb": {"op": "<=", "target": 6500.0, "label": "Peak RSS RAM <= 6.5 GB"},
    "mttt_reduction_pct": {"op": ">=", "target": 50.0, "label": "Median Time-to-Triage >= 50% faster"},
    "sus_score": {"op": ">=", "target": 80.0, "label": "Analyst SUS score >= 80"},
}

CAPTURE_SLA_HOURS = 7.0 * 24.0   # 168 hours (7 days)
FEED_SLA_HOURS = 24.0            # 24 hours (KEV / EPSS / CTI feeds)

FEED_SOURCE_GROUPS = frozenset({"vuln_db", "cti_feed", "epss_kev"})


@dataclass(frozen=True)
class Phase6Config:
    export_dir: Path = DEFAULT_EXPORT_DIR
    policy_path: Optional[Path] = None
    dataset_version: str = DATASET_VERSION
    capture_sla_hours: float = CAPTURE_SLA_HOURS
    feed_sla_hours: float = FEED_SLA_HOURS
    run_sandbox_demo_in_track_a: bool = True
    benchmark_llm_tps: bool = True
