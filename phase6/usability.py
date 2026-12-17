"""Analyst Usability Trial Harness — Median Time-to-Triage (MTTT) & SUS Score.

Computes standard System Usability Scale (SUS, Brooke 1996, range 0–100) and
Median Time-to-Triage (MTTT) reduction comparing raw scanner tables vs. Mirage's
SSVC queue, evidence drawer, and dual-sided Owner Questions.

Accepts real recorded analyst trial JSON via `trial_data` / `--usability-input`, or
runs the built-in 6-scenario structured benchmark trial (explicitly tagged as
`trial_source="structured_rubric_simulation"` so simulated and live human trials are
never conflated).
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from statistics import median
from typing import Any, Optional, Sequence

from core.local_ai import LocalAI, load_local_ai
from core.policy_guard import utc_now_iso
from phase6.metrics import evaluate_target, persist_eval_run, profile_execution

DEFAULT_USABILITY_TRIAL: dict[str, Any] = {
    "trial_source": "structured_rubric_simulation",
    "dataset_version": "usability-rubric-v1.0",
    "scenarios": [
        {"scenario": "S1: Triage distro-backported OpenSSL CVE false alarm", "raw_table_sec": 420.0, "mirage_sec": 110.0},
        {"scenario": "S2: Trace NetBanking chokepoint vendor blast radius", "raw_table_sec": 540.0, "mirage_sec": 135.0},
        {"scenario": "S3: Filter 'AU' Australia dark-web noise collisions", "raw_table_sec": 360.0, "mirage_sec": 75.0},
        {"scenario": "S4: Verify PCI DSS 6.4.3 missing SRI on checkout script", "raw_table_sec": 310.0, "mirage_sec": 95.0},
        {"scenario": "S5: Draft CERT-In 6-hour evidence-cited SOC brief", "raw_table_sec": 600.0, "mirage_sec": 160.0},
        {"scenario": "S6: Resolve unverified ransomware claim via Owner Question", "raw_table_sec": 390.0, "mirage_sec": 120.0},
    ],
    # Standard 10-item SUS Likert scores (1..5): odd items positive (Q1,3,5,7,9), even items negative (Q2,4,6,8,10)
    "sus_responses": [
        [5, 2, 4, 2, 5, 2, 4, 2, 5, 2],
        [4, 2, 5, 1, 5, 2, 4, 2, 4, 2],
        [5, 1, 4, 2, 4, 2, 5, 2, 5, 1],
    ],
}


def compute_sus_score(responses: Sequence[Sequence[int]]) -> float:
    """Compute mean System Usability Scale (SUS) score in [0, 100]."""
    if not responses:
        return 0.0
    scores: list[float] = []
    for resp in responses:
        if len(resp) != 10:
            raise ValueError(f"Each SUS response must have exactly 10 items (got {len(resp)})")
        total = 0
        for idx, val in enumerate(resp):
            v = int(val)
            if not (1 <= v <= 5):
                raise ValueError(f"SUS Likert item must be in 1..5 (got {v})")
            # 0-based: even indices are odd-numbered positive items (v - 1); odd indices are even-numbered negative items (5 - v)
            total += (v - 1) if (idx % 2 == 0) else (5 - v)
        scores.append(total * 2.5)
    return round(sum(scores) / len(scores), 2)


def run_usability_trial(
    conn: sqlite3.Connection,
    *,
    trial_data: Optional[dict[str, Any]] = None,
    trial_json_path: Optional[Path] = None,
    ai: Optional[LocalAI] = None,
    ai_mode: str = "mock",
) -> dict[str, Any]:
    """Compute MTTT reduction and SUS score and persist to eval_runs / eval_metrics."""
    if trial_data is not None:
        data = trial_data
    elif trial_json_path is not None:
        data = json.loads(Path(trial_json_path).read_text(encoding="utf-8"))
        data.setdefault("trial_source", "recorded_analyst_trial")
    else:
        data = DEFAULT_USABILITY_TRIAL

    local_ai = ai if ai is not None else load_local_ai(mode=ai_mode)

    with profile_execution() as prof:
        scenarios = data.get("scenarios") or []
        raw_times = [float(s["raw_table_sec"]) for s in scenarios]
        mirage_times = [float(s["mirage_sec"]) for s in scenarios]

        mttt_raw = round(float(median(raw_times)), 2) if raw_times else 0.0
        mttt_mirage = round(float(median(mirage_times)), 2) if mirage_times else 0.0
        reduction_pct = round(((mttt_raw - mttt_mirage) / mttt_raw * 100.0) if mttt_raw > 0 else 0.0, 2)
        sus = compute_sus_score(data.get("sus_responses") or [])

    metric_rows = [
        {
            "module": "phase5_ssvc",
            "metric_name": "mttt_reduction_pct",
            "metric_value": reduction_pct,
            "baseline_value": mttt_raw,
            "notes": f"MTTT raw={mttt_raw}s -> Mirage={mttt_mirage}s ({data.get('trial_source')})",
        },
        {
            "module": "phase5_ssvc",
            "metric_name": "sus_score",
            "metric_value": sus,
            "baseline_value": 68.0,  # Industry average SUS benchmark
            "notes": f"{len(data.get('sus_responses') or [])} respondents ({data.get('trial_source')})",
        },
    ]

    eval_run_id = persist_eval_run(
        conn,
        eval_mode="usability_trial",
        dataset_version=str(data.get("dataset_version", "usability-v1.0")),
        model_config=local_ai.status(),
        wall_clock_sec=prof.wall_clock_sec,
        peak_ram_mb=prof.peak_ram_mb,
        metrics=metric_rows,
    )

    return {
        "eval_run_id": eval_run_id,
        "eval_mode": "usability_trial",
        "trial_source": data.get("trial_source", "structured_rubric_simulation"),
        "scenario_count": len(scenarios),
        "mttt_raw_sec": mttt_raw,
        "mttt_mirage_sec": mttt_mirage,
        "mttt_reduction_pct": reduction_pct,
        "sus_score": sus,
        "targets_met": {
            "mttt_reduction_pct": evaluate_target("mttt_reduction_pct", reduction_pct),
            "sus_score": evaluate_target("sus_score", sus),
        },
        "scenarios": scenarios,
        "executed_at": utc_now_iso(),
    }
