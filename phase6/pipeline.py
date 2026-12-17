"""End-to-End Orchestrator for Mirage Phase 6 — Validate & Demonstrate."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Optional

from core.local_ai import LocalAI, load_local_ai
from core.policy_guard import utc_now_iso
from phase6.audit import run_track_b_audit
from phase6.benchmarks import run_track_a_benchmarks
from phase6.config import Phase6Config
from phase6.replay import export_replay_bundle
from phase6.usability import run_usability_trial


def render_phase6_report(report: dict[str, Any]) -> str:
    """Render an executive Markdown validation & demonstration report."""
    ta = report.get("track_a_benchmarks") or {}
    tb = report.get("track_b_passive_audit") or {}
    us = report.get("usability_trial") or {}
    rp = report.get("replay_bundle") or {}

    lines = [
        f"# Mirage Phase 6 Validation & Demonstration Report (`{report.get('scan_id', 'benchmark-only')}`)",
        "",
        f"- **Generated (UTC):** {report['executed_at']}",
        f"- **AI Engine:** mode=`{report['ai_status'].get('mode')}`, llm=`{report['ai_status'].get('llm')}`, is_mock=`{report['ai_status'].get('is_mock')}`",
        "",
    ]

    if ta:
        mods = ta["modules"]
        p2 = mods["phase2_cve"]
        p4 = mods["phase4_cti"]
        p5 = mods["phase5_ssvc"]
        cal = ta["overall_calibration"]
        lines += [
            "## Track A — Ground-Truth Sandbox Benchmarks (Zero Active Real-Bank Probing)",
            f"- **Eval Run ID:** `{ta['eval_run_id']}` (dataset `{ta['dataset_version']}`)",
            f"- **Phase 1 Ownership & Env:** Precision={mods['phase1_discovery']['precision']}, Recall={mods['phase1_discovery']['recall']}, Env Accuracy={mods['phase1_discovery']['environment_accuracy']}",
            f"- **Phase 2 CVE (Mirage vs. Naive Baseline):** Precision={p2['mirage']['precision']} (naive {p2['naive_baseline']['precision']}), Recall={p2['mirage']['recall']}, FPR={p2['mirage']['fpr']} (naive {p2['naive_baseline']['fpr']}, **{p2['fp_reduction_pct']}% FP reduction**), FNR={p2['mirage']['fnr']}",
            f"- **Phase 3 Vendor & Script Recovery:** Role Precision={mods['phase3_graph']['vendor_role_precision']}, Recall={mods['phase3_graph']['recall']}, FNR={mods['phase3_graph']['fnr']}",
            f"- **Phase 4 'AU' Noise Filtering:** Precision={p4['mirage']['precision']} (naive {p4['naive_baseline']['precision']}), FPR={p4['mirage']['fpr']} (naive {p4['naive_baseline']['fpr']}, **{p4['noise_reduction_pct']}% noise reduction**)",
            f"- **Phase 5 SSVC `Act`:** Precision={p5['precision']}, Recall={p5['recall']}, Conflicts leaked to `Act`={p5['conflicts_leaked_to_act']}",
            f"- **Probability Calibration:** Brier Score=**{cal['brier_score']}** (target <= 0.12, backend=`{cal['backend']}`, ECE={cal['ece']})",
            f"- **All Track A Targets Met:** `{ta['all_targets_met']}`",
            "",
        ]

    if tb:
        cov = tb["coverage"]
        fr = tb["freshness"]
        gnd = tb["grounding"]
        perf = tb["performance"]
        pol = cov["policy_compliance_proof"]
        lines += [
            f"## Track B — Real AU Bank Passive Telemetry Audit (`{tb['scan_id']}`)",
            f"- **Eval Run ID:** `{tb['eval_run_id']}` (`{tb['scope_id']}` / `{tb['scope_mode']}`)",
            f"- **Zero Active Packets Proof:** `zero_active_packets_proven={pol['zero_active_packets_proven']}` (`{pol['total_audit_log_entries']}` audit rows, `{pol['blocked_policy_attempts_logged']}` blocked attempts)",
            f"- **Surface Coverage:** `{cov['bank_fqdns_corroborated_ge2_groups']}/{cov['bank_fqdns_discovered']}` bank FQDNs corroborated by >=2 independent source groups (`coverage_ratio={cov['coverage_ratio']}`); dual-apex={cov['dual_apex_breakdown']}; vendors={cov['vendors']}",
            f"- **Freshness SLA:** Capture p50={fr['capture_p50_hours']}h / p95={fr['capture_p95_hours']}h (SLA <= {fr['capture_sla_hours']}h); Feed p50={fr['feed_p50_hours']}h / p95={fr['feed_p95_hours']}h (SLA <= {fr['feed_sla_hours']}h); stale={fr['stale_evidence_count']}",
            f"- **100% Evidence Grounding Audit:** `{gnd['valid_citations']}/{gnd['total_citations_checked']}` valid SQLite citations (`rate={gnd['citation_grounding_rate']}`, violations={gnd['violation_count']}, passed=`{gnd['passed_100pct_grounding']}`)",
            f"- **Performance Profile:** wall_clock={perf['wall_clock_sec']}s, peak_ram={perf['peak_ram_mb']} MB (`{perf['profiler_backend']}`), sqlite_size={perf['sqlite_size_mb']} MB, live_llm={perf['live_llm_throughput']}",
            "",
        ]

    if us:
        lines += [
            "## Analyst Usability Trial",
            f"- **Eval Run ID:** `{us['eval_run_id']}` (`{us['trial_source']}`)",
            f"- **Median Time-to-Triage (MTTT):** `{us['mttt_raw_sec']}s -> {us['mttt_mirage_sec']}s` (**{us['mttt_reduction_pct']}% faster**, target >= 50%)",
            f"- **SUS Score:** **{us['sus_score']}/100** (target >= 80)",
            "",
        ]

    if rp:
        lines += [
            "## Offline-Resilient Judge Demo Harness",
            f"- **Replay Bundle:** `{rp['bundle_path']}` (SHA-256 `{rp['bundle_sha256'][:16]}...`)",
            f"- **5-Minute Judge Runbook:** `{rp['runbook_path']}`",
            "",
        ]

    return "\n".join(lines)


def run_phase6(
    conn: sqlite3.Connection,
    *,
    scan_id: Optional[str] = None,
    ai: Optional[LocalAI] = None,
    ai_mode: str = "auto",
    config: Optional[Phase6Config] = None,
    db_path: Optional[Path | str] = None,
    usability_input: Optional[Path] = None,
    run_track_a: bool = True,
    run_track_b: bool = True,
    run_usability: bool = True,
    export_replay: bool = True,
    brief_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Run Mirage Phase 6 validation tracks, persist audit rows, and emit offline replay artifacts."""
    cfg = config or Phase6Config()
    out_dir = Path(cfg.export_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    local_ai = ai if ai is not None else load_local_ai(mode=ai_mode)

    track_a = (
        run_track_a_benchmarks(conn, ai=local_ai, config=cfg, export_dir=out_dir)
        if run_track_a else None
    )
    track_b = (
        run_track_b_audit(conn, scan_id=scan_id, ai=local_ai, config=cfg, db_path=db_path)
        if (run_track_b and scan_id) else None
    )
    usability = (
        run_usability_trial(conn, trial_json_path=usability_input, ai=local_ai)
        if run_usability else None
    )
    replay_info = (
        export_replay_bundle(
            conn,
            scan_id=scan_id,
            export_dir=out_dir,
            track_a=track_a,
            track_b=track_b,
            usability=usability,
        )
        if (export_replay and scan_id) else None
    )

    report = {
        "scan_id": scan_id,
        "track_a_benchmarks": track_a,
        "track_b_passive_audit": track_b,
        "usability_trial": usability,
        "replay_bundle": replay_info,
        "ai_status": local_ai.status(),
        "executed_at": utc_now_iso(),
    }

    report_md = render_phase6_report(report)
    report["report_markdown"] = report_md
    (out_dir / f"{scan_id or 'benchmark'}_phase6_validation.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    if brief_path is not None:
        bp = Path(brief_path)
        bp.parent.mkdir(parents=True, exist_ok=True)
        bp.write_text(report_md, encoding="utf-8")

    return report
