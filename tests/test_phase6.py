"""Comprehensive test suite for Mirage Phase 6 — Validate & Demonstrate."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from core.policy_guard import start_scan, utc_now_iso
from db import open_db
from phase5.config import Phase5Config
from phase5.pipeline import run_phase5
from phase6.audit import run_grounding_audit, run_track_b_audit
from phase6.benchmarks import run_track_a_benchmarks
from phase6.config import Phase6Config
from phase6.metrics import compute_brier_score, compute_calibration_curve, compute_classification_metrics
from phase6.pipeline import run_phase6
from phase6.replay import export_replay_bundle, verify_replay_bundle
from phase6.usability import compute_sus_score, run_usability_trial


def _ev_id(seed: str) -> str:
    return "ev_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def _seed_au_passive_scan(conn: sqlite3.Connection, scan_id: str = "au-p6-audit") -> dict[str, str]:
    """Seed realistic multi-source passive AU Bank scan data for Track B auditing."""
    now_dt = datetime.now(timezone.utc)
    now = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh_2h = (now_dt - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale_10d = (now_dt - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

    start_scan(conn, scan_id, "au_bank_real", replay_mode=True)

    a1 = hashlib.sha256(b"au_bank_real:fqdn:au.bank.in").hexdigest()[:16]
    a2 = hashlib.sha256(b"au_bank_real:fqdn:aubank.in").hexdigest()[:16]
    a3 = hashlib.sha256(b"au_bank_real:fqdn:netbanking.au.bank.in").hexdigest()[:16]
    for aid, host, apex, env in [
        (a1, "au.bank.in", "au.bank.in", "prod"),
        (a2, "aubank.in", "aubank.in", "legacy"),
        (a3, "netbanking.au.bank.in", "au.bank.in", "prod"),
    ]:
        conn.execute(
            "INSERT INTO assets VALUES (?, 'au_bank_real', 'fqdn', ?, ?, 'CONFIRMED_OWNED', ?, ?, ?)",
            (aid, host, apex, env, now, now),
        )

    # Multi-source evidence (>=2 independent source_groups per bank FQDN) + 1 stale capture
    ev_rows = [
        (_ev_id("a1-ct"), a1, "certspotter", "ct_logs", fresh_2h),
        (_ev_id("a1-dns"), a1, "dnspython", "dns_records", fresh_2h),
        (_ev_id("a2-ct"), a2, "certspotter", "ct_logs", fresh_2h),
        (_ev_id("a2-url"), a2, "urlscan", "urlscan_render", stale_10d),
        (_ev_id("a3-ct"), a3, "certspotter", "ct_logs", fresh_2h),
        (_ev_id("a3-dns"), a3, "dnspython", "dns_records", fresh_2h),
        (_ev_id("a3-vuln"), a3, "grype", "vuln_db", fresh_2h),
        (_ev_id("a1-cti"), a1, "otx", "cti_feed", fresh_2h),
    ]
    for eid, aid, src, grp, obs in ev_rows:
        h = hashlib.sha256(eid.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (eid, scan_id, aid, src, grp, f"https://passive.test/{eid}", obs, now, h, json.dumps({"ok": True})),
        )

    conn.execute(
        "INSERT INTO asset_aliases VALUES (?, ?, 'migrated_to', ?)",
        (a2, a1, _ev_id("a1-dns")),
    )
    conn.execute(
        "INSERT INTO technologies VALUES ('t1', ?, ?, 'jQuery', NULL, 'pkg:npm/jquery@3.4.1', '3.4.1', NULL, 'retirejs', 0.95, ?)",
        (scan_id, a3, json.dumps([_ev_id("a3-vuln")])),
    )
    conn.execute(
        """
        INSERT INTO vulnerabilities VALUES (
            'v1', ?, ?, 't1', 'CVE-2020-11022', 'exact-direct-match',
            8.2, 0.72, 1, 'unfixed', '{}', 'CONFIRMED_AFFECTED', 0.92, 0.85, 0.96, 0.0, ?
        )
        """,
        (scan_id, a3, json.dumps([_ev_id("a3-vuln")])),
    )
    conn.execute(
        "INSERT INTO vendors VALUES ('vnd1', ?, 'zoho.in', 'Zoho', 3, 'email', ?, 'mx_record', ?, 0.90, ?)",
        (scan_id, a1, json.dumps(["au.bank.in", "zoho.in"]), json.dumps([_ev_id("a1-dns")])),
    )
    conn.execute(
        "INSERT INTO ioc_enrichments VALUES ('ioc1', ?, 'vendor_domain', 'vnd1', 'otx', 'zoho.in', 'phishing', 'SystemBC', ?, ?, 0.92, ?)",
        (scan_id, fresh_2h, fresh_2h, json.dumps([_ev_id("a1-cti")])),
    )
    conn.execute(
        "INSERT INTO darkweb_mentions VALUES ('dw1', ?, NULL, 'ransomware_live', 'au.bank.in', 'Scarlettgroup', 'ransomware_claim', 'UNVERIFIED_CLAIM', ?, 0.80, ?, ?)",
        (scan_id, json.dumps({"rationale": "unverified leak mention"}), now, json.dumps([_ev_id("a1-cti")])),
    )
    conn.commit()
    return {"a1": a1, "a2": a2, "a3": a3, "ev_valid": _ev_id("a3-vuln")}


def test_metrics_calibration_and_sus():
    cls = compute_classification_metrics([1, 1, 0, 0], [1, 1, 0, 0])
    assert cls.precision == 1.0
    assert cls.recall == 1.0
    assert cls.fpr == 0.0
    assert cls.fnr == 0.0

    brier = compute_brier_score([0.9, 0.85, 0.1, 0.05], [1, 1, 0, 0])
    assert brier <= 0.02

    cal = compute_calibration_curve([0.9, 0.85, 0.1, 0.05], [1, 1, 0, 0], n_bins=5)
    assert cal["ece"] <= 0.15

    # Standard SUS check: all 5s on odd items and all 1s on even items == 100.0
    assert compute_sus_score([[5, 1, 5, 1, 5, 1, 5, 1, 5, 1]]) == 100.0


def test_track_a_benchmarks_hit_all_targets_and_persist_eval_tables(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    cfg = Phase6Config(export_dir=tmp_path / "p6_out", run_sandbox_demo_in_track_a=True)
    res = run_track_a_benchmarks(conn, ai_mode="mock", config=cfg, export_dir=tmp_path / "p6_out")

    assert res["real_bank_probed"] is False
    assert res["all_targets_met"] is True

    p2 = res["modules"]["phase2_cve"]
    assert p2["mirage"]["precision"] >= 0.90
    assert p2["mirage"]["recall"] >= 0.85
    assert p2["mirage"]["fpr"] < 0.05
    assert p2["mirage"]["fpr"] < p2["naive_baseline"]["fpr"]
    assert p2["fp_reduction_pct"] == 100.0
    assert res["overall_calibration"]["brier_score"] <= 0.12

    p4 = res["modules"]["phase4_cti"]
    assert p4["noise_reduction_pct"] == 100.0
    assert res["modules"]["phase5_ssvc"]["conflicts_leaked_to_act"] == 0
    assert res["sandbox_closed_loop"]["delta"]["blast_radius_reduction_pct"] == 100.0

    # Verify SQLite persistence in eval_runs & eval_metrics
    runs = conn.execute("SELECT id, eval_mode FROM eval_runs WHERE id = ?", (res["eval_run_id"],)).fetchall()
    assert len(runs) == 1 and runs[0][1] == "benchmark_sandbox"
    metric_cnt = conn.execute("SELECT COUNT(*) FROM eval_metrics WHERE eval_run_id = ?", (res["eval_run_id"],)).fetchone()[0]
    assert metric_cnt >= 18


def test_track_b_audit_coverage_freshness_and_100pct_grounding_catches_fabrication(tmp_path: Path):
    db_file = tmp_path / "mirage.db"
    conn = open_db(db_file)
    _seed_au_passive_scan(conn, "au-p6-audit")

    # Populate Phase 5 prioritized findings & owner questions first
    run_phase5(
        conn, "au-p6-audit", ai_mode="mock",
        config=Phase5Config(export_dir=tmp_path / "p5_out", live_dispatch=False, enable_llm_playbooks=False),
    )

    tb = run_track_b_audit(conn, scan_id="au-p6-audit", ai_mode="mock", db_path=db_file)
    assert tb["coverage"]["coverage_ratio"] == 1.0  # 3/3 bank FQDNs have >=2 independent source_groups
    assert tb["coverage"]["policy_compliance_proof"]["zero_active_packets_proven"] is True
    assert tb["freshness"]["stale_evidence_count"] == 1  # the 10-day-old URLScan capture is flagged
    assert tb["grounding"]["passed_100pct_grounding"] is True
    assert tb["grounding"]["citation_grounding_rate"] == 1.0

    # Inject a dangling/fabricated evidence_id into owner_questions and verify grounding audit FAILS
    conn.execute(
        "INSERT INTO owner_questions VALUES ('oq_bad', 'au-p6-audit', 'pf_fake', 'Fake question?', ?, '[]', NULL, 0, ?)",
        (json.dumps(["ev_fabricated_nonexistent_id"]), utc_now_iso()),
    )
    conn.commit()
    bad_audit = run_grounding_audit(conn, scan_id="au-p6-audit")
    assert bad_audit["passed_100pct_grounding"] is False
    assert bad_audit["violation_count"] >= 1
    assert any(v.get("evidence_id") == "ev_fabricated_nonexistent_id" for v in bad_audit["violations"])


def test_full_phase6_pipeline_usability_and_offline_replay_bundle(tmp_path: Path):
    db_file = tmp_path / "mirage.db"
    conn = open_db(db_file)
    _seed_au_passive_scan(conn, "au-p6-full")
    run_phase5(
        conn, "au-p6-full", ai_mode="mock",
        config=Phase5Config(export_dir=tmp_path / "p5_out", live_dispatch=False, enable_llm_playbooks=False),
    )

    out_dir = tmp_path / "p6_exports"
    brief_path = tmp_path / "au_phase6_report.md"
    rep = run_phase6(
        conn,
        scan_id="au-p6-full",
        ai_mode="mock",
        config=Phase6Config(export_dir=out_dir, benchmark_llm_tps=False),
        db_path=db_file,
        brief_path=brief_path,
    )

    assert brief_path.exists()
    assert rep["usability_trial"]["mttt_reduction_pct"] >= 50.0
    assert rep["usability_trial"]["sus_score"] >= 80.0

    # Verify offline replay bundle integrity
    bundle_path = Path(rep["replay_bundle"]["bundle_path"])
    runbook_path = Path(rep["replay_bundle"]["runbook_path"])
    assert bundle_path.exists() and runbook_path.exists()
    check = verify_replay_bundle(bundle_path)
    assert check["valid"] is True
    assert check["has_track_a"] is True and check["has_track_b"] is True

    # Verify all 3 eval_modes persisted cleanly into eval_runs
    modes = {r[0] for r in conn.execute("SELECT eval_mode FROM eval_runs").fetchall()}
    assert modes == {"benchmark_sandbox", "au_bank_passive_audit", "usability_trial"}


def test_unified_phase6_fastapi_endpoints(tmp_path: Path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from phase6.api import create_mirage_app

    db_file = tmp_path / "mirage_api.db"
    conn = open_db(db_file)
    _seed_au_passive_scan(conn, "au-p6-api")
    run_phase5(
        conn, "au-p6-api", ai_mode="mock",
        config=Phase5Config(export_dir=tmp_path / "p5_api", live_dispatch=False, enable_llm_playbooks=False),
    )
    conn.close()

    app = create_mirage_app(db_path=db_file, export_dir=tmp_path / "p6_api")
    client = TestClient(app)

    assert client.get("/api/v1/health").status_code == 200
    assert client.post("/api/v1/scans/au-p6-api/active-validate", json={"target": "au.bank.in"}).status_code == 403
    r_val = client.post("/api/v1/scans/au-p6-api/validate")
    assert r_val.status_code == 200
    assert r_val.json()["track_a_benchmarks"]["all_targets_met"] is True
    assert client.get("/api/v1/eval/runs").json()["count"] >= 3
    assert client.get("/api/v1/scans/au-p6-api/grounding").json()["passed_100pct_grounding"] is True
    assert client.get("/api/v1/scans/au-p6-api/replay-bundle").json()["offline_resilient"] is True
