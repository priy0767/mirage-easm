"""Comprehensive test suite for Mirage Phase 5 — Prioritize & Operationalize."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from core.local_ai import LocalAI, MockLLM, MockSecureBERTEmbedder, MockSecureBERTNER
from core.policy_guard import start_scan, utc_now_iso
from db import open_db
from phase5.config import Phase5Config
from phase5.guardrail import DualScopeGuardrail, ScopeBoundaryViolation
from phase5.pipeline import run_phase5
from phase5.playbooks import build_remediation_playbook, resolve_owner_question
from phase5.sandbox import run_closed_loop_demo
from phase5.scoring import (
    ScoreBreakdown,
    compute_composite_score,
    compute_s_exploit,
    decide_ssvc,
    score_all_findings,
)


def _ev_id(seed: str) -> str:
    return "ev_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def _seed_au_bank_scan(conn: sqlite3.Connection, scan_id: str = "au-p5-test") -> dict[str, str]:
    now = utc_now_iso()
    start_scan(conn, scan_id, "au_bank_real", replay_mode=True)

    asset_nb = hashlib.sha256(b"au_bank_real:fqdn:netbanking.au.bank.in").hexdigest()[:16]
    asset_uat = hashlib.sha256(b"au_bank_real:fqdn:uat-portal.aubank.in").hexdigest()[:16]
    conn.execute(
        "INSERT INTO assets VALUES (?, 'au_bank_real', 'fqdn', 'netbanking.au.bank.in', 'au.bank.in', 'CONFIRMED_OWNED', 'prod', ?, ?)",
        (asset_nb, now, now),
    )
    conn.execute(
        "INSERT INTO assets VALUES (?, 'au_bank_real', 'fqdn', 'uat-portal.aubank.in', 'aubank.in', 'SHADOW_CANDIDATE', 'uat', ?, ?)",
        (asset_uat, now, now),
    )

    ev_cve = _ev_id("cve-11022")
    ev_conf = _ev_id("cve-conflict")
    ev_mis = _ev_id("mis-csp")
    ev_vnd = _ev_id("vnd-zoho")
    ev_dw_unv = _ev_id("dw-unverified")
    ev_dw_cor = _ev_id("dw-corroborated")
    ev_scr = _ev_id("scr-pay")

    for eid, aid, src, grp in [
        (ev_cve, asset_nb, "grype", "vuln_db"),
        (ev_conf, asset_uat, "grype", "vuln_db"),
        (ev_mis, asset_nb, "nuclei_passive", "urlscan_render"),
        (ev_vnd, asset_nb, "otx", "cti_feed"),
        (ev_dw_unv, asset_nb, "ransomware_live", "cti_feed"),
        (ev_dw_cor, asset_nb, "otx_pulse", "cti_feed"),
        (ev_scr, asset_nb, "urlscan", "urlscan_render"),
    ]:
        h = hashlib.sha256(eid.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (eid, scan_id, aid, src, grp, f"https://example.test/{eid}", now, now, h, json.dumps({"ev": eid})),
        )

    conn.execute(
        "INSERT INTO technologies VALUES ('t1', ?, ?, 'jQuery', NULL, 'pkg:npm/jquery@3.4.1', '3.4.1', NULL, 'retirejs', 0.95, ?)",
        (scan_id, asset_nb, json.dumps([ev_cve])),
    )
    conn.execute(
        "INSERT INTO technologies VALUES ('t2', ?, ?, 'OpenSSL', NULL, 'pkg:deb/ubuntu/openssl@1.1.1', '1.1.1', 'Ubuntu', 'header', 0.80, ?)",
        (scan_id, asset_uat, json.dumps([ev_conf])),
    )

    conn.execute(
        """
        INSERT INTO vulnerabilities VALUES (
            'v_kev', ?, ?, 't1', 'CVE-2020-11022', 'exact-direct-match',
            8.2, 0.78, 1, 'unfixed', '{"public_poc": true}',
            'CONFIRMED_AFFECTED', 0.95, 0.90, 0.98, 0.0, ?
        )
        """,
        (scan_id, asset_nb, json.dumps([ev_cve])),
    )
    conn.execute(
        """
        INSERT INTO vulnerabilities VALUES (
            'v_conflict', ?, ?, 't2', 'CVE-2022-0778', 'cpe-match',
            7.5, 0.45, 0, 'unknown', '{}',
            'CONFLICT_UNRESOLVED', 0.52, 0.30, 0.75, 1.4, ?
        )
        """,
        (scan_id, asset_uat, json.dumps([ev_conf])),
    )

    conn.execute(
        """
        INSERT INTO misconfigurations VALUES (
            'm_csp', ?, ?, 'http_header', 'nuclei_passive', 'missing-content-security-policy',
            'high', 'verified_risk', 'Missing CSP header on NetBanking portal', ?, ?
        )
        """,
        (scan_id, asset_nb, json.dumps([ev_mis]), now),
    )

    conn.execute("INSERT INTO graph_nodes VALUES ('gn_j', ?, 'BankingJourney', 'NetBanking', 1.0, '{}')", (scan_id,))
    conn.execute(
        "INSERT INTO graph_nodes VALUES ('gn_a', ?, 'BankAsset', 'netbanking.au.bank.in', 0.0, ?)",
        (scan_id, json.dumps({"asset_id": asset_nb})),
    )
    conn.execute("INSERT INTO graph_nodes VALUES ('gn_v', ?, 'Vulnerability', 'CVE-2020-11022', 0.0, '{}')", (scan_id,))
    conn.execute(
        "INSERT INTO graph_edges VALUES ('ge_1', ?, 'gn_j', 'gn_a', 'hosting', 'both', 0.95, ?)",
        (scan_id, json.dumps([ev_cve])),
    )
    conn.execute(
        "INSERT INTO graph_edges VALUES ('ge_2', ?, 'gn_a', 'gn_v', 'has_vuln', 'compromise', 0.78, ?)",
        (scan_id, json.dumps([ev_cve])),
    )
    conn.execute(
        "INSERT INTO chokepoint_rankings VALUES ('cp_1', ?, 'gn_v', 'patch_cve', 'compromise', 0.94, 0.72, 0.22, ?)",
        (scan_id, json.dumps(["NetBanking"])),
    )

    conn.execute(
        "INSERT INTO vendors VALUES ('vnd_1', ?, 'zoho.in', 'Zoho Mail', 3, 'email', ?, 'mx_record', ?, 0.90, ?)",
        (scan_id, asset_nb, json.dumps(["netbanking.au.bank.in", "zoho.in"]), json.dumps([ev_vnd])),
    )
    conn.execute(
        "INSERT INTO ioc_enrichments VALUES ('ioc_1', ?, 'vendor_domain', 'vnd_1', 'otx', 'zoho.in', 'phishing', 'SystemBC', ?, ?, 0.92, ?)",
        (scan_id, now, now, json.dumps([ev_vnd])),
    )
    conn.execute(
        "INSERT INTO infostealer_telemetry VALUES ('st_1', ?, 'au.bank.in', 'hudson_rock_cavalier', 5, 321, 0, ?, 2, ?, ?)",
        (scan_id, now, now, json.dumps([ev_vnd])),
    )

    conn.execute(
        """
        INSERT INTO darkweb_mentions VALUES (
            'dw_1', ?, 'gn_a', 'ransomware_live', 'au.bank.in', 'Scarlettgroup',
            'ransomware_claim', 'UNVERIFIED_CLAIM', '{"rationale":"uncorroborated leak mention"}',
            0.83, ?, ?
        )
        """,
        (scan_id, now, json.dumps([ev_dw_unv])),
    )
    conn.execute(
        """
        INSERT INTO darkweb_mentions VALUES (
            'dw_2', ?, 'gn_a', 'otx_pulse', 'zoho.in', 'Kudelski',
            'brand_mention', 'CORROBORATED_SIGNAL', '{"rationale":"corroborated by active OTX IOC"}',
            0.93, ?, ?
        )
        """,
        (scan_id, now, json.dumps([ev_dw_cor, ev_vnd])),
    )
    conn.execute(
        """
        INSERT INTO darkweb_mentions VALUES (
            'dw_fp', ?, NULL, 'ransomware_live', 'au.bank.in', 'NoiseActor',
            'false_positive', 'FALSE_POSITIVE', '{"rationale":"Australia collision"}',
            0.05, ?, ?
        )
        """,
        (scan_id, now, json.dumps([ev_dw_unv])),
    )

    conn.execute(
        """
        INSERT INTO script_inventory VALUES (
            'scr_1', ?, ?, 'vnd_1', 'https://zoho.in/widget.js', 'abc123',
            0, 0, 1, 'form_access_suspected', 'ESCALATE', ?
        )
        """,
        (scan_id, asset_nb, json.dumps([ev_scr])),
    )

    conn.commit()
    return {"asset_nb": asset_nb, "asset_uat": asset_uat, "ev_cve": ev_cve}


def test_deterministic_formula_and_ssvc_tiers():
    assert compute_s_exploit(kev=True, epss=0.05, has_public_poc=False) == 1.0
    assert compute_s_exploit(kev=False, epss=0.12, has_public_poc=True) == 0.35
    assert compute_s_exploit(kev=False, epss=0.68, has_public_poc=True) == 0.68

    score = compute_composite_score(
        s_exploit=1.0, s_impact=0.8, s_exposure=1.0, s_threat=0.8, s_cvss=0.8, p_belief=0.90
    )
    assert score == 80.10

    bd_act = ScoreBreakdown(
        exploit=1.0, impact=0.8, exposure=1.0, threat=0.8, cvss=0.8, p_belief=0.90,
        kev=True, epss=0.78, affected_journeys=("NetBanking",), environment="prod",
    )
    assert decide_ssvc(composite_score=score, breakdown=bd_act) == ("Act", "open")
    assert decide_ssvc(
        composite_score=score, breakdown=bd_act, is_conflicted_or_unverified=True
    ) == ("Track*", "owner_review")


def test_dual_scope_guardrail_hard_blocks_real_au_bank(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    _seed_au_bank_scan(conn, "au-guard-01")
    guardrail = DualScopeGuardrail()

    st = guardrail.enforce(
        conn, scan_id="au-guard-01", scope_id="au_bank_real",
        action_type="offline_prioritize", target="au.bank.in",
    )
    assert st.scope_mode == "passive_readonly"

    for blocked_action in ("active_probe", "active_validate", "ticket_push", "remediate_target", "sandbox_rescan"):
        with pytest.raises(ScopeBoundaryViolation):
            guardrail.enforce(
                conn, scan_id="au-guard-01", scope_id="au_bank_real",
                action_type=blocked_action, target="au.bank.in",
            )

    blocked_rows = conn.execute(
        "SELECT action_type, decision FROM policy_audit_log WHERE scan_id='au-guard-01' AND decision='BLOCKED_BY_POLICY'"
    ).fetchall()
    assert len(blocked_rows) == 5

    with pytest.raises(ScopeBoundaryViolation):
        guardrail.enforce(
            conn, scan_id="sandbox-evil", scope_id="mock_bank_sandbox",
            action_type="active_validate", target="au.bank.in",
        )

    st_sb = guardrail.enforce(
        conn, scan_id="sandbox-ok", scope_id="mock_bank_sandbox",
        action_type="active_validate", target="127.0.0.1:8080",
    )
    assert st_sb.scope_mode == "sandbox_operational"


def test_end_to_end_phase5_au_bank_readonly_dedup_and_exports(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    _seed_au_bank_scan(conn, "au-p5-e2e")
    export_dir = tmp_path / "exports"
    brief_path = tmp_path / "au_phase5_brief.md"

    with pytest.raises(ScopeBoundaryViolation):
        run_phase5(
            conn, "au-p5-e2e", ai_mode="mock",
            config=Phase5Config(export_dir=export_dir, live_dispatch=True),
        )

    cfg = Phase5Config(export_dir=export_dir, live_dispatch=False, enable_llm_playbooks=False)
    rep1 = run_phase5(conn, "au-p5-e2e", ai_mode="mock", config=cfg, brief_path=brief_path)

    assert rep1["scope_mode"] == "passive_readonly"
    assert rep1["ssvc_counts"]["Act"] >= 1
    assert rep1["owner_questions_emitted"] >= 2
    assert brief_path.exists()

    titles = [f["title"] for f in rep1["top_findings"]]
    assert not any("NoiseActor" in t for t in titles)

    statuses = {
        r[0] for r in conn.execute("SELECT delivery_status FROM integration_deliveries").fetchall()
    }
    assert statuses == {"simulated_readonly"}

    sarif = json.loads(Path(rep1["integrations"]["sarif_path"]).read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == rep1["total_findings"]

    cef_text = Path(rep1["integrations"]["cef_path"]).read_text(encoding="utf-8")
    assert "CEF:0|Mirage|ExternalAttackSurface|1.0|" in cef_text

    comp_json = json.loads(Path(rep1["compliance"]["export_paths"]["json"]).read_text(encoding="utf-8"))
    assert comp_json["rbi_it_outsourcing"]["summary"]["total_vendor_links"] == 1
    assert comp_json["pci_dss_v4_0_1"]["summary"]["scripts_missing_sri"] == 1
    assert comp_json["cert_in_6h_brief"]["summary"]["active_threat_iocs"] == 1

    rep2 = run_phase5(conn, "au-p5-e2e", ai_mode="mock", config=cfg)
    assert rep2["integrations"]["counts"]["new_deliveries"] == 0
    assert rep2["integrations"]["counts"]["deduplicated_skipped"] > 0

    q_id = rep1["owner_questions"][0]["id"]
    resolved = resolve_owner_question(
        conn, question_id=q_id, owner_response="Confirmed backported in Ubuntu 1.1.1f-1ubuntu2.22",
        new_finding_status="verified_closed",
    )
    assert resolved["resolved"] == 1


def test_llm_playbook_tailoring_respects_citations_and_never_changes_score(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    _seed_au_bank_scan(conn, "au-llm-test")
    findings = score_all_findings(conn, scan_id="au-llm-test", scope_id="au_bank_real", scope_mode="passive_readonly")
    top = findings[0]

    def fake_handler(messages, schema):
        return json.dumps({
            "summary": "Upgrade jQuery to 3.7.1 on NetBanking immediately and deploy WAF XSS rule.",
            "steps": ["Bump jQuery to 3.7.1", "Verify SRI hash", "Deploy CSP header"],
            "verification_step": "Confirm jQuery 3.7.1 in archived headers.",
            "rollback_note": "Rollback container image tag if checkout breaks.",
            "evidence_ids": [top.evidence_ids[0]],
        })

    ai = LocalAI(
        ner=MockSecureBERTNER(),
        embedder=MockSecureBERTEmbedder(),
        llm=MockLLM(handler=fake_handler),
        mode="mock",
    )
    pb = build_remediation_playbook(top, ai=ai, enable_llm=True)
    assert pb["tailored_by_llm"] is True
    assert pb["ssvc_decision"] == top.ssvc_decision
    assert pb["evidence_ids"] == [top.evidence_ids[0]]


def test_sandbox_closed_loop_demo_before_after_and_idempotency(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    out_dir = tmp_path / "sandbox_demo"

    res1 = run_closed_loop_demo(conn, ai_mode="mock", export_dir=out_dir)
    assert res1["scope_mode"] == "sandbox_operational"
    assert res1["before"]["ssvc_counts"]["Act"] >= 2
    assert res1["after"]["ssvc_counts"]["Act"] == 0
    assert res1["after"]["total_findings"] == 0
    assert res1["delta"]["blast_radius_reduction_pct"] == 100.0
    assert res1["delta"]["tickets_verified_closed"] >= 2
    assert (out_dir / "before_after_verification.json").exists()

    res2 = run_closed_loop_demo(conn, ai_mode="mock", export_dir=out_dir)
    assert res2["delta"]["blast_radius_reduction_pct"] == 100.0


def test_fastapi_dual_scope_endpoints(tmp_path: Path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from phase5.api import create_phase5_app

    db_path = tmp_path / "mirage_api.db"
    conn = open_db(db_path)
    _seed_au_bank_scan(conn, "au-api-01")
    conn.close()

    app = create_phase5_app(db_path=db_path, export_dir=tmp_path / "api_exports")
    client = TestClient(app)

    assert client.get("/api/v1/health").status_code == 200
    pol = client.get("/api/v1/scans/au-api-01/policy").json()
    assert pol["scope_mode"] == "passive_readonly"
    assert pol["allow_active_probes"] is False

    r_block = client.post("/api/v1/scans/au-api-01/active-validate", json={"target": "au.bank.in"})
    assert r_block.status_code == 403

    r_live = client.post("/api/v1/scans/au-api-01/dispatch", json={"live_dispatch": True, "ai_mode": "mock"})
    assert r_live.status_code == 403

    r_ok = client.post("/api/v1/scans/au-api-01/dispatch", json={"live_dispatch": False, "ai_mode": "mock"})
    assert r_ok.status_code == 200
    assert r_ok.json()["total_findings"] >= 5

    assert client.get("/api/v1/scans/au-api-01/prioritized").json()["count"] >= 5
    assert client.get("/api/v1/scans/au-api-01/exports/sarif").json()["version"] == "2.1.0"
    assert "CEF:0|Mirage|" in client.get("/api/v1/scans/au-api-01/exports/cef").text
    assert "rbi_it_outsourcing" in client.get("/api/v1/scans/au-api-01/exports/compliance").json()

    r_demo = client.post("/api/v1/sandbox/closed-loop-demo", json={"target": "127.0.0.1:8080", "ai_mode": "mock"})
    assert r_demo.status_code == 200
    assert r_demo.json()["delta"]["blast_radius_reduction_pct"] == 100.0
