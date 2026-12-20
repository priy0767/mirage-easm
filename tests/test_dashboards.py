"""Comprehensive Tests for Mirage Unified Platform v5 — AU Bank Roadmap Compliance."""
from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
from pathlib import Path

import pytest

from core.policy_guard import start_scan, utc_now_iso
from dashboard.chatbot import answer_mirage_chat
from dashboard.live_scanner import (
    compute_real_image_hashes,
    evaluate_cve_belief,
    get_ai_runtime_status,
    get_configured_connectors,
    normalize_domain,
    solve_supply_chain_cascade,
)
from dashboard.oss_intel import classify_spdx_license_risk, extract_oss_candidates
from dashboard.queries import (
    get_evidence_detail,
    get_phase1_dashboard,
    get_phase2_dashboard,
    get_phase3_dashboard,
    get_phase4_dashboard,
    get_phase5_dashboard,
    get_phase6_dashboard,
    list_scans,
)
from dashboard.rbac import (
    RBACDeniedError,
    ScopeAuthorizationError,
    enforce_rbac,
    enforce_target_authorization,
    ensure_v5_tables,
)
from db import open_db


def _ev_id(seed: str) -> str:
    return "ev_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def _seed_scan(conn: sqlite3.Connection, scan_id: str, domain: str) -> dict[str, str]:
    ensure_v5_tables(conn)
    now = utc_now_iso()
    start_scan(conn, scan_id, "au_bank_real", replay_mode=True)

    a1 = hashlib.sha256(f"au_bank_real:fqdn:{domain}".encode()).hexdigest()[:16]
    a2 = hashlib.sha256(f"au_bank_real:fqdn:api.{domain}".encode()).hexdigest()[:16]
    for aid, host, env in [(a1, domain, "prod"), (a2, f"api.{domain}", "prod")]:
        conn.execute(
            "INSERT OR IGNORE INTO assets VALUES (?, 'au_bank_real', 'fqdn', ?, ?, 'CONFIRMED_OWNED', ?, ?, ?)",
            (aid, host, domain, env, now, now),
        )

    ev_ct = _ev_id(f"{scan_id}:ct")
    ev_dns = _ev_id(f"{scan_id}:dns")
    ev_cve = _ev_id(f"{scan_id}:cve")
    ev_cti = _ev_id(f"{scan_id}:cti")
    for eid, aid, src, grp in [
        (ev_ct, a1, "certspotter", "ct_logs"),
        (ev_dns, a1, "dns_google_doh", "dns_records"),
        (ev_cve, a2, "cve_org_kev_epss", "vuln_db"),
        (ev_cti, a1, "abuseipdb_v2", "cti_feed"),
    ]:
        h = hashlib.sha256(eid.encode()).hexdigest()
        conn.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (eid, scan_id, aid, src, grp, f"https://passive.test/{eid}", now, now, h, json.dumps({"domain": domain})),
        )

    # Workstream B: versioned REST + SOAP/WSDL with auth indicators
    conn.execute(
        "INSERT INTO apis VALUES (?, ?, ?, '/api/v2/payments', 'rest', '[\"GET\",\"auth:Bearer / JWT\"]', 'urlscan_xhr', 0.88, ?, ?, ?)",
        (f"api1_{scan_id}", scan_id, a2, now, now, json.dumps([ev_ct])),
    )
    conn.execute(
        "INSERT INTO apis VALUES (?, ?, ?, '/services/bank.asmx?wsdl', 'soap', '[\"GET\",\"auth:Public Documentation\"]', 'wayback_cdx', 0.82, ?, ?, ?)",
        (f"api2_{scan_id}", scan_id, a2, now, now, json.dumps([ev_ct])),
    )
    conn.execute(
        "INSERT INTO technologies VALUES (?, ?, ?, 'nginx', NULL, NULL, '1.24.0', NULL, 'wappalyzer_urlscan', 0.92, ?)",
        (f"t_{scan_id}", scan_id, a2, json.dumps([ev_cve])),
    )
    conn.execute(
        "INSERT INTO vulnerabilities VALUES (?, ?, ?, ?, 'CVE-2023-44487', 'passive-cpe-kev-epss', 7.5, 0.78, 1, 'unknown', '{\"exact_version_observed\":true}', 'CONFIRMED_AFFECTED', 0.85, 0.72, 0.94, 0.05, ?)",
        (f"v_{scan_id}", scan_id, a2, f"t_{scan_id}", json.dumps([ev_cve])),
    )
    conn.execute(
        "INSERT INTO misconfigurations VALUES (?, ?, ?, 'dns_email', 'dns_tls_rules', 'dmarc-policy-none', 'medium', 'needs_review', 'DMARC p=none', ?, ?)",
        (f"m_{scan_id}", scan_id, a1, json.dumps([ev_dns]), now),
    )
    conn.execute(
        "INSERT INTO vendors VALUES (?, ?, 'cloudflare.com', 'Cloudflare', 3, 'cdn_waf', ?, 'dns_cname', ?, 0.9, ?)",
        (f"vnd_{scan_id}", scan_id, a1, json.dumps([domain, "cloudflare.com"]), json.dumps([ev_dns])),
    )
    # Schema-valid behavior_risk_signal ('new_external_domain')
    conn.execute(
        "INSERT INTO script_inventory VALUES (?, ?, ?, ?, 'https://cdn.example.net/app.js', 'abc123', 0, 0, 0, 'new_external_domain', 'ESCALATE', ?)",
        (f"sc_{scan_id}", scan_id, a1, f"vnd_{scan_id}", json.dumps([ev_dns])),
    )
    # Workstream D: OSS Dependency with SPDX license risk & OSV advisory
    conn.execute(
        "INSERT INTO oss_dependencies VALUES (?, ?, ?, 'npm', 'jquery', '3.4.1', '3.7.1', 1, 0, 'MIT', 'LOW', 0, '[]', '[\"GHSA-gxr4-xjj5-5px2\"]', '[]', 'urlscan_script_cdn', ?, ?)",
        (f"oss_{scan_id}", scan_id, a1, json.dumps([ev_cve]), now),
    )
    conn.execute("INSERT INTO graph_nodes VALUES (?, ?, 'BankingJourney', 'Web Portal', 1.0, '{}')", (f"gnj_{scan_id}", scan_id))
    conn.execute("INSERT INTO graph_nodes VALUES (?, ?, 'BankAsset', ?, 0.0, '{}')", (f"gna_{scan_id}", scan_id, domain))
    conn.execute("INSERT INTO graph_edges VALUES (?, ?, ?, ?, 'hosting', 'both', 0.9, ?)", (f"ge_{scan_id}", scan_id, f"gnj_{scan_id}", f"gna_{scan_id}", json.dumps([ev_dns])))
    conn.execute("INSERT INTO infostealer_telemetry VALUES (?, ?, ?, 'hudson_rock_cavalier', 2, 140, 5, ?, 0, ?, ?)", (f"st_{scan_id}", scan_id, domain, now, now, json.dumps([ev_cti])))
    conn.execute("INSERT INTO prioritized_findings VALUES (?, ?, 'passive_readonly', 'cve', ?, ?, 82.4, 'Act', ?, NULL, 'open', ?)", (f"pf_{scan_id}", scan_id, f"v_{scan_id}", a2, json.dumps({"exploit": 0.9}), json.dumps([ev_cve])))
    conn.commit()
    return {"ev_ct": ev_ct, "ev_cve": ev_cve, "ev_cti": ev_cti}


def test_domain_normalization():
    assert normalize_domain("https://www.Example.com/test/") == "example.com"
    assert normalize_domain("au.bank.in") == "au.bank.in"
    with pytest.raises(ValueError):
        normalize_domain("not a domain!!")


def test_rbac_enforcement_and_audit_logging(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    ensure_v5_tables(conn)
    # CISO_READONLY must be blocked from launching scans or resolving owner questions
    with pytest.raises(RBACDeniedError):
        enforce_rbac(conn, role="CISO_READONLY", permission="launch_passive_scan", target="au.bank.in")
    # SOC_ANALYST can launch passive scan, but must be blocked from sandbox active remediation
    assert enforce_rbac(conn, role="SOC_ANALYST", permission="launch_passive_scan", target="au.bank.in") == "SOC_ANALYST"
    with pytest.raises(RBACDeniedError):
        enforce_rbac(conn, role="SOC_ANALYST", permission="run_sandbox_remediation", target="mock_bank_sandbox")
    # ADMIN allowed
    assert enforce_rbac(conn, role="ADMIN", permission="run_sandbox_remediation", target="mock_bank_sandbox") == "ADMIN"
    # Verify both 403 denials were audited in policy_audit_log
    denied_cnt = conn.execute("SELECT COUNT(*) FROM policy_audit_log WHERE action_type = 'rbac_denied' AND decision = 'BLOCKED_BY_POLICY'").fetchone()[0]
    assert denied_cnt == 2


def test_guardrail1_scope_authorization_gate(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    ensure_v5_tables(conn)
    # Unattested scan must be blocked
    with pytest.raises(ScopeAuthorizationError):
        enforce_target_authorization(conn, domain="au.bank.in", apex="au.bank.in", role="SOC_ANALYST", authorized_attestation=False)
    # Non-allowlisted competing bank must be blocked for SOC_ANALYST
    with pytest.raises(ScopeAuthorizationError):
        enforce_target_authorization(conn, domain="hdfcbank.com", apex="hdfcbank.com", role="SOC_ANALYST", authorized_attestation=True, allow_custom_authorized=True)
    # Authorized competition target passes and is audited
    enforce_target_authorization(conn, domain="au.bank.in", apex="au.bank.in", role="SOC_ANALYST", authorized_attestation=True)
    allowed_cnt = conn.execute("SELECT COUNT(*) FROM policy_audit_log WHERE action_type = 'scope_authorization' AND decision = 'ALLOWED'").fetchone()[0]
    assert allowed_cnt == 1


def test_oss_license_risk_and_candidate_extraction():
    assert classify_spdx_license_risk(["MIT"]) == ("MIT", "LOW")
    assert classify_spdx_license_risk(["GPL-3.0-only"]) == ("GPL-3.0-only", "HIGH_COPYLEFT")
    assert classify_spdx_license_risk(["MPL-2.0"]) == ("MPL-2.0", "MEDIUM")

    cands = extract_oss_candidates(
        wappalyzer_rows=[("au.bank.in", "jQuery", "3.5.1", "ev_1")],
        script_rows=[("au.bank.in", "https://cdn.jsdelivr.net/npm/axios@1.4.1/dist/axios.min.js", None, False, True, "ev_2")],
    )
    pkgs = {(c["package_name"], c["version"]) for c in cands}
    assert ("jquery", "3.5.1") in pkgs and ("axios", "1.4.1") in pkgs


def test_auth_connectors_detection():
    prev = {k: os.environ.get(k) for k in ("ABUSEIPDB_API_KEY", "URLQUERY_API_KEY", "ABUSECH_AUTH_KEY", "OTX_API_KEY")}
    try:
        os.environ["ABUSEIPDB_API_KEY"] = "test-ab"
        os.environ["URLQUERY_API_KEY"] = "test-uq"
        os.environ["ABUSECH_AUTH_KEY"] = "test-ac"
        os.environ["OTX_API_KEY"] = "test-otx"
        st = get_configured_connectors()
        assert st["configured_auth_count"] >= 4
        assert len(st["tools"]) == 26
        blob = json.dumps(st)
        assert "test-ab" not in blob and "test-uq" not in blob and "test-ac" not in blob and "test-otx" not in blob
    finally:
        for k, v in prev.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_real_conflict_aware_belief_engine():
    backport = evaluate_cve_belief(has_exact_version=True, distro_tag="1.1.1f-1ubuntu2.20", epss=0.72, in_kev=True, cvss_base=9.8, corroborated_sources=2)
    assert backport["verdict"] == "CONFLICT_UNRESOLVED" and backport["conflict"] >= 1.0
    confirmed = evaluate_cve_belief(has_exact_version=True, distro_tag=None, epss=0.85, in_kev=True, cvss_base=9.1, corroborated_sources=2)
    assert confirmed["verdict"] == "CONFIRMED_AFFECTED" and confirmed["p_lo"] >= 0.65


def test_real_networkx_cascade_solver():
    nodes = [
        {"id": "j1", "node_type": "BankingJourney", "label": "NetBanking", "journey_weight": 1.0, "metadata": {}},
        {"id": "a1", "node_type": "BankAsset", "label": "au.bank.in", "journey_weight": 0.0, "metadata": {}},
        {"id": "v1", "node_type": "Vulnerability", "label": "CVE-2023-44487", "journey_weight": 0.0, "metadata": {"epss": 0.80, "kev": True}},
        {"id": "s1", "node_type": "ExternalScript", "label": "JS:cdn.example.net", "journey_weight": 0.0, "metadata": {"has_sri": False, "csp_covered": False}},
    ]
    edges = [
        {"id": "e1", "src_node_id": "j1", "dst_node_id": "a1", "edge_kind": "hosting", "propagation_mode": "both", "probability": 0.95},
        {"id": "e2", "src_node_id": "a1", "dst_node_id": "v1", "edge_kind": "has_vuln", "propagation_mode": "compromise", "probability": 0.85},
        {"id": "e3", "src_node_id": "a1", "dst_node_id": "s1", "edge_kind": "script_load", "propagation_mode": "compromise", "probability": 0.70},
    ]
    sol = solve_supply_chain_cascade(nodes, edges, mode="compromise")
    assert sol["method"] == "exact" and sol["baseline_loss"] > 0.5 and sol["chokepoints"][0]["target_label"] == "CVE-2023-44487"


def test_real_image_perceptual_hashing():
    PIL = pytest.importorskip("PIL.Image")
    buf = io.BytesIO()
    img = PIL.new("RGB", (64, 64), color=(30, 120, 210))
    for x in range(32):
        for y in range(64):
            img.putpixel((x, y), (240, 240, 240))
    img.save(buf, format="PNG")
    phash, dhash = compute_real_image_hashes(buf.getvalue())
    assert phash and len(phash) == 16 and dhash and len(dhash) == 16


def test_grounded_ai_chatbot_with_oss_and_vendor_tools(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    ids = _seed_scan(conn, "au-chat-1", "au.bank.in")
    res = answer_mirage_chat(
        conn,
        scan_id="au-chat-1",
        question="Show CVE-2023-44487, vendor scorecard, and OSS license dependencies on au.bank.in",
        llama_url="http://127.0.0.1:59999",
    )
    assert "CVE-2023-44487" in res["answer"]
    assert "jquery" in res["answer"] and "cloudflare.com" in res["answer"]
    called = {tc["tool"] for tc in res["tool_calls"]}
    assert "sqlite.query_vulnerabilities" in called
    assert "sqlite.query_vendor_scorecard_and_oss" in called
    assert ids["ev_cve"] in res["cited_evidence_ids"]


def test_phase1_to_phase6_full_roadmap_coverage(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    ids_au = _seed_scan(conn, "au-test-1", "au.bank.in")
    _seed_scan(conn, "live-ex-1", "example.com")

    assert len(list_scans(conn)) == 2
    p1 = get_phase1_dashboard(conn, "au-test-1")
    assert p1["kpis"]["apis_count"] == 2
    assert p1["kpis"]["dedup_rate_pct"] >= 0.0
    assert any(a["api_style"] == "soap" for a in p1["apis"])
    assert any(a["api_version"] == "v2" and a["auth_indicator"] == "Bearer / JWT" for a in p1["apis"])
    assert "example.com" not in {a["canonical_key"] for a in p1["assets"]}

    p3 = get_phase3_dashboard(conn, "au-test-1")
    assert p3["kpis"]["oss_packages_count"] == 1
    assert len(p3["vendor_scorecard"]) == 1
    assert p3["vendor_scorecard"][0]["business_criticality"] == "CRITICAL"

    p5 = get_phase5_dashboard(conn, "au-test-1")
    assert p5["kpis"]["ssvc_act"] == 1 and p5["kpis"]["dedup_reduction_pct"] >= 0.0

    p6 = get_phase6_dashboard(conn, "au-test-1")
    assert p6["kpis"]["grounding_passed"] is True
    assert get_evidence_detail(conn, ids_au["ev_ct"])["source_name"] == "certspotter"


def test_ai_runtime_status_shape():
    st = get_ai_runtime_status()
    assert "ai_status" in st and "llama_url" in st and "connectors" in st


def test_exact_sqlite_check_constraints_zero_silent_drops(tmp_path: Path):
    conn = open_db(tmp_path / "mirage.db")
    ensure_v5_tables(conn)
    now = utc_now_iso()
    start_scan(conn, "strict-1", "au_bank_real", replay_mode=True)
    a1 = hashlib.sha256(b"au_bank_real:fqdn:au.bank.in").hexdigest()[:16]
    conn.execute("INSERT INTO assets VALUES (?, 'au_bank_real', 'fqdn', 'au.bank.in', 'au.bank.in', 'CONFIRMED_OWNED', 'prod', ?, ?)", (a1, now, now))
    ev = _ev_id("strict-1:ev")
    conn.execute("INSERT INTO evidence VALUES (?, 'strict-1', ?, 'otx', 'cti_feed', 'https://otx', ?, ?, ?, '{}')", (ev, a1, now, now, "b"*64))

    # Every insert mirrors live_scanner.py v5.1 — must succeed cleanly under strict CHECKs!
    conn.execute("INSERT INTO apis VALUES ('api1', 'strict-1', ?, '/api/v1/x', 'rest', '[\"GET\"]', 'wayback_cdx', 0.82, ?, ?, ?)", (a1, now, now, json.dumps([ev])))
    conn.execute("INSERT INTO technologies VALUES ('t1', 'strict-1', ?, 'nginx', NULL, NULL, '1.18.0-ubuntu1', '1.18.0-ubuntu1', 'internetdb', 0.85, ?)", (a1, json.dumps([ev])))
    b = evaluate_cve_belief(has_exact_version=True, distro_tag="1.18.0-ubuntu1", epss=0.6, in_kev=True, cvss_base=8.8)
    conn.execute("INSERT INTO vulnerabilities VALUES ('v1', 'strict-1', ?, 't1', 'CVE-2023-44487', 'cpe-match', 8.8, 0.6, 1, ?, '{}', ?, ?, ?, ?, ?, ?)", (a1, b["distro_backport_status"], b["verdict"], b["p_belief"], b["p_lo"], b["p_hi"], b["conflict"], json.dumps([ev])))
    conn.execute("INSERT INTO misconfigurations VALUES ('m1', 'strict-1', ?, 'http_header', 'nuclei_passive', 'missing-hsts', 'medium', 'needs_review', 'No HSTS', ?, ?)", (a1, json.dumps([ev]), now))
    conn.execute("INSERT INTO misconfigurations VALUES ('m2', 'strict-1', ?, 'darkweb_cti', 'cti_passive', 'urlquery-threat-report', 'high', 'needs_review', 'Flagged', ?, ?)", (a1, json.dumps([ev]), now))
    conn.execute("INSERT INTO vendors VALUES ('vnd1', 'strict-1', 'akamai.com', 'Akamai', 3, 'cdn_waf', ?, 'xhr_endpoint', '[\"au.bank.in\",\"akamai.com\"]', 0.9, ?)", (a1, json.dumps([ev])))
    conn.execute("INSERT INTO script_inventory VALUES ('sc1', 'strict-1', ?, 'vnd1', 'https://cdn.akamai.com/a.js', NULL, 0, 0, 0, 'new_external_domain', 'ESCALATE', ?)", (a1, json.dumps([ev])))
    conn.execute("INSERT INTO ioc_enrichments VALUES ('i1', 'strict-1', 'bank_asset', ?, 'otx', 'au.bank.in', 'phishing', 'pulse', ?, ?, 0.82, ?)", (a1, now, now, json.dumps([ev])))
    conn.execute("INSERT INTO ioc_enrichments VALUES ('i2', 'strict-1', 'ip', ?, 'abuseipdb', '1.2.3.4', 'c2', 'ab', ?, ?, 0.75, ?)", (a1, now, now, json.dumps([ev])))
    conn.execute("INSERT INTO ioc_enrichments VALUES ('i3', 'strict-1', 'ip', ?, 'greynoise', '1.2.3.4', 'benign_riot', 'CDN', ?, ?, 0.95, ?)", (a1, now, now, json.dumps([ev])))
    conn.execute("INSERT INTO darkweb_mentions VALUES ('dw1', 'strict-1', NULL, 'ahmia_clearnet', 'au.bank.in', 'user/repo', 'brand_mention', 'UNVERIFIED_CLAIM', '{\"sub_source\":\"github_public_code\"}', 0.62, ?, ?)", (now, json.dumps([ev])))
    conn.commit()

    p4 = get_phase4_dashboard(conn, "strict-1")
    assert p4["kpis"]["active_threat_iocs"] == 2
    assert p4["kpis"]["riot_suppressed_ips"] == 1
    assert p4["kpis"]["code_leak_mentions"] == 1


def test_passive_archived_html_replaces_urlscan_with_real_sri_and_apis():
    from dashboard.passive_web_intel import parse_archived_html_passive

    sample_html = """
    <html><head><title>AU Small Finance Bank</title>
    <meta http-equiv="Content-Security-Policy" content="script-src 'self' cdn.jsdelivr.net">
    <script src="https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js" integrity="sha384-abc123"></script>
    <script src="https://www.googletagmanager.com/gtm.js?id=GTM-XXXX"></script>
    </head><body>
    <iframe src="https://chat.salesforce.com/widget"></iframe>
    <script>fetch("/api/v2/accounts/balance"); const auth = "/oauth2/token";</script>
    </body></html>
    """
    parsed = parse_archived_html_passive(sample_html, base_url="https://www.au.bank.in/", own_apexes={"au.bank.in", "aubank.in"})
    assert parsed["page_title"] == "AU Small Finance Bank"
    jq = next(s for s in parsed["scripts"] if "jquery" in s["url"])
    gtm = next(s for s in parsed["scripts"] if "googletagmanager" in s["url"])
    assert jq["has_sri"] is True and jq["csp_covered"] is True
    assert gtm["has_sri"] is False and gtm["csp_covered"] is False
    routes = {a["route"] for a in parsed["apis"]}
    assert "/api/v2/accounts/balance" in routes and "/oauth2/token" in routes
    vendor_hosts = {v[0] for v in parsed["vendors"]}
    assert "chat.salesforce.com" in vendor_hosts and "cdn.jsdelivr.net" in vendor_hosts


def test_cloudflare_urlscanner_v2_result_and_dom_parser():
    from dashboard.cloudflare_intel import parse_cloudflare_scan_result

    mock_cf_doc = {
        "page": {"domain": "www.au.bank.in", "url": "https://www.au.bank.in/", "title": "AU Bank", "status": 200, "server": "cloudflare"},
        "task": {"time": "2026-12-20T05:00:00Z", "url": "https://www.au.bank.in/"},
        "meta": {"processors": {"wappa": {"data": [{"app": "jQuery", "version": "3.5.1"}, {"app": "Bootstrap", "version": "5.3.0"}]}}},
        "lists": {"domains": ["www.au.bank.in", "cdn.jsdelivr.net", "www.googletagmanager.com"]},
        "data": {
            "requests": [
                {"request": {"request": {"url": "https://www.au.bank.in/"}}, "response": {"response": {"headers": {"content-security-policy": "script-src 'self' cdn.jsdelivr.net", "strict-transport-security": "max-age=31536000"}}}},
                {"request": {"request": {"url": "https://www.au.bank.in/api/v2/rates", "headers": {"authorization": "Bearer xyz"}}}, "response": {"response": {"mimeType": "application/json", "headers": {}}}},
                {"request": {"request": {"url": "https://cdn.jsdelivr.net/npm/jquery@3.5.1/dist/jquery.min.js"}}, "response": {"hash": "sha256abc", "response": {"mimeType": "application/javascript", "headers": {}}}},
            ]
        },
        "verdicts": {"overall": {"malicious": False}},
    }
    dom_html = '<html><head><script src="https://cdn.jsdelivr.net/npm/jquery@3.5.1/dist/jquery.min.js" integrity="sha384-valid"></script></head></html>'
    res = parse_cloudflare_scan_result(mock_cf_doc, apex="au.bank.in", own_apexes={"au.bank.in", "aubank.in"}, dom_html=dom_html)
    assert res["malicious"] is False
    assert ("jQuery", "3.5.1") in res["technologies"]
    assert any(a["route"] == "/api/v2/rates" and a["auth_indicator"] == "Bearer / JWT" for a in res["apis"])
    jq = next(s for s in res["scripts"] if "jquery" in s["url"])
    assert jq["has_sri"] is True and jq["csp_covered"] is True


def test_cloudflare_tokens_detection_and_zero_secret_leak():
    prev = {k: os.environ.get(k) for k in ("MIRAGE_URL_SCANNER", "MIRAGE_RADAR", "CLOUDFLARE_ACCOUNT_ID")}
    try:
        os.environ["MIRAGE_URL_SCANNER"] = "cf-secret-scanner-999"
        os.environ["MIRAGE_RADAR"] = "cf-secret-radar-888"
        os.environ["CLOUDFLARE_ACCOUNT_ID"] = "0123456789abcdef0123456789abcdef"
        st = get_configured_connectors()
        assert st["auth_keys"]["MIRAGE_URL_SCANNER"]["configured"] is True
        assert st["auth_keys"]["MIRAGE_RADAR"]["configured"] is True
        blob = json.dumps(st)
        assert "cf-secret-scanner-999" not in blob
        assert "cf-secret-radar-888" not in blob
    finally:
        for k, v in prev.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
