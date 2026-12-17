"""Comprehensive tests for Mirage Phase 1 + live integration with Phase 0, Phase 2, and Phase 3."""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path

from core.local_ai import MockLLM, MockSecureBERTEmbedder, MockSecureBERTNER, LocalAI, load_local_ai
from core.policy_guard import check_and_log, start_scan
from db import open_db
from phase1 import Phase1Config, run_phase1
from phase1.collectors import ForbiddenEndpointError, PassiveCollector, parse_bbot_passive_jsonl
from phase1.config import bbot_passive_preset_yaml, classify_ip_cloud, match_dangling_cname_provider
from phase1.fixtures import _make_png, build_au_bank_replay_fixtures
from phase1.graph_prep import load_phase1_graph
from phase1.visual import compute_dom_metadata, compute_image_hashes, favicon_mmh3, fingerprint_capture, hamming_distance

FIXED_NOW = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)


def _make_ai_with_tiebreaker(env_choice: str = "unknown") -> LocalAI:
    def handler(messages, schema):
        # Extract the first allowed evidence id from user prompt so strict citation validation passes
        user_msg = messages[-1]["content"]
        eid = "ev_missing"
        for tok in user_msg.replace("[", " ").replace("]", " ").replace("'", " ").replace('"', " ").replace(",", " ").split():
            if tok.startswith("ev_"):
                eid = tok
                break
        return {
            "environment": env_choice,
            "rationale": "Contradictory UAT hostname with production EV cert; requires owner confirmation.",
            "evidence_ids": [eid],
        }
    return LocalAI(MockSecureBERTNER(), MockSecureBERTEmbedder(), MockLLM(handler=handler), mode="mock")


def test_phase1_full_au_bank_replay_pipeline(tmp_path: Path):
    conn = open_db(":memory:")
    scan_id = start_scan(conn, "p1-au-001", "au_bank_real", replay_mode=True)
    cfg = Phase1Config(cache_dir=tmp_path / "cache", disable_rate_limit_sleep=True)
    ai = _make_ai_with_tiebreaker("unknown")
    fixtures = build_au_bank_replay_fixtures()

    report = run_phase1(scan_id, conn, replay_mode=True, config=cfg, ai=ai, fixtures=fixtures, now=FIXED_NOW, mark_complete=True)

    # 1. Dual-Scope zero active probes & zero ungrounded citations
    active_probes = conn.execute("SELECT active_probes_sent FROM v_au_bank_active_probes_sent").fetchone()[0]
    assert active_probes == 0, f"Expected 0 active probes on real AU Bank, got {active_probes}"
    ungrounded = conn.execute("SELECT * FROM v_ungrounded_citations").fetchall()
    assert ungrounded == [], f"Found ungrounded citations: {[dict(r) for r in ungrounded]}"

    # 2. Policy audit log recorded passive queries
    audit_count = conn.execute(
        "SELECT COUNT(*) FROM policy_audit_log WHERE scan_id = ? AND action_type = 'passive_query' AND decision = 'ALLOWED'",
        (scan_id,),
    ).fetchone()[0]
    assert audit_count >= 10

    # 3. Ownership verdicts across bank assets, lookalike clone, conflicted host, and unrelated host
    rows = {r["canonical_key"]: dict(r) for r in conn.execute("SELECT * FROM assets WHERE entity_type = 'fqdn'").fetchall()}
    assert rows["au.bank.in"]["ownership_status"] == "CONFIRMED_OWNED"
    assert rows["aubank.in"]["ownership_status"] == "CONFIRMED_OWNED"
    assert rows["netbanking.au.bank.in"]["ownership_status"] == "CONFIRMED_OWNED"
    assert rows["au-bank-kyc-verify.xyz"]["ownership_status"] == "LOOKALIKE"
    assert rows["au-verify-conflict.example"]["ownership_status"] == "UNRESOLVED"
    assert "unrelated-neighbor.example" not in rows
    assert report.filtered_unrelated >= 1

    # 4. Dual-sided Owner Question emitted for conflicted host
    oqs = conn.execute("SELECT * FROM owner_questions WHERE scan_id = ?", (scan_id,)).fetchall()
    assert len(oqs) >= 1
    oq = dict(oqs[0])
    assert len(json.loads(oq["supporting_evidence_ids"])) >= 1
    assert len(json.loads(oq["opposing_evidence_ids"])) >= 1

    # 5. No CT double-counting (certspotter + crt.sh both present for au.bank.in -> single ct_logs group)
    au_node = conn.execute(
        "SELECT metadata_json FROM graph_nodes WHERE scan_id = ? AND label = 'au.bank.in'", (scan_id,)
    ).fetchone()
    belief_meta = json.loads(au_node["metadata_json"])["ownership_belief"]
    ct_groups = [c for c in belief_meta["contributions"] if c["group"] == "ct_logs"]
    assert len(ct_groups) == 1

    # 6. 3-Tier Environment Classification
    assert rows["au.bank.in"]["environment"] == "prod"
    assert rows["netbanking.au.bank.in"]["environment"] == "prod"
    assert rows["uat-cards.aubank.in"]["environment"] == "uat"
    assert rows["legacy-portal.aubank.in"]["environment"] == "legacy"
    # Contradictory uat-login.au.bank.in triggered Tier-3 Qwen SLM tie-breaker!
    uat_node = json.loads(conn.execute(
        "SELECT metadata_json FROM graph_nodes WHERE scan_id = ? AND label = 'uat-login.au.bank.in'", (scan_id,)
    ).fetchone()["metadata_json"])
    assert uat_node["environment_tier"] == 3
    assert rows["uat-login.au.bank.in"]["environment"] == "unknown"
    # Cryptic los2.au.bank.in went through Tier-2 SecureBERT ML
    los2_node = json.loads(conn.execute(
        "SELECT metadata_json FROM graph_nodes WHERE scan_id = ? AND label = 'los2.au.bank.in'", (scan_id,)
    ).fetchone()["metadata_json"])
    assert los2_node["environment_tier"] in (2, 3)

    # 7. Dual-apex migration alias (aubank.in -> au.bank.in) & dangling CNAME
    mig = conn.execute(
        "SELECT a1.canonical_key AS src, a2.canonical_key AS dst FROM asset_aliases al "
        "JOIN assets a1 ON a1.asset_id = al.src_asset_id "
        "JOIN assets a2 ON a2.asset_id = al.dst_asset_id "
        "WHERE al.relation_type = 'migrated_to'"
    ).fetchall()
    assert any(r["src"] == "aubank.in" and r["dst"] == "au.bank.in" for r in mig)
    assert any(d["hostname"] == "uat-cards.aubank.in" and "Azure" in d["provider"] for d in report.dangling_cnames)

    # 8. APIs discovered (XHR + JS + Wayback REST/SOAP/GraphQL)
    apis = {r["route"]: r["api_style"] for r in conn.execute("SELECT route, api_style FROM apis WHERE scan_id = ?", (scan_id,)).fetchall()}
    assert "/api/v2/upi/validate" in apis and apis["/api/v2/upi/validate"] == "rest"
    assert "/api/v2/auth/otp" in apis
    assert "/graphql" in apis and apis["/graphql"] == "graphql"
    assert "/api/v1/loans/status" in apis
    assert "/soap/branch.wsdl" in apis and apis["/soap/branch.wsdl"] == "soap"

    # 9. Visual fingerprints computed with close Hamming distance for clone
    clone_vf = conn.execute(
        "SELECT vf.* FROM visual_fingerprints vf JOIN assets a ON a.asset_id = vf.asset_id "
        "WHERE a.canonical_key = 'au-bank-kyc-verify.xyz' AND vf.scan_id = ?",
        (scan_id,),
    ).fetchone()
    assert clone_vf is not None
    assert clone_vf["phash"] and len(clone_vf["phash"]) == 16
    assert clone_vf["baseline_hamming_distance"] is not None and clone_vf["baseline_hamming_distance"] <= 10
    assert clone_vf["favicon_mmh3"] is not None

    # 10. NetworkX graph loads cleanly
    g = load_phase1_graph(conn, scan_id)
    assert g.number_of_nodes() == report.graph_nodes and g.number_of_nodes() >= 8
    assert g.number_of_edges() >= 1


def test_replay_mode_fail_closed_zero_network_calls(tmp_path: Path):
    conn = open_db(":memory:")
    scan_id = start_scan(conn, "p1-offline-001", "au_bank_real", replay_mode=True)
    cfg = Phase1Config(cache_dir=tmp_path / "empty_cache", disable_rate_limit_sleep=True)

    called = {"http": 0, "dns": 0}

    def boom_http(url, headers, timeout):
        called["http"] += 1
        raise AssertionError(f"Network HTTP call attempted in replay_mode: {url}")

    def boom_dns(name, rtype):
        called["dns"] += 1
        raise AssertionError(f"Network DNS call attempted in replay_mode: {name}")

    report = run_phase1(
        scan_id, conn, replay_mode=True, config=cfg, ai=load_local_ai("mock"),
        http_get=boom_http, dns_resolve=boom_dns, now=FIXED_NOW,
    )
    assert called["http"] == 0 and called["dns"] == 0
    assert report.collector_stats["replay_misses"] > 0


def test_urlscan_post_scan_is_strictly_forbidden(tmp_path: Path):
    conn = open_db(":memory:")
    scan_id = start_scan(conn, "p1-forbid-001", "au_bank_real", replay_mode=False)
    cfg = Phase1Config(cache_dir=tmp_path / "cache", disable_rate_limit_sleep=True)
    collector = PassiveCollector(conn, scan_id, cfg, replay_mode=False)
    try:
        collector._fetch_bytes(
            source_key="urlscan", target="au.bank.in", cache_key="bad",
            url="https://urlscan.io/api/v1/scan/",
        )
        raise AssertionError("Expected ForbiddenEndpointError for URLScan /api/v1/scan")
    except ForbiddenEndpointError:
        pass


def test_visual_fingerprinting_and_parked_filtering(tmp_path: Path):
    official = _make_png("au_official")
    clone = _make_png("au_clone")
    unrelated = _make_png("unrelated")
    blank = _make_png("blank")

    p_off, d_off, b_off = compute_image_hashes(official)
    p_cln, _, _ = compute_image_hashes(clone)
    p_unr, _, _ = compute_image_hashes(unrelated)
    _, _, b_blk = compute_image_hashes(blank)

    assert p_off and d_off and not b_off
    assert b_blk is True
    assert hamming_distance(p_off, p_cln) <= 8
    assert hamming_distance(p_off, p_unr) > 12
    assert isinstance(favicon_mmh3(b"AU_FAVICON"), int)

    dom_h, title, noindex = compute_dom_metadata(
        "<html><head><meta name='robots' content='noindex'><title>UAT Portal</title></head><body>Hi</body></html>"
    )
    assert dom_h and title == "UAT Portal" and noindex is True

    parked_res = fingerprint_capture(
        screenshot_bytes=clone,
        dom_html="<html><head><title>403 Forbidden - Access Denied</title></head></html>",
        http_status=403,
        baseline_phash=p_off,
    )
    assert parked_res.is_parked_or_error is True
    assert parked_res.baseline_hamming_distance is None


def test_snapshot_drift_detection_across_two_scans(tmp_path: Path):
    conn = open_db(":memory:")
    cfg = Phase1Config(cache_dir=tmp_path / "cache", disable_rate_limit_sleep=True)
    ai = _make_ai_with_tiebreaker("unknown")
    fix1 = build_au_bank_replay_fixtures()

    s1 = start_scan(conn, "p1-drift-001", "au_bank_real", replay_mode=True)
    run_phase1(s1, conn, replay_mode=True, config=cfg, ai=ai, fixtures=fix1, now=FIXED_NOW)

    # Second scan: IP changes on netbanking.au.bank.in + new subdomain added
    fix2 = copy.deepcopy(fix1)
    fix2["dns"]["netbanking.au.bank.in"]["records"]["A"] = ["23.45.67.99"]
    fix2["http"]["certspotter:au.bank.in"][0]["dns_names"].append("cards-new.au.bank.in")
    fix2["dns"]["cards-new.au.bank.in"] = {
        "rcode": "NOERROR",
        "records": {"A": ["104.18.12.34"], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []},
    }

    s2 = start_scan(conn, "p1-drift-002", "au_bank_real", replay_mode=True)
    rep2 = run_phase1(s2, conn, replay_mode=True, config=cfg, ai=ai, fixtures=fix2, now=FIXED_NOW)

    assert rep2.drift_events >= 2
    ev_types = {r["event_type"] for r in conn.execute("SELECT event_type FROM drift_events WHERE scan_id = ?", (s2,)).fetchall()}
    assert "dns_changed" in ev_types
    assert "asset_added" in ev_types
    assert conn.execute("SELECT * FROM v_ungrounded_citations").fetchall() == []


def test_cloud_cidr_dangling_cname_and_bbot_helpers(tmp_path: Path):
    assert classify_ip_cloud("104.18.12.34") == "Cloudflare"
    assert classify_ip_cloud("23.45.67.89") == "Akamai"
    assert classify_ip_cloud("198.51.100.77") is None
    assert "Azure" in (match_dangling_cname_provider("au-uat.azurewebsites.net") or "")

    preset = bbot_passive_preset_yaml(["au.bank.in", "aubank.in"])
    assert "require_flags:\n  - passive" in preset
    assert "- active" in preset and "- invasive" in preset

    jl = tmp_path / "bbot.jsonl"
    jl.write_text(
        json.dumps({"type": "DNS_NAME", "data": "pay.au.bank.in"}) + "\n"
        + json.dumps({"type": "DNS_NAME", "data": "*.cards.aubank.in"}) + "\n",
        encoding="utf-8",
    )
    assert parse_bbot_passive_jsonl(jl) == ["cards.aubank.in", "pay.au.bank.in"]


def test_end_to_end_integration_phase1_to_phase2_and_phase3(tmp_path: Path):
    """Verify Phase 1 SQLite & replay_cache outputs are directly ingested by real Phase 2 & Phase 3!"""
    from phase2.captures import load_captures
    from phase3.extract import extract as phase3_extract
    from phase3.pipeline import run_phase3

    conn = open_db(":memory:")
    cache_dir = tmp_path / "replay_cache"
    cfg = Phase1Config(cache_dir=cache_dir, disable_rate_limit_sleep=True)
    ai = _make_ai_with_tiebreaker("unknown")
    fixtures = build_au_bank_replay_fixtures()

    # Run Phase 1
    scan_id = start_scan(conn, "p1-e2e-001", "au_bank_real", replay_mode=True)
    p1_report = run_phase1(scan_id, conn, replay_mode=True, config=cfg, ai=ai, fixtures=fixtures, now=FIXED_NOW)
    assert p1_report.stored_assets >= 8

    # Verify Phase 2 captures.py ingests Phase 1 evidence & cache cleanly with ZERO problems
    captures, problems = load_captures(conn, scan_id, cache_dir, FIXED_NOW)
    assert problems == [], f"Phase 2 load_captures reported problems: {problems}"
    kinds = {c.kind for c in captures}
    assert {"http", "dns", "tls", "internetdb", "html"}.issubset(kinds), f"Missing capture kinds: {kinds}"

    # Verify Phase 3 extract.py ingests Phase 1 URLScan result JSON + paired DOM HTML cleanly
    assets_by_host = {
        r["canonical_key"]: dict(r)
        for r in conn.execute("SELECT * FROM assets WHERE entity_type = 'fqdn'").fetchall()
    }
    ext = phase3_extract(conn, [scan_id], cache_dir, ("au.bank.in", "aubank.in"), assets_by_host)
    assert ext.skipped["cache_miss"] == 0
    assert ext.skipped["unparsed"] == 0
    assert any("razorpay.com" in s.url for s in ext.scripts), "Phase 3 did not extract Razorpay script from Phase 1 URLScan capture"
    assert "netbanking.au.bank.in" in ext.doms, "Phase 3 did not pair Phase 1 archived DOM HTML"

    # Run full Phase 3 pipeline directly on top of Phase 1's SQLite scan!
    p3_scan_id = start_scan(conn, "p3-e2e-001", "au_bank_real", replay_mode=True)
    run_phase3(conn, p3_scan_id, input_scan_ids=[scan_id], cache_dir=cache_dir, ai=load_local_ai("mock"))

    vendors = [dict(r) for r in conn.execute("SELECT * FROM vendors WHERE scan_id = ?", (p3_scan_id,)).fetchall()]
    assert any("razorpay" in v["vendor_domain"] for v in vendors), f"Expected razorpay vendor, got {vendors}"
    scripts = conn.execute("SELECT * FROM script_inventory WHERE scan_id = ?", (p3_scan_id,)).fetchall()
    assert len(scripts) >= 1
    assert conn.execute("SELECT * FROM v_ungrounded_citations").fetchall() == []
    assert conn.execute("SELECT active_probes_sent FROM v_au_bank_active_probes_sent").fetchone()[0] == 0


def test_urlscan_anonymous_search_metadata_and_screenshot_fallback(tmp_path: Path):
    """Without URLSCAN_API_KEY, anonymous URLScan skips gated /result/ (zero 403s) and still grabs screenshots!"""
    conn = open_db(":memory:")
    scan_id = start_scan(conn, "p1-anon-us-001", "au_bank_real", replay_mode=False)
    cfg = Phase1Config(cache_dir=tmp_path / "cache", disable_rate_limit_sleep=True)
    au_png = _make_png("au_official")
    uuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

    requested_urls: list[str] = []

    def fake_http(url: str, headers: dict[str, str], timeout: float) -> bytes:
        requested_urls.append(url)
        if "/api/v1/search/" in url:
            return json.dumps({
                "results": [{
                    "_id": uuid,
                    "task": {"uuid": uuid, "domain": "au.bank.in", "url": "https://au.bank.in/", "time": "2026-12-16T08:00:00Z"},
                    "page": {"domain": "au.bank.in", "url": "https://au.bank.in/", "title": "AU Small Finance Bank", "status": "200", "server": "nginx/1.24.0"},
                    "screenshot": f"https://urlscan.io/screenshots/{uuid}.png",
                }]
            }).encode("utf-8")
        if f"/screenshots/{uuid}.png" in url:
            return au_png
        raise AssertionError(f"Should not have requested key-gated endpoint anonymously: {url}")

    # Ensure URLSCAN_API_KEY is unset for this collector check
    cfg.sources_doc = {"sources": {"urlscan": {"auth": {"env": "MIRAGE_UNSET_TEST_KEY"}}}}
    collector = PassiveCollector(conn, scan_id, cfg, replay_mode=False, http_get=fake_http)
    arcs = collector.fetch_urlscan_archives("au.bank.in")

    assert len(arcs) == 1
    assert arcs[0].is_search_summary_only is True
    assert arcs[0].screenshot_bytes == au_png
    assert any("/screenshots/" in u for u in requested_urls)
    assert not any("/api/v1/result/" in u for u in requested_urls)
    assert not any("/dom/" in u for u in requested_urls)


def test_urlquery_v2_passive_archives_feed_phase2_and_phase3(tmp_path: Path):
    """urlquery.net Public API v2 passive reports convert cleanly into Phase 2 captures & Phase 3 supply-chain graph!"""
    from phase2.captures import load_captures
    from phase3.extract import extract as phase3_extract
    from phase3.pipeline import run_phase3

    conn = open_db(":memory:")
    cache_dir = tmp_path / "cache"
    cfg = Phase1Config(cache_dir=cache_dir, disable_rate_limit_sleep=True)
    au_png = _make_png("au_official")
    rep_id = "uq-rep-9999"

    fixtures = {
        "http": {
            "certspotter:au.bank.in": [{
                "dns_names": ["au.bank.in", "netbanking.au.bank.in"],
                "issuer": {"friendly_name": "DigiCert Global G2"},
                "org": "AU Small Finance Bank Limited",
                "not_before": "2026-06-01T00:00:00Z",
                "not_after": "2027-06-01T00:00:00Z",
            }],
            "urlquery_search:au.bank.in": {
                "data": {
                    "items": [{
                        "report_id": rep_id,
                        "url": {"addr": "https://netbanking.au.bank.in/login", "domain": "netbanking.au.bank.in"},
                        "date": "2026-12-16T09:00:00Z",
                    }]
                }
            },
            f"urlquery_report:{rep_id}": {
                "overview": {
                    "url": {"addr": "https://netbanking.au.bank.in/login"},
                    "final_url": {"addr": "https://netbanking.au.bank.in/login"},
                    "title": "AU 0101 NetBanking Login",
                    "status_code": 200,
                    "date": "2026-12-16T09:00:00Z",
                },
                "http": [
                    {
                        "request": {"url": "https://netbanking.au.bank.in/login", "method": "GET"},
                        "response": {
                            "status_code": 200,
                            "headers": {"Server": "nginx/1.24.0 (Ubuntu)", "Strict-Transport-Security": "max-age=31536000; preload", "Content-Type": "text/html"},
                        },
                    },
                    {
                        "request": {"url": "https://netbanking.au.bank.in/api/v2/session/init", "method": "POST"},
                        "response": {"status_code": 200, "headers": {"Content-Type": "application/json"}},
                    },
                ],
                "javascript": [
                    {
                        "url": "https://checkout.razorpay.com/v1/checkout.js",
                        "sha256": "c" * 64,
                        "content": "console.log('razorpay');",
                    }
                ],
            },
            f"urlquery_shot:{rep_id}": au_png,
        },
        "dns": {
            "au.bank.in": {"rcode": "NOERROR", "records": {"A": ["104.18.12.34"], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []}},
            "netbanking.au.bank.in": {"rcode": "NOERROR", "records": {"A": ["23.45.67.89"], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []}},
        },
    }

    scan_id = start_scan(conn, "p1-uq-001", "au_bank_real", replay_mode=True)
    rep = run_phase1(scan_id, conn, replay_mode=True, config=cfg, ai=load_local_ai("mock"), fixtures=fixtures, now=FIXED_NOW)

    assert rep.visual_fingerprints >= 1
    assert rep.apis_discovered >= 1
    ev_sources = {r[0] for r in conn.execute("SELECT DISTINCT source_name FROM evidence WHERE scan_id = ?", (scan_id,)).fetchall()}
    assert "urlquery" in ev_sources

    # Phase 2 ingests urlquery HTTP headers cleanly
    captures, problems = load_captures(conn, scan_id, cache_dir, FIXED_NOW)
    assert problems == []
    assert any(c.kind == "http" and "netbanking.au.bank.in" in c.url for c in captures)

    # Phase 3 ingests urlquery script transactions seamlessly
    assets_by_host = {
        r["canonical_key"]: dict(r)
        for r in conn.execute("SELECT * FROM assets WHERE entity_type = 'fqdn'").fetchall()
    }
    ext = phase3_extract(conn, [scan_id], cache_dir, ("au.bank.in", "aubank.in"), assets_by_host)
    assert any("razorpay.com" in s.url for s in ext.scripts)

    p3_scan = start_scan(conn, "p3-uq-001", "au_bank_real", replay_mode=True)
    run_phase3(conn, p3_scan, input_scan_ids=[scan_id], cache_dir=cache_dir, ai=load_local_ai("mock"))
    vendors = [r["vendor_domain"] for r in conn.execute("SELECT vendor_domain FROM vendors WHERE scan_id = ?", (p3_scan,)).fetchall()]
    assert any("razorpay" in v for v in vendors)
    assert conn.execute("SELECT * FROM v_ungrounded_citations").fetchall() == []
    assert conn.execute("SELECT active_probes_sent FROM v_au_bank_active_probes_sent").fetchone()[0] == 0


def test_urlquery_submissions_endpoint_is_strictly_forbidden(tmp_path: Path):
    conn = open_db(":memory:")
    scan_id = start_scan(conn, "p1-uq-forbid-001", "au_bank_real", replay_mode=False)
    cfg = Phase1Config(cache_dir=tmp_path / "cache", disable_rate_limit_sleep=True)
    collector = PassiveCollector(conn, scan_id, cfg, replay_mode=False)
    for bad_url in (
        "https://api.urlquery.net/public/v2/submissions",
        "https://api.urlquery.net/public/v2/monitoring/pages",
    ):
        try:
            collector._fetch_bytes(source_key="urlquery", target="au.bank.in", cache_key="bad", url=bad_url)
            raise AssertionError(f"Expected ForbiddenEndpointError for {bad_url}")
        except ForbiddenEndpointError:
            pass


def test_internetdb_skips_ipv6_cleanly(tmp_path: Path):
    conn = open_db(":memory:")
    scan_id = start_scan(conn, "p1-ipv6-001", "au_bank_real", replay_mode=False)
    cfg = Phase1Config(cache_dir=tmp_path / "cache", disable_rate_limit_sleep=True)
    urls_called: list[str] = []

    def fake_http(url: str, headers: dict[str, str], timeout: float) -> bytes:
        urls_called.append(url)
        return json.dumps({"data": {"asns": ["20940"], "prefix": "2600:140f::/32"}}).encode("utf-8")

    collector = PassiveCollector(conn, scan_id, cfg, replay_mode=False, http_get=fake_http)
    intel = collector.fetch_ip_intel("2600:140f:a800::6011:a818")
    assert intel.asn == "AS20940"
    assert not any("internetdb.shodan.io" in u for u in urls_called)
    assert any("stat.ripe.net" in u for u in urls_called)
