"""Comprehensive tests for Mirage Phase 4 (Threat Intelligence — 100% Passive & Lawful)."""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path

from core.evidence_store import add_evidence, canonical_json
from core.identity import identify_asset
from core.local_ai import LocalAI, MockLLM, MockSecureBERTEmbedder, MockSecureBERTNER, load_local_ai
from core.policy_guard import get_guard, start_scan
from db import open_db
from phase1 import Phase1Config, run_phase1
from phase1.fixtures import build_au_bank_replay_fixtures
from phase4 import CTIProvider, CommunityCTIProvider, Phase4Config, run_phase4
from phase4.fixtures import build_phase4_replay_fixtures
from phase4.providers import (
    DisallowedSelectorError,
    ForbiddenOnionError,
    RawDarkwebMention,
    RawIOCRecord,
    RawInfostealerRecord,
    register_cti_provider,
    sanitize_hudson_rock_payload,
)

FIXED_NOW = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)


def _seed_phase1_and_phase3_graph(conn, scan_id: str, cache_dir: Path) -> None:
    """Populate realistic Phase 1 assets + Phase 3 vendor/script/journey graph for Phase 4 testing."""
    p1_cfg = Phase1Config(cache_dir=cache_dir, disable_rate_limit_sleep=True)
    run_phase1(
        scan_id, conn, replay_mode=True, config=p1_cfg, ai=load_local_ai("mock"),
        fixtures=build_au_bank_replay_fixtures(), now=FIXED_NOW,
    )
    # Seed a Phase 3 BankingJourney -> BankAsset -> ThirdPartyVendor (razorpay.com) + script hash
    nb_id = identify_asset("au_bank_real", "fqdn", "netbanking.au.bank.in").asset_id
    ev_id = add_evidence(
        conn, scan_id=scan_id, asset_id=nb_id, source_name="phase3_seed",
        source_group="urlscan_render", raw_payload={"seed": "razorpay"},
        excerpt={"vendor": "razorpay.com"}, cache_dir=cache_dir,
    )
    conn.execute(
        "INSERT OR REPLACE INTO vendors "
        "(id, scan_id, vendor_domain, vendor_name, tier, category, origin_asset_id, anchor_type, hop_chain_json, confidence, evidence_ids) "
        "VALUES (?, ?, 'razorpay.com', 'Razorpay', 3, 'payment', ?, 'script_src', ?, 0.95, ?)",
        ("v_razorpay", scan_id, nb_id, canonical_json(["netbanking.au.bank.in", "razorpay.com"]), canonical_json([ev_id])),
    )
    conn.execute(
        "INSERT OR REPLACE INTO script_inventory "
        "(id, scan_id, asset_id, vendor_id, script_url, sha256_hash, has_sri, csp_covered, hash_changed, behavior_risk_signal, h_script_verdict, evidence_ids) "
        "VALUES (?, ?, ?, 'v_razorpay', 'https://checkout.razorpay.com/v1/checkout.js', ?, 0, 0, 1, 'form_access_suspected', 'ESCALATE', ?)",
        ("sc_razorpay", scan_id, nb_id, "d" * 64, canonical_json([ev_id])),
    )
    # Minimal Phase 3 property graph: Payments_UPI -> netbanking.au.bank.in -> razorpay.com
    conn.execute(
        "INSERT OR REPLACE INTO graph_nodes (id, scan_id, node_type, label, journey_weight, metadata_json) "
        "VALUES ('j_upi', ?, 'BankingJourney', 'Payments_UPI', 1.0, '{}')",
        (scan_id,),
    )
    conn.execute(
        "INSERT OR REPLACE INTO graph_nodes (id, scan_id, node_type, label, journey_weight, metadata_json) "
        "VALUES ('a_nb', ?, 'BankAsset', 'netbanking.au.bank.in', 0.0, ?)",
        (scan_id, canonical_json({"asset_id": nb_id})),
    )
    conn.execute(
        "INSERT OR REPLACE INTO graph_nodes (id, scan_id, node_type, label, journey_weight, metadata_json) "
        "VALUES ('v_node_rzp', ?, 'ThirdPartyVendor', 'razorpay.com', 0.0, '{}')",
        (scan_id,),
    )
    conn.execute(
        "INSERT OR REPLACE INTO graph_edges (id, scan_id, src_node_id, dst_node_id, edge_kind, propagation_mode, probability, evidence_ids) "
        "VALUES ('e_j_nb', ?, 'j_upi', 'a_nb', 'api_call', 'both', 0.95, ?)",
        (scan_id, canonical_json([ev_id])),
    )
    conn.execute(
        "INSERT OR REPLACE INTO graph_edges (id, scan_id, src_node_id, dst_node_id, edge_kind, propagation_mode, probability, evidence_ids) "
        "VALUES ('e_nb_rzp', ?, 'a_nb', 'v_node_rzp', 'script_execution', 'compromise', 0.90, ?)",
        (scan_id, canonical_json([ev_id])),
    )
    conn.commit()


def _make_mock_qwen_ai() -> LocalAI:
    def handler(messages, schema):
        user_text = messages[-1]["content"]
        eid = "ev_missing"
        for tok in user_text.replace("[", " ").replace("]", " ").replace("'", " ").replace('"', " ").replace(",", " ").split():
            if tok.startswith("ev_"):
                eid = tok
                break
        low = user_text.lower()
        if "razorpay" in low:
            cat, rel, actor = "vendor_breach", True, "Akira"
        elif "phish" in low or "scampage" in low:
            cat, rel, actor = "phishing_kit", True, "FIN-Phish-IN"
        else:
            cat, rel, actor = "brand_impersonation", True, None
        return {
            "qwen_category": cat,
            "is_target_relevant": rel,
            "threat_actor": actor,
            "rationale": f"Classified {cat} from grounded passive evidence.",
            "evidence_ids": [eid],
        }
    return LocalAI(MockSecureBERTNER(), MockSecureBERTEmbedder(), MockLLM(handler=handler), mode="mock")


def test_phase4_full_replay_pipeline_and_guardrails(tmp_path: Path):
    conn = open_db(":memory:")
    cache_dir = tmp_path / "cache"
    scan_id = start_scan(conn, "p4-au-001", "au_bank_real", replay_mode=True)
    _seed_phase1_and_phase3_graph(conn, scan_id, cache_dir)

    cfg = Phase4Config(cache_dir=cache_dir, disable_rate_limit_sleep=True)
    report = run_phase4(
        conn, scan_id, replay_mode=True, config=cfg,
        ai=_make_mock_qwen_ai(), fixtures=build_phase4_replay_fixtures(), now=FIXED_NOW,
    )

    # 1. Dual-Scope zero active probes & zero ungrounded citations
    assert conn.execute("SELECT active_probes_sent FROM v_au_bank_active_probes_sent").fetchone()[0] == 0
    assert conn.execute("SELECT * FROM v_ungrounded_citations").fetchall() == []

    # 2. IOC enrichments persisted across URLhaus, ThreatFox, OTX, AbuseIPDB, GreyNoise
    feeds = {r[0] for r in conn.execute("SELECT DISTINCT feed_source FROM ioc_enrichments WHERE scan_id = ?", (scan_id,)).fetchall()}
    assert {"urlhaus", "threatfox", "otx", "abuseipdb", "greynoise"}.issubset(feeds)

    # 3. GreyNoise RIOT suppresses Cloudflare CDN IP (104.18.12.34) even though AbuseIPDB scored it 85!
    assert "104.18.12.34" in report.riot_suppressed_ips
    assert not any("104.18.12.34" in a["key"] for a in report.drift_alerts)

    # 4. Claim vs. Breach discipline: single-source Ransomware.live claim on razorpay.com stays UNVERIFIED_CLAIM + emits Owner Question
    rzp_row = conn.execute(
        "SELECT * FROM darkweb_mentions WHERE scan_id = ? AND selector_matched = 'razorpay.com'", (scan_id,)
    ).fetchone()
    assert rzp_row is not None
    assert rzp_row["claim_status"] == "UNVERIFIED_CLAIM"
    assert rzp_row["linked_node_id"] == "v_node_rzp"
    oqs = conn.execute("SELECT * FROM owner_questions WHERE scan_id = ? AND finding_id = ?", (scan_id, rzp_row["id"])).fetchall()
    assert len(oqs) == 1

    # 5. Obvious "AU" collisions (Australia .gov.au & Sydney travel) dropped as FALSE_POSITIVE
    fps = conn.execute(
        "SELECT * FROM darkweb_mentions WHERE scan_id = ? AND claim_status = 'FALSE_POSITIVE'", (scan_id,)
    ).fetchall()
    assert len(fps) >= 2
    assert report.filtered_false_positives >= 2

    # 6. Hudson Rock Cavalier stores ONLY aggregate counts — ZERO raw passwords / PII anywhere in DB or evidence!
    st_rows = {r["domain"]: dict(r) for r in conn.execute("SELECT * FROM infostealer_telemetry WHERE scan_id = ?", (scan_id,)).fetchall()}
    assert st_rows["au.bank.in"]["compromised_employees"] == 4
    assert st_rows["au.bank.in"]["compromised_users"] == 19
    all_ev_text = " ".join(r[0] for r in conn.execute("SELECT excerpt_json FROM evidence").fetchall())
    assert "SECRET_SHOULD_NEVER_BE_STORED_123" not in all_ev_text
    assert "PLAINTEXT_LEAK_PASSWORD" not in all_ev_text
    assert "victim.employee@au.bank.in" not in all_ev_text

    # 7. NetworkX supply-chain propagation maps razorpay.com threat + Magecart hash onto Payments_UPI journey
    assert any(j["journey"] == "Payments_UPI" and j["severity_score"] > 0 for j in report.journey_impacts)

    # 8. Evidence-cited SOC brief generated
    assert "Phase 4 Threat Intelligence Brief" in report.brief
    assert "Payments_UPI" in report.brief


def test_negative_selector_policy_and_onion_blocking(tmp_path: Path):
    conn = open_db(":memory:")
    scan_id = start_scan(conn, "p4-guard-001", "au_bank_real", replay_mode=False)
    cfg = Phase4Config(cache_dir=tmp_path / "cache", disable_rate_limit_sleep=True)
    provider = CommunityCTIProvider(conn, scan_id, cfg, replay_mode=False, guard=get_guard())

    # Bare "AU", "au", "AUB" must ALWAYS be rejected
    for banned in ("AU", "au", "AUB", "random-unrelated-company"):
        try:
            provider.query_ransomware_live(banned)
            raise AssertionError(f"Expected DisallowedSelectorError for {banned!r}")
        except DisallowedSelectorError:
            pass
        try:
            provider.query_ahmia(banned)
            raise AssertionError(f"Expected DisallowedSelectorError for Ahmia {banned!r}")
        except DisallowedSelectorError:
            pass

    # Direct .onion URLs must ALWAYS raise ForbiddenOnionError
    try:
        provider._fetch(
            source_key="ahmia", target="au.bank.in", cache_key="bad_onion",
            url="http://darkmarket123456.onion/search?q=aubank",
        )
        raise AssertionError("Expected ForbiddenOnionError for .onion URL")
    except ForbiddenOnionError:
        pass


def test_hudson_rock_pii_sanitizer_strips_all_credentials():
    raw = {
        "employees": 7,
        "users": 31,
        "third_parties": 4,
        "last_employee_compromised": "2026-12-01T00:00:00Z",
        "passwords": ["hunter2"],
        "emails": ["ceo@au.bank.in"],
        "stealers": [{"login": "admin", "password": "secret"}],
    }
    clean = sanitize_hudson_rock_payload("au.bank.in", raw)
    assert clean["compromised_employees"] == 7
    assert clean["compromised_users"] == 31
    assert clean["third_party_domains_count"] == 4
    serialized = json.dumps(clean)
    assert "hunter2" not in serialized
    assert "ceo@au.bank.in" not in serialized
    assert "secret" not in serialized


def test_infostealer_spike_drift_alert_across_two_scans(tmp_path: Path):
    conn = open_db(":memory:")
    cache_dir = tmp_path / "cache"
    cfg = Phase4Config(cache_dir=cache_dir, infostealer_spike_threshold=5, disable_rate_limit_sleep=True)
    fix1 = build_phase4_replay_fixtures()

    s1 = start_scan(conn, "p4-drift-001", "au_bank_real", replay_mode=True)
    _seed_phase1_and_phase3_graph(conn, s1, cache_dir)
    run_phase4(conn, s1, replay_mode=True, config=cfg, ai=_make_mock_qwen_ai(), fixtures=fix1, now=FIXED_NOW)

    # Scan 2: infostealer count jumps by +12 on au.bank.in (triggers CERT-In 6h SLA infostealer_spike alert!)
    fix2 = copy.deepcopy(fix1)
    fix2["http"]["hudson_rock:au.bank.in"]["employees"] = 10
    fix2["http"]["hudson_rock:au.bank.in"]["users"] = 25

    s2 = start_scan(conn, "p4-drift-002", "au_bank_real", replay_mode=True)
    rep2 = run_phase4(
        conn, s2, input_scan_ids=[s1], replay_mode=True, config=cfg,
        ai=_make_mock_qwen_ai(), fixtures=fix2, now=FIXED_NOW,
    )
    assert any(a["event_type"] == "infostealer_spike" and a["key"] == "au.bank.in" for a in rep2.drift_alerts)
    row = conn.execute(
        "SELECT delta_since_prev_scan FROM infostealer_telemetry WHERE scan_id = ? AND domain = 'au.bank.in'", (s2,)
    ).fetchone()
    assert row["delta_since_prev_scan"] == 12
    assert conn.execute("SELECT * FROM v_ungrounded_citations").fetchall() == []


def test_replay_mode_fail_closed_zero_network_calls(tmp_path: Path):
    conn = open_db(":memory:")
    scan_id = start_scan(conn, "p4-offline-001", "au_bank_real", replay_mode=True)
    cfg = Phase4Config(cache_dir=tmp_path / "empty_cache", disable_rate_limit_sleep=True)
    called = {"n": 0}

    def boom_http(method, url, headers, body, timeout):
        called["n"] += 1
        raise AssertionError(f"Network call attempted in replay mode: {url}")

    rep = run_phase4(conn, scan_id, replay_mode=True, config=cfg, ai=load_local_ai("mock"), http_call=boom_http, now=FIXED_NOW)
    assert called["n"] == 0
    assert rep.provider_stats["replay_misses"] > 0


def test_pluggable_commercial_cti_provider_swap(tmp_path: Path):
    """Verify commercial / CERT-In STIX-TAXII feed can be swapped behind CTIProvider with zero pipeline edits."""
    class MockCommercialProvider(CTIProvider):
        name = "cert_in_commercial_taxii"

        def __init__(self, conn, scan_id, config, **kwargs):
            self.stats = {"passive_queries": 1, "blocked": 0, "cache_hits": 0, "errors": 0, "replay_misses": 0}
            self.not_run = []
            self.warnings = []

        def query_urlhaus(self, ioc_value, ioc_kind): return []
        def query_threatfox(self, ioc_value): return []
        def query_otx(self, ioc_value, ioc_kind): return []
        def query_abuseipdb(self, ip): return []
        def query_greynoise(self, ip): return []
        def query_ahmia(self, selector): return []
        def query_hudson_rock(self, domain):
            if domain == "au.bank.in":
                return RawInfostealerRecord(
                    domain="au.bank.in", source="hudson_rock_cavalier",
                    compromised_employees=1, compromised_users=2, third_party_domains_count=0,
                    last_stealer_seen="2026-12-16T00:00:00Z", source_url="https://taxii.cert-in.local/stealer",
                    sanitized_payload={"domain": "au.bank.in", "compromised_employees": 1, "compromised_users": 2},
                )
            return None
        def query_ransomware_live(self, selector):
            if selector == "AU Small Finance Bank":
                return [RawDarkwebMention(
                    source="ransomware_live", selector_matched=selector,
                    title="AU Small Finance Bank Leak Claim",
                    snippet="Unverified claim targeting AU Small Finance Bank.",
                    threat_actor="LockBit", discovered_at="2026-12-16T00:00:00Z",
                    source_url="https://taxii.cert-in.local/leaks", raw_payload={"id": "taxii-1"},
                )]
            return []

    register_cti_provider("cert_in_commercial_taxii", MockCommercialProvider)
    conn = open_db(":memory:")
    scan_id = start_scan(conn, "p4-comm-001", "au_bank_real", replay_mode=True)
    cfg = Phase4Config(cache_dir=tmp_path / "cache", provider_name="cert_in_commercial_taxii", disable_rate_limit_sleep=True)
    rep = run_phase4(conn, scan_id, replay_mode=True, config=cfg, ai=load_local_ai("mock"), now=FIXED_NOW)

    assert rep.provider == "cert_in_commercial_taxii"
    assert rep.infostealer_records == 1
    assert rep.unverified_claims == 1
    assert conn.execute("SELECT * FROM v_ungrounded_citations").fetchall() == []
