"""Phase 2 behaviour tests. Grype is faked (needs its DB); TruffleHog / Nuclei run when installed."""
import json
import shutil
from datetime import datetime, timedelta, timezone
from functools import partial

import pytest

from core.evidence_store import add_evidence
from core.identity import identify_asset
from core.local_ai import MockLLM, load_local_ai
from core.policy_guard import get_guard, start_scan
from db import open_db
from phase2.fingerprint import Rules, split_build
from phase2.guardrail import DistroFeeds
from phase2.pipeline import run_phase2

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)
CVE = "CVE-2099-0001"        # synthetic


class World:
    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.conn = open_db(":memory:")
        self.scan = start_scan(self.conn, "s1", "au_bank_real")
        self.asset("au.bank.in")

    def asset(self, host, status="CONFIRMED_OWNED"):
        a = identify_asset("au_bank_real", "fqdn", host)
        self.conn.execute("INSERT OR IGNORE INTO assets VALUES (?,?,?,?,?,?,?,?,?)",
                          (a.asset_id, a.scope_id, "fqdn", a.canonical_key, a.apex_domain, status, "prod",
                           "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z"))
        return a.asset_id

    def capture(self, host, payload, *, url=None, group="urlscan_render", age=1, status="CONFIRMED_OWNED"):
        return add_evidence(self.conn, scan_id=self.scan, asset_id=self.asset(host, status), source_name="phase1",
                            source_group=group, raw_payload=payload, excerpt={"u": url or host},
                            source_url=url or f"https://{host}/", source_observed_at=NOW - timedelta(days=age),
                            cache_dir=self.tmp / "cache")

    def page(self, host, headers, *, body="", path="/", status=200, **kw):
        url = f"https://{host}{path}"
        return self.capture(host, {"url": url, "status": status, "headers": headers, "body": body}, url=url, **kw)

    def run(self, *, feeds=None, grype=None, ai=None, **kw):
        kw.setdefault("trufflehog_bin", "/nonexistent")
        kw.setdefault("nuclei_bin", "/nonexistent")
        return run_phase2(self.conn, self.scan, cache_dir=self.tmp / "cache", rules=Rules(),
                          feeds=feeds or DistroFeeds(), grype_runner=grype or fake_grype(),
                          ai=ai or load_local_ai("mock"), now=NOW, **kw)

    def rows(self, sql):
        return [dict(r) for r in self.conn.execute(sql)]


def fake_grype(description="Synthetic flaw."):
    def run(sbom):
        return {"matches": [
            {"artifact": {"name": c["name"], "version": c["version"], "purl": c["purl"]},
             "matchDetails": [{"type": "cpe-match"}],
             "vulnerability": {"id": CVE, "description": description, "cvss": [{"metrics": {"baseScore": 7.5}}]}}
            for c in sbom["components"] if c.get("purl")]}
    return run


def fixed_feed(tmp_path):
    d = tmp_path / "feeds"
    d.mkdir()
    (d / "u.json").write_text(json.dumps({"id": f"UBUNTU-{CVE}", "affected": [
        {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "apache2"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.4.52-1ubuntu4.9"}]}]}]}))
    return DistroFeeds(d)


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def verdicts(w):
    return [r["verdict"] for r in w.rows("SELECT verdict FROM vulnerabilities")]


def test_fresh_versioned_banner_is_confirmed(w):
    w.page("au.bank.in", {"Server": "nginx/1.18.0"})
    w.run()
    assert verdicts(w) == ["CONFIRMED_AFFECTED"]


def test_stale_capture_is_not_confirmed(w):
    w.page("au.bank.in", {"Server": "nginx/1.18.0"}, age=400)
    w.run()
    assert verdicts(w) != ["CONFIRMED_AFFECTED"]


def test_distro_fix_creates_conflict_and_dual_sided_question(w, tmp_path):
    w.page("au.bank.in", {"Server": "Apache/2.4.52 (Ubuntu)"})
    feeds = fixed_feed(tmp_path)
    w.run(feeds=feeds)
    assert verdicts(w) == ["CONFLICT_UNRESOLVED"]
    q = w.rows("SELECT * FROM owner_questions")[0]
    assert json.loads(q["supporting_evidence_ids"]) and json.loads(q["opposing_evidence_ids"])
    w.conn.execute("UPDATE owner_questions SET owner_response='4.9', resolved=1")
    w.run(feeds=feeds)                                     # idempotent, answer preserved
    assert [r["owner_response"] for r in w.rows("SELECT * FROM owner_questions")] == ["4.9"]
    assert len(verdicts(w)) == 1
    assert w.rows("SELECT * FROM v_ungrounded_citations") == []
    assert w.rows("SELECT * FROM v_au_bank_active_probes_sent")[0]["active_probes_sent"] == 0


def test_distro_tag_without_tracker_data_is_capped(w):
    w.page("au.bank.in", {"Server": "Apache/2.4.52 (Ubuntu)"})
    w.run()
    assert verdicts(w) == ["POSSIBLE"]


def test_internetdb_alone_is_possible_and_cannot_dodge_distro_guard(w, tmp_path):
    w.capture("au.bank.in", {"ip": "192.0.2.1", "ports": [443], "cpes": ["cpe:/a:apache:http_server:2.4.52"]},
              group="ip_asn")
    w.run()
    assert verdicts(w) == ["POSSIBLE"]
    w.page("au.bank.in", {"Server": "Apache/2.4.52 (Ubuntu)"})
    w.run(feeds=fixed_feed(tmp_path))
    assert verdicts(w) == ["CONFLICT_UNRESOLVED"]


def test_no_version_no_cve_and_third_party_headers_ignored(w):
    w.page("au.bank.in", {"Server": "nginx"})
    w.capture("au.bank.in", {"url": "https://cdn.vendor.example/a", "status": 200,
                             "headers": {"Server": "nginx/1.0.0"}}, url="https://cdn.vendor.example/a")
    w.page("fake.au.bank.in", {"Server": "nginx/1.2.0"}, status=200, **{})
    w.conn.execute("UPDATE assets SET ownership_status='LOOKALIKE' WHERE canonical_key='fake.au.bank.in'")
    w.run()
    assert verdicts(w) == [] and w.rows("SELECT version FROM technologies") == [{"version": None}]


def test_prerequisite_needs_negative_evidence_and_grounding(w):
    w.page("au.bank.in", {"Server": "nginx/1.18.0"})
    text = "Exploitable only via the /upload endpoint."
    llm = load_local_ai("mock")
    llm.llm = MockLLM(handler=lambda *_: {"required_endpoint": "/upload", "required_module": "mod_invented"})
    w.run(grype=fake_grype(text), ai=llm)
    assert verdicts(w) == ["CONFIRMED_AFFECTED"]            # not seeing it is not a contradiction
    assert json.loads(w.rows("SELECT prerequisites_json p FROM vulnerabilities")[0]["p"])["required_module"] is None
    w.page("au.bank.in", {}, path="/upload", status=404)
    w.run(grype=fake_grype(text), ai=llm)
    assert verdicts(w) == ["NOT_APPLICABLE"]


def test_retirejs_filename(tmp_path):
    repo = tmp_path / "r.json"
    repo.write_text(json.dumps({"jquery": {"extractors": {"filename": ["jquery-(\u00a7\u00a7version\u00a7\u00a7)(\\.min)?\\.js"]}}}))
    w = World(tmp_path)
    w.page("au.bank.in", {}, body='<script src="https://cdn.example/jquery-1.12.4.min.js"></script>')
    run_phase2(w.conn, w.scan, cache_dir=tmp_path / "cache", rules=Rules(retire=repo), feeds=DistroFeeds(),
               grype_runner=fake_grype(), ai=load_local_ai("mock"), now=NOW,
               trufflehog_bin="/nonexistent", nuclei_bin="/nonexistent")
    assert w.rows("SELECT version, purl FROM technologies") == [{"version": "1.12.4", "purl": "pkg:npm/jquery@1.12.4"}]


def test_header_rule_must_start_on_a_word_boundary():
    assert Rules().apply("Bun", "Apache (Ubuntu)", whole_word=True) is None
    assert Rules().apply("Bun", "Bun/1.0", whole_word=True)


def test_build_suffix_parsing():
    assert split_build("2.4.52-1ubuntu4.3")[:3] == ("2.4.52", "2.4.52-1ubuntu4.3", "Ubuntu")
    assert split_build("1.18.0")[1] is None


def test_grype_failure_keeps_old_rows_and_is_reported(w):
    w.page("au.bank.in", {"Server": "nginx/1.18.0"})
    w.run()
    report = w.run(grype=partial(__import__("phase2.grype").grype.run_grype, binary="/nonexistent"))
    assert any(n.startswith("CVE assessment") for n in report.not_run)
    assert verdicts(w) == ["CONFIRMED_AFFECTED"]


def test_dns_rules_only_judge_what_was_looked_up(w):
    w.capture("au.bank.in", {"name": "au.bank.in", "records": {"A": ["192.0.2.1"]}}, group="dns_records")
    w.run()
    assert w.rows("SELECT * FROM misconfigurations") == []
    w.capture("au.bank.in", {"name": "au.bank.in", "records": {"TXT": []}, "dmarc": ["v=DMARC1; p=none"]},
              group="dns_records")
    w.run()
    assert {r["rule_id"] for r in w.rows("SELECT rule_id FROM misconfigurations")} == {"spf-missing", "dmarc-none"}


def test_cti_bare_au_never_matches(w):
    w.capture("au.bank.in", [{"title": "AU gold exporter breached", "country": "AU"}], group="cti_feed")
    w.run()
    assert w.rows("SELECT * FROM misconfigurations") == []
    w.capture("au.bank.in", [{"title": "Claim against AU Small Finance Bank"}], group="darkweb_cti")
    w.run()
    assert [r["ai_triage_verdict"] for r in w.rows("SELECT * FROM misconfigurations")] == ["needs_review"]


@pytest.mark.skipif(not (shutil.which("trufflehog") and shutil.which("nuclei")), reason="scanners not on PATH")
def test_real_scanners_offline_and_secret_never_stored(w):
    password = "Zq8vR2mLp4Xw"
    js = f'var c="postgres://svc_admin:{password}@db.corp-internal.net:5432/core";'
    w.capture("au.bank.in", js, url="https://au.bank.in/app.js", group="offline_capture")
    w.capture("au.bank.in", js.replace("svc_admin", "x"), url="https://vendor.example/v.js", group="offline_capture")
    w.page("au.bank.in", {"Content-Type": "text/html"}, body="<html></html>")
    report = w.run(trufflehog_bin="trufflehog", nuclei_bin="nuclei")
    assert not [n for n in report.not_run if "trufflehog" in n or "nuclei" in n]
    rows = w.rows("SELECT * FROM misconfigurations")
    assert [r["category"] for r in rows].count("secret_leak") == 1
    assert {"mirage-missing-hsts", "mirage-missing-csp"} <= {r["rule_id"] for r in rows}
    assert password not in "\n".join(w.conn.iterdump())
