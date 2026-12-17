"""Phase 2 orchestrator.  python -m phase2.pipeline --scan-id ID [options]

Reads only the database, the replay cache and local rule/feed files. Makes no network request
(the sole socket is Phase 0's loopback llama-server client).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Optional

from core.belief_engine import VULN_CONFLICT
from core.evidence_store import add_evidence, require_evidence, to_iso_utc, utc_now_iso
from core.identity import identify_asset, is_under
from core.local_ai import LocalAI, load_local_ai
from core.policy_guard import PolicyGuard, check_and_log, get_guard
from db import DEFAULT_DB_PATH, PROJECT_ROOT, open_db

from . import misconfig, prereq
from .captures import host_of, load_captures
from .fingerprint import Rules, fingerprint
from .grype import GrypeRunner, ScannerError, build_sbom, parse_grype, run_grype
from .guardrail import DistroFeeds
from .verdict import judge


@dataclass
class Report:
    technologies: int = 0
    vulnerabilities: int = 0
    owner_questions: int = 0
    misconfigurations: int = 0
    not_run: list = field(default_factory=list)      # anything here means coverage is INCOMPLETE
    ai: dict = field(default_factory=dict)


def _id(prefix: str, *parts) -> str:
    return prefix + hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()[:24]


def _upsert(conn: sqlite3.Connection, table: str, row: dict, keep: tuple = ()) -> None:
    cols = list(row)
    updates = ", ".join(f"{c}=excluded.{c}" for c in cols if c != "id" and c not in keep)
    conn.execute(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))}) "
                 f"ON CONFLICT(id) DO UPDATE SET {updates}", [row[c] for c in cols])


def _assess(conn, scan_id, asset_id, techs, captures, grype_runner, feeds, ai, now):
    """CVE candidates for one asset -> (vulnerability rows, owner question rows)."""
    vulns, questions = [], []
    sbom = build_sbom(techs)
    if not sbom["components"]:
        return vulns, questions
    cache: dict = {}
    for c in parse_grype(grype_runner(sbom), techs):
        t = techs[c.tech_id]
        record = {"cve": c.cve_id, "product": t.product, "version": t.build if t.build_exact else t.version,
                  "match_type": c.match_type}
        grype_ev = add_evidence(conn, scan_id=scan_id, asset_id=asset_id, source_name="mirage2:grype",
                                source_group="vuln_db", raw_payload=record, excerpt=record, commit=False)
        status, dist_ev = None, None
        if t.distro and not t.build_exact:
            status, records = feeds.status(c.cve_id, t.distro, t.release, t.packages[1 if t.distro in ("RHEL", "CentOS") else 0])
            if records:
                dist_ev = add_evidence(conn, scan_id=scan_id, asset_id=asset_id, source_name="mirage2:distro_feed",
                                       source_group="vuln_db", raw_payload=records, commit=False,
                                       excerpt={"cve": c.cve_id, "status": status, "records": records[:4]})
        if c.cve_id not in cache:
            cache[c.cve_id] = prereq.extract(ai, c.description)
        pre = cache[c.cve_id]
        contra = prereq.contradiction(pre, captures)
        result = judge(t, distro_status=status, distro_evidence=dist_ev,
                       contradicted_by=contra[1][0] if contra else None, now=now)
        evidence = sorted({*t.evidence_ids, grype_ev, *([dist_ev] if dist_ev else []), *(contra[1] if contra else [])})
        vuln_id = _id("vuln_", scan_id, asset_id, c.tech_id, c.cve_id)
        vulns.append({
            "id": vuln_id, "scan_id": scan_id, "asset_id": asset_id, "tech_id": c.tech_id, "cve_id": c.cve_id,
            "grype_match_type": c.match_type, "cvss_base": c.cvss, "epss": c.epss, "kev": c.kev,
            "distro_backport_status": status,
            "prerequisites_json": json.dumps(pre.model_dump()) if pre else None,
            **result.as_db_columns(), "evidence_ids": json.dumps(require_evidence(conn, evidence))})
        if result.verdict == VULN_CONFLICT:
            state = {"fixed_later_build": "has published a fixed build", "not_affected": "lists it as not affected"}.get(status, "disagrees")
            supporting = sorted({*t.evidence_ids, grype_ev})
            host = next((x.host for x in captures if x.host), asset_id)
            questions.append({
                "id": _id("oq_", vuln_id), "scan_id": scan_id, "finding_id": vuln_id,
                "question_text": (f"{host}: the banner shows {t.product} {t.version} ({t.distro}), inside the affected range "
                                  f"of {c.cve_id}, but the {t.distro} tracker {state}. What exact package build is installed "
                                  f"(dpkg -l / rpm -q output)?"),
                "supporting_evidence_ids": json.dumps(require_evidence(conn, supporting)),
                "opposing_evidence_ids": json.dumps([dist_ev] if dist_ev else []),
                "updated_at": utc_now_iso()})
    return vulns, questions


def run_phase2(
    conn: sqlite3.Connection,
    scan_id: str,
    *,
    cache_dir: Path,
    rules: Rules,
    feeds: DistroFeeds,
    ai: Optional[LocalAI] = None,
    grype_runner: GrypeRunner = run_grype,
    trufflehog_bin: str = "trufflehog",
    nuclei_bin: str = "nuclei",
    guard: Optional[PolicyGuard] = None,
    now: Optional[datetime] = None,
) -> Report:
    guard = guard or get_guard()
    now = now or datetime.now(timezone.utc)
    scan = conn.execute("SELECT scope_id FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if not scan:
        raise ValueError(f"unknown scan_id {scan_id!r}")
    scope_id = scan["scope_id"]
    ai = ai or load_local_ai()
    report = Report(ai=ai.status())
    if ai.is_mock:
        report.not_run.append("local AI is mocked or degraded: prerequisite extraction and triage are unreliable")

    def allowed(module: str) -> bool:
        ok = bool(check_and_log(conn, scan_id, 2, module, f"local-captures:{scan_id}", "offline_scan", guard=guard))
        if not ok:
            report.not_run.append(f"{module}: blocked by policy")
        return ok

    if not allowed("phase2.fingerprint"):
        return report
    captures, problems = load_captures(conn, scan_id, cache_dir, now)
    report.not_run += [f"capture unreadable: {p}" for p in problems]
    if not rules.tech:
        report.not_run.append("webappanalyzer rules not loaded")
    if not rules.retire:
        report.not_run.append("Retire.js rules not loaded")

    # lookalikes and third parties are not the bank's software
    excluded = {r[0] for r in conn.execute(
        "SELECT asset_id FROM assets WHERE ownership_status IN ('LOOKALIKE', 'THIRD_PARTY')")}
    owned = [c for c in captures if c.asset_id not in excluded]

    techs: dict[str, dict] = {}            # asset_id -> {tech_id: Technology}
    tech_rows = []
    for t in fingerprint(owned, rules, ai):
        tech_id = _id("tech_", scan_id, t.asset_id, t.product.lower(), t.version)
        techs.setdefault(t.asset_id, {})[tech_id] = t
        tech_rows.append({
            "id": tech_id, "scan_id": scan_id, "asset_id": t.asset_id, "product": t.product, "cpe": t.cpe,
            "purl": t.purl, "version": t.version, "distro_tag": t.distro, "detection_source": t.source,
            "confidence": t.confidence, "evidence_ids": json.dumps(require_evidence(conn, t.evidence_ids))})

    vulns, questions, grype_ok = [], [], allowed("phase2.grype")
    if grype_ok:
        try:
            for asset_id, by_id in techs.items():
                v, q = _assess(conn, scan_id, asset_id, by_id, [c for c in owned if c.asset_id == asset_id],
                               grype_runner, feeds, ai, now)
                vulns += v
                questions += q
        except ScannerError as exc:
            grype_ok = False
            report.not_run.append(f"CVE assessment: {exc}")
    if not feeds.osv and not feeds.vex:
        report.not_run.append("distro feeds empty: distro-tagged hosts are capped at POSSIBLE")

    apexes = set(guard.scope(scope_id).apexes)
    # secrets: only what the asset's own host or a bank apex served, never a third party's script
    first_party = [c for c in owned if c.first_party or any(is_under(host_of(c.url), a) for a in apexes)]
    jobs = [("phase2.dns_tls", "dns_tls_rules", partial(misconfig.dns_tls_rules, owned, apexes, now)),
            ("phase2.trufflehog", "trufflehog_offline", partial(misconfig.trufflehog, first_party, ai, trufflehog_bin)),
            ("phase2.nuclei", "nuclei_passive", partial(misconfig.nuclei, owned, nuclei_bin))]
    if scope_id == "au_bank_real" and any(c.kind == "cti" for c in captures):
        apex = identify_asset(scope_id, "fqdn", guard.scope(scope_id).primary_apexes[0])
        if conn.execute("SELECT 1 FROM assets WHERE asset_id = ?", (apex.asset_id,)).fetchone():
            jobs.append(("phase2.cti", "cti_passive", partial(misconfig.cti_mentions, captures, guard, apex.asset_id, ai)))
        else:
            report.not_run.append("CTI: apex asset missing from inventory")

    findings, completed = [], []
    for module, source, job in jobs:
        if not allowed(module):
            continue
        try:
            findings += job()
            completed.append(source)
        except ScannerError as exc:
            report.not_run.append(f"{source}: {exc}")

    # One transaction. A scanner that failed keeps its previous rows rather than looking clean.
    with conn:
        for row in tech_rows:
            _upsert(conn, "technologies", row)
        if grype_ok:
            conn.execute("DELETE FROM owner_questions WHERE scan_id = ? AND resolved = 0 AND owner_response IS NULL "
                         "AND finding_id IN (SELECT id FROM vulnerabilities WHERE scan_id = ?)", (scan_id, scan_id))
            conn.execute("DELETE FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
            for row in vulns:
                _upsert(conn, "vulnerabilities", row)
            for row in questions:
                _upsert(conn, "owner_questions", row)        # owner_response / resolved are never overwritten
        current = json.dumps([r["id"] for r in tech_rows])
        conn.execute("DELETE FROM technologies WHERE scan_id = ? AND id NOT IN (SELECT value FROM json_each(?)) "
                     "AND id NOT IN (SELECT tech_id FROM vulnerabilities)", (scan_id, current))
        for source in completed:
            conn.execute("DELETE FROM misconfigurations WHERE scan_id = ? AND scanner_source = ?", (scan_id, source))
        for f in findings:
            _upsert(conn, "misconfigurations", {
                "id": _id("mc_", scan_id, f.asset_id, f.scanner, f.rule_id, f.key), "scan_id": scan_id,
                "asset_id": f.asset_id, "category": f.category, "scanner_source": f.scanner, "rule_id": f.rule_id,
                "severity": f.severity, "ai_triage_verdict": f.verdict, "summary": f.summary,
                "evidence_ids": json.dumps(require_evidence(conn, f.evidence_ids)),
                "observed_at": to_iso_utc(f.observed_at)})

    report.technologies, report.misconfigurations = len(tech_rows), len(findings)
    if grype_ok:
        report.vulnerabilities, report.owner_questions = len(vulns), len(questions)
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m phase2.pipeline", description="Mirage Phase 2 (passive)")
    ap.add_argument("--scan-id", required=True)
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--cache-dir", default=str(PROJECT_ROOT / "data" / "replay_cache"))
    ap.add_argument("--webappanalyzer", help="technologies.json or webappanalyzer/src/technologies")
    ap.add_argument("--retire", help="Retire.js jsrepository.json")
    ap.add_argument("--distro-feeds", help="directory of OSV / CSAF-VEX JSON")
    ap.add_argument("--grype", default="grype")
    ap.add_argument("--trufflehog", default="trufflehog")
    ap.add_argument("--nuclei", default="nuclei")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.WARNING)
    conn = open_db(args.db)
    report = run_phase2(
        conn, args.scan_id, cache_dir=Path(args.cache_dir), rules=Rules(args.webappanalyzer, args.retire),
        feeds=DistroFeeds(args.distro_feeds), grype_runner=partial(run_grype, binary=args.grype),
        trufflehog_bin=args.trufflehog, nuclei_bin=args.nuclei)
    print(json.dumps(report.__dict__, indent=2))
    return 1 if report.not_run else 0


if __name__ == "__main__":
    sys.exit(main())
