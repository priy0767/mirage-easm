"""Mirage Phase 4 — Threat Intelligence Pipeline (100% Passive & Lawful).

Entry point:
    report = run_phase4(conn, scan_id, ...)

Stages:
  1. Passive IOC Enrichment (URLhaus, ThreatFox, OTX, AbuseIPDB, GreyNoise RIOT/NOISE)
     across Phase 1 bank assets/lookalikes/IPs, Phase 2/3 script SHA-256 hashes, & Phase 3 vendors.
  2. Lawful Dark-Web, Leak-Site & Infostealer Monitoring (Ransomware.live v2, Hudson Rock
     Cavalier aggregate counts only, Ahmia.fi clearnet index — strictly negative-selector gated,
     zero .onion connections, zero PII/passwords).
  3. Local On-Prem AI Triage & Noise Filtering (SecureBERT2.0-NER + biencoder -> Qwen3-4B-Instruct).
  4. Claim-vs-Breach Belief Scoring, Owner Questions, NetworkX Supply-Chain Journey Correlation,
     CERT-In 6-hour SLA Drift Alerts, and Evidence-Cited SOC Brief.
"""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from core.belief_engine import (
    CLAIM_CORROBORATED,
    CLAIM_FALSE_POSITIVE,
    CLAIM_UNVERIFIED,
    Signal,
)
from core.evidence_store import add_evidence, canonical_json, require_evidence, to_iso_utc, utc_now_iso
from core.local_ai import LocalAI, load_local_ai
from core.policy_guard import PolicyGuard, get_guard
from phase4.config import Phase4Config
from phase4.correlate import (
    JourneyImpact,
    build_phase4_soc_brief,
    detect_phase4_drift_alerts,
    evaluate_darkweb_claim,
    propagate_threats_to_journeys,
)
from phase4.providers import (
    CTIProvider,
    HttpCall,
    RawDarkwebMention,
    RawIOCRecord,
    build_cti_provider,
)
from phase4.triage import triage_darkweb_mention

log = logging.getLogger("mirage.phase4.pipeline")


@dataclass
class Phase4Report:
    scan_id: str
    scope_id: str
    replay_mode: bool
    provider: str
    ioc_enrichments: int = 0
    active_threat_iocs: int = 0
    riot_suppressed_ips: list[str] = field(default_factory=list)
    darkweb_mentions: int = 0
    unverified_claims: int = 0
    corroborated_signals: int = 0
    filtered_false_positives: int = 0
    infostealer_records: int = 0
    owner_questions_emitted: int = 0
    drift_alerts: list[dict[str, Any]] = field(default_factory=list)
    journey_impacts: list[dict[str, Any]] = field(default_factory=list)
    provider_stats: dict[str, int] = field(default_factory=dict)
    not_run: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    ai_status: dict[str, Any] = field(default_factory=dict)
    brief: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "scope_id": self.scope_id,
            "replay_mode": self.replay_mode,
            "provider": self.provider,
            "ioc_enrichments": self.ioc_enrichments,
            "active_threat_iocs": self.active_threat_iocs,
            "riot_suppressed_ips": list(self.riot_suppressed_ips),
            "darkweb_mentions": self.darkweb_mentions,
            "unverified_claims": self.unverified_claims,
            "corroborated_signals": self.corroborated_signals,
            "filtered_false_positives": self.filtered_false_positives,
            "infostealer_records": self.infostealer_records,
            "owner_questions_emitted": self.owner_questions_emitted,
            "drift_alerts": list(self.drift_alerts),
            "journey_impacts": list(self.journey_impacts),
            "provider_stats": dict(self.provider_stats),
            "not_run": list(self.not_run),
            "warnings": list(self.warnings),
            "ai_status": dict(self.ai_status),
            "brief": self.brief,
        }


def _row_id(prefix: str, *parts: str) -> str:
    h = hashlib.sha256(":".join(parts).encode("utf-8")).hexdigest()[:20]
    return f"{prefix}_{h}"


def _safe_iso(val: Optional[str], fallback: str) -> str:
    if not val:
        return fallback
    try:
        # Handle "YYYY-MM-DD HH:MM:SS UTC" format used by abuse.ch
        cleaned = str(val).strip()
        if cleaned.endswith(" UTC"):
            cleaned = cleaned[:-4].replace(" ", "T") + "Z"
        elif len(cleaned) == 10 and cleaned[4] == "-" and cleaned[7] == "-":
            cleaned = cleaned + "T00:00:00Z"
        return to_iso_utc(cleaned) or fallback
    except Exception:
        return fallback


def _collect_targets(conn: sqlite3.Connection, scope_id: str, input_scans: list[str], cfg: Phase4Config) -> dict[str, Any]:
    """Gather bank assets, lookalikes, IPs, Phase 2/3 script hashes, Phase 3 vendors, & graph node map."""
    marks = ",".join("?" * len(input_scans))

    bank_domains: list[tuple[str, str, str]] = []  # (target_type, target_id, fqdn)
    ips: list[tuple[str, str]] = []                # (asset_id, ip)
    for r in conn.execute(
        "SELECT asset_id, entity_type, canonical_key, ownership_status FROM assets WHERE scope_id = ? "
        "ORDER BY CASE ownership_status WHEN 'LOOKALIKE' THEN 0 WHEN 'CONFIRMED_OWNED' THEN 1 ELSE 2 END, canonical_key",
        (scope_id,),
    ).fetchall():
        if r["entity_type"] == "fqdn":
            ttype = "lookalike" if r["ownership_status"] == "LOOKALIKE" else "bank_asset"
            bank_domains.append((ttype, r["asset_id"], r["canonical_key"]))
        elif r["entity_type"] == "ip":
            ips.append((r["asset_id"], r["canonical_key"]))

    vendors: list[tuple[str, str]] = []            # (vendor_id, vendor_domain)
    seen_vdoms: set[str] = set()
    for r in conn.execute(
        f"SELECT id, vendor_domain FROM vendors WHERE scan_id IN ({marks}) ORDER BY tier ASC, confidence DESC, vendor_domain",
        input_scans,
    ).fetchall():
        vd = str(r["vendor_domain"]).lower()
        if vd not in seen_vdoms:
            seen_vdoms.add(vd)
            vendors.append((r["id"], vd))

    script_hashes: list[tuple[str, str, Optional[str]]] = []  # (script_id, sha256, asset_id)
    seen_hashes: set[str] = set()
    for r in conn.execute(
        f"SELECT id, sha256_hash, asset_id FROM script_inventory WHERE scan_id IN ({marks}) AND sha256_hash IS NOT NULL",
        input_scans,
    ).fetchall():
        h = str(r["sha256_hash"]).lower()
        if len(h) == 64 and h not in seen_hashes:
            seen_hashes.add(h)
            script_hashes.append((r["id"], h, r["asset_id"]))

    # Map lowercase label -> graph_node.id for linking darkweb_mentions.linked_node_id
    node_by_label: dict[str, str] = {}
    for r in conn.execute(
        f"SELECT id, node_type, label FROM graph_nodes WHERE scan_id IN ({marks}) "
        f"ORDER BY CASE node_type WHEN 'ThirdPartyVendor' THEN 0 WHEN 'FourthPartyProvider' THEN 1 WHEN 'BankAsset' THEN 2 ELSE 3 END",
        input_scans,
    ).fetchall():
        lbl = str(r["label"]).lower()
        node_by_label.setdefault(lbl, r["id"])

    return {
        "bank_domains": bank_domains[: cfg.max_domains_ioc],
        "ips": ips[: cfg.max_ips_ioc],
        "vendors": vendors[: cfg.max_vendor_selectors],
        "script_hashes": script_hashes[: cfg.max_script_hashes],
        "node_by_label": node_by_label,
    }


def run_phase4(
    conn: sqlite3.Connection,
    scan_id: str,
    *,
    input_scan_ids: Optional[list[str]] = None,
    replay_mode: bool = False,
    config: Optional[Phase4Config] = None,
    guard: Optional[PolicyGuard] = None,
    ai: Optional[LocalAI] = None,
    provider: Optional[CTIProvider] = None,
    fixtures: Optional[dict[str, Any]] = None,
    http_call: Optional[HttpCall] = None,
    now: Optional[datetime] = None,
) -> Phase4Report:
    """Execute Mirage Phase 4 passive Threat Intelligence pipeline for ``scan_id``."""
    cfg = config or Phase4Config()
    g = guard or get_guard()
    local_ai = ai or load_local_ai()
    now_dt = now or datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    scan_row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if scan_row is None:
        raise ValueError(f"scan_id {scan_id!r} does not exist in scans table; call core.policy_guard.start_scan() first")

    scope_id = scan_row["scope_id"]
    effective_replay = bool(replay_mode or scan_row["replay_mode"])
    in_scans = list(dict.fromkeys([scan_id, *(input_scan_ids or [])]))

    scope = g.scope(scope_id)
    real_scope = g.scope("au_bank_real")
    bank_apexes = tuple(scope.apexes or real_scope.apexes)
    org_selectors = tuple(scope.org_selectors or real_scope.org_selectors)

    targets = _collect_targets(conn, scope_id, in_scans, cfg)
    vendor_domains = [vd for _, vd in targets["vendors"]]
    vendor_domain_set = set(vendor_domains)

    cti = provider or build_cti_provider(
        conn, scan_id, cfg,
        replay_mode=effective_replay,
        guard=g,
        extra_allowed_selectors=vendor_domains,
        fixtures=fixtures,
        http_call=http_call,
    )

    report = Phase4Report(
        scan_id=scan_id,
        scope_id=scope_id,
        replay_mode=effective_replay,
        provider=getattr(cti, "name", cfg.provider_name),
        ai_status=local_ai.status(),
    )
    if local_ai.is_mock:
        report.not_run.append("local AI is mocked or degraded: dark-web triage using deterministic SecureBERT fallback")

    # Track active corroboration signals by domain/selector so Belief Engine can corroborate claims
    corroboration_by_key: dict[str, list[Signal]] = {}
    otx_pulse_mentions: list[RawDarkwebMention] = []
    riot_suppressed_ips: set[str] = set()

    def persist_ioc(rec: RawIOCRecord, target_type: str, target_id: str, asset_fk: Optional[str]) -> str:
        obs_iso = _safe_iso(rec.last_seen or rec.first_seen, now_iso)
        eid = add_evidence(
            conn,
            scan_id=scan_id,
            asset_id=asset_fk,
            source_name=rec.feed_source,
            source_group="cti_feed",
            source_url=rec.source_url,
            source_observed_at=obs_iso,
            raw_payload=rec.raw_payload,
            excerpt=rec.excerpt or {"feed": rec.feed_source, "ioc": rec.ioc_value, "category": rec.threat_category},
            cache_dir=cfg.cache_dir,
            commit=False,
        )
        iid = _row_id("ioc", scan_id, rec.feed_source, target_type, target_id, rec.ioc_value, rec.threat_category)
        conn.execute(
            "INSERT OR REPLACE INTO ioc_enrichments "
            "(id, scan_id, target_type, target_id, feed_source, ioc_value, threat_category, "
            "malware_family, first_seen, last_seen, confidence, evidence_ids) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                iid, scan_id, target_type, target_id, rec.feed_source, rec.ioc_value,
                rec.threat_category, rec.malware_family,
                _safe_iso(rec.first_seen, obs_iso) if rec.first_seen else None,
                _safe_iso(rec.last_seen, obs_iso) if rec.last_seen else None,
                rec.confidence, canonical_json([eid]),
            ),
        )
        if rec.threat_category == "benign_riot":
            riot_suppressed_ips.add(rec.ioc_value)
        elif rec.threat_category not in ("scanner_noise",):
            corroboration_by_key.setdefault(rec.ioc_value.lower(), []).append(
                Signal(group="cti_feed", llr=2.2, evidence_id=eid, note=f"{rec.feed_source}:{rec.threat_category}")
            )
            # Also capture any OTX pulses as mention inputs
            for pm in rec.pulse_mentions:
                otx_pulse_mentions.append(RawDarkwebMention(
                    source="otx_pulse",
                    selector_matched=rec.ioc_value,
                    title=pm.get("title") or rec.ioc_value,
                    snippet=pm.get("snippet") or pm.get("title") or rec.ioc_value,
                    threat_actor=pm.get("threat_actor"),
                    discovered_at=pm.get("discovered_at"),
                    source_url=pm.get("source_url") or rec.source_url,
                    raw_payload=pm,
                ))
        return eid

    # ------------------------------------------------------------------
    # Stage 1: Passive IOC Enrichment (Domains, Vendors, Script Hashes, IPs)
    # ------------------------------------------------------------------
    # 1a. Bank assets & lookalikes (URLhaus, ThreatFox, OTX)
    for ttype, asset_id, domain in targets["bank_domains"]:
        for rec in cti.query_urlhaus(domain, "domain"):
            persist_ioc(rec, ttype, asset_id, asset_id)
        for rec in cti.query_threatfox(domain):
            persist_ioc(rec, ttype, asset_id, asset_id)
        for rec in cti.query_otx(domain, "domain"):
            persist_ioc(rec, ttype, asset_id, asset_id)

    # 1b. Phase 3 Vendor domains (URLhaus, ThreatFox, OTX)
    for vendor_id, vdom in targets["vendors"]:
        for rec in cti.query_urlhaus(vdom, "domain"):
            persist_ioc(rec, "vendor_domain", vendor_id, None)
        for rec in cti.query_threatfox(vdom):
            persist_ioc(rec, "vendor_domain", vendor_id, None)
        for rec in cti.query_otx(vdom, "domain"):
            persist_ioc(rec, "vendor_domain", vendor_id, None)

    # 1c. Phase 2/3 Script SHA-256 hashes (URLhaus payload, ThreatFox, OTX file)
    for script_id, sha256_hash, asset_id in targets["script_hashes"]:
        for rec in cti.query_urlhaus(sha256_hash, "sha256"):
            persist_ioc(rec, "script_hash", script_id, asset_id)
        for rec in cti.query_threatfox(sha256_hash):
            persist_ioc(rec, "script_hash", script_id, asset_id)
        for rec in cti.query_otx(sha256_hash, "sha256"):
            persist_ioc(rec, "script_hash", script_id, asset_id)

    # 1d. Discovered IPs: GreyNoise FIRST (RIOT/NOISE filter), then AbuseIPDB + ThreatFox + OTX
    for asset_id, ip in targets["ips"]:
        for rec in cti.query_greynoise(ip):
            persist_ioc(rec, "ip", asset_id, asset_id)
        for rec in cti.query_abuseipdb(ip):
            persist_ioc(rec, "ip", asset_id, asset_id)
        for rec in cti.query_threatfox(ip):
            persist_ioc(rec, "ip", asset_id, asset_id)
        for rec in cti.query_otx(ip, "ip"):
            persist_ioc(rec, "ip", asset_id, asset_id)

    # ------------------------------------------------------------------
    # Stage 2: Lawful Dark-Web, Leak-Site & Infostealer Monitoring
    # ------------------------------------------------------------------
    # 2a. Infostealer Telemetry via Hudson Rock Cavalier (aggregate counts ONLY; zero PII!)
    stealer_domains = list(dict.fromkeys([*bank_apexes, *vendor_domains[:5]]))
    for dom in stealer_domains:
        st_rec = cti.query_hudson_rock(dom)
        if not st_rec:
            continue
        obs_iso = _safe_iso(st_rec.last_stealer_seen, now_iso)
        # Store ONLY sanitized aggregate payload in evidence & replay_cache (never raw PII!)
        eid = add_evidence(
            conn,
            scan_id=scan_id,
            asset_id=None,
            source_name="hudson_rock_cavalier",
            source_group="darkweb_cti",
            source_url=st_rec.source_url,
            source_observed_at=obs_iso,
            raw_payload=st_rec.sanitized_payload,
            excerpt=st_rec.sanitized_payload,
            cache_dir=cfg.cache_dir,
            commit=False,
        )
        tid = _row_id("st", scan_id, dom)
        conn.execute(
            "INSERT OR REPLACE INTO infostealer_telemetry "
            "(id, scan_id, domain, source, compromised_employees, compromised_users, "
            "third_party_domains_count, last_stealer_seen, delta_since_prev_scan, observed_at, evidence_ids) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
            (
                tid, scan_id, dom, st_rec.source,
                st_rec.compromised_employees, st_rec.compromised_users,
                st_rec.third_party_domains_count,
                _safe_iso(st_rec.last_stealer_seen, obs_iso) if st_rec.last_stealer_seen else None,
                now_iso, canonical_json([eid]),
            ),
        )

    # 2b. Strict-selector clearnet dark-web / leak-site metadata queries (never bare "AU")
    raw_mentions: list[RawDarkwebMention] = list(otx_pulse_mentions)
    candidate_selectors = list(dict.fromkeys([*org_selectors, *bank_apexes, *vendor_domains]))
    allowed_selectors = [
        s for s in candidate_selectors
        if g.is_selector_allowed(s, extra_allowed=vendor_domains)
    ]

    for sel in allowed_selectors:
        raw_mentions.extend(cti.query_ransomware_live(sel))
        # Query Ahmia on primary org/brand selectors and bank apexes (stay within polite rate budget)
        if sel in org_selectors[:3] or sel in bank_apexes:
            raw_mentions.extend(cti.query_ahmia(sel))

    # ------------------------------------------------------------------
    # Stage 3 & 4a: Local On-Prem AI Triage + Claim-vs-Breach Belief Engine
    # ------------------------------------------------------------------
    node_by_label = targets["node_by_label"]
    default_bank_node = next((node_by_label.get(a) for a in bank_apexes if node_by_label.get(a)), None)

    for m in raw_mentions:
        disc_iso = _safe_iso(m.discovered_at, now_iso)
        ev_group = "cti_feed" if m.source == "otx_pulse" else "darkweb_cti"
        eid = add_evidence(
            conn,
            scan_id=scan_id,
            asset_id=None,
            source_name=m.source,
            source_group=ev_group,
            source_url=m.source_url,
            source_observed_at=disc_iso,
            raw_payload=m.raw_payload,
            excerpt={
                "source": m.source,
                "selector": m.selector_matched,
                "title": m.title[:200],
                "snippet": m.snippet[:400],
                "threat_actor": m.threat_actor,
            },
            cache_dir=cfg.cache_dir,
            commit=False,
        )

        triage = triage_darkweb_mention(
            m,
            evidence_id=eid,
            ai=local_ai,
            bank_selectors=org_selectors + bank_apexes,
            vendor_domains=vendor_domain_set,
            enable_llm=cfg.enable_ai_triage,
        )

        # Look for independent corroborating IOC signals on the same selector (different group from darkweb_cti!)
        corrob = [
            sig for sig in corroboration_by_key.get(m.selector_matched.lower(), [])
            if sig.group != "darkweb_cti"
        ]
        belief = evaluate_darkweb_claim(
            triage,
            darkweb_evidence_id=eid,
            corroborating_signals=corrob,
            now=now_dt,
        )

        linked_node = node_by_label.get(m.selector_matched.lower())
        if linked_node is None and not triage.is_collision_noise and m.selector_matched.lower() not in vendor_domain_set:
            linked_node = default_bank_node

        cited_eids = list(dict.fromkeys([eid, *belief.evidence_ids]))
        require_evidence(conn, cited_eids)

        mid = _row_id("dw", scan_id, m.source, m.selector_matched, m.title[:80])
        conn.execute(
            "INSERT OR REPLACE INTO darkweb_mentions "
            "(id, scan_id, linked_node_id, source, selector_matched, threat_actor, "
            "mention_type, claim_status, ai_triage_json, p_belief, discovered_at, evidence_ids) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                mid, scan_id, linked_node, m.source, m.selector_matched,
                triage.threat_actor or m.threat_actor,
                triage.mention_type, belief.verdict,
                canonical_json(triage.ai_triage_json),
                round(belief.p_belief, 4), disc_iso, canonical_json(cited_eids),
            ),
        )

        # Claim vs. Breach Discipline: every UNVERIFIED_CLAIM emits an Owner Question for SOC verification!
        if belief.verdict == CLAIM_UNVERIFIED:
            oq_id = _row_id("oq_p4", scan_id, mid)
            q_text = (
                f"Unverified {m.source} claim ({triage.qwen_category}) referencing '{m.selector_matched}' "
                f"(actor: {triage.threat_actor or 'unknown'}, p={belief.p_belief:.2f}): "
                f"verify via internal telemetry or vendor security contact before declaring a confirmed breach."
            )
            conn.execute(
                "INSERT OR REPLACE INTO owner_questions "
                "(id, scan_id, finding_id, question_text, supporting_evidence_ids, opposing_evidence_ids, "
                "owner_response, resolved, updated_at) VALUES (?, ?, ?, ?, ?, ?, NULL, 0, ?)",
                (
                    oq_id, scan_id, mid, q_text,
                    canonical_json(list(belief.supporting_evidence_ids) or [eid]),
                    canonical_json(list(belief.opposing_evidence_ids)),
                    now_iso,
                ),
            )
            report.owner_questions_emitted += 1

    conn.commit()

    # ------------------------------------------------------------------
    # Stage 4b: NetworkX Supply-Chain Journey Impact & CERT-In 6h Drift Alerts
    # ------------------------------------------------------------------
    journey_impacts: list[JourneyImpact] = propagate_threats_to_journeys(
        conn,
        scan_id=scan_id,
        input_scan_ids=in_scans,
        riot_suppressed_ips=riot_suppressed_ips,
    )
    drift_alerts = detect_phase4_drift_alerts(
        conn,
        scan_id=scan_id,
        scope_id=scope_id,
        spike_threshold=cfg.infostealer_spike_threshold,
        riot_suppressed_ips=riot_suppressed_ips,
    )

    ioc_rows = [dict(r) for r in conn.execute("SELECT * FROM ioc_enrichments WHERE scan_id = ?", (scan_id,)).fetchall()]
    dw_rows = [dict(r) for r in conn.execute("SELECT * FROM darkweb_mentions WHERE scan_id = ?", (scan_id,)).fetchall()]
    st_rows = [dict(r) for r in conn.execute("SELECT * FROM infostealer_telemetry WHERE scan_id = ?", (scan_id,)).fetchall()]

    report.ioc_enrichments = len(ioc_rows)
    report.active_threat_iocs = sum(
        1 for r in ioc_rows
        if r["threat_category"] not in ("benign_riot", "scanner_noise") and r["ioc_value"] not in riot_suppressed_ips
    )
    report.riot_suppressed_ips = sorted(riot_suppressed_ips)
    report.darkweb_mentions = len(dw_rows)
    report.unverified_claims = sum(1 for r in dw_rows if r["claim_status"] == CLAIM_UNVERIFIED)
    report.corroborated_signals = sum(1 for r in dw_rows if r["claim_status"] == CLAIM_CORROBORATED)
    report.filtered_false_positives = sum(1 for r in dw_rows if r["claim_status"] == CLAIM_FALSE_POSITIVE)
    report.infostealer_records = len(st_rows)
    report.drift_alerts = drift_alerts
    report.journey_impacts = [
        {
            "journey": ji.journey,
            "weight": ji.weight,
            "threat_count": ji.threat_count,
            "severity_score": ji.severity_score,
            "linked_threats": list(ji.linked_threats),
            "evidence_ids": list(ji.evidence_ids),
        }
        for ji in journey_impacts
    ]

    if hasattr(cti, "stats"):
        report.provider_stats = dict(cti.stats)
    if hasattr(cti, "not_run"):
        report.not_run.extend(cti.not_run)
    if hasattr(cti, "warnings"):
        report.warnings.extend(cti.warnings)

    report.brief = build_phase4_soc_brief(
        scan_id=scan_id,
        ioc_rows=ioc_rows,
        darkweb_rows=dw_rows,
        stealer_rows=st_rows,
        journey_impacts=journey_impacts,
        drift_alerts=drift_alerts,
        riot_suppressed_ips=riot_suppressed_ips,
        not_run=report.not_run,
    )
    return report
