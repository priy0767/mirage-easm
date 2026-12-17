"""Mirage Phase 1 — Seed-to-Inventory Passive Discovery Pipeline.

Entry point:
    report = run_phase1(scan_id, db_conn, replay_mode=False, ...)

Orchestrates all 5 architectural stages from Phase1.md:
  1. Seed Normalization & Dual-Apex Promotion (au.bank.in + aubank.in)
  2. Strictly Passive Discovery Fan-Out (CT logs, public DNS, IP/ASN/CIDR, archived URLScan,
     Wayback CDX, optional offline BBOT JSONL, API route extraction, archived visual pHash/dHash/mmh3)
  3. Evidence Normalization & Deduplication (append-only SQLite + content-addressed replay_cache
     matching Phase 2 captures.py and Phase 3 extract.py contracts)
  4. Local AI (SecureBERT 2.0 + Qwen3-4B) 3-Tier Environment Classification & Conflict-Aware
     Ownership Confidence (deterministic core.belief_engine)
  5. SQLite Source of Truth + NetworkX Graph Preparation + Snapshot Drift Detection
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from core.belief_engine import (
    BeliefResult,
    OWNERSHIP_CONFIRMED,
    OWNERSHIP_LOOKALIKE,
    OWNERSHIP_SHADOW,
    OWNERSHIP_UNRELATED,
    OWNERSHIP_UNRESOLVED,
)
from core.evidence_store import add_evidence, canonical_json, require_evidence, to_iso_utc, utc_now_iso
from core.identity import (
    IdentityError,
    identify_asset,
    is_under,
    normalize_hostname,
    strip_wildcard,
)
from core.local_ai import LocalAI, load_local_ai
from core.policy_guard import PolicyGuard, check_and_log, complete_scan, get_guard
from phase1.classify import AssetContextForEnv, EnvClassification, classify_environment
from phase1.collectors import (
    ArchivedURLScan,
    CTEntry,
    DNSRecordSet,
    DiscoveredAPI,
    IPIntel,
    PassiveCollector,
    extract_apis_from_urlscan,
    extract_apis_from_wayback,
    parse_bbot_passive_jsonl,
)
from phase1.config import ENTERPRISE_CDN_ASN_KEYWORDS, Phase1Config
from phase1.drift import detect_drift
from phase1.graph_prep import bank_node_id, upsert_bank_asset_node, upsert_phase1_edge
from phase1.ownership import OwnershipEvidenceBundle, evaluate_ownership, is_storable_ownership
from phase1.visual import VisualFingerprintResult, compute_dom_metadata, fingerprint_capture

log = logging.getLogger("mirage.phase1.pipeline")

_BANK_BRAND_RE = re.compile(r"\b(au\s+small\s+finance\s+bank|au\s*0101|au\s+sfb|aubank)\b", re.I)


@dataclass
class Phase1Report:
    scan_id: str
    scope_id: str
    replay_mode: bool
    seed_apexes: tuple[str, ...]
    discovered_candidates: int = 0
    stored_assets: int = 0
    filtered_unrelated: int = 0
    ownership_counts: dict[str, int] = field(default_factory=dict)
    environment_counts: dict[str, int] = field(default_factory=dict)
    apis_discovered: int = 0
    visual_fingerprints: int = 0
    aliases_created: int = 0
    dangling_cnames: list[dict[str, str]] = field(default_factory=list)
    owner_questions_emitted: int = 0
    drift_events: int = 0
    graph_nodes: int = 0
    graph_edges: int = 0
    collector_stats: dict[str, int] = field(default_factory=dict)
    ai_status: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "scope_id": self.scope_id,
            "replay_mode": self.replay_mode,
            "seed_apexes": list(self.seed_apexes),
            "discovered_candidates": self.discovered_candidates,
            "stored_assets": self.stored_assets,
            "filtered_unrelated": self.filtered_unrelated,
            "ownership_counts": dict(self.ownership_counts),
            "environment_counts": dict(self.environment_counts),
            "apis_discovered": self.apis_discovered,
            "visual_fingerprints": self.visual_fingerprints,
            "aliases_created": self.aliases_created,
            "dangling_cnames": list(self.dangling_cnames),
            "owner_questions_emitted": self.owner_questions_emitted,
            "drift_events": self.drift_events,
            "graph_nodes": self.graph_nodes,
            "graph_edges": self.graph_edges,
            "collector_stats": dict(self.collector_stats),
            "ai_status": dict(self.ai_status),
            "warnings": list(self.warnings),
        }


def _row_id(prefix: str, *parts: str) -> str:
    h = hashlib.sha256(":".join(parts).encode("utf-8")).hexdigest()[:20]
    return f"{prefix}_{h}"


def _upsert_asset(
    conn: sqlite3.Connection,
    *,
    scope_id: str,
    entity_type: str,
    raw_key: str,
    ownership_status: str,
    environment: str,
    known_apexes: tuple[str, ...],
    now_iso: str,
) -> str:
    ident = identify_asset(scope_id, entity_type, raw_key, known_apexes=known_apexes)
    conn.execute(
        "INSERT INTO assets (asset_id, scope_id, entity_type, canonical_key, apex_domain, "
        "ownership_status, environment, first_seen_at, last_seen_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(asset_id) DO UPDATE SET "
        "ownership_status = excluded.ownership_status, "
        "environment = CASE WHEN excluded.environment != 'unknown' THEN excluded.environment ELSE assets.environment END, "
        "last_seen_at = excluded.last_seen_at",
        (
            ident.asset_id, ident.scope_id, ident.entity_type, ident.canonical_key,
            ident.apex_domain, ownership_status, environment, now_iso, now_iso,
        ),
    )
    return ident.asset_id


def _extract_urlscan_meta(archived: ArchivedURLScan) -> dict[str, Any]:
    """Pull status, headers, title, HSTS preload, and redirect target from an archived URLScan JSON."""
    doc = archived.result_doc
    page = doc.get("page") or {}
    title = str(page.get("title") or "")
    status = None
    try:
        status = int(page.get("status")) if page.get("status") is not None else None
    except (TypeError, ValueError):
        status = None
    hsts_preload = False
    redirect_target: Optional[str] = None
    final_domain = page.get("domain")
    if final_domain:
        try:
            fd = normalize_hostname(str(final_domain))
            if fd != archived.page_host:
                redirect_target = fd
        except IdentityError:
            pass

    for entry in (doc.get("data") or {}).get("requests") or []:
        resp_wrap = entry.get("response") or {}
        resp = resp_wrap.get("response") or {}
        headers = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
        hsts = headers.get("strict-transport-security", "").lower()
        if "preload" in hsts:
            hsts_preload = True
        if status is None and isinstance(resp.get("status"), int):
            status = resp["status"]
        loc = headers.get("location", "")
        if loc and not redirect_target and loc.startswith(("http://", "https://")):
            try:
                lh = normalize_hostname(urlsplit(loc).hostname or "")
                if lh and lh != archived.page_host:
                    redirect_target = lh
            except IdentityError:
                pass
    return {
        "title": title,
        "status": status,
        "hsts_preload": hsts_preload,
        "redirect_target": redirect_target,
    }


def _cert_lifetime_days(not_before: Optional[str], not_after: Optional[str]) -> Optional[int]:
    if not not_before or not not_after:
        return None
    try:
        dt_a = datetime.fromisoformat(to_iso_utc(not_before).replace("Z", "+00:00"))
        dt_b = datetime.fromisoformat(to_iso_utc(not_after).replace("Z", "+00:00"))
        return max(0, int((dt_b - dt_a).total_seconds() // 86400))
    except Exception:
        return None


def _is_bank_infra_ip(ip: str, ip_intel: Optional[IPIntel], bank_ips: set[str]) -> bool:
    if ip in bank_ips:
        return True
    if ip_intel is None:
        return False
    if ip_intel.cloud_provider in ("Cloudflare", "Akamai", "Fastly", "AWS", "Azure", "GCP"):
        return True
    holder = (ip_intel.asn_holder or "").lower()
    return any(kw in holder for kw in ENTERPRISE_CDN_ASN_KEYWORDS)


def run_phase1(
    scan_id: str,
    db_conn: sqlite3.Connection,
    replay_mode: bool = False,
    *,
    seed_domain: Optional[str] = None,
    config: Optional[Phase1Config] = None,
    guard: Optional[PolicyGuard] = None,
    ai: Optional[LocalAI] = None,
    fixtures: Optional[dict[str, Any]] = None,
    http_get: Optional[Callable[[str, dict[str, str], float], bytes]] = None,
    dns_resolve: Optional[Callable[[str, str], tuple[str, list[str]]]] = None,
    now: Optional[datetime] = None,
    mark_complete: bool = False,
) -> Phase1Report:
    """Execute Mirage Phase 1 strictly passive discovery for ``scan_id``.

    Requires a pre-existing row in ``scans`` (created via ``core.policy_guard.start_scan``).
    Never sends direct HTTP/TLS probes to bank infrastructure.
    """
    cfg = config or Phase1Config()
    g = guard or get_guard()
    local_ai = ai or load_local_ai()
    now_dt = now or datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    scan_row = db_conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if scan_row is None:
        raise ValueError(f"scan_id {scan_id!r} does not exist in scans table; call core.policy_guard.start_scan() first")

    scope_id = scan_row["scope_id"]
    effective_replay = bool(replay_mode or scan_row["replay_mode"])
    scope = g.scope(scope_id)

    # ------------------------------------------------------------------
    # Stage 1: Seed Normalization & Dual-Apex Promotion
    # ------------------------------------------------------------------
    seed_apexes_list: list[str] = list(scope.apexes)
    if seed_domain:
        norm_seed = normalize_hostname(seed_domain)
        if norm_seed not in seed_apexes_list:
            seed_apexes_list.insert(0, norm_seed)
    for extra in cfg.extra_seed_domains:
        try:
            ne = normalize_hostname(extra)
            if ne not in seed_apexes_list:
                seed_apexes_list.append(ne)
        except IdentityError:
            continue
    if not seed_apexes_list:
        # Sandbox scope may only specify allowed_targets (e.g. demo.testfire.net / localhost:8080)
        for host, _port in scope.allowed_targets:
            if host not in ("localhost", "127.0.0.1") and host not in seed_apexes_list:
                seed_apexes_list.append(host)
    seed_apexes = tuple(dict.fromkeys(seed_apexes_list))

    report = Phase1Report(
        scan_id=scan_id,
        scope_id=scope_id,
        replay_mode=effective_replay,
        seed_apexes=seed_apexes,
        ai_status=local_ai.status(),
    )

    collector = PassiveCollector(
        db_conn, scan_id, cfg,
        replay_mode=effective_replay,
        guard=g,
        fixtures=fixtures,
        http_get=http_get,
        dns_resolve=dns_resolve,
    )

    # ------------------------------------------------------------------
    # Stage 2: Strictly Passive Discovery Fan-Out
    # ------------------------------------------------------------------
    candidates: dict[str, dict[str, Any]] = {}

    def register_host(host: str, channel: str) -> None:
        try:
            h = normalize_hostname(strip_wildcard(host))
        except IdentityError:
            return
        if h not in candidates:
            candidates[h] = {
                "channel": channel,
                "ct_entries": [],
                "dns": None,
                "urlscans": [],
                "wayback_urls": [],
                "wayback_source_url": None,
                "ip_intels": {},
                "visual": None,
                "urlscan_meta": {},
            }

    for apex in seed_apexes:
        register_host(apex, "seed_apex")

    # 2a. Certificate Transparency (CertSpotter + crt.sh -> same ct_logs family)
    for apex in seed_apexes:
        ct_entries, _ = collector.fetch_ct_entries(apex)
        for entry in ct_entries:
            if len(candidates) >= cfg.max_subdomains and entry.hostname not in candidates:
                continue
            register_host(entry.hostname, "ct_san_brand_token")
            candidates[entry.hostname]["ct_entries"].append(entry)

    # Optional offline BBOT passive JSONL import
    if cfg.bbot_jsonl_path is not None:
        if check_and_log(db_conn, scan_id, 1, "bbot_passive_jsonl", str(cfg.bbot_jsonl_path), "offline_scan", guard=g):
            for host in parse_bbot_passive_jsonl(cfg.bbot_jsonl_path):
                if len(candidates) < cfg.max_subdomains or host in candidates:
                    register_host(host, "ct_san_brand_token")

    # 2b. Archived Web Captures: URLScan.io (GET archives + anonymous screenshots) + urlquery.net v2 (GET reports)
    for apex in seed_apexes:
        archived_list = collector.fetch_urlscan_archives(apex) + collector.fetch_urlquery_archives(apex)
        for arc in archived_list:
            if len(candidates) >= cfg.max_subdomains and arc.page_host not in candidates:
                continue
            under_bank = any(is_under(arc.page_host, a) for a in seed_apexes)
            channel = "ct_san_brand_token" if under_bank else "reverse_ip_neighbor"
            register_host(arc.page_host, channel)
            candidates[arc.page_host]["urlscans"].append(arc)

    # Prefer rich captures (full HTTP transactions / screenshots) first for each host
    for info in candidates.values():
        if len(info["urlscans"]) > 1:
            info["urlscans"].sort(
                key=lambda a: (
                    0 if not a.is_search_summary_only else 1,
                    0 if a.screenshot_bytes else 1,
                    0 if a.dom_html else 1,
                )
            )

    # 2c. Wayback Machine CDX Archive
    for apex in seed_apexes:
        wb_rows, _wb_bytes, wb_url = collector.fetch_wayback_cdx(apex)
        for row in wb_rows:
            orig = row.get("original") or ""
            try:
                uhost = normalize_hostname(urlsplit(orig if "://" in orig else f"https://{orig}").hostname or "")
            except (ValueError, IdentityError):
                continue
            if len(candidates) >= cfg.max_subdomains and uhost not in candidates:
                continue
            register_host(uhost, "wayback_archived_host")
            candidates[uhost]["wayback_urls"].append(orig)
            candidates[uhost]["wayback_source_url"] = wb_url

    # Optional foreign CT records provided in replay fixtures (for lookalike evaluation)
    for f_host, f_ct in ((fixtures or {}).get("extra_ct_foreign") or {}).items():
        if f_host in candidates:
            candidates[f_host]["ct_entries"].append(CTEntry(
                hostname=f_host,
                dns_names=[f_host],
                issuer=str(f_ct.get("issuer") or "Unknown CA"),
                org=str(f_ct.get("org") or ""),
                not_before=f_ct.get("not_before") or "2026-12-01T00:00:00Z",
                not_after=f_ct.get("not_after") or "2027-03-01T00:00:00Z",
                source_name="certspotter",
                source_url=f"https://api.certspotter.com/v1/issuances?domain={f_host}",
                observed_at="2026-12-01T00:00:00Z",
            ))

    # 2d. Public Recursive DNS (dnspython)
    all_ips: set[str] = set()
    bank_ips: set[str] = set()
    for idx, (host, info) in enumerate(candidates.items()):
        if idx >= cfg.max_dns_hosts:
            break
        dns_rec = collector.fetch_dns(host)
        info["dns"] = dns_rec
        if dns_rec:
            host_ips = dns_rec.records.get("A", []) + dns_rec.records.get("AAAA", [])
            for ip in host_ips:
                all_ips.add(ip)
                if any(is_under(host, a) for a in seed_apexes):
                    bank_ips.add(ip)

    # 2e. Passive IP / ASN / Shodan InternetDB / Static Cloud CIDR
    ip_intel_map: dict[str, IPIntel] = {}
    for idx, ip in enumerate(sorted(all_ips)):
        if idx >= cfg.max_ip_lookups:
            break
        ip_intel_map[ip] = collector.fetch_ip_intel(ip)

    # 2f. Visual Fingerprinting Baseline (from primary apex archived URLScan screenshot)
    baseline_phash: Optional[str] = None
    shots_dir = cfg.cache_dir / "screenshots" / scan_id
    for primary_apex in seed_apexes:
        arc_list = (candidates.get(primary_apex) or {}).get("urlscans") or []
        if arc_list and arc_list[0].screenshot_bytes:
            meta = _extract_urlscan_meta(arc_list[0])
            base_vis = fingerprint_capture(
                screenshot_bytes=arc_list[0].screenshot_bytes,
                favicon_bytes=arc_list[0].favicon_bytes,
                dom_html=arc_list[0].dom_html,
                page_title=meta["title"],
                http_status=meta["status"],
            )
            if base_vis.phash and not base_vis.is_blank_image and not base_vis.is_parked_or_error:
                baseline_phash = base_vis.phash
                break

    for host, info in candidates.items():
        if info["urlscans"]:
            arc = info["urlscans"][0]
            meta = _extract_urlscan_meta(arc)
            info["urlscan_meta"] = meta
            save_path = shots_dir / f"{arc.uuid}.png" if arc.screenshot_bytes else None
            info["visual"] = fingerprint_capture(
                screenshot_bytes=arc.screenshot_bytes,
                screenshot_save_path=save_path,
                favicon_bytes=arc.favicon_bytes,
                dom_html=arc.dom_html,
                page_title=meta["title"],
                http_status=meta["status"],
                baseline_phash=baseline_phash,
            )

    report.discovered_candidates = len(candidates)

    # ------------------------------------------------------------------
    # Stage 3 & 4: Ownership Pre-Screening, Evidence Persistence,
    #              Final Belief Engine Assessment & 3-Tier Env Classifier
    # ------------------------------------------------------------------
    def _build_bundle(
        host: str,
        info: dict[str, Any],
        *,
        dns_eid: Optional[str],
        ct_eids: list[tuple[CTEntry, str]],
        ip_eid: Optional[str],
        urlscan_eid: Optional[str],
        visual_eid: Optional[str],
        wayback_eid: Optional[str],
    ) -> OwnershipEvidenceBundle:
        dns_rec: Optional[DNSRecordSet] = info["dns"]
        dns_resolves = bool(
            dns_rec and dns_rec.rcode == "NOERROR"
            and (dns_rec.records.get("A") or dns_rec.records.get("AAAA") or dns_rec.records.get("CNAME"))
        )
        cnames = (dns_rec.records.get("CNAME") or []) if dns_rec else []
        dns_points_bank = any(any(is_under(cn, a) for a in seed_apexes) for cn in cnames)

        host_ips = ((dns_rec.records.get("A") or []) + (dns_rec.records.get("AAAA") or [])) if dns_rec else []
        ip_matches_bank = any(_is_bank_infra_ip(ip, ip_intel_map.get(ip), bank_ips) for ip in host_ips)
        ip_foreign = bool(host_ips) and not ip_matches_bank

        arc: Optional[ArchivedURLScan] = info["urlscans"][0] if info["urlscans"] else None
        umeta = info.get("urlscan_meta") or {}
        vis: Optional[VisualFingerprintResult] = info.get("visual")
        title_and_dom = f"{umeta.get('title', '')} {(arc.dom_html or '')[:2000] if arc else ''}"
        brand_match = bool(_BANK_BRAND_RE.search(title_and_dom))
        redirects_to_bank = bool(
            umeta.get("redirect_target")
            and any(is_under(umeta["redirect_target"], a) for a in seed_apexes)
        )
        unrelated_site = bool(arc and not brand_match and not redirects_to_bank and not any(is_under(host, a) for a in seed_apexes))

        ct_sigs = [
            (ct.org, ct.source_name, any(is_under(host, a) for a in seed_apexes), eid, ct.observed_at)
            for ct, eid in ct_eids
        ]

        return OwnershipEvidenceBundle(
            hostname=host,
            discovery_channel=info["channel"],
            authorized_apexes=seed_apexes,
            dns_resolves=dns_resolves,
            dns_evidence_id=dns_eid,
            dns_observed_at=dns_rec.observed_at if dns_rec else None,
            dns_points_to_bank_apex=dns_points_bank,
            ct_signals=ct_sigs,
            ip_matches_bank_infra=ip_matches_bank,
            ip_foreign_unaffiliated=ip_foreign,
            ip_evidence_id=ip_eid,
            ip_observed_at=now_iso,
            urlscan_brand_match=brand_match,
            urlscan_redirects_to_bank=redirects_to_bank,
            urlscan_unrelated_site=unrelated_site,
            urlscan_evidence_id=urlscan_eid,
            urlscan_observed_at=arc.observed_at if arc else None,
            visual_hamming_distance=vis.baseline_hamming_distance if vis else None,
            visual_evidence_id=visual_eid,
            visual_observed_at=arc.observed_at if arc else None,
            wayback_evidence_id=wayback_eid,
            wayback_observed_at=now_iso,
        )

    stored_fqdn_ids: dict[str, str] = {}
    host_final_records: dict[str, dict[str, Any]] = {}

    # Persist IP assets and Shodan/RIPEstat evidence for bank-relevant IPs
    stored_ip_ids: dict[str, str] = {}

    for host, info in candidates.items():
        # Pre-screen ownership deterministically to filter out UNRELATED hosts before DB insertion
        dns_rec: Optional[DNSRecordSet] = info["dns"]
        host_ips = ((dns_rec.records.get("A") or []) + (dns_rec.records.get("AAAA") or [])) if dns_rec else []
        pre_ct = [(ct, f"pre_ct_{i}") for i, ct in enumerate(info["ct_entries"])]
        pre_bundle = _build_bundle(
            host, info,
            dns_eid="pre_dns" if dns_rec else None,
            ct_eids=pre_ct,
            ip_eid="pre_ip" if host_ips else None,
            urlscan_eid="pre_us" if info["urlscans"] else None,
            visual_eid="pre_vis" if (info.get("visual") and info["visual"].baseline_hamming_distance is not None) else None,
            wayback_eid="pre_wb" if info["wayback_urls"] else None,
        )
        pre_belief = evaluate_ownership(pre_bundle, now=now_dt)

        if not is_storable_ownership(pre_belief.verdict):
            report.filtered_unrelated += 1
            continue

        # 1. Insert / update FQDN asset (temporary environment='unknown' updated after Tier 1-3)
        asset_id = _upsert_asset(
            db_conn,
            scope_id=scope_id,
            entity_type="fqdn",
            raw_key=host,
            ownership_status=pre_belief.verdict,
            environment="unknown",
            known_apexes=seed_apexes,
            now_iso=now_iso,
        )
        stored_fqdn_ids[host] = asset_id
        all_eids: list[str] = []

        # 2. Persist immutable evidence rows (exact Phase 2 & Phase 3 cache contracts!)
        dns_eid: Optional[str] = None
        if dns_rec:
            dns_payload = dns_rec.to_phase2_dns_payload()
            dns_eid = add_evidence(
                db_conn,
                scan_id=scan_id,
                asset_id=asset_id,
                source_name="dnspython",
                source_group="dns_records",
                source_url=f"dns://{host}",
                source_observed_at=dns_rec.observed_at or now_iso,
                raw_payload=dns_payload,
                excerpt={
                    "hostname": host,
                    "rcode": dns_rec.rcode,
                    "A": dns_rec.records.get("A", [])[:5],
                    "CNAME": dns_rec.records.get("CNAME", [])[:3],
                    "cname_rcode": dns_rec.cname_rcode,
                    "dangling_provider": dns_rec.dangling_provider,
                },
                cache_dir=cfg.cache_dir,
                commit=False,
            )
            all_eids.append(dns_eid)
            if dns_rec.dangling_provider and dns_rec.records.get("CNAME"):
                report.dangling_cnames.append({
                    "hostname": host,
                    "cname": dns_rec.records["CNAME"][0],
                    "provider": dns_rec.dangling_provider,
                    "evidence_id": dns_eid,
                })

        ct_eids: list[tuple[CTEntry, str]] = []
        for ct in info["ct_entries"]:
            tls_payload = ct.to_phase2_tls_payload()
            eid = add_evidence(
                db_conn,
                scan_id=scan_id,
                asset_id=asset_id,
                source_name=ct.source_name,
                source_group="ct_logs",
                source_url=ct.source_url,
                source_observed_at=ct.observed_at or now_iso,
                raw_payload=tls_payload,
                excerpt={
                    "hostname": host,
                    "issuer": ct.issuer,
                    "org": ct.org,
                    "not_after": ct.not_after,
                    "san_count": len(ct.dns_names),
                },
                cache_dir=cfg.cache_dir,
                commit=False,
            )
            ct_eids.append((ct, eid))
            all_eids.append(eid)

            # Store certificate asset & shares_cert alias when SHA-256 fingerprint exists
            if ct.sha256 and len(ct.sha256) == 64:
                cert_aid = _upsert_asset(
                    db_conn,
                    scope_id=scope_id,
                    entity_type="cert",
                    raw_key=ct.sha256,
                    ownership_status=pre_belief.verdict,
                    environment="unknown",
                    known_apexes=seed_apexes,
                    now_iso=now_iso,
                )
                db_conn.execute(
                    "INSERT OR IGNORE INTO asset_aliases (src_asset_id, dst_asset_id, relation_type, evidence_id) "
                    "VALUES (?, ?, 'shares_cert', ?)",
                    (asset_id, cert_aid, eid),
                )

        ip_eid: Optional[str] = None
        for ip in host_ips:
            intel = ip_intel_map.get(ip)
            ip_aid = stored_ip_ids.get(ip)
            if not ip_aid:
                ip_ownership = OWNERSHIP_CONFIRMED if ip in bank_ips else pre_belief.verdict
                ip_aid = _upsert_asset(
                    db_conn,
                    scope_id=scope_id,
                    entity_type="ip",
                    raw_key=ip,
                    ownership_status=ip_ownership,
                    environment="unknown",
                    known_apexes=seed_apexes,
                    now_iso=now_iso,
                )
                stored_ip_ids[ip] = ip_aid
                if intel and intel.internetdb:
                    add_evidence(
                        db_conn,
                        scan_id=scan_id,
                        asset_id=ip_aid,
                        source_name="shodan_internetdb",
                        source_group="ip_asn",
                        source_url=f"https://internetdb.shodan.io/{ip}",
                        source_observed_at=intel.observed_at or now_iso,
                        raw_payload=intel.internetdb,
                        excerpt={
                            "ip": ip,
                            "ports": (intel.internetdb.get("ports") or [])[:15],
                            "cpes": (intel.internetdb.get("cpes") or [])[:10],
                            "cloud_provider": intel.cloud_provider,
                        },
                        cache_dir=cfg.cache_dir,
                        commit=False,
                    )
            # Also attach IP/ASN/InternetDB evidence directly to the FQDN asset so Phase 2 attributes CPEs to it
            if intel and intel.internetdb:
                eid_idb = add_evidence(
                    db_conn,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    source_name="shodan_internetdb",
                    source_group="ip_asn",
                    source_url=f"https://internetdb.shodan.io/{ip}",
                    source_observed_at=intel.observed_at or now_iso,
                    raw_payload=intel.internetdb,
                    excerpt={
                        "hostname": host,
                        "ip": ip,
                        "asn": intel.asn,
                        "asn_holder": intel.asn_holder,
                        "cloud_provider": intel.cloud_provider,
                        "cpes": (intel.internetdb.get("cpes") or [])[:10],
                    },
                    cache_dir=cfg.cache_dir,
                    commit=False,
                )
                ip_eid = ip_eid or eid_idb
                all_eids.append(eid_idb)
            elif intel:
                eid_ripe = add_evidence(
                    db_conn,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    source_name="ripestat",
                    source_group="ip_asn",
                    source_url=f"https://stat.ripe.net/data/network-info/data.json?resource={ip}",
                    source_observed_at=intel.observed_at or now_iso,
                    raw_payload=intel.ripestat or {"ip": ip, "cloud_provider": intel.cloud_provider},
                    excerpt={
                        "hostname": host,
                        "ip": ip,
                        "asn": intel.asn,
                        "asn_holder": intel.asn_holder,
                        "cloud_provider": intel.cloud_provider,
                    },
                    cache_dir=cfg.cache_dir,
                    commit=False,
                )
                ip_eid = ip_eid or eid_ripe
                all_eids.append(eid_ripe)

            if dns_eid:
                db_conn.execute(
                    "INSERT OR IGNORE INTO asset_aliases (src_asset_id, dst_asset_id, relation_type, evidence_id) "
                    "VALUES (?, ?, 'resolves_to', ?)",
                    (asset_id, ip_aid, dns_eid),
                )

        # URLScan archived result JSON + DOM HTML (exact Phase 3 extract.py contract!)
        urlscan_eid: Optional[str] = None
        dom_eid: Optional[str] = None
        discovered_apis: list[DiscoveredAPI] = []
        for arc in info["urlscans"]:
            res_eid = add_evidence(
                db_conn,
                scan_id=scan_id,
                asset_id=asset_id,
                source_name=arc.source_name,
                source_group="urlscan_render",
                source_url=arc.result_url or f"https://urlscan.io/api/v1/result/{arc.uuid}/",
                source_observed_at=arc.observed_at or now_iso,
                raw_payload=arc.result_doc,
                excerpt={
                    "uuid": arc.uuid,
                    "host": host,
                    "url": arc.page_url,
                    "title": (arc.result_doc.get("page") or {}).get("title"),
                },
                cache_dir=cfg.cache_dir,
                commit=False,
            )
            urlscan_eid = urlscan_eid or res_eid
            all_eids.append(res_eid)

            if arc.dom_html:
                d_eid = add_evidence(
                    db_conn,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    source_name=arc.source_name,
                    source_group="urlscan_render",
                    source_url=arc.dom_url or f"https://urlscan.io/dom/{arc.uuid}/",
                    source_observed_at=arc.observed_at or now_iso,
                    raw_payload=arc.dom_html,
                    excerpt={"uuid": arc.uuid, "host": host, "dom_bytes": len(arc.dom_html)},
                    cache_dir=cfg.cache_dir,
                    commit=False,
                )
                dom_eid = dom_eid or d_eid
                all_eids.append(d_eid)

            discovered_apis.extend(extract_apis_from_urlscan(arc.result_doc, host))

        # Wayback CDX evidence + API route extraction
        wayback_eid: Optional[str] = None
        if info["wayback_urls"]:
            wb_urls = sorted(set(info["wayback_urls"]))
            wayback_eid = add_evidence(
                db_conn,
                scan_id=scan_id,
                asset_id=asset_id,
                source_name="wayback_cdx",
                source_group="wayback_archive",
                source_url=info["wayback_source_url"] or f"https://web.archive.org/cdx/search/cdx?url={host}",
                source_observed_at=now_iso,
                raw_payload={"host": host, "urls": wb_urls},
                excerpt={"host": host, "archived_url_count": len(wb_urls), "sample": wb_urls[:5]},
                cache_dir=cfg.cache_dir,
                commit=False,
            )
            all_eids.append(wayback_eid)
            discovered_apis.extend(extract_apis_from_wayback(wb_urls, host))

        # Visual fingerprint evidence + visual_fingerprints table
        visual_eid: Optional[str] = None
        vis: Optional[VisualFingerprintResult] = info.get("visual")
        if vis and (vis.phash or vis.dom_hash or vis.favicon_mmh3 is not None):
            arc0 = info["urlscans"][0]
            visual_eid = add_evidence(
                db_conn,
                scan_id=scan_id,
                asset_id=asset_id,
                source_name="visual_phash",
                source_group="visual:phash",
                source_url=arc0.result_url or f"https://urlscan.io/screenshots/{arc0.uuid}.png",
                source_observed_at=arc0.observed_at or now_iso,
                raw_payload={
                    "uuid": arc0.uuid,
                    "phash": vis.phash,
                    "dhash": vis.dhash,
                    "favicon_mmh3": vis.favicon_mmh3,
                    "favicon_sha256": vis.favicon_sha256,
                    "dom_hash": vis.dom_hash,
                    "baseline_hamming_distance": vis.baseline_hamming_distance,
                    "similarity_score": vis.similarity_score,
                    "parked_or_error": vis.is_parked_or_error,
                },
                excerpt={
                    "phash": vis.phash,
                    "baseline_hamming_distance": vis.baseline_hamming_distance,
                    "similarity_score": vis.similarity_score,
                    "page_title": vis.page_title,
                },
                cache_dir=cfg.cache_dir,
                commit=False,
            )
            all_eids.append(visual_eid)
            vf_eids = [e for e in (visual_eid, urlscan_eid, dom_eid) if e]
            require_evidence(db_conn, vf_eids)
            db_conn.execute(
                "INSERT OR REPLACE INTO visual_fingerprints "
                "(id, scan_id, asset_id, urlscan_uuid, screenshot_path, page_title, phash, dhash, "
                "favicon_mmh3, favicon_sha256, dom_hash, baseline_hamming_distance, similarity_score, "
                "captured_at, evidence_ids) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    _row_id("vf", scan_id, asset_id, arc0.uuid),
                    scan_id, asset_id, arc0.uuid, vis.screenshot_path, vis.page_title,
                    vis.phash, vis.dhash, vis.favicon_mmh3, vis.favicon_sha256, vis.dom_hash,
                    vis.baseline_hamming_distance, vis.similarity_score,
                    to_iso_utc(arc0.observed_at) if arc0.observed_at else now_iso,
                    canonical_json(vf_eids),
                ),
            )
            report.visual_fingerprints += 1

        # 3. Final Conflict-Aware Ownership Belief Assessment (with real grounded evidence_ids)
        final_bundle = _build_bundle(
            host, info,
            dns_eid=dns_eid,
            ct_eids=ct_eids,
            ip_eid=ip_eid,
            urlscan_eid=urlscan_eid,
            visual_eid=visual_eid,
            wayback_eid=wayback_eid,
        )
        belief: BeliefResult = evaluate_ownership(final_bundle, now=now_dt)

        # 4. 3-Tier Environment Classification Funnel
        primary_ct = info["ct_entries"][0] if info["ct_entries"] else None
        primary_ip_intel = ip_intel_map.get(host_ips[0]) if host_ips else None
        arc0 = info["urlscans"][0] if info["urlscans"] else None
        umeta = info.get("urlscan_meta") or {}
        _, dom_title, has_noindex = compute_dom_metadata(arc0.dom_html if arc0 else None)
        dns_resolves = bool(
            dns_rec and dns_rec.rcode == "NOERROR"
            and (dns_rec.records.get("A") or dns_rec.records.get("AAAA") or dns_rec.records.get("CNAME"))
        )
        seen_only_wayback = bool(info["wayback_urls"]) and not info["ct_entries"] and not info["urlscans"]
        is_migrated = bool(
            umeta.get("redirect_target")
            and any(is_under(umeta["redirect_target"], a) for a in seed_apexes)
            and host != umeta["redirect_target"]
        )
        env_ctx = AssetContextForEnv(
            hostname=host,
            apex_domain=identify_asset(scope_id, "fqdn", host, known_apexes=seed_apexes).apex_domain,
            is_apex=host in seed_apexes,
            is_migrated_apex_redirect=is_migrated,
            paths=[a.route for a in discovered_apis],
            dns_resolves=dns_resolves,
            seen_only_in_wayback=seen_only_wayback,
            cert_issuer=primary_ct.issuer if primary_ct else "",
            cert_org=primary_ct.org if primary_ct else "",
            cert_lifetime_days=_cert_lifetime_days(primary_ct.not_before, primary_ct.not_after) if primary_ct else None,
            has_hsts_preload=bool(umeta.get("hsts_preload")),
            has_noindex=has_noindex,
            page_title=umeta.get("title") or dom_title or "",
            dom_snippet=(arc0.dom_html or "")[:600] if arc0 else "",
            cloud_provider=primary_ip_intel.cloud_provider if primary_ip_intel else None,
            asn_holder=(primary_ip_intel.asn_holder or "") if primary_ip_intel else "",
            evidence_ids=list(dict.fromkeys(all_eids)),
        )
        env_res: EnvClassification = classify_environment(
            env_ctx, local_ai, enable_tier3=cfg.enable_tier3_slm,
        )

        # Update asset with final verified ownership_status & environment
        db_conn.execute(
            "UPDATE assets SET ownership_status = ?, environment = ?, last_seen_at = ? WHERE asset_id = ?",
            (belief.verdict, env_res.environment, now_iso, asset_id),
        )

        # 5. Persist discovered APIs
        seen_routes: set[str] = set()
        for api in discovered_apis:
            if api.route in seen_routes:
                continue
            seen_routes.add(api.route)
            api_eids = [e for e in (urlscan_eid if api.discovery_source != "wayback_cdx" else wayback_eid, dom_eid) if e]
            if not api_eids:
                api_eids = all_eids[:1]
            if not api_eids:
                continue
            require_evidence(db_conn, api_eids)
            db_conn.execute(
                "INSERT OR REPLACE INTO apis "
                "(id, scan_id, asset_id, route, api_style, http_methods_json, discovery_source, "
                "confidence, first_seen_at, last_seen_at, evidence_ids) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    _row_id("api", scan_id, asset_id, api.route),
                    scan_id, asset_id, api.route, api.api_style,
                    canonical_json(api.methods), api.discovery_source, api.confidence,
                    now_iso, now_iso, canonical_json(api_eids),
                ),
            )
            report.apis_discovered += 1

        # 6. Emit dual-sided Owner Question when Conflict-Aware Belief Engine flags conflict
        if belief.conflict and belief.supporting_evidence_ids:
            require_evidence(db_conn, list(belief.supporting_evidence_ids) + list(belief.opposing_evidence_ids))
            oq_id = _row_id("oq_p1", scan_id, asset_id)
            q_text = (
                f"Conflicting passive ownership signals for '{host}' "
                f"(E+={belief.e_plus:.2f} nats vs E-={belief.e_minus:.2f} nats, "
                f"interval=[{belief.p_lo:.2f}, {belief.p_hi:.2f}]): confirm whether this host is "
                f"bank-authorized or an unauthorized external lookalike."
            )
            db_conn.execute(
                "INSERT OR REPLACE INTO owner_questions "
                "(id, scan_id, finding_id, question_text, supporting_evidence_ids, opposing_evidence_ids, "
                "owner_response, resolved, updated_at) VALUES (?, ?, ?, ?, ?, ?, NULL, 0, ?)",
                (
                    oq_id, scan_id, asset_id, q_text,
                    canonical_json(list(belief.supporting_evidence_ids)),
                    canonical_json(list(belief.opposing_evidence_ids)),
                    now_iso,
                ),
            )
            report.owner_questions_emitted += 1

        # 7. Persist NetworkX-ready BankAsset node in graph_nodes
        upsert_bank_asset_node(
            db_conn,
            scan_id=scan_id,
            asset_id=asset_id,
            hostname=host,
            metadata={
                "ownership_status": belief.verdict,
                "ownership_belief": belief.to_dict(),
                "environment": env_res.environment,
                "environment_tier": env_res.tier,
                "environment_rules": list(env_res.rules_fired),
                "ips": host_ips,
                "cloud_provider": primary_ip_intel.cloud_provider if primary_ip_intel else None,
                "asn": primary_ip_intel.asn if primary_ip_intel else None,
                "cert_not_after": primary_ct.not_after if primary_ct else None,
                "redirect_target": umeta.get("redirect_target"),
                "evidence_ids": list(dict.fromkeys(all_eids)),
            },
        )
        report.graph_nodes += 1

        host_final_records[host] = {
            "asset_id": asset_id,
            "belief": belief,
            "env": env_res,
            "dns": dns_rec,
            "dns_eid": dns_eid,
            "urlscan_eid": urlscan_eid,
            "redirect_target": umeta.get("redirect_target"),
            "all_eids": list(dict.fromkeys(all_eids)),
        }
        report.stored_assets += 1
        report.ownership_counts[belief.verdict] = report.ownership_counts.get(belief.verdict, 0) + 1
        report.environment_counts[env_res.environment] = report.environment_counts.get(env_res.environment, 0) + 1

    # ------------------------------------------------------------------
    # Stage 5: Cross-Apex Migration & CNAME Aliases + Graph Edges + Drift
    # ------------------------------------------------------------------
    for host, rec in host_final_records.items():
        src_aid = rec["asset_id"]
        # Dual-apex migration alias (e.g., aubank.in -> au.bank.in)
        redir = rec.get("redirect_target")
        if redir and redir in stored_fqdn_ids and redir != host and rec.get("urlscan_eid"):
            dst_aid = stored_fqdn_ids[redir]
            db_conn.execute(
                "INSERT OR IGNORE INTO asset_aliases (src_asset_id, dst_asset_id, relation_type, evidence_id) "
                "VALUES (?, ?, 'migrated_to', ?)",
                (src_aid, dst_aid, rec["urlscan_eid"]),
            )
            upsert_phase1_edge(
                db_conn,
                scan_id=scan_id,
                src_node_id=bank_node_id(scan_id, src_aid),
                dst_node_id=bank_node_id(scan_id, dst_aid),
                edge_kind="dns",
                evidence_ids=[rec["urlscan_eid"]],
                propagation_mode="outage",
                probability=0.95,
            )
            report.aliases_created += 1
            report.graph_edges += 1

        # CNAME aliases between discovered bank hosts
        dns_rec = rec.get("dns")
        if dns_rec and rec.get("dns_eid"):
            for cname in dns_rec.records.get("CNAME", []):
                if cname in stored_fqdn_ids and cname != host:
                    dst_aid = stored_fqdn_ids[cname]
                    db_conn.execute(
                        "INSERT OR IGNORE INTO asset_aliases (src_asset_id, dst_asset_id, relation_type, evidence_id) "
                        "VALUES (?, ?, 'cname_alias', ?)",
                        (src_aid, dst_aid, rec["dns_eid"]),
                    )
                    upsert_phase1_edge(
                        db_conn,
                        scan_id=scan_id,
                        src_node_id=bank_node_id(scan_id, src_aid),
                        dst_node_id=bank_node_id(scan_id, dst_aid),
                        edge_kind="dns",
                        evidence_ids=[rec["dns_eid"]],
                        propagation_mode="outage",
                        probability=0.90,
                    )
                    report.aliases_created += 1
                    report.graph_edges += 1

    db_conn.commit()

    # Snapshot-to-snapshot drift detection
    fallback_eids = [r["all_eids"][0] for r in host_final_records.values() if r["all_eids"]][:1]
    drift_list = detect_drift(
        db_conn,
        scan_id=scan_id,
        scope_id=scope_id,
        fallback_evidence_ids=fallback_eids,
    )
    report.drift_events = len(drift_list)

    if mark_complete:
        complete_scan(db_conn, scan_id)

    report.collector_stats = dict(collector.stats)
    report.warnings.extend(collector.warnings)
    return report
