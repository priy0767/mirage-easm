"""Phase 4 Stage 4 — Claim-vs-Breach Belief Engine, NetworkX Journey Impact, & CERT-In 6h Drift Alerts.

100% deterministic math:
  * Claim vs. Breach Discipline: delegates to ``core.belief_engine.assess(..., verdict_mode="claim")``.
    A single-source leak-site post ALWAYS remains ``UNVERIFIED_CLAIM`` (requiring >=2 independent groups
    for ``CORROBORATED_SIGNAL``) and emits an ``owner_questions`` row for internal SOC verification.
  * GreyNoise RIOT/NOISE Suppression: shared CDN/cloud IPs (e.g., Cloudflare/Akamai) tagged ``benign_riot``
    never fire false compromise alerts.
  * Supply-Chain Propagation: loads Phase 3's ``graph_nodes`` / ``graph_edges`` into NetworkX and maps
    Phase 4 vendor/asset threats onto Banking Journeys (NetBanking, Payments_UPI, Cards, KYC).
  * Drift Alerts: snapshot-to-snapshot diffs raise immediate SOC alerts (``infostealer_spike``,
    ``new_active_phishing_ioc``, ``new_vendor_breach_claim``, ``new_bank_ransomware_claim``)
    supporting CERT-In 6-hour incident reporting SLA.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from core.belief_engine import (
    BeliefResult,
    CLAIM_CORROBORATED,
    CLAIM_FALSE_POSITIVE,
    CLAIM_UNVERIFIED,
    Signal,
    assess,
)
from core.evidence_store import canonical_json, require_evidence, utc_now_iso
from phase4.triage import TriageResult


@dataclass(frozen=True)
class JourneyImpact:
    journey: str
    weight: float
    threat_count: int
    severity_score: float
    linked_threats: tuple[str, ...]
    evidence_ids: tuple[str, ...]


def evaluate_darkweb_claim(
    triage: TriageResult,
    *,
    darkweb_evidence_id: str,
    corroborating_signals: list[Signal] = (),
    now: Optional[datetime] = None,
) -> BeliefResult:
    """Grade a dark-web mention using the Conflict-Aware Belief Engine (claim mode).

    * Collision / false_positive -> strong negative signal -> ``FALSE_POSITIVE``.
    * Single-source leak-site / Ahmia post -> 1 positive group -> strictly ``UNVERIFIED_CLAIM``
      (cannot become ``CORROBORATED_SIGNAL`` without >=2 independent positive groups!).
    * Independent corroboration (e.g. matching ``cti_feed`` IOC or corroborated stealer spike) ->
      may reach ``CORROBORATED_SIGNAL`` if p >= 0.90 and no conflict.
    """
    now = now or datetime.now(timezone.utc)
    signals: list[Signal] = []

    if triage.is_collision_noise or triage.mention_type == "false_positive":
        signals.append(Signal(
            group="darkweb_cti", llr=-3.6, evidence_id=darkweb_evidence_id,
            note="Filtered as non-bank collision / false positive by local AI triage",
        ))
        return assess(signals, 0.25, verdict_mode="claim", now=now)

    # Single leak-site / dark-web claim contributes under `darkweb_cti` only
    llr_map = {
        "ransomware_claim": 2.4,
        "credential_sale_claim": 2.1,
        "phishing_kit": 2.2,
        "brand_mention": 1.3,
    }
    signals.append(Signal(
        group="darkweb_cti",
        llr=llr_map.get(triage.mention_type, 1.5),
        evidence_id=darkweb_evidence_id,
        note=f"Unverified clearnet dark-web metadata mention ({triage.qwen_category})",
    ))
    signals.extend(corroborating_signals)

    return assess(signals, 0.30, verdict_mode="claim", now=now)


def load_phase3_graph_for_scans(conn: sqlite3.Connection, scan_ids: list[str]):
    """Load graph_nodes and graph_edges from the given scan_ids into a NetworkX DiGraph."""
    import networkx as nx

    g = nx.DiGraph()
    if not scan_ids:
        return g
    marks = ",".join("?" * len(scan_ids))
    for r in conn.execute(f"SELECT * FROM graph_nodes WHERE scan_id IN ({marks})", scan_ids).fetchall():
        meta = json.loads(r["metadata_json"] or "{}")
        g.add_node(
            r["id"],
            node_type=r["node_type"],
            label=r["label"],
            journey_weight=float(r["journey_weight"] or 0.0),
            metadata=meta,
        )
    for r in conn.execute(f"SELECT * FROM graph_edges WHERE scan_id IN ({marks})", scan_ids).fetchall():
        if r["src_node_id"] in g and r["dst_node_id"] in g:
            g.add_edge(
                r["src_node_id"],
                r["dst_node_id"],
                edge_kind=r["edge_kind"],
                propagation_mode=r["propagation_mode"],
                probability=float(r["probability"]),
                evidence_ids=json.loads(r["evidence_ids"]),
            )
    return g


def propagate_threats_to_journeys(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    input_scan_ids: list[str],
    riot_suppressed_ips: set[str],
) -> list[JourneyImpact]:
    """Deterministically propagate Phase 4 IOCs, dark-web claims, and infostealer telemetry
    backward through Phase 3's NetworkX dependency graph onto Banking Journeys."""
    import networkx as nx

    all_scans = list(dict.fromkeys([scan_id, *input_scan_ids]))
    g = load_phase3_graph_for_scans(conn, all_scans)
    if g.number_of_nodes() == 0:
        return []

    rev = g.reverse(copy=False)
    journey_nodes = {
        nid: data
        for nid, data in g.nodes(data=True)
        if data.get("node_type") == "BankingJourney"
    }
    if not journey_nodes:
        return []

    # Map lowercase label & asset_id -> graph node ids
    label_to_nodes: dict[str, set[str]] = {}
    asset_to_nodes: dict[str, set[str]] = {}
    for nid, data in g.nodes(data=True):
        lbl = str(data.get("label") or "").lower()
        if lbl:
            label_to_nodes.setdefault(lbl, set()).add(nid)
        aid = (data.get("metadata") or {}).get("asset_id")
        if aid:
            asset_to_nodes.setdefault(str(aid), set()).add(nid)

    # Collect active threat impulses: (node_id, severity_increment, description, evidence_ids)
    impulses: list[tuple[str, float, str, list[str]]] = []

    # 1. IOC enrichments (suppress benign_riot & scanner_noise so CDNs never raise compromise alerts!)
    for row in conn.execute("SELECT * FROM ioc_enrichments WHERE scan_id = ?", (scan_id,)).fetchall():
        cat = row["threat_category"]
        if cat in ("benign_riot", "scanner_noise") or row["ioc_value"] in riot_suppressed_ips:
            continue
        eids = json.loads(row["evidence_ids"])
        sev = {"c2": 0.45, "phishing": 0.35, "malware_host": 0.35}.get(cat, 0.25) * float(row["confidence"])
        matched_nodes: set[str] = set()
        matched_nodes |= asset_to_nodes.get(row["target_id"], set())
        matched_nodes |= label_to_nodes.get(str(row["ioc_value"]).lower(), set())
        for nid in matched_nodes:
            impulses.append((nid, sev, f"IOC({row['feed_source']}:{cat}) on {row['ioc_value']}", eids))

    # 2. Dark-web mentions (excluding FALSE_POSITIVE)
    for row in conn.execute("SELECT * FROM darkweb_mentions WHERE scan_id = ?", (scan_id,)).fetchall():
        if row["claim_status"] == CLAIM_FALSE_POSITIVE or row["mention_type"] == "false_positive":
            continue
        eids = json.loads(row["evidence_ids"])
        weight_mult = 1.0 if row["claim_status"] == CLAIM_CORROBORATED else 0.55
        sev = 0.40 * weight_mult * float(row["p_belief"])
        matched_nodes = set()
        if row["linked_node_id"] and row["linked_node_id"] in g:
            matched_nodes.add(row["linked_node_id"])
        matched_nodes |= label_to_nodes.get(str(row["selector_matched"]).lower(), set())
        for nid in matched_nodes:
            impulses.append((
                nid, sev,
                f"DarkWeb({row['source']}:{row['claim_status']}) on {row['selector_matched']}",
                eids,
            ))

    # 3. Infostealer telemetry (positive infection counts)
    for row in conn.execute("SELECT * FROM infostealer_telemetry WHERE scan_id = ?", (scan_id,)).fetchall():
        total = int(row["compromised_employees"] or 0) + int(row["compromised_users"] or 0)
        if total <= 0:
            continue
        eids = json.loads(row["evidence_ids"])
        sev = min(0.50, 0.10 + 0.02 * min(total, 20))
        for nid in label_to_nodes.get(str(row["domain"]).lower(), set()):
            impulses.append((
                nid, sev,
                f"Infostealer({row['domain']}: emp={row['compromised_employees']}, users={row['compromised_users']})",
                eids,
            ))

    # Propagate impulses backward to every upstream BankingJourney node
    agg: dict[str, dict[str, Any]] = {}
    for src_nid, sev, desc, eids in impulses:
        if src_nid not in rev:
            continue
        ancestors = nx.descendants(rev, src_nid) | {src_nid}
        for jid in ancestors:
            if jid not in journey_nodes:
                continue
            jdata = journey_nodes[jid]
            jname = str(jdata["label"])
            jweight = float(jdata.get("journey_weight") or 1.0)
            slot = agg.setdefault(jname, {"weight": jweight, "score": 0.0, "threats": [], "eids": []})
            slot["score"] = min(1.0, slot["score"] + sev * jweight)
            if desc not in slot["threats"]:
                slot["threats"].append(desc)
            for e in eids:
                if e not in slot["eids"]:
                    slot["eids"].append(e)

    results = [
        JourneyImpact(
            journey=jname,
            weight=slot["weight"],
            threat_count=len(slot["threats"]),
            severity_score=round(slot["score"], 4),
            linked_threats=tuple(slot["threats"]),
            evidence_ids=tuple(slot["eids"]),
        )
        for jname, slot in agg.items()
    ]
    results.sort(key=lambda x: (-x.severity_score, x.journey))
    return results


def _drift_id(scan_id: str, event_type: str, key: str) -> str:
    h = hashlib.sha256(f"p4:{scan_id}:{event_type}:{key}".encode("utf-8")).hexdigest()[:20]
    return f"dr4_{h}"


def detect_phase4_drift_alerts(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    scope_id: str,
    prev_scan_id: Optional[str] = None,
    spike_threshold: int = 5,
    riot_suppressed_ips: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    """Compare Phase 4 snapshot against previous scan in the same scope and emit CERT-In 6h SLA drift alerts."""
    riot_suppressed = riot_suppressed_ips or set()
    if prev_scan_id is None:
        row = conn.execute(
            "SELECT DISTINCT s.scan_id FROM scans s "
            "WHERE s.scope_id = ? AND s.scan_id != ? AND ("
            "  EXISTS (SELECT 1 FROM ioc_enrichments i WHERE i.scan_id = s.scan_id) OR "
            "  EXISTS (SELECT 1 FROM darkweb_mentions d WHERE d.scan_id = s.scan_id) OR "
            "  EXISTS (SELECT 1 FROM infostealer_telemetry t WHERE t.scan_id = s.scan_id)"
            ") ORDER BY s.started_at DESC, s.scan_id DESC LIMIT 1",
            (scope_id, scan_id),
        ).fetchone()
        prev_scan_id = row["scan_id"] if row else None

    now_iso = utc_now_iso()
    alerts: list[dict[str, Any]] = []

    def emit(event_type: str, key: str, asset_id: Optional[str], old_val: Any, new_val: Any, eids: list[str]) -> None:
        if not eids:
            return
        require_evidence(conn, eids)
        did = _drift_id(scan_id, event_type, key)
        conn.execute(
            "INSERT OR REPLACE INTO drift_events "
            "(id, scan_id, prev_scan_id, asset_id, event_type, old_value_json, new_value_json, detected_at, evidence_ids) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                did, scan_id, prev_scan_id, asset_id, event_type,
                canonical_json(old_val) if old_val is not None else None,
                canonical_json(new_val) if new_val is not None else None,
                now_iso, canonical_json(eids),
            ),
        )
        alerts.append({
            "id": did,
            "event_type": event_type,
            "key": key,
            "cert_in_6h_review": True,
            "evidence_ids": eids,
        })

    # 1. Infostealer telemetry delta & spike alerts
    prev_stealers: dict[str, int] = {}
    if prev_scan_id:
        for r in conn.execute("SELECT domain, compromised_employees, compromised_users FROM infostealer_telemetry WHERE scan_id = ?", (prev_scan_id,)).fetchall():
            prev_stealers[r["domain"]] = int(r["compromised_employees"] or 0) + int(r["compromised_users"] or 0)

    for r in conn.execute("SELECT * FROM infostealer_telemetry WHERE scan_id = ?", (scan_id,)).fetchall():
        curr_total = int(r["compromised_employees"] or 0) + int(r["compromised_users"] or 0)
        prev_total = prev_stealers.get(r["domain"], 0)
        delta = curr_total - prev_total if prev_scan_id else 0
        if prev_scan_id:
            conn.execute("UPDATE infostealer_telemetry SET delta_since_prev_scan = ? WHERE id = ?", (delta, r["id"]))
        if prev_scan_id and delta >= spike_threshold:
            emit(
                "infostealer_spike", r["domain"], None,
                {"domain": r["domain"], "prev_total": prev_total},
                {"domain": r["domain"], "curr_total": curr_total, "delta": delta},
                json.loads(r["evidence_ids"]),
            )

    # 2. Newly observed active phishing / C2 / malware IOCs (excluding RIOT/NOISE)
    prev_iocs: set[tuple[str, str]] = set()
    if prev_scan_id:
        for r in conn.execute("SELECT ioc_value, threat_category FROM ioc_enrichments WHERE scan_id = ?", (prev_scan_id,)).fetchall():
            prev_iocs.add((r["ioc_value"], r["threat_category"]))

    for r in conn.execute("SELECT * FROM ioc_enrichments WHERE scan_id = ?", (scan_id,)).fetchall():
        if r["threat_category"] in ("benign_riot", "scanner_noise") or r["ioc_value"] in riot_suppressed:
            continue
        if (r["ioc_value"], r["threat_category"]) not in prev_iocs:
            asset_fk = r["target_id"] if conn.execute("SELECT 1 FROM assets WHERE asset_id = ?", (r["target_id"],)).fetchone() else None
            ev_type = "new_active_phishing_ioc" if r["threat_category"] == "phishing" else "new_malicious_ioc"
            emit(
                ev_type, f"{r['feed_source']}:{r['ioc_value']}", asset_fk,
                None,
                {"feed": r["feed_source"], "ioc": r["ioc_value"], "category": r["threat_category"], "malware": r["malware_family"]},
                json.loads(r["evidence_ids"]),
            )

    # 3. Newly observed dark-web / vendor ransomware claims (excluding FALSE_POSITIVE)
    prev_mentions: set[tuple[str, str, str]] = set()
    if prev_scan_id:
        for r in conn.execute("SELECT source, selector_matched, mention_type FROM darkweb_mentions WHERE scan_id = ?", (prev_scan_id,)).fetchall():
            prev_mentions.add((r["source"], r["selector_matched"], r["mention_type"]))

    for r in conn.execute("SELECT * FROM darkweb_mentions WHERE scan_id = ?", (scan_id,)).fetchall():
        if r["claim_status"] == CLAIM_FALSE_POSITIVE or r["mention_type"] == "false_positive":
            continue
        sig = (r["source"], r["selector_matched"], r["mention_type"])
        if sig not in prev_mentions:
            triage = json.loads(r["ai_triage_json"] or "{}")
            ev_type = "new_vendor_breach_claim" if triage.get("qwen_category") == "vendor_breach" else "new_darkweb_threat_claim"
            emit(
                ev_type, f"{r['source']}:{r['selector_matched']}:{r['threat_actor'] or 'anon'}", None,
                None,
                {"source": r["source"], "selector": r["selector_matched"], "actor": r["threat_actor"], "status": r["claim_status"]},
                json.loads(r["evidence_ids"]),
            )

    conn.commit()
    return alerts


def build_phase4_soc_brief(
    *,
    scan_id: str,
    ioc_rows: list[dict[str, Any]],
    darkweb_rows: list[dict[str, Any]],
    stealer_rows: list[dict[str, Any]],
    journey_impacts: list[JourneyImpact],
    drift_alerts: list[dict[str, Any]],
    riot_suppressed_ips: set[str],
    not_run: list[str],
) -> str:
    """Deterministic, evidence-cited SOC Threat Intelligence Brief (Markdown)."""
    lines = [
        f"# Phase 4 Threat Intelligence Brief (`{scan_id}`)",
        "",
        "100% passive & lawful clearnet telemetry. Leak-site claims remain `UNVERIFIED_CLAIM` until independently corroborated.",
        "",
    ]

    active_iocs = [r for r in ioc_rows if r["threat_category"] not in ("benign_riot", "scanner_noise") and r["ioc_value"] not in riot_suppressed_ips]
    lines.append(f"## Active Threat IOCs ({len(active_iocs)} active; {len(riot_suppressed_ips)} CDN/RIOT IPs suppressed)")
    if active_iocs:
        for r in active_iocs[:15]:
            eids = ", ".join(json.loads(r["evidence_ids"]))
            fam = f" ({r['malware_family']})" if r.get("malware_family") else ""
            lines.append(f"- **{r['threat_category'].upper()}** `{r['ioc_value']}` via `{r['feed_source']}`{fam} (conf={r['confidence']:.2f}) [{eids}]")
    else:
        lines.append("- None observed in active feeds.")

    lines.append("")
    relevant_dw = [r for r in darkweb_rows if r["claim_status"] != CLAIM_FALSE_POSITIVE]
    fp_dw = len(darkweb_rows) - len(relevant_dw)
    lines.append(f"## Dark-Web & Leak-Site Mentions ({len(relevant_dw)} relevant; {fp_dw} 'AU' noise collisions filtered)")
    if relevant_dw:
        for r in relevant_dw[:15]:
            eids = ", ".join(json.loads(r["evidence_ids"]))
            actor = r.get("threat_actor") or "unknown actor"
            lines.append(f"- **{r['claim_status']}** (`{r['mention_type']}`) on `{r['selector_matched']}` via `{r['source']}` ({actor}, p={r['p_belief']:.2f}) [{eids}]")
    else:
        lines.append("- None observed.")

    lines.append("")
    lines.append(f"## Infostealer Exposure (Aggregate Counts Only — Zero PII Stored)")
    if stealer_rows:
        for r in stealer_rows:
            eids = ", ".join(json.loads(r["evidence_ids"]))
            lines.append(
                f"- `{r['domain']}`: employees={r['compromised_employees']}, users={r['compromised_users']}, "
                f"3rd-party={r['third_party_domains_count']}, delta={r['delta_since_prev_scan']:+d} [{eids}]"
            )
    else:
        lines.append("- No infostealer telemetry retrieved.")

    lines.append("")
    lines.append("## Banking Journey Impact (NetworkX Supply-Chain Correlation)")
    if journey_impacts:
        for ji in journey_impacts:
            eids = ", ".join(ji.evidence_ids[:6])
            lines.append(f"- **{ji.journey}** (weight={ji.weight:.1f}, threat_score={ji.severity_score:.3f}, threats={ji.threat_count}): {'; '.join(ji.linked_threats[:3])} [{eids}]")
    else:
        lines.append("- No upstream Banking Journey paths impacted.")

    lines.append("")
    lines.append(f"## CERT-In 6-Hour SLA Drift Alerts ({len(drift_alerts)})")
    if drift_alerts:
        for a in drift_alerts:
            lines.append(f"- **{a['event_type']}** (`{a['key']}`) [{', '.join(a['evidence_ids'])}]")
    else:
        lines.append("- No new reportable drift events since prior snapshot.")

    if not_run:
        lines.append("")
        lines.append("## Coverage Notes (`not_run`)")
        for note in not_run:
            lines.append(f"- {note}")

    return "\n".join(lines) + "\n"
