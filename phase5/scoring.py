"""100% Deterministic Multi-Factor Prioritization & CISA SSVC Decision Engine.

Zero LLM risk math: every composite score, breakdown factor, SSVC tier, and SLA is
computed deterministically in Python from Phases 1–4 SQLite outputs.

Formula:
    PriorityScore = 100 * p_belief * (
        0.25 * S_exploit
      + 0.25 * S_impact
      + 0.20 * S_exposure
      + 0.15 * S_threat
      + 0.15 * S_cvss
    )

Conflict-Aware Guardrail:
    Any finding whose epistemic state is CONFLICT_UNRESOLVED or UNVERIFIED_CLAIM is
    never routed to emergency `Act`; it is capped at `Track*` and placed in
    `status = "owner_review"` for a dual-sided Owner Verification Question.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Optional, Sequence

from phase5.config import ENV_EXPOSURE, SCORE_WEIGHTS, SEVERITY_TO_CVSS, SSVC_SLA_MAP


def _clamp01(v: float) -> float:
    return max(0.0, min(1.0, float(v)))


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def make_prioritized_id(scan_id: str, finding_type: str, source_finding_id: str) -> str:
    digest = hashlib.sha256(f"{scan_id}:{finding_type}:{source_finding_id}".encode("utf-8")).hexdigest()[:16]
    return f"pf_{digest}"


@dataclass(frozen=True)
class ScoreBreakdown:
    exploit: float
    impact: float
    exposure: float
    threat: float
    cvss: float
    p_belief: float
    kev: bool = False
    epss: float = 0.0
    has_public_poc: bool = False
    journey_criticality: float = 0.0
    chokepoint_leverage: float = 0.0
    affected_journeys: tuple[str, ...] = ()
    environment: str = "unknown"
    compensating_controls: tuple[str, ...] = ()
    conflict_state: str = "NONE"

    def to_dict(self) -> dict[str, Any]:
        return {
            "exploit": round(self.exploit, 4),
            "impact": round(self.impact, 4),
            "exposure": round(self.exposure, 4),
            "threat": round(self.threat, 4),
            "cvss": round(self.cvss, 4),
            "p_belief": round(self.p_belief, 4),
            "weights": dict(SCORE_WEIGHTS),
            "details": {
                "kev": self.kev,
                "epss": round(self.epss, 4),
                "has_public_poc": self.has_public_poc,
                "journey_criticality": round(self.journey_criticality, 4),
                "chokepoint_leverage": round(self.chokepoint_leverage, 4),
                "affected_journeys": list(self.affected_journeys),
                "environment": self.environment,
                "compensating_controls": list(self.compensating_controls),
                "conflict_state": self.conflict_state,
            },
        }


@dataclass(frozen=True)
class ScoredFinding:
    id: str
    scan_id: str
    scope_mode: str
    finding_type: str
    source_finding_id: str
    asset_id: str
    asset_key: str
    title: str
    summary: str
    composite_score: float
    ssvc_decision: str
    sla: str
    status: str
    breakdown: ScoreBreakdown
    evidence_ids: tuple[str, ...]
    opposing_evidence_ids: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


def compute_s_exploit(*, kev: bool = False, epss: Optional[float] = None, has_public_poc: bool = False) -> float:
    """Compute S_exploit = 1.0 if KEV else max(EPSS_v4, 0.35 * I[public_PoC])."""
    if kev:
        return 1.0
    epss_val = _clamp01(epss or 0.0)
    poc_floor = 0.35 if has_public_poc else 0.0
    return _clamp01(max(epss_val, poc_floor))


def compute_composite_score(
    *,
    s_exploit: float,
    s_impact: float,
    s_exposure: float,
    s_threat: float,
    s_cvss: float,
    p_belief: float,
) -> float:
    """Compute exact PriorityScore in [0.0, 100.0]."""
    weighted = (
        SCORE_WEIGHTS["exploit"] * _clamp01(s_exploit)
        + SCORE_WEIGHTS["impact"] * _clamp01(s_impact)
        + SCORE_WEIGHTS["exposure"] * _clamp01(s_exposure)
        + SCORE_WEIGHTS["threat"] * _clamp01(s_threat)
        + SCORE_WEIGHTS["cvss"] * _clamp01(s_cvss)
    )
    score = 100.0 * _clamp01(p_belief) * weighted
    return round(max(0.0, min(100.0, score)), 2)


def decide_ssvc(
    *,
    composite_score: float,
    breakdown: ScoreBreakdown,
    is_conflicted_or_unverified: bool = False,
    is_not_affected: bool = False,
) -> tuple[str, str]:
    """Map deterministic factors onto CISA SSVC Deployer Decision + initial status."""
    if is_not_affected:
        return "Track", "open"

    if is_conflicted_or_unverified:
        return "Track*", "owner_review"

    high_conf = breakdown.p_belief >= 0.70
    active_exploitation = (
        breakdown.kev
        or breakdown.epss >= 0.35
        or breakdown.threat >= 0.60
        or breakdown.exploit >= 0.70
    )
    open_exposure = breakdown.exposure >= 0.70
    critical_journey = breakdown.impact >= 0.45

    if high_conf and active_exploitation and open_exposure and critical_journey:
        return "Act", "open"
    if high_conf and composite_score >= 65.0 and open_exposure and (active_exploitation or critical_journey):
        return "Act", "open"

    if (
        composite_score >= 38.0
        or (breakdown.cvss >= 0.70 and open_exposure)
        or breakdown.impact >= 0.50
        or breakdown.threat >= 0.60
    ):
        return "Attend", "open"

    if composite_score >= 20.0 or breakdown.environment in ("uat", "qa", "dev", "testing", "sandbox", "shadow"):
        return "Track*", "open"

    return "Track", "open"


class _ContextIndex:
    """Pre-indexed Phase 1–4 SQLite context for fast, deterministic scoring."""

    def __init__(self, conn: sqlite3.Connection, scan_ids: Sequence[str], scope_id: str) -> None:
        self.conn = conn
        self.scan_ids = list(scan_ids)
        self.scope_id = scope_id
        ph = ",".join("?" for _ in self.scan_ids)

        self.assets_by_id: dict[str, dict[str, Any]] = {}
        self.assets_by_key: dict[str, dict[str, Any]] = {}
        for r in conn.execute(
            "SELECT asset_id, scope_id, entity_type, canonical_key, apex_domain, ownership_status, environment "
            "FROM assets WHERE scope_id = ?",
            (scope_id,),
        ).fetchall():
            rec = {
                "asset_id": r[0], "scope_id": r[1], "entity_type": r[2],
                "canonical_key": r[3], "apex_domain": r[4],
                "ownership_status": r[5], "environment": (r[6] or "unknown").lower(),
            }
            self.assets_by_id[r[0]] = rec
            self.assets_by_key[r[3].lower()] = rec

        self.primary_asset = self._pick_primary_asset()

        self.tech_by_id: dict[str, dict[str, Any]] = {}
        self.waf_assets: set[str] = set()
        for r in conn.execute(
            f"SELECT id, asset_id, product, version, distro_tag, detection_source, confidence, evidence_ids "
            f"FROM technologies WHERE scan_id IN ({ph})",
            self.scan_ids,
        ).fetchall():
            self.tech_by_id[r[0]] = {
                "id": r[0], "asset_id": r[1], "product": r[2], "version": r[3],
                "distro_tag": r[4], "detection_source": r[5], "confidence": r[6],
                "evidence_ids": _parse_json(r[7], []),
            }
            prod_l = (r[2] or "").lower()
            if any(k in prod_l for k in ("cloudflare", "akamai", "imperva", "waf", "f5", "aws waf", "fastly")):
                self.waf_assets.add(r[1])

        self.nodes_by_id: dict[str, dict[str, Any]] = {}
        self.nodes_by_label: dict[str, dict[str, Any]] = {}
        for r in conn.execute(
            f"SELECT id, node_type, label, journey_weight, metadata_json FROM graph_nodes WHERE scan_id IN ({ph})",
            self.scan_ids,
        ).fetchall():
            node = {
                "id": r[0], "node_type": r[1], "label": r[2],
                "journey_weight": float(r[3] or 0.0),
                "metadata": _parse_json(r[4], {}),
            }
            self.nodes_by_id[r[0]] = node
            self.nodes_by_label[r[2].lower()] = node

        self.chokepoint_by_label: dict[str, dict[str, Any]] = {}
        self.chokepoint_rows: list[dict[str, Any]] = []
        for r in conn.execute(
            f"SELECT id, target_node_id, intervention_type, propagation_mode, baseline_loss, "
            f"mitigated_loss, leverage_delta, affected_journeys_json "
            f"FROM chokepoint_rankings WHERE scan_id IN ({ph})",
            self.scan_ids,
        ).fetchall():
            node = self.nodes_by_id.get(r[1], {})
            label = str(node.get("label", r[1]))
            journeys = tuple(_parse_json(r[7], []))
            cp = {
                "id": r[0], "target_node_id": r[1], "node": node, "label": label,
                "intervention_type": r[2], "propagation_mode": r[3],
                "baseline_loss": float(r[4]), "mitigated_loss": float(r[5]),
                "leverage_delta": float(r[6]), "journeys": journeys,
            }
            self.chokepoint_rows.append(cp)
            key = label.lower()
            prev = self.chokepoint_by_label.get(key)
            if not prev or cp["leverage_delta"] > prev["leverage_delta"]:
                self.chokepoint_by_label[key] = cp

        self.journeys_for_label: dict[str, set[str]] = {}
        self.journey_weight_by_name: dict[str, float] = {
            n["label"]: n["journey_weight"]
            for n in self.nodes_by_id.values()
            if n["node_type"] == "BankingJourney"
        }
        edges = conn.execute(
            f"SELECT src_node_id, dst_node_id, edge_kind, evidence_ids FROM graph_edges WHERE scan_id IN ({ph})",
            self.scan_ids,
        ).fetchall()
        rev_adj: dict[str, list[str]] = {}
        self.edge_evidence_by_node: dict[str, list[str]] = {}
        for src, dst, _kind, ev_raw in edges:
            rev_adj.setdefault(dst, []).append(src)
            evs = _parse_json(ev_raw, [])
            self.edge_evidence_by_node.setdefault(dst, []).extend(evs)
            self.edge_evidence_by_node.setdefault(src, []).extend(evs)

        for nid, node in self.nodes_by_id.items():
            seen: set[str] = set()
            stack = [nid]
            found_j: set[str] = set()
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                cn = self.nodes_by_id.get(cur)
                if cn and cn["node_type"] == "BankingJourney":
                    found_j.add(cn["label"])
                for parent in rev_adj.get(cur, ()):
                    if parent not in seen:
                        stack.append(parent)
            if found_j:
                self.journeys_for_label.setdefault(node["label"].lower(), set()).update(found_j)
                aid = (node.get("metadata") or {}).get("asset_id")
                if aid:
                    self.journeys_for_label.setdefault(str(aid).lower(), set()).update(found_j)

        self.vendors_by_domain: dict[str, dict[str, Any]] = {}
        self.vendors_by_origin: dict[str, list[dict[str, Any]]] = {}
        for r in conn.execute(
            f"SELECT id, vendor_domain, vendor_name, tier, category, origin_asset_id, anchor_type, confidence, evidence_ids "
            f"FROM vendors WHERE scan_id IN ({ph})",
            self.scan_ids,
        ).fetchall():
            v = {
                "id": r[0], "vendor_domain": r[1].lower(), "vendor_name": r[2] or r[1],
                "tier": int(r[3]), "category": r[4], "origin_asset_id": r[5],
                "anchor_type": r[6], "confidence": float(r[7]),
                "evidence_ids": _parse_json(r[8], []),
            }
            self.vendors_by_domain.setdefault(v["vendor_domain"], v)
            self.vendors_by_origin.setdefault(v["origin_asset_id"], []).append(v)

        self.ioc_threat_by_key: dict[str, float] = {}
        self.active_iocs: list[dict[str, Any]] = []
        for r in conn.execute(
            f"SELECT id, target_type, target_id, feed_source, ioc_value, threat_category, malware_family, confidence, evidence_ids "
            f"FROM ioc_enrichments WHERE scan_id IN ({ph})",
            self.scan_ids,
        ).fetchall():
            if r[5] in ("benign_riot", "scanner_noise"):
                continue
            rec = {
                "id": r[0], "target_type": r[1], "target_id": r[2], "feed_source": r[3],
                "ioc_value": r[4].lower(), "threat_category": r[5], "malware_family": r[6],
                "confidence": float(r[7]), "evidence_ids": _parse_json(r[8], []),
            }
            self.active_iocs.append(rec)
            for k in (rec["ioc_value"], str(rec["target_id"]).lower()):
                self.ioc_threat_by_key[k] = max(self.ioc_threat_by_key.get(k, 0.0), min(1.0, rec["confidence"]))

        self.stealer_by_domain: dict[str, dict[str, Any]] = {}
        for r in conn.execute(
            f"SELECT domain, compromised_employees, compromised_users, third_party_domains_count, delta_since_prev_scan, evidence_ids "
            f"FROM infostealer_telemetry WHERE scan_id IN ({ph})",
            self.scan_ids,
        ).fetchall():
            self.stealer_by_domain[r[0].lower()] = {
                "domain": r[0].lower(), "employees": int(r[1] or 0),
                "users": int(r[2] or 0), "third_party": int(r[3] or 0),
                "delta": int(r[4] or 0), "evidence_ids": _parse_json(r[5], []),
            }

        self.corroborated_darkweb_keys: dict[str, float] = {}
        for r in conn.execute(
            f"SELECT selector_matched, claim_status, p_belief FROM darkweb_mentions WHERE scan_id IN ({ph})",
            self.scan_ids,
        ).fetchall():
            if r[1] == "CORROBORATED_SIGNAL":
                k = r[0].lower()
                self.corroborated_darkweb_keys[k] = max(self.corroborated_darkweb_keys.get(k, 0.0), float(r[2]))

        self.missing_headers_by_asset: dict[str, set[str]] = {}
        for r in conn.execute(
            f"SELECT asset_id, rule_id, summary FROM misconfigurations WHERE scan_id IN ({ph}) AND category = 'http_header'",
            self.scan_ids,
        ).fetchall():
            text = f"{r[1]} {r[2]}".lower()
            s = self.missing_headers_by_asset.setdefault(r[0], set())
            if "csp" in text or "content-security-policy" in text:
                s.add("csp")
            if "hsts" in text or "strict-transport-security" in text:
                s.add("hsts")

    def _pick_primary_asset(self) -> dict[str, Any]:
        owned = [a for a in self.assets_by_id.values() if a["ownership_status"] == "CONFIRMED_OWNED"]
        for pref in ("au.bank.in", "www.au.bank.in", "aubank.in", "127.0.0.1:8080", "localhost:8080"):
            if pref in self.assets_by_key:
                return self.assets_by_key[pref]
        if owned:
            return sorted(owned, key=lambda a: (len(a["canonical_key"]), a["canonical_key"]))[0]
        if self.assets_by_id:
            return next(iter(self.assets_by_id.values()))
        raise RuntimeError(f"No assets found in database for scope_id={self.scope_id!r}")

    def resolve_asset_for_selector(self, selector: str, linked_node_id: Optional[str] = None) -> dict[str, Any]:
        if linked_node_id and linked_node_id in self.nodes_by_id:
            node = self.nodes_by_id[linked_node_id]
            aid = (node.get("metadata") or {}).get("asset_id")
            if aid and aid in self.assets_by_id:
                return self.assets_by_id[aid]
            lbl = node["label"].lower()
            if lbl in self.assets_by_key:
                return self.assets_by_key[lbl]
            if lbl in self.vendors_by_domain:
                origin_id = self.vendors_by_domain[lbl]["origin_asset_id"]
                if origin_id in self.assets_by_id:
                    return self.assets_by_id[origin_id]
        sel_l = (selector or "").strip().lower()
        if sel_l in self.assets_by_key:
            return self.assets_by_key[sel_l]
        if sel_l in self.vendors_by_domain:
            origin_id = self.vendors_by_domain[sel_l]["origin_asset_id"]
            if origin_id in self.assets_by_id:
                return self.assets_by_id[origin_id]
        for key, asset in self.assets_by_key.items():
            if sel_l and (sel_l == (asset.get("apex_domain") or "").lower() or key.endswith("." + sel_l)):
                return asset
        return self.primary_asset

    def impact_for(self, *, asset: dict[str, Any], extra_keys: Sequence[str] = ()) -> tuple[float, float, float, tuple[str, ...]]:
        journeys: set[str] = set()
        chokepoint_lev = 0.0

        keys = [asset["asset_id"].lower(), asset["canonical_key"].lower()]
        keys.extend(k.lower() for k in extra_keys if k)

        for k in keys:
            journeys.update(self.journeys_for_label.get(k, set()))
            cp = self.chokepoint_by_label.get(k)
            if cp:
                journeys.update(cp["journeys"])
                chokepoint_lev = max(chokepoint_lev, float(cp["leverage_delta"]))

        if journeys:
            j_crit = max(self.journey_weight_by_name.get(j, 0.85) for j in journeys)
        else:
            host = asset["canonical_key"].lower()
            if any(t in host for t in ("netbanking", "upi", "pay", "card", "login", "0101", "bank")):
                j_crit = 0.70
            elif asset["ownership_status"] == "CONFIRMED_OWNED" and asset["environment"] == "prod":
                j_crit = 0.45
            else:
                j_crit = 0.25

        norm_lev = _clamp01(chokepoint_lev / 0.20) if chokepoint_lev > 0 else 0.0
        s_impact = _clamp01(0.65 * j_crit + 0.35 * norm_lev) if norm_lev > 0 else _clamp01(0.85 * j_crit)
        return s_impact, j_crit, chokepoint_lev, tuple(sorted(journeys))

    def exposure_for(self, asset: dict[str, Any], *, has_sri: Optional[bool] = None, csp_covered: Optional[bool] = None) -> tuple[float, tuple[str, ...]]:
        env = asset["environment"]
        if asset["ownership_status"] == "SHADOW_CANDIDATE" and env == "unknown":
            env = "shadow"
        base = ENV_EXPOSURE.get(env, 0.75)

        controls: list[str] = []
        if asset["asset_id"] in self.waf_assets:
            controls.append("WAF/CDN")
            base -= 0.12
        if has_sri:
            controls.append("SRI")
            base -= 0.10
        if csp_covered:
            controls.append("CSP")
            base -= 0.10

        missing = self.missing_headers_by_asset.get(asset["asset_id"], set())
        if missing and has_sri is None:
            base += 0.05 * len(missing)

        return _clamp01(base), tuple(controls)

    def threat_for(self, asset: dict[str, Any], *, extra_domains: Sequence[str] = ()) -> float:
        score = 0.0
        domains: set[str] = {asset["canonical_key"].lower()}
        if asset.get("apex_domain"):
            domains.add(asset["apex_domain"].lower())
        for v in self.vendors_by_origin.get(asset["asset_id"], ()):
            domains.add(v["vendor_domain"])
        for d in extra_domains:
            if d:
                domains.add(d.lower())

        for d in domains:
            if d in self.ioc_threat_by_key:
                score = max(score, self.ioc_threat_by_key[d])
            if d in self.corroborated_darkweb_keys:
                score = max(score, 0.85 * self.corroborated_darkweb_keys[d])
            st = self.stealer_by_domain.get(d)
            if st:
                if st["employees"] > 0 or st["delta"] > 0:
                    score = max(score, 0.75 if st["employees"] >= 10 or st["delta"] > 0 else 0.55)
                elif st["users"] > 0:
                    score = max(score, 0.40)

        return _clamp01(score)


def score_all_findings(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    scope_id: str,
    scope_mode: str,
    input_scan_ids: Optional[Sequence[str]] = None,
) -> list[ScoredFinding]:
    """Deterministically ingest and score all Phase 1–4 findings for `scan_id`."""
    scan_ids = list(dict.fromkeys(input_scan_ids or [scan_id]))
    ph = ",".join("?" for _ in scan_ids)
    idx = _ContextIndex(conn, scan_ids, scope_id)
    results: list[ScoredFinding] = []

    # 1. CVEs (Phase 2 vulnerabilities)
    for r in conn.execute(
        f"""
        SELECT id, asset_id, tech_id, cve_id, cvss_base, epss, kev,
               distro_backport_status, prerequisites_json, verdict,
               p_belief, conflict, evidence_ids
        FROM vulnerabilities
        WHERE scan_id IN ({ph})
        """,
        scan_ids,
    ).fetchall():
        (
            vid, asset_id, tech_id, cve_id, cvss_base, epss, kev_int,
            backport_status, prereq_raw, verdict, p_belief, conflict, ev_raw,
        ) = r
        asset = idx.assets_by_id.get(asset_id, idx.primary_asset)
        tech = idx.tech_by_id.get(tech_id, {})
        evs = tuple(_parse_json(ev_raw, []))
        if not evs:
            continue
        prereq = _parse_json(prereq_raw, {})
        has_poc = bool(prereq.get("public_poc") or prereq.get("exploit_available")) if isinstance(prereq, dict) else False
        kev = bool(kev_int)
        epss_val = float(epss or 0.0)
        cvss_val = float(cvss_base) if cvss_base is not None else 5.0

        s_exploit = compute_s_exploit(kev=kev, epss=epss_val, has_public_poc=has_poc)
        s_impact, j_crit, cp_lev, journeys = idx.impact_for(asset=asset, extra_keys=(cve_id,))
        s_exposure, controls = idx.exposure_for(asset)
        s_threat = idx.threat_for(asset)
        s_cvss = _clamp01(cvss_val / 10.0)
        pb = _clamp01(float(p_belief))

        comp = compute_composite_score(
            s_exploit=s_exploit, s_impact=s_impact, s_exposure=s_exposure,
            s_threat=s_threat, s_cvss=s_cvss, p_belief=pb,
        )
        is_conflict = verdict == "CONFLICT_UNRESOLVED"
        is_na = verdict in ("NOT_APPLICABLE", "LIKELY_NOT_AFFECTED")
        breakdown = ScoreBreakdown(
            exploit=s_exploit, impact=s_impact, exposure=s_exposure,
            threat=s_threat, cvss=s_cvss, p_belief=pb,
            kev=kev, epss=epss_val, has_public_poc=has_poc,
            journey_criticality=j_crit, chokepoint_leverage=cp_lev,
            affected_journeys=journeys, environment=asset["environment"],
            compensating_controls=controls,
            conflict_state=verdict if is_conflict else "NONE",
        )
        ssvc, status = decide_ssvc(
            composite_score=comp, breakdown=breakdown,
            is_conflicted_or_unverified=is_conflict, is_not_affected=is_na,
        )
        product = tech.get("product") or "unknown component"
        version = tech.get("version") or "unknown version"
        results.append(
            ScoredFinding(
                id=make_prioritized_id(scan_id, "cve", vid),
                scan_id=scan_id,
                scope_mode=scope_mode,
                finding_type="cve",
                source_finding_id=vid,
                asset_id=asset["asset_id"],
                asset_key=asset["canonical_key"],
                title=f"{cve_id} on {product} ({version}) @ {asset['canonical_key']}",
                summary=(
                    f"Verdict={verdict}, CVSS={cvss_val:.1f}, EPSS={epss_val:.3f}, "
                    f"KEV={kev}, backport={backport_status or 'unknown'}, p_belief={pb:.2f}"
                ),
                composite_score=comp,
                ssvc_decision=ssvc,
                sla=SSVC_SLA_MAP[ssvc]["sla"],
                status=status,
                breakdown=breakdown,
                evidence_ids=evs,
                metadata={
                    "cve_id": cve_id, "product": product, "version": version,
                    "distro_tag": tech.get("distro_tag"), "verdict": verdict,
                    "conflict": float(conflict or 0.0), "backport_status": backport_status,
                },
            )
        )

    # 2. Misconfigurations (Phase 2)
    for r in conn.execute(
        f"""
        SELECT id, asset_id, category, scanner_source, rule_id, severity,
               ai_triage_verdict, summary, evidence_ids
        FROM misconfigurations
        WHERE scan_id IN ({ph})
        """,
        scan_ids,
    ).fetchall():
        mid, asset_id, category, source, rule_id, severity, triage_v, summary, ev_raw = r
        if triage_v == "likely_fp":
            continue
        asset = idx.assets_by_id.get(asset_id, idx.primary_asset)
        evs = tuple(_parse_json(ev_raw, []))
        if not evs:
            continue
        sev_l = (severity or "medium").lower()
        cvss_eq = SEVERITY_TO_CVSS.get(sev_l, 5.0)
        s_cvss = _clamp01(cvss_eq / 10.0)

        if category == "secret_leak":
            s_exploit = 0.85
        elif category == "exposed_doc":
            s_exploit = 0.65
        elif category == "http_header":
            s_exploit = 0.45 if ("csp" in rule_id.lower() or "hsts" in rule_id.lower()) else 0.30
        elif category == "dns_email":
            s_exploit = 0.40
        elif category == "tls_cert":
            s_exploit = 0.45
        else:
            s_exploit = 0.35

        is_conflict = triage_v == "needs_review"
        pb = 0.88 if triage_v == "verified_risk" else (0.55 if is_conflict else 0.80)
        s_impact, j_crit, cp_lev, journeys = idx.impact_for(asset=asset)
        s_exposure, controls = idx.exposure_for(asset)
        s_threat = idx.threat_for(asset)
        comp = compute_composite_score(
            s_exploit=s_exploit, s_impact=s_impact, s_exposure=s_exposure,
            s_threat=s_threat, s_cvss=s_cvss, p_belief=pb,
        )
        breakdown = ScoreBreakdown(
            exploit=s_exploit, impact=s_impact, exposure=s_exposure,
            threat=s_threat, cvss=s_cvss, p_belief=pb,
            journey_criticality=j_crit, chokepoint_leverage=cp_lev,
            affected_journeys=journeys, environment=asset["environment"],
            compensating_controls=controls,
            conflict_state="NEEDS_REVIEW" if is_conflict else "NONE",
        )
        ssvc, status = decide_ssvc(
            composite_score=comp, breakdown=breakdown,
            is_conflicted_or_unverified=is_conflict,
        )
        results.append(
            ScoredFinding(
                id=make_prioritized_id(scan_id, "misconfiguration", mid),
                scan_id=scan_id,
                scope_mode=scope_mode,
                finding_type="misconfiguration",
                source_finding_id=mid,
                asset_id=asset["asset_id"],
                asset_key=asset["canonical_key"],
                title=f"[{category}] {rule_id} @ {asset['canonical_key']}",
                summary=summary,
                composite_score=comp,
                ssvc_decision=ssvc,
                sla=SSVC_SLA_MAP[ssvc]["sla"],
                status=status,
                breakdown=breakdown,
                evidence_ids=evs,
                metadata={
                    "category": category, "rule_id": rule_id,
                    "severity": sev_l, "scanner_source": source,
                    "ai_triage_verdict": triage_v,
                },
            )
        )

    # 3. External Script Drift / PCI 6.4.3 & 11.6.1 (Phase 3 script_inventory)
    for r in conn.execute(
        f"""
        SELECT id, asset_id, vendor_id, script_url, sha256_hash, has_sri, csp_covered,
               hash_changed, behavior_risk_signal, h_script_verdict, evidence_ids
        FROM script_inventory
        WHERE scan_id IN ({ph})
        """,
        scan_ids,
    ).fetchall():
        sid, asset_id, vendor_id, url, sha, has_sri, csp_cov, hash_chg, beh, verdict, ev_raw = r
        evs = tuple(_parse_json(ev_raw, []))
        if not evs:
            continue
        if verdict == "BENIGN" and has_sri and csp_cov and not hash_chg:
            continue
        asset = idx.assets_by_id.get(asset_id, idx.primary_asset)
        is_conflict = verdict == "CONFLICT_UNRESOLVED"
        if verdict == "ESCALATE":
            s_exploit, s_cvss, pb = 0.85, 0.88, 0.90
        elif is_conflict:
            s_exploit, s_cvss, pb = 0.65, 0.72, 0.55
        elif not has_sri or not csp_cov or hash_chg:
            s_exploit = 0.65 if hash_chg or beh == "form_access_suspected" else 0.50
            s_cvss = 0.75 if (not has_sri and not csp_cov) else 0.55
            pb = 0.85
        else:
            s_exploit, s_cvss, pb = 0.30, 0.40, 0.75

        s_impact, j_crit, cp_lev, journeys = idx.impact_for(asset=asset, extra_keys=(url,))
        s_exposure, controls = idx.exposure_for(asset, has_sri=bool(has_sri), csp_covered=bool(csp_cov))
        s_threat = idx.threat_for(asset)
        if hash_chg or beh == "form_access_suspected":
            s_threat = max(s_threat, 0.75)

        comp = compute_composite_score(
            s_exploit=s_exploit, s_impact=s_impact, s_exposure=s_exposure,
            s_threat=s_threat, s_cvss=s_cvss, p_belief=pb,
        )
        breakdown = ScoreBreakdown(
            exploit=s_exploit, impact=s_impact, exposure=s_exposure,
            threat=s_threat, cvss=s_cvss, p_belief=pb,
            journey_criticality=j_crit, chokepoint_leverage=cp_lev,
            affected_journeys=journeys, environment=asset["environment"],
            compensating_controls=controls,
            conflict_state=verdict if is_conflict else "NONE",
        )
        ssvc, status = decide_ssvc(
            composite_score=comp, breakdown=breakdown,
            is_conflicted_or_unverified=is_conflict,
        )
        results.append(
            ScoredFinding(
                id=make_prioritized_id(scan_id, "script_drift", sid),
                scan_id=scan_id,
                scope_mode=scope_mode,
                finding_type="script_drift",
                source_finding_id=sid,
                asset_id=asset["asset_id"],
                asset_key=asset["canonical_key"],
                title=f"Third-party script risk ({verdict}) on {asset['canonical_key']}: {url}",
                summary=(
                    f"SRI={'present' if has_sri else 'MISSING'}, CSP={'covered' if csp_cov else 'MISSING'}, "
                    f"hash_changed={bool(hash_chg)}, behavior={beh or 'none'}"
                ),
                composite_score=comp,
                ssvc_decision=ssvc,
                sla=SSVC_SLA_MAP[ssvc]["sla"],
                status=status,
                breakdown=breakdown,
                evidence_ids=evs,
                metadata={
                    "script_url": url, "sha256_hash": sha, "has_sri": bool(has_sri),
                    "csp_covered": bool(csp_cov), "hash_changed": bool(hash_chg),
                    "behavior_risk_signal": beh, "h_script_verdict": verdict,
                },
            )
        )

    # 4. Vendor / Supply-Chain Concentration & Chokepoint Risks (Phase 3 + Phase 4)
    seen_vendor_domains: set[str] = set()
    for cp in idx.chokepoint_rows:
        node = cp["node"]
        if node.get("node_type") not in ("ThirdPartyVendor", "FourthPartyProvider"):
            continue
        vdom = cp["label"].lower()
        if vdom in seen_vendor_domains:
            continue
        seen_vendor_domains.add(vdom)
        vrec = idx.vendors_by_domain.get(vdom)
        asset = idx.assets_by_id.get(vrec["origin_asset_id"], idx.primary_asset) if vrec else idx.primary_asset
        evs = tuple(dict.fromkeys(
            (vrec["evidence_ids"] if vrec else []) + idx.edge_evidence_by_node.get(cp["target_node_id"], [])
        ))
        if not evs:
            continue
        s_impact, j_crit, cp_lev, journeys = idx.impact_for(asset=asset, extra_keys=(vdom,))
        s_exposure, controls = idx.exposure_for(asset)
        s_threat = idx.threat_for(asset, extra_domains=(vdom,))
        s_exploit = 0.55 if s_threat >= 0.5 else 0.35
        s_cvss = 0.70 if cp["leverage_delta"] >= 0.05 else 0.50
        pb = _clamp01(vrec["confidence"] if vrec else 0.85)
        comp = compute_composite_score(
            s_exploit=s_exploit, s_impact=s_impact, s_exposure=s_exposure,
            s_threat=s_threat, s_cvss=s_cvss, p_belief=pb,
        )
        breakdown = ScoreBreakdown(
            exploit=s_exploit, impact=s_impact, exposure=s_exposure,
            threat=s_threat, cvss=s_cvss, p_belief=pb,
            journey_criticality=j_crit, chokepoint_leverage=cp_lev,
            affected_journeys=journeys, environment=asset["environment"],
            compensating_controls=controls,
        )
        ssvc, status = decide_ssvc(composite_score=comp, breakdown=breakdown)
        results.append(
            ScoredFinding(
                id=make_prioritized_id(scan_id, "vendor_risk", cp["id"]),
                scan_id=scan_id,
                scope_mode=scope_mode,
                finding_type="vendor_risk",
                source_finding_id=cp["id"],
                asset_id=asset["asset_id"],
                asset_key=asset["canonical_key"],
                title=f"Supply-chain chokepoint: {vdom} ({cp['intervention_type']})",
                summary=(
                    f"Mode={cp['propagation_mode']}, leverage_delta={cp['leverage_delta']:.4f}, "
                    f"affected_journeys={list(cp['journeys'])}"
                ),
                composite_score=comp,
                ssvc_decision=ssvc,
                sla=SSVC_SLA_MAP[ssvc]["sla"],
                status=status,
                breakdown=breakdown,
                evidence_ids=evs,
                metadata={
                    "vendor_domain": vdom,
                    "intervention_type": cp["intervention_type"],
                    "leverage_delta": cp["leverage_delta"],
                },
            )
        )

    for vdom, vrec in sorted(idx.vendors_by_domain.items()):
        if vdom in seen_vendor_domains:
            continue
        ioc_conf = idx.ioc_threat_by_key.get(vdom, 0.0)
        stealer = idx.stealer_by_domain.get(vdom)
        has_stealer = bool(stealer and (stealer["employees"] > 0 or stealer["users"] > 0))
        if ioc_conf <= 0.0 and not has_stealer:
            continue
        seen_vendor_domains.add(vdom)
        asset = idx.assets_by_id.get(vrec["origin_asset_id"], idx.primary_asset)
        evs_list = list(vrec["evidence_ids"])
        for ioc in idx.active_iocs:
            if ioc["ioc_value"] == vdom:
                evs_list.extend(ioc["evidence_ids"])
        if has_stealer and stealer:
            evs_list.extend(stealer["evidence_ids"])
        evs = tuple(dict.fromkeys(evs_list))
        if not evs:
            continue
        s_impact, j_crit, cp_lev, journeys = idx.impact_for(asset=asset, extra_keys=(vdom,))
        s_exposure, controls = idx.exposure_for(asset)
        s_threat = max(ioc_conf, 0.55 if has_stealer else 0.0)
        s_exploit = 0.60 if ioc_conf >= 0.70 else 0.35
        s_cvss = 0.70 if ioc_conf >= 0.70 else 0.45
        pb = _clamp01(vrec["confidence"])
        comp = compute_composite_score(
            s_exploit=s_exploit, s_impact=s_impact, s_exposure=s_exposure,
            s_threat=s_threat, s_cvss=s_cvss, p_belief=pb,
        )
        breakdown = ScoreBreakdown(
            exploit=s_exploit, impact=s_impact, exposure=s_exposure,
            threat=s_threat, cvss=s_cvss, p_belief=pb,
            journey_criticality=j_crit, chokepoint_leverage=cp_lev,
            affected_journeys=journeys, environment=asset["environment"],
            compensating_controls=controls,
        )
        ssvc, status = decide_ssvc(composite_score=comp, breakdown=breakdown)
        results.append(
            ScoredFinding(
                id=make_prioritized_id(scan_id, "vendor_risk", vrec["id"]),
                scan_id=scan_id,
                scope_mode=scope_mode,
                finding_type="vendor_risk",
                source_finding_id=vrec["id"],
                asset_id=asset["asset_id"],
                asset_key=asset["canonical_key"],
                title=f"Upstream vendor threat exposure: {vdom} (Tier {vrec['tier']} {vrec['category']})",
                summary=(
                    f"Anchored to {asset['canonical_key']} via {vrec['anchor_type']}; "
                    f"CTI IOC score={ioc_conf:.2f}, infostealer_users={stealer['users'] if stealer else 0}"
                ),
                composite_score=comp,
                ssvc_decision=ssvc,
                sla=SSVC_SLA_MAP[ssvc]["sla"],
                status=status,
                breakdown=breakdown,
                evidence_ids=evs,
                metadata={
                    "vendor_domain": vdom, "tier": vrec["tier"],
                    "category": vrec["category"], "anchor_type": vrec["anchor_type"],
                    "ioc_confidence": ioc_conf,
                },
            )
        )

    # 5. Dark-Web & Leak-Site Threat Mentions (Phase 4 darkweb_mentions)
    for r in conn.execute(
        f"""
        SELECT id, linked_node_id, source, selector_matched, threat_actor,
               mention_type, claim_status, ai_triage_json, p_belief, evidence_ids
        FROM darkweb_mentions
        WHERE scan_id IN ({ph})
        """,
        scan_ids,
    ).fetchall():
        did, linked_nid, source, selector, actor, mtype, cstatus, triage_raw, p_belief, ev_raw = r
        if cstatus == "FALSE_POSITIVE" or mtype == "false_positive":
            continue
        evs = tuple(_parse_json(ev_raw, []))
        if not evs:
            continue
        asset = idx.resolve_asset_for_selector(selector, linked_nid)
        triage_doc = _parse_json(triage_raw, {})
        is_unverified = cstatus == "UNVERIFIED_CLAIM"
        pb = _clamp01(float(p_belief))

        if mtype == "ransomware_claim":
            s_exploit, s_cvss = 0.70, 0.85
        elif mtype in ("credential_sale_claim", "phishing_kit"):
            s_exploit, s_cvss = 0.75, 0.80
        else:
            s_exploit, s_cvss = 0.50, 0.60

        s_impact, j_crit, cp_lev, journeys = idx.impact_for(asset=asset, extra_keys=(selector,))
        s_exposure, controls = idx.exposure_for(asset)
        s_threat = max(idx.threat_for(asset, extra_domains=(selector,)), 0.85 if not is_unverified else 0.65)
        comp = compute_composite_score(
            s_exploit=s_exploit, s_impact=s_impact, s_exposure=s_exposure,
            s_threat=s_threat, s_cvss=s_cvss, p_belief=pb,
        )
        breakdown = ScoreBreakdown(
            exploit=s_exploit, impact=s_impact, exposure=s_exposure,
            threat=s_threat, cvss=s_cvss, p_belief=pb,
            journey_criticality=j_crit, chokepoint_leverage=cp_lev,
            affected_journeys=journeys, environment=asset["environment"],
            compensating_controls=controls,
            conflict_state="UNVERIFIED_CLAIM" if is_unverified else "NONE",
        )
        ssvc, status = decide_ssvc(
            composite_score=comp, breakdown=breakdown,
            is_conflicted_or_unverified=is_unverified,
        )
        actor_label = actor or "unattributed actor"
        results.append(
            ScoredFinding(
                id=make_prioritized_id(scan_id, "darkweb_threat", did),
                scan_id=scan_id,
                scope_mode=scope_mode,
                finding_type="darkweb_threat",
                source_finding_id=did,
                asset_id=asset["asset_id"],
                asset_key=asset["canonical_key"],
                title=f"[{cstatus}] {mtype} targeting {selector} ({actor_label})",
                summary=(
                    f"Source={source}, claim_status={cstatus}, p_belief={pb:.2f}. "
                    f"{triage_doc.get('rationale', '')}"
                ).strip(),
                composite_score=comp,
                ssvc_decision=ssvc,
                sla=SSVC_SLA_MAP[ssvc]["sla"],
                status=status,
                breakdown=breakdown,
                evidence_ids=evs,
                metadata={
                    "source": source, "selector_matched": selector,
                    "threat_actor": actor_label, "mention_type": mtype,
                    "claim_status": cstatus,
                },
            )
        )

    tier_rank = {"Act": 0, "Attend": 1, "Track*": 2, "Track": 3}
    results.sort(key=lambda f: (tier_rank.get(f.ssvc_decision, 9), -f.composite_score, f.id))
    return results
