"""Phase 1 — Conflict-Aware Ownership Confidence (delegates all math to core.belief_engine).

LLMs NEVER invent ownership probabilities. This module translates passive observations from
independent source groups into signed LLR Signals and calls ``core.belief_engine.assess(...)``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from core.belief_engine import (
    BeliefResult,
    DISCOVERY_PRIORS,
    OWNERSHIP_CONFIRMED,
    OWNERSHIP_LOOKALIKE,
    OWNERSHIP_SHADOW,
    OWNERSHIP_UNRESOLVED,
    Signal,
    assess,
)
from core.evidence_store import to_iso_utc
from core.identity import is_under

_BANK_ORG_NEEDLES = ("au small finance bank", "au sfb", "au financiers")


@dataclass
class OwnershipEvidenceBundle:
    hostname: str
    discovery_channel: str
    authorized_apexes: tuple[str, ...]
    dns_resolves: bool = False
    dns_evidence_id: Optional[str] = None
    dns_observed_at: Optional[str] = None
    dns_points_to_bank_apex: bool = False
    ct_signals: list[tuple[str, str, bool, Optional[str], Optional[str]]] = field(default_factory=list)
    # each item: (org, source_name, matches_bank_san, evidence_id, observed_at)
    ip_matches_bank_infra: bool = False
    ip_foreign_unaffiliated: bool = False
    ip_evidence_id: Optional[str] = None
    ip_observed_at: Optional[str] = None
    urlscan_brand_match: bool = False
    urlscan_redirects_to_bank: bool = False
    urlscan_unrelated_site: bool = False
    urlscan_evidence_id: Optional[str] = None
    urlscan_observed_at: Optional[str] = None
    visual_hamming_distance: Optional[int] = None
    visual_evidence_id: Optional[str] = None
    visual_observed_at: Optional[str] = None
    wayback_evidence_id: Optional[str] = None
    wayback_observed_at: Optional[str] = None


def _parse_dt(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        return datetime.fromisoformat(to_iso_utc(val).replace("Z", "+00:00"))
    except Exception:
        return None


def _prior_for(channel: str, under_bank_apex: bool) -> float | str:
    if channel == "seed_apex":
        return 0.85
    if channel in DISCOVERY_PRIORS:
        return channel
    return "ct_san_brand_token" if under_bank_apex else "reverse_ip_neighbor"


def evaluate_ownership(
    bundle: OwnershipEvidenceBundle,
    *,
    now: Optional[datetime] = None,
) -> BeliefResult:
    """Build signed independent-group signals and compute ownership confidence deterministically."""
    now = now or datetime.now(timezone.utc)
    under_bank = any(is_under(bundle.hostname, apex) for apex in bundle.authorized_apexes)
    signals: list[Signal] = []

    if bundle.dns_evidence_id:
        dt = _parse_dt(bundle.dns_observed_at)
        if under_bank and bundle.dns_resolves:
            signals.append(Signal(
                group="dns_records", llr=2.8, evidence_id=bundle.dns_evidence_id,
                observed_at=dt, note="Resolves directly under authorized bank apex",
            ))
        elif under_bank and not bundle.dns_resolves:
            signals.append(Signal(
                group="dns_records", llr=1.1, evidence_id=bundle.dns_evidence_id,
                observed_at=dt, note="Subdomain under authorized bank apex (currently NXDOMAIN / legacy)",
            ))
        elif bundle.dns_points_to_bank_apex:
            signals.append(Signal(
                group="dns_records", llr=1.8, evidence_id=bundle.dns_evidence_id,
                observed_at=dt, note="CNAME/DNS points into authorized bank apex",
            ))
        else:
            signals.append(Signal(
                group="dns_records", llr=-2.6, evidence_id=bundle.dns_evidence_id,
                observed_at=dt, note="Non-bank DNS zone unrelated to authorized bank apexes",
            ))

    # Multiple CT mirrors (certspotter + crt.sh) all submit under group="ct_logs";
    # core.belief_engine.combine() keeps only the single strongest signal per group (zero double-counting).
    for org, src_name, matches_san, eid, obs in bundle.ct_signals:
        if not eid:
            continue
        dt = _parse_dt(obs)
        org_low = (org or "").lower()
        if any(n in org_low for n in _BANK_ORG_NEEDLES):
            signals.append(Signal(
                group="ct_logs", llr=3.2, evidence_id=eid, observed_at=dt,
                note=f"CT certificate org matches bank ({org}) via {src_name}",
            ))
        elif under_bank and matches_san:
            signals.append(Signal(
                group="ct_logs", llr=1.9, evidence_id=eid, observed_at=dt,
                note=f"CT SAN issued under authorized bank apex via {src_name}",
            ))
        else:
            signals.append(Signal(
                group="ct_logs", llr=-2.5, evidence_id=eid, observed_at=dt,
                note=f"CT certificate issued to external non-bank org via {src_name}",
            ))

    if bundle.ip_evidence_id:
        dt = _parse_dt(bundle.ip_observed_at)
        if bundle.ip_matches_bank_infra:
            signals.append(Signal(
                group="ip_asn", llr=1.2, evidence_id=bundle.ip_evidence_id,
                observed_at=dt, note="IP/ASN matches known bank or enterprise CDN infrastructure",
            ))
        elif bundle.ip_foreign_unaffiliated:
            signals.append(Signal(
                group="ip_asn", llr=-1.6, evidence_id=bundle.ip_evidence_id,
                observed_at=dt, note="Unaffiliated external hosting ASN",
            ))

    if bundle.urlscan_evidence_id:
        dt = _parse_dt(bundle.urlscan_observed_at)
        if bundle.urlscan_redirects_to_bank:
            signals.append(Signal(
                group="urlscan_render", llr=2.2, evidence_id=bundle.urlscan_evidence_id,
                observed_at=dt, note="Archived URLScan capture redirects to canonical bank apex",
            ))
        elif bundle.urlscan_brand_match and under_bank:
            signals.append(Signal(
                group="urlscan_render", llr=1.6, evidence_id=bundle.urlscan_evidence_id,
                observed_at=dt, note="Archived URLScan page matches official AU Bank brand",
            ))
        elif bundle.urlscan_unrelated_site:
            signals.append(Signal(
                group="urlscan_render", llr=-1.8, evidence_id=bundle.urlscan_evidence_id,
                observed_at=dt, note="Archived URLScan page shows unrelated non-bank site",
            ))

    if bundle.visual_evidence_id and bundle.visual_hamming_distance is not None:
        dt = _parse_dt(bundle.visual_observed_at)
        if bundle.visual_hamming_distance <= 10:
            signals.append(Signal(
                group="visual:phash", llr=2.0, evidence_id=bundle.visual_evidence_id,
                observed_at=dt, note=f"pHash Hamming distance {bundle.visual_hamming_distance} to AU Bank baseline",
            ))
        elif bundle.visual_hamming_distance <= 18:
            signals.append(Signal(
                group="visual:phash", llr=0.9, evidence_id=bundle.visual_evidence_id,
                observed_at=dt, note=f"Moderate pHash visual similarity (distance {bundle.visual_hamming_distance})",
            ))

    if bundle.wayback_evidence_id and under_bank:
        dt = _parse_dt(bundle.wayback_observed_at)
        signals.append(Signal(
            group="wayback_archive", llr=1.0, evidence_id=bundle.wayback_evidence_id,
            observed_at=dt, note="Historical Wayback CDX archive under authorized bank apex",
        ))

    prior = _prior_for(bundle.discovery_channel, under_bank)
    return assess(signals, prior, verdict_mode="ownership", now=now)


def is_storable_ownership(verdict: str) -> bool:
    """Return True if verdict is valid for ``assets.ownership_status`` (filters out UNRELATED)."""
    return verdict in (OWNERSHIP_CONFIRMED, OWNERSHIP_SHADOW, OWNERSHIP_LOOKALIKE, OWNERSHIP_UNRESOLVED)
