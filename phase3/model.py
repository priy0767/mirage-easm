"""Shared types, vendor-domain helpers and every tunable ASSUMPTION Phase 3 makes."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Mapping, Optional

from core.identity import is_under, registered_domain

DATA_DIR = Path(__file__).resolve().parent / "data"
CATALOG = json.loads((DATA_DIR / "vendor_catalog.json").read_text(encoding="utf-8"))
CATEGORIES = ("payment", "kyc", "cdn_waf", "cloud", "crm_chat", "analytics", "email", "saas")


@dataclass(frozen=True)
class Assumptions:
    """NOT measured and NOT from the spec: placeholders the bank's risk team should set.

    The spec defines edge probabilities but no initiating-event rates, so expected loss
    cannot be computed without these. They drive the absolute loss values and can change
    the chokepoint order.
    """

    journey_weights: Mapping[str, float] = field(default_factory=lambda: {
        "NetBanking": 1.0, "Payments_UPI": 1.0, "Cards": 0.9, "KYC": 0.8})
    ownership_p: Mapping[str, float] = field(default_factory=lambda: {
        "CONFIRMED_OWNED": 0.95, "SHADOW_CANDIDATE": 0.70})
    outage_third: float = 0.02
    outage_fourth: float = 0.01
    compromise_vendor: float = 0.02
    script_compromise: Mapping[str, float] = field(default_factory=lambda: {
        "BENIGN": 0.005, "MONITOR": 0.01, "CONFLICT_UNRESOLVED": 0.10, "ESCALATE": 0.30})
    vuln_no_epss: float = 0.05
    vuln_kev_floor: float = 0.50
    takeover: float = 0.30
    misconfig_high: float = 0.05
    csp_sri_effect: float = 0.90
    failover_effect: float = 0.90
    llr_runtime: float = 3.0          # Belief Engine log-likelihood ratio per source group
    llr_dns: float = 3.0
    exact_limit: int = 12
    mc_samples: int = 50_000
    mc_seed: int = 7


@dataclass(frozen=True)
class Observation:
    """One origin-anchored sighting of an external provider."""

    host: str
    anchor_type: str
    origin_asset_id: str
    hop_chain: tuple[str, ...]
    evidence_id: str
    group: str                        # Belief Engine independence family
    tier: int = 3
    observed_at: Optional[str] = None
    kind: str = ""                    # graph edge kind; "" = register only, no dependency edge
    src_host: Optional[str] = None    # tier 4: the vendor host that depends on `host`
    script_url: Optional[str] = None  # set when the edge runs through an ExternalScript node
    redundancy: Optional[str] = None  # edges sharing a key must ALL fail (e.g. two DNS providers)
    holder: Optional[str] = None      # provider name from RIPEstat


@dataclass
class ScriptSighting:
    origin_asset_id: str
    url: str
    evidence_id: str
    observed_at: str
    sha256: Optional[str]
    has_sri: Optional[int]
    csp_covered: Optional[int]
    third_party: bool
    parent_url: Optional[str]
    contacted: set = field(default_factory=set)   # vendor domains this script requested


@lru_cache(maxsize=1)
def _tld():
    import tldextract
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)   # bundled list, no network


def vendor_domain(host: str) -> str:
    """Canonical provider domain: registrable domain, then family aliases (awsdns-12.org -> amazonaws.com)."""
    if re.fullmatch(r"as\d+", host) or ":" in host or re.fullmatch(r"[\d.]+", host):
        return host
    # Phase 0's heuristic knows bank.in and other two-label suffixes; tldextract's snapshot does not.
    base = registered_domain(host)
    if not base.endswith("bank.in"):
        try:
            ext = _tld()(host)
            if ext.domain and ext.suffix:
                base = f"{ext.domain}.{ext.suffix}"
        except ImportError:
            pass
    for pattern, target in CATALOG["alias_patterns"]:
        if re.match(pattern, base):
            return target
    return CATALOG["aliases"].get(base, base)


def under_any(host: str, apexes) -> bool:
    return any(is_under(host, a) for a in apexes)
