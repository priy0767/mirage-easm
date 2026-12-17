"""Stage 3 — noise filtering, vendor roles and journey tagging.

Deterministic catalog and hostname rules first; local models only for what is left. Mock
backends are never treated as a source of classifications.
"""
from __future__ import annotations

import logging
import re
from typing import Literal

from core.local_ai import LocalAIError, StrictModel, cosine, wrap_untrusted
from phase3.model import CATALOG, under_any

log = logging.getLogger("mirage.phase3")
_NONPROD = {"uat", "qa", "dev", "test", "testing", "sandbox", "staging", "stage", "preprod", "sit"}
_JOURNEY_RULES = {
    "NetBanking": ({"ibank", "inb", "retail", "ib"}, ("netbanking",)),
    "Payments_UPI": ({"pay", "upi", "payment", "payments", "bbps", "pg"}, ("payment",)),
    "KYC": ({"kyc", "vkyc", "ekyc", "onboarding"}, ("kyc",)),
    "Cards": ({"card", "cards", "cc"}, ("creditcard",)),
}


class VendorRole(StrictModel):
    category: Literal["saas", "payment", "kyc", "cdn_waf", "cloud", "crm_chat", "analytics", "email"]
    evidence_ids: list[str]


class JourneyTag(StrictModel):
    journeys: list[Literal["NetBanking", "Payments_UPI", "KYC", "Cards"]]
    evidence_ids: list[str]


def _usable(component) -> bool:
    return not str(getattr(component, "name", "mock")).startswith("mock")


def vendor_role(ai, domain: str, chains: list[str], evidence_ids: list[str]) -> tuple[str, str]:
    """(name, category)."""
    if domain in CATALOG["vendors"]:
        name, category = CATALOG["vendors"][domain]
        return name, category
    name = domain
    if not _usable(ai.llm):
        return name, "saas"
    try:
        role = ai.generate_json(
            VendorRole, system="Classify the role this external provider plays for a bank website.",
            user=wrap_untrusted(f"provider: {domain}\nseen via: {'; '.join(chains[:3])[:900]}\nevidence_ids: {evidence_ids[:5]}"),
            allowed_evidence_ids=evidence_ids[:5], require_citation=True, max_tokens=200)
        return name, role.category
    except LocalAIError as exc:
        log.warning("vendor classification failed for %s: %s", domain, exc)
        return name, "saas"


def journeys_for(ai, asset, routes: list[str], evidence_ids: list[str]) -> list[str]:
    host = asset["canonical_key"]
    subdomain = host.split(".au.bank.in")[0].split(".aubank.in")[0] if host not in ("au.bank.in", "aubank.in") else ""
    tokens = {t for t in re.split(r"[.\-_/]", " ".join([subdomain, *routes]).lower()) if t}
    bare = {re.sub(r"\d+$", "", t) for t in tokens}
    if (asset["environment"] or "").lower() in _NONPROD or bare & _NONPROD:
        return []
    hits = [j for j, (exact, partial) in _JOURNEY_RULES.items()
            if bare & exact or any(p in t for p in partial for t in bare)]
    if hits or not _usable(ai.llm) or not evidence_ids:
        return hits
    try:
        tag = ai.generate_json(
            JourneyTag, system="Which customer banking journeys does this web host serve? Return an empty list if unsure.",
            user=wrap_untrusted(f"host: {host}\nroutes: {routes[:15]}\nevidence_ids: {evidence_ids[:3]}"),
            allowed_evidence_ids=evidence_ids[:3], require_citation=True, max_tokens=200)
        return sorted(set(tag.journeys))
    except LocalAIError as exc:
        log.warning("journey tagging failed for %s: %s", host, exc)
        return []


def filter_candidates(ai, domains: list[str], bank_apexes) -> list[str]:
    """Drop web noise from NON-runtime candidates only. Executed scripts and XHRs are never filtered."""
    kept = [d for d in domains if d not in CATALOG["link_noise_domains"] and not under_any(d, bank_apexes)]
    if kept and _usable(ai.embedder):
        try:
            dep, noise, *vectors = ai.embed([
                "third-party API or software service a banking application depends on",
                "social media page, news article, regulatory document or web font mirror", *kept])
            kept = [d for d, v in zip(kept, vectors) if cosine(v, dep) >= cosine(v, noise)]
        except LocalAIError as exc:
            log.warning("biencoder filter skipped: %s", exc)
    return kept
