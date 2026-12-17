"""Phase 1 — 3-Tier Environment Classification Funnel (Phase1.md).

Tier 1 (Deterministic Rules, ~70-80%):
    Boundary-matched hostname/path tokens, passive cert cues, noindex meta tag,
    URLScan titles, HSTS preload, enterprise CDN/WAF, apex redirects, Wayback-only Legacy.
Tier 2 (Local ML — SecureBERT 2.0 biencoder + feature scorer):
    Handles cryptic banking hostnames (`los2.au.bank.in`, `app-v2.aubank.in`) with no obvious token.
Tier 3 (Local SLM Tie-Breaker — Qwen3-4B-Instruct-2507 via core.local_ai):
    Runs ONLY when Tier 1 rules contradict (e.g. `uat` in hostname + EV cert + live prod login DOM)
    or Tier 2 confidence margin is too low. Outputs strict Pydantic JSON citing evidence_ids, or
    returns `unknown` rather than guessing.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Literal, Optional

from core.local_ai import LocalAI, LocalAIError, StrictModel, cosine, wrap_untrusted
from phase1.config import ENTERPRISE_CDN_ASN_KEYWORDS

log = logging.getLogger("mirage.phase1.classify")

EnvLabel = Literal["prod", "uat", "qa", "dev", "testing", "sandbox", "legacy", "unknown"]

_TOKEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("uat", re.compile(r"(?:^|[.\-_/])(uat|stg|stage|staging|preprod|sit)(?:$|[.\-_/0-9])", re.I)),
    ("qa", re.compile(r"(?:^|[.\-_/])(qa|perf|load)(?:$|[.\-_/0-9])", re.I)),
    ("testing", re.compile(r"(?:^|[.\-_/])(test|testing)(?:$|[.\-_/0-9])", re.I)),
    ("sandbox", re.compile(r"(?:^|[.\-_/])(sandbox|sbx|demo)(?:$|[.\-_/0-9])", re.I)),
    ("dev", re.compile(r"(?:^|[.\-_/])(dev|devel|beta|poc)(?:$|[.\-_/0-9])", re.I)),
)
_PROD_TOKEN_RE = re.compile(
    r"(?:^|[.\-_/])(www|netbanking|ib|pay|payments|kyc|loans|cards|login|portal|api)(?:$|[.\-_/0-9])",
    re.I,
)
_TITLE_NONPROD_RE = re.compile(r"\b(uat|staging|stage|preprod|test|testing|sandbox|qa\s+portal|dev\s+portal)\b", re.I)
_TITLE_PROD_LOGIN_RE = re.compile(r"\b(au\s*0101|netbanking|internet\s+banking|au\s+small\s+finance\s+bank)\b", re.I)
_STAGING_ISSUER_RE = re.compile(r"\b(staging|fake\s+le|test\s+ca|self-signed|internal\s+ca)\b", re.I)
_OV_EV_BANK_ORG_RE = re.compile(r"au\s+small\s+finance\s+bank", re.I)

_ENV_PROTOTYPES: dict[str, str] = {
    "prod": "production customer internet banking portal netbanking payments kyc loans cards official bank website",
    "uat": "user acceptance testing staging preproduction uat internal release candidate banking portal",
    "qa": "quality assurance performance load testing environment internal qa validation",
    "testing": "automated test environment temporary testing server non-production",
    "dev": "developer build prototype beta proof of concept engineering development server",
    "sandbox": "developer api sandbox demo simulation environment open banking sandbox",
}


class EnvTieBreakerOutput(StrictModel):
    environment: EnvLabel
    rationale: str
    evidence_ids: list[str]


@dataclass
class AssetContextForEnv:
    hostname: str
    apex_domain: Optional[str] = None
    is_apex: bool = False
    is_migrated_apex_redirect: bool = False
    paths: list[str] = field(default_factory=list)
    dns_resolves: bool = True
    seen_only_in_wayback: bool = False
    cert_issuer: str = ""
    cert_org: str = ""
    cert_lifetime_days: Optional[int] = None
    has_hsts_preload: bool = False
    has_noindex: bool = False
    page_title: str = ""
    dom_snippet: str = ""
    cloud_provider: Optional[str] = None
    asn_holder: str = ""
    evidence_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class EnvClassification:
    environment: str
    tier: int
    confidence: float
    rules_fired: tuple[str, ...]
    contradiction_detected: bool = False
    rationale: str = ""


def _tier1_rules(ctx: AssetContextForEnv) -> tuple[Optional[str], list[str], bool]:
    rules: list[str] = []
    nonprod_votes: list[str] = []
    prod_votes: list[str] = []

    if ctx.seen_only_in_wayback and not ctx.dns_resolves:
        rules.append("rule:wayback_only_nxdomain->legacy")
        return "legacy", rules, False

    sub_part = ctx.hostname
    if ctx.apex_domain and ctx.hostname.endswith("." + ctx.apex_domain):
        sub_part = ctx.hostname[: -(len(ctx.apex_domain) + 1)]
    elif ctx.is_apex:
        sub_part = ""

    search_text = " ".join([sub_part, *ctx.paths[:10]])

    for env_name, pattern in _TOKEN_RULES:
        if search_text and pattern.search(search_text):
            nonprod_votes.append(env_name)
            rules.append(f"rule:token_{env_name}")

    if not nonprod_votes and (ctx.is_apex or (search_text and _PROD_TOKEN_RE.search(search_text))):
        prod_votes.append("prod")
        rules.append("rule:token_prod" if not ctx.is_apex else "rule:bank_apex_prod")

    if ctx.cert_issuer and _STAGING_ISSUER_RE.search(ctx.cert_issuer):
        nonprod_votes.append("uat")
        rules.append("rule:staging_cert_issuer")
    if ctx.cert_lifetime_days is not None and ctx.cert_lifetime_days <= 30:
        nonprod_votes.append("dev")
        rules.append("rule:short_lived_cert")
    if ctx.has_noindex:
        nonprod_votes.append("uat")
        rules.append("rule:meta_noindex")
    if ctx.page_title and _TITLE_NONPROD_RE.search(ctx.page_title):
        nonprod_votes.append("uat")
        rules.append("rule:title_nonprod_keyword")

    if ctx.cert_org and _OV_EV_BANK_ORG_RE.search(ctx.cert_org):
        prod_votes.append("prod")
        rules.append("rule:ov_ev_bank_cert")
    if ctx.has_hsts_preload:
        prod_votes.append("prod")
        rules.append("rule:hsts_preload")
    if ctx.is_migrated_apex_redirect:
        prod_votes.append("prod")
        rules.append("rule:apex_migration_redirect")
    if ctx.page_title and _TITLE_PROD_LOGIN_RE.search(ctx.page_title) and not _TITLE_NONPROD_RE.search(ctx.page_title):
        prod_votes.append("prod")
        rules.append("rule:prod_bank_title")
    cdn_signal = (ctx.cloud_provider in ("Cloudflare", "Akamai", "Fastly")) or any(
        kw in (ctx.asn_holder or "").lower() for kw in ENTERPRISE_CDN_ASN_KEYWORDS
    )
    if cdn_signal:
        rules.append("rule:enterprise_cdn_waf")

    has_strong_nonprod_token = any(r.startswith("rule:token_") and r != "rule:token_prod" for r in rules)
    has_strong_prod_cues = (
        "rule:ov_ev_bank_cert" in rules
        and ("rule:prod_bank_title" in rules or "rule:hsts_preload" in rules)
    )
    if has_strong_nonprod_token and has_strong_prod_cues:
        rules.append("rule:contradiction_nonprod_token_vs_prod_cert_dom")
        return None, rules, True

    if nonprod_votes:
        return nonprod_votes[0], rules, False

    if prod_votes:
        if "rule:token_prod" in rules or "rule:bank_apex_prod" in rules or len(prod_votes) >= 2:
            return "prod", rules, False

    return None, rules, False


def _tier2_local_ml(ctx: AssetContextForEnv, ai: LocalAI, rules_fired: list[str]) -> tuple[str, float, float]:
    profile_text = " ".join(filter(None, [
        ctx.hostname.replace(".", " ").replace("-", " "),
        ctx.page_title,
        ctx.dom_snippet[:400],
        ctx.cloud_provider or "",
        ctx.asn_holder,
        " ".join(ctx.paths[:5]),
    ]))
    labels = list(_ENV_PROTOTYPES.keys())
    texts = [profile_text] + [_ENV_PROTOTYPES[k] for k in labels]
    vecs = ai.embed(texts)
    host_vec = vecs[0]

    scores: dict[str, float] = {}
    for idx, label in enumerate(labels):
        sim = max(0.0, cosine(host_vec, vecs[idx + 1]))
        bonus = 0.0
        if label == "prod":
            if "rule:enterprise_cdn_waf" in rules_fired:
                bonus += 0.14
            if "rule:ov_ev_bank_cert" in rules_fired:
                bonus += 0.16
            if "rule:hsts_preload" in rules_fired:
                bonus += 0.10
            if ctx.dns_resolves:
                bonus += 0.05
        elif label in ("uat", "dev", "sandbox") and ctx.has_noindex:
            bonus += 0.12
        scores[label] = sim + bonus

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    best_label, best_score = ranked[0]
    second_score = ranked[1][1] if len(ranked) > 1 else 0.0
    margin = best_score - second_score
    conf = min(0.89, max(0.35, 0.50 + margin * 1.5))
    return best_label, round(conf, 4), margin


def _tier3_slm_tiebreaker(
    ctx: AssetContextForEnv,
    ai: LocalAI,
    rules_fired: list[str],
    tier2_guess: str,
) -> Optional[EnvClassification]:
    if not ctx.evidence_ids:
        return None
    evidence_block = (
        f"Hostname: {ctx.hostname}\n"
        f"Rules fired: {', '.join(rules_fired) or 'none'}\n"
        f"Tier-2 candidate: {tier2_guess}\n"
        f"Allowed evidence_ids: {ctx.evidence_ids[:8]}\n"
        + wrap_untrusted(
            f"Page title: {ctx.page_title}\nCert org: {ctx.cert_org}\nCert issuer: {ctx.cert_issuer}\n"
            f"DOM excerpt: {ctx.dom_snippet[:400]}",
            label="passive_metadata",
        )
    )
    try:
        res = ai.generate_json(
            EnvTieBreakerOutput,
            system=(
                "You resolve ambiguous banking asset environment labels using passive evidence only. "
                "Choose one of: prod, uat, qa, dev, testing, sandbox, legacy, unknown. "
                "If evidence is genuinely contradictory or insufficient, return 'unknown' rather than guessing."
            ),
            user=evidence_block,
            max_tokens=256,
            allowed_evidence_ids=ctx.evidence_ids,
            require_citation=True,
        )
    except LocalAIError as exc:
        log.warning("Tier-3 SLM tie-breaker failed for %s: %s; returning unknown", ctx.hostname, exc)
        return None
    return EnvClassification(
        environment=res.environment,
        tier=3,
        confidence=0.72 if res.environment != "unknown" else 0.50,
        rules_fired=tuple(rules_fired + ["tier3:qwen3_tiebreaker"]),
        contradiction_detected="rule:contradiction_nonprod_token_vs_prod_cert_dom" in rules_fired,
        rationale=res.rationale,
    )


def classify_environment(
    ctx: AssetContextForEnv,
    ai: LocalAI,
    *,
    enable_tier3: bool = True,
) -> EnvClassification:
    """Execute the full 3-tier environment classification funnel for one discovered asset."""
    t1_label, rules_fired, contradiction = _tier1_rules(ctx)
    if t1_label is not None and not contradiction:
        return EnvClassification(
            environment=t1_label,
            tier=1,
            confidence=0.92,
            rules_fired=tuple(rules_fired),
            contradiction_detected=False,
            rationale=f"Tier 1 deterministic match ({', '.join(rules_fired)})",
        )

    t2_label, t2_conf, margin = _tier2_local_ml(ctx, ai, rules_fired)
    if not contradiction and margin >= 0.08:
        return EnvClassification(
            environment=t2_label,
            tier=2,
            confidence=t2_conf,
            rules_fired=tuple(rules_fired + [f"tier2:securebert_ml->{t2_label}"]),
            contradiction_detected=False,
            rationale=f"Tier 2 SecureBERT 2.0 biencoder + feature score (margin={margin:.3f})",
        )

    if enable_tier3 and ctx.evidence_ids:
        t3 = _tier3_slm_tiebreaker(ctx, ai, rules_fired, t2_label)
        if t3 is not None:
            return t3

    return EnvClassification(
        environment="unknown",
        tier=3 if contradiction else 2,
        confidence=0.40,
        rules_fired=tuple(rules_fired + ["fallback:unknown"]),
        contradiction_detected=contradiction,
        rationale="Insufficient or contradictory passive signals; marked unknown rather than guessing.",
    )
