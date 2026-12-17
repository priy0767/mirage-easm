"""core/belief_engine.py — Conflict-Aware Belief Engine (Phase 1 spec, reused by Phases 2–5).

Deterministic log-odds fusion of passive evidence. No LLM is ever involved:
models may *classify* evidence into signals, Python computes the probability.

Algorithm (Phase1.md "Conflict-Aware Ownership Confidence")
-----------------------------------------------------------
1. Prior π from how the asset was discovered (``DISCOVERY_PRIORS`` or a float).
2. Each :class:`Signal` carries a signed log-likelihood ratio  LLR = ln P(o|H)/P(o|¬H),
   decayed by observation age (half-life) and grouped by independence family
   (``ct_logs``, ``dns_records``, ``ip_asn``, ``urlscan_render``, ``visual:phash``, ...).
   Only the single strongest signal per group counts, capped at ±4.0 nats, so five
   CT mirrors reporting one record cannot inflate confidence.
3. E⁺ = Σ positive group contributions, E⁻ = Σ |negative group contributions|.
4. p = clip( σ( logit(π) + T·(E⁺ − E⁻) ), 0.005, 0.995 ).
5. Robustness interval (asymmetric perturbation):
       p_lo = σ(logit π + T·(0.5·E⁺ − 1.5·E⁻))     p_hi = σ(logit π + T·(1.5·E⁺ − 0.5·E⁻))
6. Conflict: both E⁺ ≥ 1.5 and E⁻ ≥ 1.5 nats (``min(E⁺, E⁻) ≥ threshold``). A conflict is
   surfaced, never silently cancelled.

``conflict_score = min(E⁺, E⁻)`` (nats) is what ``vulnerabilities.conflict`` (REAL) stores;
``conflict`` (bool) is the flag.

Verdict mappers
---------------
``assess(..., verdict_mode=...)`` maps the numbers onto the vocabulary of each phase:

* ``"ownership"``     -> CONFIRMED_OWNED | SHADOW_CANDIDATE | UNRESOLVED | LOOKALIKE | UNRELATED
                         (Phase 1 table; thresholds 0.90 / 0.50 / 0.10)
* ``"vulnerability"`` -> CONFIRMED_AFFECTED | POSSIBLE | LIKELY_NOT_AFFECTED | NOT_APPLICABLE | CONFLICT_UNRESOLVED
* ``"claim"``         -> UNVERIFIED_CLAIM | CORROBORATED_SIGNAL | FALSE_POSITIVE   (Phase 4 discipline)

The ownership thresholds come from the Phase 1 spec. The vulnerability and claim
mappings reuse the same thresholds because Phases 2/4 specify the verdict *names*
but not the cut-offs; override them through :class:`Thresholds`.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Iterable, Literal, Mapping, Optional, Sequence, Union

# Discovery priors from the Phase 1 spec ("Example priors").
DISCOVERY_PRIORS: Mapping[str, float] = {
    "ct_san_brand_token": 0.30,
    "wayback_archived_host": 0.20,
    "reverse_ip_neighbor": 0.10,
}

# Verdict vocabularies
OWNERSHIP_CONFIRMED = "CONFIRMED_OWNED"
OWNERSHIP_SHADOW = "SHADOW_CANDIDATE"
OWNERSHIP_UNRESOLVED = "UNRESOLVED"
OWNERSHIP_LOOKALIKE = "LOOKALIKE"
OWNERSHIP_UNRELATED = "UNRELATED"  # not a valid assets.ownership_status: such hosts are simply not stored

VULN_CONFIRMED = "CONFIRMED_AFFECTED"
VULN_POSSIBLE = "POSSIBLE"
VULN_LIKELY_NOT = "LIKELY_NOT_AFFECTED"
VULN_NOT_APPLICABLE = "NOT_APPLICABLE"
VULN_CONFLICT = "CONFLICT_UNRESOLVED"

CLAIM_UNVERIFIED = "UNVERIFIED_CLAIM"
CLAIM_CORROBORATED = "CORROBORATED_SIGNAL"
CLAIM_FALSE_POSITIVE = "FALSE_POSITIVE"

VerdictMode = Literal["ownership", "vulnerability", "claim"]


class BeliefError(ValueError):
    """Invalid input to the belief engine."""


# --------------------------------------------------------------------------- math


def logit(p: float) -> float:
    if not 0.0 < p < 1.0:
        raise BeliefError(f"probability must be strictly between 0 and 1, got {p!r}")
    return math.log(p / (1.0 - p))


def sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def clip(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


# --------------------------------------------------------------------------- inputs


@dataclass(frozen=True)
class Signal:
    """One passive observation expressed as a signed log-likelihood ratio (nats).

    ``llr > 0`` supports the hypothesis H (e.g. "this host belongs to AU Bank",
    "this CVE affects the asset", "this claim is real"); ``llr < 0`` opposes it.
    """

    group: str
    llr: float
    evidence_id: Optional[str] = None
    observed_at: Optional[datetime] = None
    note: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.group, str) or not self.group.strip():
            raise BeliefError("Signal.group must be a non-empty string")
        if isinstance(self.llr, bool) or not isinstance(self.llr, (int, float)) or not math.isfinite(self.llr):
            raise BeliefError(f"Signal.llr must be a finite number, got {self.llr!r}")


@dataclass(frozen=True)
class BeliefConfig:
    temperature: float = 1.0                 # T
    group_cap: float = 4.0                   # |c_g| cap in nats
    conflict_threshold: float = 1.5          # nats on BOTH sides
    p_floor: float = 0.005
    p_ceil: float = 0.995
    half_life_days: Optional[float] = 180.0  # None disables age decay
    group_half_life_days: Mapping[str, float] = field(default_factory=dict)
    interval_lo: tuple[float, float] = (0.5, 1.5)   # (w+, w-) for p_lo
    interval_hi: tuple[float, float] = (1.5, 0.5)   # (w+, w-) for p_hi
    clone_visual_group: str = "visual:phash"
    clone_foreign_groups: tuple[str, ...] = ("dns_records", "ct_logs")

    def __post_init__(self) -> None:
        if self.temperature <= 0 or self.group_cap <= 0 or self.conflict_threshold < 0:
            raise BeliefError("temperature and group_cap must be > 0, conflict_threshold >= 0")
        if not 0.0 < self.p_floor < self.p_ceil < 1.0:
            raise BeliefError("need 0 < p_floor < p_ceil < 1")


@dataclass(frozen=True)
class Thresholds:
    confirmed: float = 0.90   # p >= confirmed  -> CONFIRMED_*
    candidate: float = 0.50   # p >= candidate  -> SHADOW_CANDIDATE / POSSIBLE
    floor: float = 0.10       # p <  floor      -> UNRELATED / FALSE_POSITIVE
    claim_min_groups: int = 2  # independent positive groups needed to call a claim corroborated


DEFAULT_CONFIG = BeliefConfig()
DEFAULT_THRESHOLDS = Thresholds()


# --------------------------------------------------------------------------- outputs


@dataclass(frozen=True)
class GroupContribution:
    group: str
    c: float                   # decayed, capped, signed contribution (nats)
    raw_llr: float
    decay: float
    evidence_id: Optional[str]
    capped: bool


@dataclass(frozen=True)
class BeliefResult:
    p_belief: float
    p_lo: float
    p_hi: float
    conflict: bool
    conflict_score: float
    e_plus: float
    e_minus: float
    prior: float
    verdict: str
    contributions: tuple[GroupContribution, ...]
    supporting_evidence_ids: tuple[str, ...]   # every input signal with llr > 0
    opposing_evidence_ids: tuple[str, ...]     # every input signal with llr < 0
    evidence_ids: tuple[str, ...]              # all evidence considered

    @property
    def interval(self) -> tuple[float, float]:
        return (self.p_lo, self.p_hi)

    def as_db_columns(self) -> dict[str, Any]:
        """Column values for ``vulnerabilities`` (p_belief, p_lo, p_hi, conflict, verdict)."""
        return {
            "p_belief": self.p_belief,
            "p_lo": self.p_lo,
            "p_hi": self.p_hi,
            "conflict": self.conflict_score,
            "verdict": self.verdict,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "p_belief": self.p_belief, "p_lo": self.p_lo, "p_hi": self.p_hi,
            "conflict": self.conflict, "conflict_score": self.conflict_score,
            "e_plus": self.e_plus, "e_minus": self.e_minus, "prior": self.prior,
            "verdict": self.verdict,
            "supporting_evidence_ids": list(self.supporting_evidence_ids),
            "opposing_evidence_ids": list(self.opposing_evidence_ids),
            "evidence_ids": list(self.evidence_ids),
            "contributions": [
                {"group": g.group, "c": g.c, "raw_llr": g.raw_llr, "decay": g.decay,
                 "evidence_id": g.evidence_id, "capped": g.capped}
                for g in self.contributions
            ],
        }


# --------------------------------------------------------------------------- core


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def decay_factor(signal: Signal, config: BeliefConfig, now: datetime) -> float:
    """Exponential age decay: 0.5 ** (age / half_life). 1.0 when age or half-life is unknown."""
    half_life = config.group_half_life_days.get(signal.group, config.half_life_days)
    if half_life is None or signal.observed_at is None:
        return 1.0
    if half_life <= 0:
        raise BeliefError("half-life must be positive")
    age_days = max(0.0, (_as_utc(now) - _as_utc(signal.observed_at)).total_seconds() / 86400.0)
    return 0.5 ** (age_days / half_life)


def _resolve_prior(prior: Union[float, str]) -> float:
    if isinstance(prior, str):
        try:
            return DISCOVERY_PRIORS[prior]
        except KeyError:
            raise BeliefError(f"unknown discovery prior {prior!r}; known: {sorted(DISCOVERY_PRIORS)}") from None
    if isinstance(prior, bool) or not isinstance(prior, (int, float)) or not 0.0 < prior < 1.0:
        raise BeliefError(f"prior must be a float strictly between 0 and 1, got {prior!r}")
    return float(prior)


def combine(
    signals: Iterable[Signal],
    prior: Union[float, str],
    *,
    config: BeliefConfig = DEFAULT_CONFIG,
    now: Optional[datetime] = None,
) -> BeliefResult:
    """Numeric part of the engine; ``verdict`` is left empty (see :func:`assess`)."""
    signals = list(signals)
    now = now or datetime.now(timezone.utc)
    pi = _resolve_prior(prior)

    # strongest decayed signal per independence group, capped at +/- group_cap
    best: dict[str, tuple[tuple[float, float, str], GroupContribution]] = {}
    for sig in signals:
        decay = decay_factor(sig, config, now)
        adjusted = sig.llr * decay
        c = clip(adjusted, -config.group_cap, config.group_cap)
        contribution = GroupContribution(sig.group, c, sig.llr, decay, sig.evidence_id, abs(adjusted) > config.group_cap)
        rank = (abs(adjusted), adjusted, sig.evidence_id or "")   # deterministic tie-break
        if sig.group not in best or rank > best[sig.group][0]:
            best[sig.group] = (rank, contribution)
    kept = tuple(best[g][1] for g in sorted(best))

    e_plus = sum(g.c for g in kept if g.c > 0)
    e_minus = sum(-g.c for g in kept if g.c < 0)
    t = config.temperature
    base = logit(pi)

    def _p(w_plus: float, w_minus: float) -> float:
        return clip(sigmoid(base + t * (w_plus * e_plus - w_minus * e_minus)), config.p_floor, config.p_ceil)

    p = _p(1.0, 1.0)
    p_lo = _p(*config.interval_lo)
    p_hi = _p(*config.interval_hi)
    conflict_score = min(e_plus, e_minus)
    conflict = e_plus >= config.conflict_threshold and e_minus >= config.conflict_threshold

    def _ids(pred) -> tuple[str, ...]:
        return tuple(sorted({s.evidence_id for s in signals if s.evidence_id and pred(s.llr)}))

    return BeliefResult(
        p_belief=p, p_lo=min(p_lo, p), p_hi=max(p_hi, p),
        conflict=conflict, conflict_score=conflict_score,
        e_plus=e_plus, e_minus=e_minus, prior=pi, verdict="",
        contributions=kept,
        supporting_evidence_ids=_ids(lambda x: x > 0),
        opposing_evidence_ids=_ids(lambda x: x < 0),
        evidence_ids=tuple(sorted({s.evidence_id for s in signals if s.evidence_id})),
    )


# --------------------------------------------------------------------------- verdict mappers


def ownership_verdict(
    r: BeliefResult,
    *,
    config: BeliefConfig = DEFAULT_CONFIG,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
) -> str:
    """Phase 1 status table. A conflict flag beats a strong net score; it only yields to the
    brand-clone rule (visual match + non-bank DNS/TLS evidence + low p)."""
    p = r.p_belief
    visual_match = any(g.group == config.clone_visual_group and g.c > 0 for g in r.contributions)
    foreign_infra = any(g.group in config.clone_foreign_groups and g.c < 0 for g in r.contributions)
    if p < thresholds.floor and visual_match and foreign_infra:
        return OWNERSHIP_LOOKALIKE
    if r.conflict:
        return OWNERSHIP_UNRESOLVED
    if p >= thresholds.confirmed:
        return OWNERSHIP_CONFIRMED
    if p >= thresholds.candidate:
        return OWNERSHIP_SHADOW
    if p >= thresholds.floor:
        return OWNERSHIP_UNRESOLVED
    return OWNERSHIP_UNRELATED


def vulnerability_verdict(
    r: BeliefResult,
    *,
    version_known: bool = True,
    prerequisite_contradicted: bool = False,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
) -> str:
    """Phase 2 verdicts. Gate 1: unknown version caps at POSSIBLE. Gate 4: a contradicted
    mandatory prerequisite forces NOT_APPLICABLE. Conflicting banner-vs-distro evidence
    yields CONFLICT_UNRESOLVED (dual-sided Owner Question) instead of CONFIRMED_AFFECTED."""
    if prerequisite_contradicted:
        return VULN_NOT_APPLICABLE
    if r.conflict:
        return VULN_CONFLICT
    if r.p_belief >= thresholds.confirmed:
        return VULN_CONFIRMED if version_known else VULN_POSSIBLE
    if r.p_belief >= thresholds.candidate:
        return VULN_POSSIBLE
    return VULN_LIKELY_NOT


def claim_verdict(r: BeliefResult, *, thresholds: Thresholds = DEFAULT_THRESHOLDS) -> str:
    """Phase 4 claim-vs-breach discipline: a leak-site post stays UNVERIFIED_CLAIM until at least
    ``claim_min_groups`` independent groups support it with high confidence and no conflict."""
    if r.conflict:
        return CLAIM_UNVERIFIED
    positive_groups = sum(1 for g in r.contributions if g.c > 0)
    if r.p_belief >= thresholds.confirmed and positive_groups >= thresholds.claim_min_groups:
        return CLAIM_CORROBORATED
    if r.p_belief < thresholds.floor:
        return CLAIM_FALSE_POSITIVE
    return CLAIM_UNVERIFIED


def assess(
    signals: Iterable[Signal],
    prior: Union[float, str],
    *,
    verdict_mode: VerdictMode = "ownership",
    config: BeliefConfig = DEFAULT_CONFIG,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
    now: Optional[datetime] = None,
    version_known: bool = True,
    prerequisite_contradicted: bool = False,
) -> BeliefResult:
    """Full engine: combine signals, then map to the requested verdict vocabulary.

    ``version_known`` / ``prerequisite_contradicted`` only apply to ``verdict_mode="vulnerability"``.
    """
    result = combine(signals, prior, config=config, now=now)
    if verdict_mode == "ownership":
        verdict = ownership_verdict(result, config=config, thresholds=thresholds)
    elif verdict_mode == "vulnerability":
        verdict = vulnerability_verdict(
            result, version_known=version_known,
            prerequisite_contradicted=prerequisite_contradicted, thresholds=thresholds,
        )
    elif verdict_mode == "claim":
        verdict = claim_verdict(result, thresholds=thresholds)
    else:
        raise BeliefError(f"unknown verdict_mode {verdict_mode!r}")
    return replace(result, verdict=verdict)
