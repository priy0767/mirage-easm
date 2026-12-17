"""Signals for core.belief_engine. The engine keeps ONE signal per group, so banner observations
(urlscan_render / wayback_archive / ip_asn / ...) and distro trackers (vuln_db) must stay in
different groups or the backport conflict would silently vanish."""
from __future__ import annotations

from typing import Optional

from core.belief_engine import BeliefResult, Signal, assess

from .fingerprint import Technology

PRIOR = 0.30
# 3.8 nats: one direct observation confirms only while fresh (under about 8 weeks at a 180-day half-life)
LLR_OBSERVED = 3.8
LLR_INTERNETDB = 1.6          # third-party CPE inference alone stays POSSIBLE
LLR_DISTRO = {"unfixed": 1.0, "fixed_later_build": -2.5, "not_affected": -3.5}
LLR_PREREQ_CONTRADICTED = -3.0


def judge(t: Technology, *, distro_status: Optional[str] = None, distro_evidence: Optional[str] = None,
          contradicted_by: Optional[str] = None, now=None) -> BeliefResult:
    signals = [Signal(h.capture.group, LLR_INTERNETDB if h.source == "internetdb" else LLR_OBSERVED,
                      h.capture.evidence_id, h.capture.observed_at) for h in t.hits if h.version]
    if distro_status in LLR_DISTRO:
        signals.append(Signal("vuln_db", LLR_DISTRO[distro_status], distro_evidence))
    if contradicted_by:
        signals.append(Signal("prerequisite", LLR_PREREQ_CONTRADICTED, contradicted_by))
    # a distro banner without the build revision means the exact version is NOT known
    exact = bool(t.version) and (not t.distro or t.build_exact or distro_status == "unfixed")
    return assess(signals, PRIOR, verdict_mode="vulnerability", version_known=exact,
                  prerequisite_contradicted=bool(contradicted_by), now=now)
