"""Executive brief: numbers come from the engine; the local LLM may only rephrase them."""
from __future__ import annotations

import json
import logging
import re

from core.local_ai import LocalAIError, StrictModel, wrap_untrusted

log = logging.getLogger("mirage.phase3")


class BriefText(StrictModel):
    summary: str
    cited_evidence_ids: list[str]


def template_brief(facts: dict) -> str:
    lines = ["# Phase 3 ecosystem risk brief", "",
             "Loss values rest on assumed event rates (see phase3/model.py). Use them to rank, not as forecasts.", ""]
    for mode in ("outage", "compromise"):
        lines.append(f"## {mode.title()}: expected weighted journey loss {facts['loss'][mode]:.4f} ({facts['method'][mode]})")
        for c in [c for c in facts["chokepoints"] if c["mode"] == mode][:5]:
            lines.append(f"- {c['intervention']} on {c['target']}: leverage {c['leverage']:.4f} "
                         f"({', '.join(c['journeys'])}) [{', '.join(c['evidence_ids'][:3])}]")
        lines.append("")
    lines.append("## Concentration (one provider upstream of 2+ journeys)")
    for c in facts["concentration"]:
        lines.append(f"- {c['provider']} (tier {c['tier']}, {c['mode']}): upstream of {', '.join(c['journeys'])}; "
                     f"alone can affect {', '.join(c['single_point_for']) or 'none (redundant)'} "
                     f"[{', '.join(c['evidence_ids'][:3])}]")
    if not facts["concentration"]:
        lines.append("- none found in the evidence available")
    return "\n".join(lines) + "\n"


def write_brief(ai, facts: dict) -> str:
    fallback = template_brief(facts)
    if str(getattr(ai.llm, "name", "mock")).startswith("mock"):
        return fallback
    compact = {"loss": {k: round(v, 4) for k, v in facts["loss"].items()},
               "chokepoints": [{**c, "leverage": round(c["leverage"], 4), "evidence_ids": c["evidence_ids"][:2]}
                               for c in facts["chokepoints"][:6]],
               "concentration": [{**c, "evidence_ids": c["evidence_ids"][:2]} for c in facts["concentration"][:4]]}
    payload = json.dumps(compact, separators=(",", ":"))
    allowed = {e for c in compact["chokepoints"] + compact["concentration"] for e in c["evidence_ids"]}
    if not allowed:
        return fallback
    try:
        out = ai.generate_json(BriefText, system="Write a short plain-English brief for a bank security team using only these metrics.",
                               user=wrap_untrusted(payload, "metrics"), allowed_evidence_ids=allowed,
                               require_citation=True, max_tokens=700)
    except LocalAIError as exc:
        log.warning("LLM brief failed, using template: %s", exc)
        return fallback
    invented = set(re.findall(r"\d+\.\d+", out.summary)) - set(re.findall(r"\d+\.\d+", payload))
    if invented:
        log.warning("LLM brief introduced numbers not in the metrics %s; using template", sorted(invented))
        return fallback
    return f"{fallback}\n## Summary (local LLM)\n\n{out.summary}\n\nEvidence: {', '.join(out.cited_evidence_ids)}\n"
