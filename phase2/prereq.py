"""Gate 4. Qwen3 only transcribes prerequisites; Python decides, and only on explicit negative evidence.

Passive data can rarely prove absence, so a module that simply was not seen is NOT a contradiction.
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import urlsplit

from core.local_ai import LocalAIError, StrictModel, wrap_untrusted

from .captures import Capture


class Prerequisites(StrictModel):
    required_module: Optional[str] = None
    required_config: Optional[str] = None
    required_endpoint: Optional[str] = None
    auth_required: Optional[bool] = None


def extract(ai, description: str) -> Optional[Prerequisites]:
    if not ai or not description:
        return None
    try:
        out = ai.generate_json(Prerequisites, system="Extract only the exploitation prerequisites that the advisory "
                               "states explicitly. Copy names verbatim. Use null when not stated.",
                               user=wrap_untrusted(description[:6000], "advisory"), max_tokens=300)
    except LocalAIError:
        return None
    low = description.lower()
    for name in ("required_module", "required_config", "required_endpoint"):
        value = getattr(out, name)
        if value and value.lower() not in low:           # not literally in the advisory: invented
            setattr(out, name, None)
    return out


def contradiction(pre: Optional[Prerequisites], captures: list[Capture]) -> Optional[tuple[str, list[str]]]:
    """captures must belong to one asset. -> (reason, evidence_ids) or None."""
    if not pre:
        return None
    for cap in captures:
        if not isinstance(cap.data, dict):
            continue
        for value, key in ((pre.required_module, "absent_modules"), (pre.required_config, "disabled_config"),
                           (pre.required_endpoint, "blocked_endpoints")):
            if value and value.lower() in [str(x).lower() for x in cap.data.get(key, [])]:
                return f"{value} listed in {key}", [cap.evidence_id]
    endpoint = pre.required_endpoint
    if endpoint and endpoint.startswith("/"):
        seen = [(c.data.get("status"), c.evidence_id) for c in captures
                if c.kind == "http" and c.first_party and urlsplit(c.url).path.rstrip("/") == endpoint.rstrip("/")]
        if seen and all(status in (404, 410) for status, _ in seen):
            return f"{endpoint} only ever answered 404/410", sorted({e for _, e in seen})
    return None
