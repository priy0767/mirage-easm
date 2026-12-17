"""Phase 4 Stage 3 — Local On-Prem AI Triage & Noise Filtering (SecureBERT 2.0 + Qwen3-4B).

Strictly on-premise:
  1. SecureBERT2.0-NER + biencoder (INT8 ONNX on CPU via core.local_ai) extracts
     Organization, Malware, Vulnerability, and Indicator entities and drops obvious
     "AU" false collisions (Australia/.gov.au, gold Au, unrelated orgs) in milliseconds.
  2. Qwen3-4B-Instruct-2507 (local llama.cpp, 8K ctx, enable_thinking=False via core.local_ai)
     classifies filtered snippets into strict Pydantic JSON citing evidence_ids.
  3. LLMs NEVER compute risk scores or override Claim-vs-Breach discipline.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Literal, Optional

from core.local_ai import LocalAI, LocalAIError, StrictModel, cosine, wrap_untrusted
from phase4.providers import RawDarkwebMention

log = logging.getLogger("mirage.phase4.triage")

# Qwen3-4B output vocabulary from Phase 4 spec
QwenMentionCategory = Literal[
    "ransomware_claim",
    "phishing_kit",
    "credential_stealer",
    "vendor_breach",
    "brand_impersonation",
    "false_positive",
]

# Maps Qwen's 6 categories onto db/schema.sql `darkweb_mentions.mention_type` CHECK vocabulary
_SCHEMA_MENTION_TYPE_MAP: dict[str, str] = {
    "ransomware_claim": "ransomware_claim",
    "vendor_breach": "ransomware_claim",
    "phishing_kit": "phishing_kit",
    "credential_stealer": "credential_sale_claim",
    "brand_impersonation": "brand_mention",
    "false_positive": "false_positive",
}

# Classic "AU" collision cues (Australia, gold chemical symbol, unrelated acronyms)
_AU_COLLISION_RE = re.compile(
    r"\b(australia|australian|canberra|sydney|melbourne|queensland|\.gov\.au|\.com\.au|\.edu\.au|"
    r"gold\s+bullion|atomic\s+number\s+79|astronomical\s+unit|african\s+union|among\s+us|"
    r"auburn\s+university|american\s+university)\b",
    re.IGNORECASE,
)
_BANK_EXPLICIT_RE = re.compile(
    r"\b(au\s+small\s+finance\s+bank|au\s+sfb|au\s*0101|au\.bank\.in|aubank\.in)\b",
    re.IGNORECASE,
)
_PHISHING_KIT_RE = re.compile(r"\b(phish(?:ing)?\s*kit|scampage|clone\s+login|kyc\s+update\s+kit|otp\s+grabber)\b", re.I)
_CRED_SALE_RE = re.compile(r"\b(stealer\s+log|redline|lumma|raccoon|vidar|credential\s+dump|combo\s*list|account\s+sale|employee\s+logins?)\b", re.I)
_RANSOMWARE_RE = re.compile(r"\b(ransomware|lockbit|akira|blackcat|alphv|clop|play\s+ransom|bianlian|leak\s+site|exfiltrated|extortion|victim)\b", re.I)


class DarkwebTriageOutput(StrictModel):
    qwen_category: QwenMentionCategory
    is_target_relevant: bool
    threat_actor: Optional[str] = None
    rationale: str
    evidence_ids: list[str]


@dataclass(frozen=True)
class TriageResult:
    mention_type: str                 # schema.sql CHECK vocabulary
    qwen_category: str                # raw Phase 4 spec category
    is_target_relevant: bool
    is_collision_noise: bool
    threat_actor: Optional[str]
    entities: tuple[dict[str, str], ...]
    biencoder_similarity: float
    rationale: str
    used_llm: bool
    ai_triage_json: dict


def _is_live_llm(ai: LocalAI) -> bool:
    return not str(getattr(ai.llm, "name", "mock")).startswith("mock")


def _deterministic_category(mention: RawDarkwebMention, is_vendor_selector: bool) -> str:
    text = f"{mention.title} {mention.snippet}"
    if mention.source == "ransomware_live" or _RANSOMWARE_RE.search(text):
        return "vendor_breach" if is_vendor_selector else "ransomware_claim"
    if _PHISHING_KIT_RE.search(text):
        return "phishing_kit"
    if _CRED_SALE_RE.search(text):
        return "credential_stealer"
    return "brand_impersonation"


def triage_darkweb_mention(
    mention: RawDarkwebMention,
    *,
    evidence_id: str,
    ai: LocalAI,
    bank_selectors: tuple[str, ...],
    vendor_domains: set[str],
    enable_llm: bool = True,
) -> TriageResult:
    """Run SecureBERT2.0-NER + biencoder pre-screen, then Qwen3-4B strict-JSON classification."""
    text = f"{mention.title}\n{mention.snippet}".strip()
    sel_low = mention.selector_matched.lower()
    is_vendor_selector = sel_low in vendor_domains

    # 1. Stage 3a: SecureBERT 2.0 NER + biencoder pre-screen (runs 100% locally on CPU)
    raw_entities = ai.extract_entities(text)
    entities = tuple(
        {"text": e.text, "label": e.label}
        for e in raw_entities
    )
    ner_actor = next((e.text for e in raw_entities if e.label == "MALWARE"), None)
    detected_actor = mention.threat_actor or ner_actor

    bank_anchor = (
        f"AU Small Finance Bank au.bank.in aubank.in AU 0101 banking cybersecurity threat "
        f"{mention.selector_matched}"
    )
    vecs = ai.embed([text[:1000], bank_anchor])
    sim = round(max(0.0, cosine(vecs[0], vecs[1])), 4)

    explicit_bank = bool(_BANK_EXPLICIT_RE.search(text))
    explicit_vendor = bool(is_vendor_selector and sel_low in text.lower())
    has_au_collision = bool(_AU_COLLISION_RE.search(text)) and not explicit_bank and not explicit_vendor

    # Drop obvious "AU" false collisions immediately (Australia / gold / unrelated)
    if has_au_collision:
        triage_doc = {
            "stage": "securebert2_prescreen",
            "qwen_category": "false_positive",
            "is_target_relevant": False,
            "collision_filtered": True,
            "biencoder_similarity": sim,
            "entities": list(entities),
            "rationale": "Dropped by SecureBERT 2.0 pre-screen: obvious non-bank 'AU' collision (Australia/gold/unrelated entity).",
            "evidence_ids": [evidence_id],
        }
        return TriageResult(
            mention_type="false_positive",
            qwen_category="false_positive",
            is_target_relevant=False,
            is_collision_noise=True,
            threat_actor=detected_actor,
            entities=entities,
            biencoder_similarity=sim,
            rationale=triage_doc["rationale"],
            used_llm=False,
            ai_triage_json=triage_doc,
        )

    # 2. Stage 3b: Qwen3-4B-Instruct-2507 strict-JSON triage (when live LLM or custom mock handler available)
    qwen_cat = _deterministic_category(mention, is_vendor_selector)
    is_relevant = explicit_bank or explicit_vendor or (sim >= 0.15)
    rationale = f"Matched selector '{mention.selector_matched}' via {mention.source} (SecureBERT sim={sim})."
    used_llm = False

    if enable_llm and is_relevant and (_is_live_llm(ai) or getattr(ai.llm, "handler", None) is not None or getattr(ai.llm, "responses", None)):
        prompt_user = (
            f"Target organization: AU Small Finance Bank (selectors: {', '.join(bank_selectors[:6])})\n"
            f"Matched selector: {mention.selector_matched} ({'Phase-3 vendor' if is_vendor_selector else 'bank selector'})\n"
            f"Source: {mention.source}\n"
            f"Extracted NER entities: {[e['text'] + ':' + e['label'] for e in entities[:10]]}\n"
            f"Allowed evidence_ids: [{evidence_id}]\n"
            + wrap_untrusted(text[:1200], label="darkweb_snippet")
        )
        try:
            out = ai.generate_json(
                DarkwebTriageOutput,
                system=(
                    "Classify this passive threat intelligence snippet for AU Small Finance Bank. "
                    "Choose qwen_category from: ransomware_claim, phishing_kit, credential_stealer, "
                    "vendor_breach, brand_impersonation, false_positive. "
                    "Drop non-bank 'AU' collisions (Australia, gold, unrelated organizations) as false_positive. "
                    "Cite ONLY the provided evidence_id. Never invent risk scores or confirm a breach."
                ),
                user=prompt_user,
                max_tokens=300,
                allowed_evidence_ids=[evidence_id],
                require_citation=True,
            )
            qwen_cat = out.qwen_category
            is_relevant = bool(out.is_target_relevant) and qwen_cat != "false_positive"
            detected_actor = out.threat_actor or detected_actor
            rationale = out.rationale
            used_llm = True
        except LocalAIError as exc:
            log.warning("Qwen3-4B darkweb triage failed (%s); falling back to SecureBERT deterministic triage", exc)

    if not is_relevant:
        qwen_cat = "false_positive"

    schema_type = _SCHEMA_MENTION_TYPE_MAP.get(qwen_cat, "brand_mention")
    triage_doc = {
        "stage": "qwen3_4b_triage" if used_llm else "securebert2_deterministic",
        "qwen_category": qwen_cat,
        "schema_mention_type": schema_type,
        "is_target_relevant": is_relevant,
        "collision_filtered": False,
        "threat_actor": detected_actor,
        "biencoder_similarity": sim,
        "entities": list(entities),
        "rationale": rationale,
        "evidence_ids": [evidence_id],
    }
    return TriageResult(
        mention_type=schema_type,
        qwen_category=qwen_cat,
        is_target_relevant=is_relevant,
        is_collision_noise=(schema_type == "false_positive"),
        threat_actor=detected_actor,
        entities=entities,
        biencoder_similarity=sim,
        rationale=rationale,
        used_llm=used_llm,
        ai_triage_json=triage_doc,
    )
