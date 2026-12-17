"""Remediation Playbooks & Dual-Sided Owner Verification Questions (Local On-Prem AI).

Deterministic control templates cover 100% of findings with concrete config snippets,
SLAs, verification steps, and rollback notes. When a live local LLM
(Qwen3-4B-Instruct-2507 via llama-server on 127.0.0.1) is available, Mirage tailors
developer/SOC steps and dual-sided Owner Questions under strict Pydantic JSON +
evidence-ID citation guardrails. The LLM NEVER changes composite scores or SSVC tiers.
"""
from __future__ import annotations

import hashlib
import logging
import sqlite3
from typing import Any, Optional

from pydantic import Field

from core.local_ai import LocalAI, LocalAIError, StrictModel, wrap_untrusted
from core.policy_guard import utc_now_iso
from phase5.config import SSVC_SLA_MAP
from phase5.scoring import ScoredFinding

log = logging.getLogger(__name__)


class TailoredPlaybookLLMOutput(StrictModel):
    summary: str = Field(..., min_length=10, max_length=600)
    steps: list[str] = Field(..., min_length=1, max_length=6)
    verification_step: str = Field(..., min_length=5, max_length=300)
    rollback_note: str = Field(..., min_length=5, max_length=300)
    evidence_ids: list[str] = Field(..., min_length=1)


class OwnerQuestionLLMOutput(StrictModel):
    question_text: str = Field(..., min_length=15, max_length=500)
    evidence_ids: list[str] = Field(..., min_length=1)


def _is_live_or_custom_llm(ai: Optional[LocalAI]) -> bool:
    if ai is None:
        return False
    status = ai.status() if hasattr(ai, "status") else {}
    if not status.get("is_mock", True):
        return True
    llm = getattr(ai, "llm", None)
    return bool(getattr(llm, "handler", None) is not None or getattr(llm, "responses", None))


def _deterministic_playbook(finding: ScoredFinding) -> dict[str, Any]:
    meta = finding.metadata
    sla_info = SSVC_SLA_MAP.get(finding.ssvc_decision, SSVC_SLA_MAP["Track"])
    asset = finding.asset_key
    journeys = list(finding.breakdown.affected_journeys) or ["External Banking Perimeter"]
    ft = finding.finding_type

    if ft == "cve":
        cve_id = meta.get("cve_id", "CVE-UNKNOWN")
        product = str(meta.get("product") or "affected package")
        version = str(meta.get("version") or "current")
        prod_low = product.lower()
        if "jquery" in prod_low:
            snippet = (
                "<!-- Upgrade jQuery >= 3.7.1 with Subresource Integrity -->\n"
                '<script src="https://cdn.example.bank/assets/jquery-3.7.1.min.js"\n'
                '        integrity="sha384-1H217gwSVyLSIfaLxHbE7dRb3v4mYCKbpQvzx0cegeju1MVsGrX5xXxAvs/HgeFs"\n'
                '        crossorigin="anonymous"></script>'
            )
            steps = [
                f"Upgrade {product} on {asset} from {version} to >= 3.7.1 (fixes {cve_id} DOM XSS / prototype pollution).",
                "Audit custom jQuery.htmlPrefilter / $.extend callers for untrusted HTML input.",
                "Enforce a strict Content-Security-Policy (script-src 'self') and WAF XSS virtual patch until deployment completes.",
            ]
        else:
            snippet = (
                f"# Patch {product} ({version}) for {cve_id} on {asset}\n"
                "# 1. Update package/container image to vendor-fixed release\n"
                f"# 2. Apply temporary WAF virtual patch rule blocking {cve_id} exploit vectors"
            )
            steps = [
                f"Confirm deployed package/build version of {product} ({version}) on {asset} against vendor advisory for {cve_id}.",
                f"Apply security patch or upgrade {product} to a non-vulnerable release; deploy WAF virtual patch if immediate reboot is deferred.",
                "Run regression tests across affected journeys before promoting to production.",
            ]
        return {
            "template_id": "tpl_cve_upgrade",
            "title": f"Remediate {cve_id} on {product} ({asset})",
            "ssvc_decision": finding.ssvc_decision,
            "sla": sla_info["sla"],
            "owner_team": "AppSec & Platform Engineering",
            "affected_journeys": journeys,
            "steps": steps,
            "config_snippet": snippet,
            "verification_step": f"Re-scan {asset} passively (or in sandbox) and confirm {product} reports patched version with {cve_id} cleared.",
            "rollback_note": "Keep prior container/artifact tag pinned in registry to roll back within 5 minutes if UI/API regression occurs.",
            "evidence_ids": list(finding.evidence_ids),
            "tailored_by_llm": False,
        }

    if ft == "misconfiguration":
        cat = str(meta.get("category") or "http_header")
        rule_id = str(meta.get("rule_id") or "misconfig")
        if cat == "http_header":
            rule_l = rule_id.lower()
            if "csp" in rule_l or "content-security" in rule_l:
                snippet = (
                    "add_header Content-Security-Policy "
                    "\"default-src 'self'; script-src 'self' 'strict-dynamic'; object-src 'none'; "
                    "base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests\" always;"
                )
            elif "hsts" in rule_l or "strict-transport" in rule_l:
                snippet = 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;'
            else:
                snippet = (
                    'add_header X-Content-Type-Options "nosniff" always;\n'
                    'add_header X-Frame-Options "DENY" always;\n'
                    'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'
                )
            steps = [
                f"Add hardened security header policy for `{rule_id}` at edge proxy / WAF / Nginx for {asset}.",
                "Deploy in Report-Only mode briefly (for CSP) on staging/sandbox to verify no legitimate payment/login script is blocked, then enforce.",
                "Lock header config in IaC (Terraform/Helm) to prevent drift across deployments.",
            ]
            owner_team = "Edge Security & Web Platform"
        elif cat == "dns_email":
            snippet = (
                f"; DNS TXT hardening for {asset}\n"
                f'{asset}. 300 IN TXT "v=spf1 include:_spf.authorized-mail.bank -all"\n'
                f'_dmarc.{asset}. 300 IN TXT "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc-soc@{asset}"'
            )
            steps = [
                f"Audit authorized mail senders for {asset} and tighten SPF from softfail (~all) to hardfail (-all).",
                "Ensure DKIM 2048-bit signing is active for all transactional banking mailers.",
                "Progress DMARC policy from p=none -> p=quarantine -> p=reject while monitoring RUA reports.",
            ]
            owner_team = "Messaging & DNS Infrastructure"
        elif cat == "tls_cert":
            snippet = (
                "ssl_protocols TLSv1.2 TLSv1.3;\n"
                "ssl_prefer_server_ciphers off;\n"
                "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;"
            )
            steps = [
                f"Disable deprecated TLS 1.0/1.1 protocols and weak ciphers on {asset}.",
                "Validate certificate chain, SAN coverage, and automated ACME/PKI renewal timers.",
            ]
            owner_team = "Infrastructure & PKI Team"
        elif cat in ("secret_leak", "exposed_doc"):
            snippet = (
                f"# Emergency containment for {rule_id} on {asset}\n"
                "# 1. Revoke exposed credential / API key immediately\n"
                "# 2. Deny public access to exposed debug/doc route at WAF/Ingress"
            )
            steps = [
                f"Immediately revoke/rotate any secret or token referenced by `{rule_id}` on {asset}.",
                "Block external access to the exposed endpoint or document at WAF/reverse proxy.",
                "Review access logs for unauthorized usage during the exposure window (CERT-In 6h triage if abused).",
            ]
            owner_team = "SOC Incident Response & AppSec"
        else:
            snippet = f"# Review and harden rule `{rule_id}` on {asset}"
            steps = [
                f"Review `{rule_id}` finding on {asset} against cited passive evidence.",
                "Apply baseline hardening configuration and re-verify on next scan.",
            ]
            owner_team = "Security Engineering"

        return {
            "template_id": f"tpl_misconfig_{cat}",
            "title": f"Fix {rule_id} ({cat}) on {asset}",
            "ssvc_decision": finding.ssvc_decision,
            "sla": sla_info["sla"],
            "owner_team": owner_team,
            "affected_journeys": journeys,
            "steps": steps,
            "config_snippet": snippet,
            "verification_step": f"Inspect response headers / DNS TXT / endpoint status on {asset} and confirm `{rule_id}` no longer triggers.",
            "rollback_note": "Revert ingress/WAF header snippet or DNS TXT TTL-300 record if legitimate banking client traffic degrades.",
            "evidence_ids": list(finding.evidence_ids),
            "tailored_by_llm": False,
        }

    if ft == "script_drift":
        script_url = str(meta.get("script_url") or "external-script.js")
        sha = str(meta.get("sha256_hash") or "<computed-sha384-hash>")
        snippet = (
            f"<!-- PCI DSS v4.0.1 Req 6.4.3 & 11.6.1: Pin SRI + strict CSP for {script_url} -->\n"
            f'<script src="{script_url}" integrity="sha384-{sha[:44]}" crossorigin="anonymous"></script>\n'
            "# Response header:\n"
            f"Content-Security-Policy: script-src 'self' 'sha384-{sha[:44]}'; object-src 'none';"
        )
        return {
            "template_id": "tpl_script_sri_csp",
            "title": f"Lock third-party script with SRI & CSP on {asset}",
            "ssvc_decision": finding.ssvc_decision,
            "sla": sla_info["sla"],
            "owner_team": "Payment AppSec & Frontend Engineering",
            "affected_journeys": journeys,
            "steps": [
                f"Verify business justification and vendor authorization for {script_url} (PCI DSS v4.0.1 Req 6.4.3).",
                "Pin exact Subresource Integrity (SRI) hash and restrict script execution via strict CSP header.",
                "Enable automated header/script hash drift alerts (PCI DSS v4.0.1 Req 11.6.1) and investigate unexpected hash changes.",
            ],
            "config_snippet": snippet,
            "verification_step": f"Reload {asset} in sandbox and confirm <script> carries valid `integrity=` attribute and CSP covers the script.",
            "rollback_note": "If vendor rotates script legitimately, update pinned SRI hash via reviewed PR after verifying vendor changelog.",
            "evidence_ids": list(finding.evidence_ids),
            "tailored_by_llm": False,
        }

    if ft == "vendor_risk":
        vdom = str(meta.get("vendor_domain") or asset)
        snippet = (
            f"# Vendor Risk & Concentration Control for {vdom}\n"
            f"# 1. Issue formal security inquiry referencing evidence IDs: {', '.join(finding.evidence_ids[:4])}\n"
            f"# 2. Validate secondary failover / circuit-breaker path for {', '.join(journeys)}"
        )
        return {
            "template_id": "tpl_vendor_chokepoint",
            "title": f"Mitigate upstream vendor risk on {vdom}",
            "ssvc_decision": finding.ssvc_decision,
            "sla": sla_info["sla"],
            "owner_team": "Third-Party Risk Management (TPRM) & Architecture",
            "affected_journeys": journeys,
            "steps": [
                f"Notify {vdom} security contact under RBI IT Outsourcing SLA and request IOC/patch attestation.",
                f"Verify compensating controls (SPF/DMARC scoping, CSP/SRI pinning, egress allowlisting) around {vdom} integration.",
                "Test failover or graceful degradation path for dependent banking journeys.",
            ],
            "config_snippet": snippet,
            "verification_step": f"Confirm vendor attestation or failover validation is logged and re-evaluate Phase 3/4 graph risk on {vdom}.",
            "rollback_note": "Maintain primary route configuration during failover drills with automated health-check fallback.",
            "evidence_ids": list(finding.evidence_ids),
            "tailored_by_llm": False,
        }

    selector = str(meta.get("selector_matched") or asset)
    cstatus = str(meta.get("claim_status") or "UNVERIFIED_CLAIM")
    actor = str(meta.get("threat_actor") or "unattributed actor")
    snippet = (
        f"# SOC Threat Triage Checklist ({cstatus} — {selector} / {actor})\n"
        "# 1. Treat as unverified claim until internal telemetry corroborates\n"
        "# 2. Hunt SIEM/EDR for related IOCs and enforce MFA/password reset if infostealer exposure exists\n"
        "# 3. Prepare CERT-In 6-hour notification draft if internal compromise is confirmed"
    )
    return {
        "template_id": "tpl_darkweb_triage",
        "title": f"Triage {cstatus} threat signal for {selector} ({actor})",
        "ssvc_decision": finding.ssvc_decision,
        "sla": sla_info["sla"],
        "owner_team": "SOC Threat Intelligence & Incident Response",
        "affected_journeys": journeys,
        "steps": [
            f"Correlate {cstatus} claim ({actor}) against internal SIEM, VPN/IdP auth logs, and EDR—do NOT assume breach without internal confirmation.",
            f"Block confirmed malicious IOCs associated with {selector} at proxy/DNS/WAF and audit privileged accounts.",
            "If internal compromise is corroborated, initiate CERT-In 6-hour incident reporting workflow immediately.",
        ],
        "config_snippet": snippet,
        "verification_step": "Document internal SIEM/EDR hunt conclusion in Owner Verification Queue and close or escalate to IR.",
        "rollback_note": "DNS/proxy IOC blocks can be reverted via SIEM allowlist if a legitimate vendor domain was falsely flagged.",
        "evidence_ids": list(finding.evidence_ids),
        "tailored_by_llm": False,
    }


def build_remediation_playbook(
    finding: ScoredFinding,
    *,
    ai: Optional[LocalAI] = None,
    enable_llm: bool = True,
) -> dict[str, Any]:
    """Generate deterministic playbook and optionally tailor wording using local Qwen3-4B."""
    playbook = _deterministic_playbook(finding)
    if not enable_llm or not _is_live_or_custom_llm(ai):
        return playbook

    allowed = list(dict.fromkeys(finding.evidence_ids))
    user_prompt = (
        f"Finding Type: {finding.finding_type}\n"
        f"Asset: {finding.asset_key} (env={finding.breakdown.environment})\n"
        f"Locked Deterministic Score: {finding.composite_score}/100 | Locked SSVC: {finding.ssvc_decision} (SLA: {finding.sla})\n"
        f"Affected Journeys: {list(finding.breakdown.affected_journeys) or ['General Perimeter']}\n"
        f"Allowed evidence_ids (MUST cite ONLY from this list): {allowed}\n"
        f"Base Template Steps: {playbook['steps']}\n"
        + wrap_untrusted(f"{finding.title}\n{finding.summary}", label="finding_context")
    )
    try:
        assert ai is not None
        out = ai.generate_json(
            TailoredPlaybookLLMOutput,
            system=(
                "You are a senior banking DevSecOps engineer writing concise remediation steps for AU Small Finance Bank. "
                "Keep the locked SSVC tier and score unchanged—NEVER invent scores, CVEs, or confirm unverified breaches. "
                "Cite ONLY from Allowed evidence_ids in the evidence_ids array."
            ),
            user=user_prompt,
            max_tokens=360,
            allowed_evidence_ids=allowed,
            require_citation=True,
        )
        playbook["summary"] = out.summary
        playbook["steps"] = list(out.steps)
        playbook["verification_step"] = out.verification_step
        playbook["rollback_note"] = out.rollback_note
        playbook["evidence_ids"] = list(dict.fromkeys(out.evidence_ids))
        playbook["tailored_by_llm"] = True
    except LocalAIError as exc:
        log.warning("Qwen3-4B playbook tailoring skipped for %s (%s); keeping deterministic template", finding.id, exc)

    return playbook


def make_owner_question_id(scan_id: str, finding_id: str) -> str:
    digest = hashlib.sha256(f"oq5:{scan_id}:{finding_id}".encode("utf-8")).hexdigest()[:16]
    return f"oq5_{digest}"


def build_owner_question(
    finding: ScoredFinding,
    *,
    ai: Optional[LocalAI] = None,
    enable_llm: bool = True,
) -> dict[str, Any]:
    """Emit a dual-sided Owner Verification Question for CONFLICT_UNRESOLVED / UNVERIFIED_CLAIM findings."""
    sup = list(dict.fromkeys(finding.evidence_ids))
    opp = list(dict.fromkeys(finding.opposing_evidence_ids))
    cstate = finding.breakdown.conflict_state
    meta = finding.metadata

    if finding.finding_type == "cve":
        default_q = (
            f"External passive telemetry flags {meta.get('cve_id')} on {meta.get('product')} ({meta.get('version')}) "
            f"at {finding.asset_key}, but conflicting signals ({cstate}, p_belief={finding.breakdown.p_belief:.2f}) "
            f"prevent high-confidence confirmation. Can the asset owner confirm the exact patched build/backport status "
            f"(citing {', '.join(sup[:3])})?"
        )
    elif finding.finding_type == "darkweb_threat":
        default_q = (
            f"Passive clearnet telemetry observed an {cstate} ({meta.get('mention_type')}) referencing "
            f"'{meta.get('selector_matched')}' ({meta.get('threat_actor')}) with no internal corroboration yet. "
            f"Can SOC confirm via SIEM/EDR/IdP logs whether any unauthorized access occurred "
            f"(supporting evidence: {', '.join(sup[:3])})?"
        )
    else:
        default_q = (
            f"Finding '{finding.title}' on {finding.asset_key} is held in Owner Verification ({cstate}) "
            f"prior to emergency escalation. Can the system owner verify whether compensating controls or "
            f"remediation already address this signal (evidence: {', '.join(sup[:3])})?"
        )

    q_text = default_q
    if enable_llm and _is_live_or_custom_llm(ai):
        try:
            assert ai is not None
            out = ai.generate_json(
                OwnerQuestionLLMOutput,
                system=(
                    "Write ONE concise, neutral, dual-sided Owner Verification Question for a bank engineering/SOC owner. "
                    "Present the passive evidence without claiming a confirmed breach or vulnerability. "
                    "Cite ONLY from Allowed evidence_ids."
                ),
                user=(
                    f"Conflict state: {cstate}\nAsset: {finding.asset_key}\n"
                    f"Supporting evidence_ids: {sup}\nOpposing evidence_ids: {opp}\n"
                    + wrap_untrusted(f"{finding.title}\n{finding.summary}", label="conflict_finding")
                ),
                max_tokens=200,
                allowed_evidence_ids=sup + opp,
                require_citation=True,
            )
            q_text = out.question_text
        except LocalAIError as exc:
            log.warning("Qwen3-4B owner question generation failed for %s (%s); using deterministic question", finding.id, exc)

    return {
        "id": make_owner_question_id(finding.scan_id, finding.id),
        "scan_id": finding.scan_id,
        "finding_id": finding.id,
        "question_text": q_text,
        "supporting_evidence_ids": sup,
        "opposing_evidence_ids": opp,
        "owner_response": None,
        "resolved": 0,
        "updated_at": utc_now_iso(),
    }


def resolve_owner_question(
    conn: sqlite3.Connection,
    *,
    question_id: str,
    owner_response: str,
    new_finding_status: Optional[str] = None,
) -> dict[str, Any]:
    row = conn.execute(
        "SELECT id, scan_id, finding_id, question_text FROM owner_questions WHERE id = ?",
        (question_id,),
    ).fetchone()
    if not row:
        raise KeyError(f"Owner question {question_id!r} not found")

    now = utc_now_iso()
    conn.execute(
        "UPDATE owner_questions SET owner_response = ?, resolved = 1, updated_at = ? WHERE id = ?",
        (owner_response.strip(), now, question_id),
    )
    if new_finding_status in ("open", "owner_review", "ticketed", "remediated", "verified_closed"):
        conn.execute(
            "UPDATE prioritized_findings SET status = ? WHERE id = ?",
            (new_finding_status, row[2]),
        )
    conn.commit()
    return {
        "id": row[0],
        "scan_id": row[1],
        "finding_id": row[2],
        "owner_response": owner_response.strip(),
        "resolved": 1,
        "updated_at": now,
    }
