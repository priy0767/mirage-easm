"""Mirage EASM Grounded AI Analyst (SecureBERT 2.0 ONNX + SQLite Tools + Qwen3-4B)."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import urllib.request
from typing import Any, Optional

from core.local_ai import load_local_ai
from core.policy_guard import utc_now_iso
from dashboard.queries import (
    get_phase1_dashboard,
    get_phase2_dashboard,
    get_phase3_dashboard,
    get_phase4_dashboard,
    get_phase5_dashboard,
    get_phase6_dashboard,
)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:in|com|org|net|io|co|ai|gov|edu|bank)\b", re.IGNORECASE)
EV_RE = re.compile(r"\bev_[0-9a-f]{12,32}\b", re.IGNORECASE)

INTENT_KEYWORDS: dict[str, tuple[str, ...]] = {
    "assets": ("asset", "domain", "subdomain", "fqdn", "ip", "shadow", "discover", "inventory", "api", "soap", "wsdl", "graphql", "phash", "visual", "alias", "surface", "host", "apex", "dedup"),
    "vulns": ("cve", "vuln", "vulnerab", "kev", "epss", "cvss", "patch", "backport", "belief", "tech", "stack", "software", "nginx", "apache", "openssl", "jquery"),
    "misconfigs": ("misconfig", "dmarc", "spf", "caa", "hsts", "csp", "header", "port", "tls", "ssl", "dangling", "cname", "takeover", "email"),
    "supply_chain": ("vendor", "scorecard", "supply", "chain", "third-party", "third party", "fourth", "tier", "chokepoint", "graph", "blast", "radius", "script", "sri", "pci", "oss", "license", "malicious", "mal-", "osv", "deps", "transitive", "outdated", "akamai", "cloudflare", "microsoft", "google", "zoho"),
    "threat_intel": ("threat", "cti", "ioc", "darkweb", "dark web", "dark-web", "ransomware", "stealer", "infostealer", "phish", "malware", "otx", "abuseipdb", "urlhaus", "threatfox", "urlquery", "riot", "greynoise", "cert-in", "leak", "breach", "actor", "mention", "github", "code leak"),
    "ssvc": ("ssvc", "priorit", "act", "attend", "playbook", "remediat", "fix", "ticket", "owner", "question", "compliance", "rbi", "sarif", "sandbox", "closed-loop"),
    "audit": ("audit", "grounding", "benchmark", "brier", "precision", "recall", "false positive", "fpr", "freshness", "coverage", "replay", "policy", "active packet", "proof", "rbac", "guardrail"),
}


def _extract_entities_with_securebert(question: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    ner_backend = "regex-fallback"
    biencoder_backend = "unavailable"
    raw_entities: list[dict[str, Any]] = []

    try:
        ai = load_local_ai(mode="auto")
        st = ai.status()
        ner_backend = str(st.get("ner") or "securebert2-ner-onnx")
        biencoder_backend = str(st.get("biencoder") or "securebert2-biencoder-onnx")
        extracted = None
        if hasattr(ai, "ner") and ai.ner is not None:
            if hasattr(ai.ner, "extract"):
                extracted = ai.ner.extract(question)
            elif hasattr(ai.ner, "predict"):
                extracted = ai.ner.predict(question)
        if isinstance(extracted, list):
            for item in extracted[:10]:
                if isinstance(item, dict):
                    raw_entities.append({
                        "text": str(item.get("text") or item.get("word") or item.get("entity") or ""),
                        "label": str(item.get("label") or item.get("entity_group") or "ENTITY"),
                        "score": round(float(item.get("score") or 1.0), 3),
                    })
                else:
                    raw_entities.append({"text": str(item), "label": "ENTITY", "score": 1.0})
    except Exception:
        pass

    cves = sorted({m.upper() for m in CVE_RE.findall(question)})
    ips = sorted(set(IPV4_RE.findall(question)))
    hosts = sorted({m.lower() for m in HOST_RE.findall(question)})
    evs = sorted(set(EV_RE.findall(question)))

    seen = {e["text"].lower() for e in raw_entities}
    for c in cves:
        if c.lower() not in seen:
            raw_entities.append({"text": c, "label": "CVE", "score": 1.0})
    for h in hosts:
        if h.lower() not in seen:
            raw_entities.append({"text": h, "label": "DOMAIN", "score": 1.0})
    for ip in ips:
        if ip not in seen:
            raw_entities.append({"text": ip, "label": "IP", "score": 1.0})

    return {
        "ner_backend": ner_backend,
        "biencoder_backend": biencoder_backend,
        "latency_ms": int((time.perf_counter() - t0) * 1000),
        "entities": raw_entities[:10],
        "cves": cves,
        "hosts": hosts,
        "ips": ips,
        "evidence_ids": evs,
    }


def _detect_intents(question: str, entities: dict[str, Any]) -> list[str]:
    ql = question.lower()
    intents: list[str] = []
    for intent, kws in INTENT_KEYWORDS.items():
        if any(kw in ql for kw in kws):
            intents.append(intent)
    if entities.get("cves") and "vulns" not in intents:
        intents.insert(0, "vulns")
    if entities.get("ips") and "threat_intel" not in intents:
        intents.append("threat_intel")
    if not intents:
        intents = ["assets", "vulns", "threat_intel"]
    return intents[:3]


def _run_sqlite_tools(
    conn: sqlite3.Connection,
    scan_id: str,
    intents: list[str],
    entities: dict[str, Any],
    question: str,
) -> tuple[list[dict[str, Any]], list[str], str]:
    tool_calls: list[dict[str, Any]] = []
    evidence_pool: list[str] = []
    fact_lines: list[str] = []
    ql = question.lower()
    cve_filters = set(entities.get("cves") or [])
    host_filters = set(entities.get("hosts") or [])

    def _ev(ids: list[str], limit: int = 1) -> str:
        picked = [e for e in (ids or []) if e][:limit]
        for e in picked:
            if e not in evidence_pool:
                evidence_pool.append(e)
        return " ".join(f"[{e}]" for e in picked)

    if "assets" in intents:
        t0 = time.perf_counter()
        p1 = get_phase1_dashboard(conn, scan_id)
        ms = int((time.perf_counter() - t0) * 1000)
        assets = p1["assets"]
        if host_filters:
            assets = [a for a in assets if any(h in a["canonical_key"].lower() for h in host_filters)] or assets
        elif "shadow" in ql:
            assets = [a for a in assets if a["ownership_status"] == "SHADOW_CANDIDATE"] or assets
        k = p1["kpis"]
        fact_lines.append(
            f"PHASE 1 ASSETS ({p1['scan']['target_label']}): {k['total_assets']} canonical assets "
            f"({k['dedup_rate_pct']}% dedup from {k['raw_observations']} obs), {k['bank_fqdns']} FQDNs "
            f"({k['confirmed_owned']} CONFIRMED_OWNED, {k['shadow_candidates']} SHADOW_CANDIDATE), "
            f"{k['apis_count']} passive APIs, {k['visual_fingerprints_count']} visual pHashes."
        )
        for a in assets[:10]:
            fact_lines.append(f"  - {a['canonical_key']} ({a['entity_type']}, {a['ownership_status']}, env={a['environment']}) {_ev(a['evidence_ids'])}")
        for ep in p1["apis"][:6]:
            fact_lines.append(f"  - API {ep['route']} ({ep['api_style']}, {ep['api_version']}, auth={ep['auth_indicator']}) on {ep['asset_key']} {_ev(ep['evidence_ids'])}")
        tool_calls.append({"tool": "sqlite.query_assets_and_apis", "phase": 1, "args": {"scan_id": scan_id}, "rows_returned": len(assets) + len(p1["apis"]), "latency_ms": ms})

    if "vulns" in intents or "misconfigs" in intents:
        t0 = time.perf_counter()
        p2 = get_phase2_dashboard(conn, scan_id)
        ms = int((time.perf_counter() - t0) * 1000)
        if "vulns" in intents:
            vulns = p2["vulnerabilities"]
            if cve_filters:
                vulns = [v for v in vulns if v["cve_id"].upper() in cve_filters] or vulns
            elif "kev" in ql:
                vulns = [v for v in vulns if v["kev"]] or vulns
            k = p2["kpis"]
            fact_lines.append(f"PHASE 2 VULNERABILITIES: {k['cves_total']} CVEs ({k['kev_cves']} KEV, {k['conflict_unresolved_cves']} CONFLICT_UNRESOLVED).")
            for v in vulns[:8]:
                fact_lines.append(
                    f"  - {v['cve_id']} on {v['asset_key']} ({v['product']} {v['version'] or ''}) | verdict={v['verdict']} | "
                    f"CVSS={v['cvss_base']} EPSS={v['epss']*100:.1f}% KEV={v['kev']} p_belief={v['p_belief']:.2f} {_ev(v['evidence_ids'])}"
                )
            tool_calls.append({"tool": "sqlite.query_vulnerabilities", "phase": 2, "args": {"scan_id": scan_id}, "rows_returned": len(vulns), "latency_ms": ms})

        if "misconfigs" in intents:
            mis = p2["misconfigurations"]
            fact_lines.append(f"PHASE 2 MISCONFIGURATIONS ({len(mis)}):")
            for m in mis[:8]:
                fact_lines.append(f"  - {m['rule_id']} ({m['severity'].upper()}, {m['ai_triage_verdict']}) on {m['asset_key']}: {m['summary'][:110]} {_ev(m['evidence_ids'])}")
            tool_calls.append({"tool": "sqlite.query_misconfigurations", "phase": 2, "args": {"scan_id": scan_id}, "rows_returned": len(mis), "latency_ms": ms})

    if "supply_chain" in intents:
        t0 = time.perf_counter()
        p3 = get_phase3_dashboard(conn, scan_id)
        ms = int((time.perf_counter() - t0) * 1000)
        k = p3["kpis"]
        fact_lines.append(
            f"PHASE 3 SUPPLY CHAIN & OSS: {k['total_vendors']} vendors (Tier-3={k['tier3_vendors']}, Tier-4={k['tier4_providers']}, "
            f"{k['high_risk_vendors']} high-risk), {k['oss_packages_count']} OSS packages ({k['oss_malicious_count']} MAL-* malicious, "
            f"{k['oss_high_license_risk']} copyleft license risks), {k['scripts_count']} JS scripts, {k['chokepoints_count']} chokepoints."
        )
        for c in p3["chokepoints"][:4]:
            fact_lines.append(f"  - Chokepoint: {c['target_label']} ({c['intervention_type']}, {c['propagation_mode']}) delta -{c['leverage_delta']*100:.1f}%")
        for vs in p3["vendor_scorecard"][:6]:
            fact_lines.append(
                f"  - Vendor Scorecard: {vs['vendor_domain']} ({vs['business_criticality']}, risk={vs['risk_score']}/100, "
                f"CVEs={vs['vendor_cve_count']}, IOCs={vs['vendor_ioc_count']}, breaches={vs['vendor_breach_claims']}, "
                f"status={vs['remediation_status']}) {_ev(vs['evidence_ids'])}"
            )
        for dep in p3["oss_dependencies"][:6]:
            fact_lines.append(
                f"  - OSS {dep['ecosystem']}:{dep['package_name']}@{dep['detected_version'] or '?'} (latest={dep['latest_version'] or '?'}, "
                f"outdated={dep['is_outdated']}, license={dep['spdx_license']} [{dep['license_risk']}], "
                f"transitive={dep['transitive_count']}, vulns={len(dep['osv_vuln_ids'])}, MAL={len(dep['malicious_ids'])}) {_ev(dep['evidence_ids'])}"
            )
        tool_calls.append({
            "tool": "sqlite.query_vendor_scorecard_and_oss",
            "phase": 3,
            "args": {"scan_id": scan_id},
            "rows_returned": len(p3["vendor_scorecard"]) + len(p3["oss_dependencies"]),
            "latency_ms": ms,
        })

    if "threat_intel" in intents:
        t0 = time.perf_counter()
        p4 = get_phase4_dashboard(conn, scan_id)
        ms = int((time.perf_counter() - t0) * 1000)
        k = p4["kpis"]
        fact_lines.append(
            f"PHASE 4 THREAT INTEL: {k['active_threat_iocs']} active IOCs, {k['corroborated_signals']} CORROBORATED_SIGNAL & "
            f"{k['unverified_claims']} UNVERIFIED_CLAIM mentions ({k['filtered_false_positives']} FP / {k['noise_reduction_pct']}% filtered, "
            f"{k['code_leak_mentions']} public code mentions), {k['total_stealer_employees']} employees & {k['total_stealer_users']} users "
            f"in infostealers (zero PII), {k['cert_in_6h_alerts']} CERT-In 6h alerts."
        )
        relevant_dw = [m for m in p4["darkweb_mentions"] if m["claim_status"] != "FALSE_POSITIVE"]
        if relevant_dw:
            fact_lines.append("  Dark-web / leak / public-code items linked to target:")
            for m in relevant_dw[:8]:
                rat = ""
                if isinstance(m.get("ai_triage"), dict):
                    rat = str(m["ai_triage"].get("rationale") or m["ai_triage"].get("reason") or "")[:110]
                fact_lines.append(
                    f"  - [{m['claim_status']}] selector={m['selector_matched']} | actor={m['threat_actor']} | "
                    f"source={m['source']} | type={m['mention_type']} | p_belief={m['p_belief']:.2f}"
                    + (f" | note: {rat}" if rat else "")
                    + f" {_ev(m['evidence_ids'])}"
                )
        for ioc in p4["iocs"][:6]:
            fact_lines.append(f"  - IOC {ioc['ioc_value']} ({ioc['threat_category']}, feed={ioc['feed_source']}, malware={ioc['malware_family'] or 'n/a'}) {_ev(ioc['evidence_ids'])}")
        for st in p4["infostealers"][:5]:
            fact_lines.append(f"  - Infostealer {st['domain']}: employees={st['compromised_employees']}, users={st['compromised_users']}, 3rd_party={st['third_party_domains_count']} {_ev(st['evidence_ids'])}")
        tool_calls.append({"tool": "sqlite.query_threat_intel", "phase": 4, "args": {"scan_id": scan_id}, "rows_returned": len(p4["iocs"]) + len(p4["darkweb_mentions"]) + len(p4["infostealers"]), "latency_ms": ms})

    if "ssvc" in intents:
        t0 = time.perf_counter()
        p5 = get_phase5_dashboard(conn, scan_id)
        ms = int((time.perf_counter() - t0) * 1000)
        k = p5["kpis"]
        fact_lines.append(
            f"PHASE 5 SSVC: {k['total_prioritized']} prioritized findings ({k['dedup_reduction_pct']}% dedup from {k['raw_signals_ingested']} raw signals; "
            f"Act={k['ssvc_act']}, Attend={k['ssvc_attend']}, Track*={k['ssvc_track_star']}, Track={k['ssvc_track']})."
        )
        for f in p5["findings"][:7]:
            pb = (f["remediation_playbook"] or {}).get("summary") or ""
            fact_lines.append(f"  - [{f['ssvc_decision']}] score={f['composite_score']:.1f} {f['finding_type']} on {f['asset_key']} ({f['status']}) {pb[:80]} {_ev(f['evidence_ids'])}")
        tool_calls.append({"tool": "sqlite.query_ssvc_priorities", "phase": 5, "args": {"scan_id": scan_id}, "rows_returned": len(p5["findings"]), "latency_ms": ms})

    if "audit" in intents:
        t0 = time.perf_counter()
        p6 = get_phase6_dashboard(conn, scan_id)
        ms = int((time.perf_counter() - t0) * 1000)
        k = p6["kpis"]
        fact_lines.append(
            f"PHASE 6 AUDIT: {k['grounding_rate']}% grounding ({k['grounding_valid']}/{k['grounding_total']}), "
            f"zero_active_packets={k['zero_active_packets']}, Brier={k['brier_score']}, "
            f"RBAC denials logged={k['rbac_denials_logged']}, Scope auths logged={k['scope_authorizations_logged']}."
        )
        tool_calls.append({"tool": "sqlite.query_grounding_audit", "phase": 6, "args": {"scan_id": scan_id}, "rows_returned": k["grounding_total"], "latency_ms": ms})

    return tool_calls, evidence_pool[:24], "\n".join(fact_lines)[:3600]


def answer_mirage_chat(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    question: str,
    history: Optional[list[dict[str, str]]] = None,
    llama_url: Optional[str] = None,
) -> dict[str, Any]:
    if llama_url:
        os.environ["MIRAGE_LLAMA_URL"] = llama_url.strip().rstrip("/")

    sb = _extract_entities_with_securebert(question)
    intents = _detect_intents(question, sb)
    tool_calls, evidence_pool, fact_sheet = _run_sqlite_tools(conn, scan_id, intents, sb, question)

    base_url = os.environ.get("MIRAGE_LLAMA_URL", "http://127.0.0.1:8080").rstrip("/")
    system_prompt = (
        "You are Mirage EASM AI Analyst. Answer the analyst's question directly and specifically using ONLY the Grounded SQLite Facts provided. "
        "List concrete items (exact threat actors, domains, CVEs, OSS packages, licenses, vendors, statuses) instead of just counts. "
        "Preserve UNVERIFIED_CLAIM vs CORROBORATED_SIGNAL labels. Cite evidence IDs like [ev_xxxx]. "
        "Write in clean plain text with simple '-' bullets (no markdown ** bold markers or backticks)."
    )

    messages: list[dict[str, str]] = [{"role": "system", "content": system_prompt}]
    for h in (history or [])[-2:]:
        role = h.get("role")
        content = (h.get("content") or "")[:300]
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({
        "role": "user",
        "content": f"Scan: {scan_id}\nGrounded SQLite Facts:\n{fact_sheet}\n\nQuestion: {question}",
    })

    llm_ok = False
    llm_backend = "securebert2-deterministic"
    llm_ms = 0
    llm_tps: Optional[float] = None
    answer_text = ""

    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(
            base_url + "/v1/chat/completions",
            data=json.dumps({
                "model": "local",
                "messages": messages,
                "max_tokens": 240,
                "temperature": 0.1,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=90) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
        dt = max(1e-4, time.perf_counter() - t0)
        llm_ms = int(dt * 1000)
        answer_text = doc["choices"][0]["message"]["content"].strip()
        usage = doc.get("usage") or {}
        toks = int(usage.get("completion_tokens") or max(1, len(answer_text.split())))
        llm_tps = round(toks / dt, 2)
        llm_ok = True
        llm_backend = "qwen3-4b-live"
    except Exception:
        llm_ms = int((time.perf_counter() - t0) * 1000)
        answer_text = f"Grounded Mirage Findings for {scan_id} (SecureBERT 2.0 + SQLite deterministic readout):\n\n{fact_sheet}"

    mentioned_evs = EV_RE.findall(answer_text)
    verified_evs: list[str] = []
    for eid in mentioned_evs + evidence_pool[:8]:
        if eid not in verified_evs:
            if conn.execute("SELECT 1 FROM evidence WHERE evidence_id = ? AND scan_id = ?", (eid, scan_id)).fetchone():
                verified_evs.append(eid)

    return {
        "scan_id": scan_id,
        "question": question,
        "answer": answer_text,
        "intents": intents,
        "models_used": {
            "securebert_ner": sb["ner_backend"],
            "securebert_biencoder": sb["biencoder_backend"],
            "securebert_ms": sb["latency_ms"],
            "llm": llm_backend,
            "llm_live": llm_ok,
            "llm_ms": llm_ms,
            "llm_tps": llm_tps,
        },
        "entities_extracted": sb["entities"],
        "tool_calls": tool_calls,
        "cited_evidence_ids": verified_evs[:10],
        "answered_at": utc_now_iso(),
    }
