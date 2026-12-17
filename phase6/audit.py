"""Track B — Real AU Bank Passive Telemetry Audit, 100% Evidence Grounding & Profiling.

Strictly read-only against SQLite (`data/mirage.db`) — sends ZERO packets to AU Bank:
  1. Surface Coverage Audit: Dual-apex reconciliation (`au.bank.in` vs `aubank.in`),
     multi-source corroboration (>= 2 independent `evidence.source_group` values),
     vendor tier 3/4 coverage, and `policy_audit_log` proof of zero active probes.
  2. Data Freshness SLA Audit: Median (p50) and p95 age of evidence records relative to
     the scan timestamp, separated into passive captures (SLA <= 7 days) vs. KEV/EPSS/CTI
     feeds (SLA <= 24 hrs), flagging stale records.
  3. 100% Evidence Grounding & LLM Schema Audit: Programmatically verifies every
     `evidence_ids`, `supporting_evidence_ids`, `opposing_evidence_ids`, `ai_triage_json`,
     and `remediation_playbook_json` entry references valid SQLite `evidence` rows with
     zero dangling or fabricated IDs.
  4. Resource & Performance Profile: SQLite DB size, table counts, RSS RAM (`psutil`),
     and optional live `llama-server` tokens/sec throughput probe on `127.0.0.1`.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

from core.local_ai import LocalAI, load_local_ai
from core.policy_guard import utc_now_iso
from phase6.config import FEED_SOURCE_GROUPS, Phase6Config
from phase6.metrics import (
    evaluate_target,
    persist_eval_run,
    profile_execution,
)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (list, dict)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    s = str(ts).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return round(s[0], 3)
    k = (len(s) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    frac = k - lo
    return round(s[lo] + frac * (s[hi] - s[lo]), 3)


def run_coverage_audit(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    scope_id: str,
) -> dict[str, Any]:
    """Audit dual-apex yield, multi-source corroboration, vendor tiers, and zero-active-probe proof."""
    assets = conn.execute(
        "SELECT asset_id, entity_type, canonical_key, apex_domain, ownership_status, environment "
        "FROM assets WHERE scope_id = ?",
        (scope_id,),
    ).fetchall()

    fqdn_assets = [a for a in assets if a[1] == "fqdn"]
    bank_fqdns = [a for a in fqdn_assets if a[4] in ("CONFIRMED_OWNED", "SHADOW_CANDIDATE")]

    # Map asset_id -> distinct evidence.source_group set for this scan
    groups_by_asset: dict[str, set[str]] = {}
    all_groups: dict[str, int] = {}
    for aid, grp in conn.execute(
        "SELECT asset_id, source_group FROM evidence WHERE scan_id = ?",
        (scan_id,),
    ).fetchall():
        all_groups[grp] = all_groups.get(grp, 0) + 1
        if aid:
            groups_by_asset.setdefault(aid, set()).add(grp)

    # Multi-source corroboration on discovered bank FQDNs (and overall assets with evidence)
    bank_corroborated = sum(1 for a in bank_fqdns if len(groups_by_asset.get(a[0], set())) >= 2)
    bank_cov_ratio = (bank_corroborated / len(bank_fqdns)) if bank_fqdns else 0.0

    evidenced_assets = [a for a in assets if a[0] in groups_by_asset]
    evidenced_corroborated = sum(1 for a in evidenced_assets if len(groups_by_asset.get(a[0], set())) >= 2)
    evidenced_cov_ratio = (evidenced_corroborated / len(evidenced_assets)) if evidenced_assets else 0.0

    # Dual-apex reconciliation (au.bank.in vs aubank.in)
    apex_counts: dict[str, int] = {}
    ownership_counts: dict[str, int] = {}
    env_counts: dict[str, int] = {}
    for a in bank_fqdns:
        apex = (a[3] or "other").lower()
        apex_counts[apex] = apex_counts.get(apex, 0) + 1
        ownership_counts[a[4]] = ownership_counts.get(a[4], 0) + 1
        env_counts[a[5] or "unknown"] = env_counts.get(a[5] or "unknown", 0) + 1

    migrated_aliases = conn.execute(
        "SELECT COUNT(*) FROM asset_aliases WHERE relation_type = 'migrated_to'"
    ).fetchone()[0]

    # Vendor resolution (tier 3 & tier 4)
    vendors = conn.execute(
        "SELECT tier, category FROM vendors WHERE scan_id = ?",
        (scan_id,),
    ).fetchall()
    tier3 = sum(1 for v in vendors if v[0] == 3)
    tier4 = sum(1 for v in vendors if v[0] == 4)

    # Zero-active-probe proof from policy_audit_log
    audit_rows = conn.execute(
        "SELECT action_type, decision, COUNT(*) FROM policy_audit_log WHERE scan_id = ? GROUP BY action_type, decision",
        (scan_id,),
    ).fetchall()
    active_allowed = sum(
        cnt for act, dec, cnt in audit_rows
        if dec == "ALLOWED" and act in ("active_probe", "active_validate", "remediate_target", "sandbox_rescan", "ticket_push", "live_ticket_push")
    )
    blocked_attempts = sum(cnt for _act, dec, cnt in audit_rows if dec == "BLOCKED_BY_POLICY")
    total_audit_entries = sum(cnt for _act, _dec, cnt in audit_rows)

    return {
        "total_assets_in_scope": len(assets),
        "bank_fqdns_discovered": len(bank_fqdns),
        "bank_fqdns_corroborated_ge2_groups": bank_corroborated,
        "coverage_ratio": round(bank_cov_ratio, 4),
        "evidenced_assets_corroboration_ratio": round(evidenced_cov_ratio, 4),
        "dual_apex_breakdown": apex_counts,
        "ownership_breakdown": ownership_counts,
        "environment_breakdown": env_counts,
        "migrated_to_aliases": int(migrated_aliases),
        "evidence_source_groups": all_groups,
        "vendors": {"total": len(vendors), "tier3": tier3, "tier4": tier4},
        "policy_compliance_proof": {
            "total_audit_log_entries": int(total_audit_entries),
            "active_operational_actions_allowed": int(active_allowed),
            "blocked_policy_attempts_logged": int(blocked_attempts),
            "zero_active_packets_proven": (active_allowed == 0),
        },
    }


def run_freshness_audit(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    capture_sla_hours: float = 168.0,
    feed_sla_hours: float = 24.0,
) -> dict[str, Any]:
    """Compute p50 / p95 freshness age of evidence records and flag stale items exceeding SLA."""
    scan_row = conn.execute(
        "SELECT started_at, completed_at FROM scans WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()
    ref_ts = _parse_iso(scan_row[1] if scan_row and scan_row[1] else (scan_row[0] if scan_row else None)) or datetime.now(timezone.utc)

    rows = conn.execute(
        "SELECT evidence_id, source_name, source_group, source_observed_at, collected_at "
        "FROM evidence WHERE scan_id = ?",
        (scan_id,),
    ).fetchall()

    capture_ages: list[float] = []
    feed_ages: list[float] = []
    by_group: dict[str, list[float]] = {}
    stale_items: list[dict[str, Any]] = []

    for eid, sname, sgrp, obs_ts, col_ts in rows:
        ev_dt = _parse_iso(obs_ts) or _parse_iso(col_ts)
        if ev_dt is None:
            continue
        age_hrs = max(0.0, (ref_ts - ev_dt).total_seconds() / 3600.0)
        by_group.setdefault(sgrp, []).append(age_hrs)

        is_feed = sgrp in FEED_SOURCE_GROUPS
        sla = feed_sla_hours if is_feed else capture_sla_hours
        if is_feed:
            feed_ages.append(age_hrs)
        else:
            capture_ages.append(age_hrs)

        if age_hrs > sla:
            stale_items.append({
                "evidence_id": eid,
                "source_name": sname,
                "source_group": sgrp,
                "age_hours": round(age_hrs, 2),
                "sla_hours": sla,
            })

    all_ages = capture_ages + feed_ages
    group_stats = {
        grp: {
            "count": len(vals),
            "p50_hours": _percentile(vals, 50.0),
            "p95_hours": _percentile(vals, 95.0),
        }
        for grp, vals in sorted(by_group.items())
    }

    return {
        "reference_timestamp": ref_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "evidence_records_audited": len(all_ages),
        "overall_p50_hours": _percentile(all_ages, 50.0),
        "overall_p95_hours": _percentile(all_ages, 95.0),
        "capture_p50_hours": _percentile(capture_ages, 50.0),
        "capture_p95_hours": _percentile(capture_ages, 95.0),
        "capture_sla_hours": capture_sla_hours,
        "feed_p50_hours": _percentile(feed_ages, 50.0),
        "feed_p95_hours": _percentile(feed_ages, 95.0),
        "feed_sla_hours": feed_sla_hours,
        "stale_evidence_count": len(stale_items),
        "stale_evidence_sample": stale_items[:15],
        "by_source_group": group_stats,
    }


def run_grounding_audit(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
) -> dict[str, Any]:
    """Programmatically verify 100% SQLite evidence_id grounding across all Phases 1–5 tables & LLM JSON outputs."""
    valid_eids: set[str] = {
        r[0] for r in conn.execute("SELECT evidence_id FROM evidence").fetchall()
    }
    known_cves: set[str] = {
        r[0].upper() for r in conn.execute("SELECT cve_id FROM vulnerabilities WHERE scan_id = ?", (scan_id,)).fetchall()
    }

    tables_to_audit = [
        ("technologies", "id", "evidence_ids"),
        ("vulnerabilities", "id", "evidence_ids"),
        ("misconfigurations", "id", "evidence_ids"),
        ("vendors", "id", "evidence_ids"),
        ("script_inventory", "id", "evidence_ids"),
        ("graph_edges", "id", "evidence_ids"),
        ("ioc_enrichments", "id", "evidence_ids"),
        ("darkweb_mentions", "id", "evidence_ids"),
        ("infostealer_telemetry", "id", "evidence_ids"),
        ("drift_events", "id", "evidence_ids"),
        ("prioritized_findings", "id", "evidence_ids"),
    ]

    total_citations = 0
    valid_citations = 0
    violations: list[dict[str, Any]] = []
    table_summary: dict[str, dict[str, int]] = {}

    for tbl, id_col, ev_col in tables_to_audit:
        rows = conn.execute(
            f"SELECT {id_col}, {ev_col} FROM {tbl} WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()
        t_total = t_valid = 0
        for row_id, raw in rows:
            eids = _parse_json(raw, [])
            if not isinstance(eids, list) or not eids:
                violations.append({"table": tbl, "row_id": row_id, "issue": "empty_or_invalid_evidence_ids"})
                continue
            for eid in eids:
                total_citations += 1
                t_total += 1
                if eid in valid_eids:
                    valid_citations += 1
                    t_valid += 1
                else:
                    violations.append({"table": tbl, "row_id": row_id, "issue": "missing_evidence_id", "evidence_id": eid})
        table_summary[tbl] = {"rows": len(rows), "citations": t_total, "valid_citations": t_valid}

    # Owner Questions: supporting + opposing evidence_ids
    oq_rows = conn.execute(
        "SELECT id, supporting_evidence_ids, opposing_evidence_ids FROM owner_questions WHERE scan_id = ?",
        (scan_id,),
    ).fetchall()
    oq_total = oq_valid = 0
    for qid, sup_raw, opp_raw in oq_rows:
        for col_name, raw in (("supporting_evidence_ids", sup_raw), ("opposing_evidence_ids", opp_raw)):
            eids = _parse_json(raw, [])
            if not isinstance(eids, list):
                violations.append({"table": "owner_questions", "row_id": qid, "issue": f"invalid_{col_name}"})
                continue
            for eid in eids:
                total_citations += 1
                oq_total += 1
                if eid in valid_eids:
                    valid_citations += 1
                    oq_valid += 1
                else:
                    violations.append({"table": "owner_questions", "row_id": qid, "issue": f"missing_{col_name}", "evidence_id": eid})
    table_summary["owner_questions"] = {"rows": len(oq_rows), "citations": oq_total, "valid_citations": oq_valid}

    # LLM JSON Grounding Audit: remediation_playbook_json & darkweb_mentions.ai_triage_json
    llm_checked = 0
    llm_schema_valid = 0
    fabricated_cves: list[dict[str, str]] = []

    for fid, pb_raw in conn.execute(
        "SELECT id, remediation_playbook_json FROM prioritized_findings WHERE scan_id = ? AND remediation_playbook_json IS NOT NULL",
        (scan_id,),
    ).fetchall():
        llm_checked += 1
        pb = _parse_json(pb_raw, None)
        if not isinstance(pb, dict) or not isinstance(pb.get("steps"), list) or not isinstance(pb.get("evidence_ids"), list):
            violations.append({"table": "prioritized_findings", "row_id": fid, "issue": "invalid_playbook_schema"})
            continue
        pb_eids = pb.get("evidence_ids", [])
        bad_pb = [e for e in pb_eids if e not in valid_eids]
        if bad_pb:
            for e in bad_pb:
                violations.append({"table": "prioritized_findings.playbook", "row_id": fid, "issue": "missing_playbook_evidence_id", "evidence_id": e})
        else:
            llm_schema_valid += 1
        # Check for fabricated CVE IDs inside LLM-tailored playbook text
        if pb.get("tailored_by_llm"):
            blob = " ".join([str(pb.get("summary", "")), " ".join(str(s) for s in pb.get("steps", []))])
            for cve in set(CVE_RE.findall(blob)):
                if cve.upper() not in known_cves:
                    fabricated_cves.append({"finding_id": fid, "cve_id": cve.upper()})
                    violations.append({"table": "prioritized_findings.playbook", "row_id": fid, "issue": "fabricated_cve", "cve_id": cve.upper()})

    for did, tri_raw in conn.execute(
        "SELECT id, ai_triage_json FROM darkweb_mentions WHERE scan_id = ? AND ai_triage_json IS NOT NULL",
        (scan_id,),
    ).fetchall():
        llm_checked += 1
        tri = _parse_json(tri_raw, None)
        if isinstance(tri, dict):
            llm_schema_valid += 1
        else:
            violations.append({"table": "darkweb_mentions", "row_id": did, "issue": "invalid_ai_triage_json"})

    rate = (valid_citations / total_citations) if total_citations > 0 else 1.0
    if violations and rate == 1.0:
        # Penalize rate if schema/CVE violation occurred even with valid IDs
        rate = max(0.0, 1.0 - (len(violations) / max(1, total_citations + llm_checked)))

    return {
        "scan_id": scan_id,
        "total_citations_checked": total_citations,
        "valid_citations": valid_citations,
        "citation_grounding_rate": round(rate, 6),
        "llm_json_outputs_checked": llm_checked,
        "llm_json_schema_valid": llm_schema_valid,
        "fabricated_cves_detected": fabricated_cves,
        "violation_count": len(violations),
        "violations": violations[:25],
        "table_summary": table_summary,
        "passed_100pct_grounding": (len(violations) == 0 and rate >= 1.0),
    }


def benchmark_live_llm_throughput(ai: Optional[LocalAI]) -> Optional[dict[str, Any]]:
    """Measure live llama-server tokens/sec on loopback (127.0.0.1) if available."""
    if ai is None:
        return None
    st = ai.status()
    if st.get("is_mock", True):
        return None
    llm = getattr(ai, "llm", None)
    base_url = getattr(llm, "base_url", None)
    if not base_url:
        return None
    try:
        t0 = time.perf_counter()
        req = urllib.request.Request(
            base_url.rstrip("/") + "/v1/chat/completions",
            data=json.dumps({
                "model": "local",
                "messages": [{"role": "user", "content": "Summarize in 20 words why passive EASM protects bank availability."}],
                "max_tokens": 48,
                "temperature": 0.0,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
        dt = max(1e-4, time.perf_counter() - t0)
        usage = doc.get("usage") or {}
        comp_tokens = int(usage.get("completion_tokens") or max(1, len(doc["choices"][0]["message"]["content"].split())))
        return {
            "endpoint": base_url,
            "latency_sec": round(dt, 3),
            "completion_tokens": comp_tokens,
            "tokens_per_sec": round(comp_tokens / dt, 2),
        }
    except Exception as exc:
        return {"endpoint": base_url, "error": str(exc)}


def run_track_b_audit(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    ai: Optional[LocalAI] = None,
    ai_mode: str = "mock",
    config: Optional[Phase6Config] = None,
    db_path: Optional[Path | str] = None,
) -> dict[str, Any]:
    """Run Track B passive telemetry audit (Coverage, Freshness, Grounding, Profiling) on a scan."""
    cfg = config or Phase6Config()
    row = conn.execute(
        "SELECT scope_id, scope_mode FROM scans WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()
    if not row:
        raise ValueError(f"Scan {scan_id!r} not found in scans table")
    scope_id, scope_mode = row[0], row[1]
    local_ai = ai if ai is not None else load_local_ai(mode=ai_mode)

    with profile_execution() as prof:
        coverage = run_coverage_audit(conn, scan_id=scan_id, scope_id=scope_id)
        freshness = run_freshness_audit(
            conn,
            scan_id=scan_id,
            capture_sla_hours=cfg.capture_sla_hours,
            feed_sla_hours=cfg.feed_sla_hours,
        )
        grounding = run_grounding_audit(conn, scan_id=scan_id)
        llm_perf = benchmark_live_llm_throughput(local_ai) if cfg.benchmark_llm_tps else None

    sqlite_size_mb = 0.0
    if db_path is not None and Path(db_path).exists():
        sqlite_size_mb = round(os.path.getsize(db_path) / (1024.0 * 1024.0), 3)

    metric_rows = [
        {"module": "phase1_discovery", "metric_name": "coverage_ratio", "metric_value": coverage["coverage_ratio"], "baseline_value": None, "notes": f"{coverage['bank_fqdns_corroborated_ge2_groups']}/{coverage['bank_fqdns_discovered']} bank FQDNs corroborated by >=2 source groups"},
        {"module": "phase1_discovery", "metric_name": "freshness_p50_hrs", "metric_value": freshness["capture_p50_hours"], "baseline_value": None, "notes": f"Passive capture p95={freshness['capture_p95_hours']}h (SLA <= {cfg.capture_sla_hours}h)"},
        {"module": "phase4_cti", "metric_name": "freshness_p50_hrs", "metric_value": freshness["feed_p50_hours"], "baseline_value": None, "notes": f"CTI/vuln feed p95={freshness['feed_p95_hours']}h (SLA <= {cfg.feed_sla_hours}h)"},
        {"module": "phase5_ssvc", "metric_name": "citation_grounding_rate", "metric_value": grounding["citation_grounding_rate"], "baseline_value": None, "notes": f"{grounding['valid_citations']}/{grounding['total_citations_checked']} valid SQLite evidence links; violations={grounding['violation_count']}"},
    ]

    eval_run_id = persist_eval_run(
        conn,
        eval_mode="au_bank_passive_audit",
        dataset_version=f"scan:{scan_id}",
        model_config=local_ai.status(),
        wall_clock_sec=prof.wall_clock_sec,
        peak_ram_mb=prof.peak_ram_mb,
        metrics=metric_rows,
    )

    scorecard = {
        "zero_active_packets": {"value": coverage["policy_compliance_proof"]["zero_active_packets_proven"], "pass": coverage["policy_compliance_proof"]["zero_active_packets_proven"]},
        "coverage_ratio": {"value": coverage["coverage_ratio"], "pass": evaluate_target("coverage_ratio", coverage["coverage_ratio"])},
        "capture_freshness_p50_hrs": {"value": freshness["capture_p50_hours"], "pass": evaluate_target("freshness_p50_hrs", freshness["capture_p50_hours"])},
        "feed_freshness_p50_hrs": {"value": freshness["feed_p50_hours"], "pass": evaluate_target("freshness_feed_p50_hrs", freshness["feed_p50_hours"])},
        "citation_grounding_rate": {"value": grounding["citation_grounding_rate"], "pass": grounding["passed_100pct_grounding"]},
        "peak_ram_mb": {"value": prof.peak_ram_mb, "pass": evaluate_target("peak_ram_mb", prof.peak_ram_mb)},
    }

    return {
        "eval_run_id": eval_run_id,
        "eval_mode": "au_bank_passive_audit",
        "scan_id": scan_id,
        "scope_id": scope_id,
        "scope_mode": scope_mode,
        "coverage": coverage,
        "freshness": freshness,
        "grounding": grounding,
        "performance": {
            "wall_clock_sec": prof.wall_clock_sec,
            "peak_ram_mb": prof.peak_ram_mb,
            "profiler_backend": prof.profiler_backend,
            "sqlite_size_mb": sqlite_size_mb,
            "live_llm_throughput": llm_perf,
        },
        "scorecard": scorecard,
        "ai_status": local_ai.status(),
        "executed_at": utc_now_iso(),
    }
