"""Stage 2b — PCI DSS script inventory: hash drift across snapshots and H_SCRIPT verdicts.

A hash change alone is MONITOR. ESCALATE needs a behavioural cue. BENIGN means "no change seen
against a baseline", not "proven safe"; a first sighting of a third-party script is MONITOR.
"""
from __future__ import annotations

import json

from core.evidence_store import EvidenceError, load_cached_payload
from phase3.extract import form_access_suspected, host_of, js_urls
from phase3.model import under_any, vendor_domain


def _baseline(conn, scan_id, scope_id):
    """Latest earlier Phase 3 row per (asset, script), plus the domains each script was seen calling."""
    prior = conn.execute(
        "SELECT i.*, s.started_at FROM script_inventory i JOIN scans s ON s.scan_id=i.scan_id "
        "WHERE s.scope_id=? AND i.scan_id<>? AND s.started_at <= (SELECT started_at FROM scans WHERE scan_id=?) "
        "ORDER BY s.started_at, s.rowid", (scope_id, scan_id, scan_id)).fetchall()
    rows = {(r["asset_id"], r["script_url"]): r for r in prior}
    domains: dict[str, set] = {}
    for scan in {r["scan_id"] for r in rows.values()}:
        for v in conn.execute("SELECT vendor_domain, hop_chain_json FROM vendors WHERE scan_id=?", (scan,)):
            for hop in json.loads(v["hop_chain_json"])[:-1]:
                if hop.startswith("http"):
                    domains.setdefault(hop, set()).add(v["vendor_domain"])
    return rows, domains, {a for a, _ in rows}


def assess_scripts(conn, scan_id, scope_id, sightings, cache_dir, apexes):
    """Returns (rows, js_candidates). Sightings arrive oldest snapshot first."""
    previous, prior_domains, assets_with_baseline = _baseline(conn, scan_id, scope_id)
    grouped: dict[tuple, list] = {}
    for s in sightings:
        grouped.setdefault((s.origin_asset_id, s.url), []).append(s)
    rows, candidates = [], {}
    for key, seen in sorted(grouped.items()):
        latest, old = seen[-1], previous.get(key)
        hashes = [s.sha256 for s in seen if s.sha256]
        if old is not None and old["sha256_hash"]:
            hashes = [old["sha256_hash"], *hashes]
        changed = len(set(hashes)) > 1
        new = old is None and key[0] in assets_with_baseline
        has_baseline = old is not None or len(seen) > 1

        current = set().union(*(s.contacted for s in seen[-1:]))
        known = set(prior_domains.get(latest.url, set())).union(*(s.contacted for s in seen[:-1]))
        new_domains = current - known - {vendor_domain(host_of(latest.url))} if has_baseline else set()

        body = ""
        if latest.sha256:
            try:
                body = load_cached_payload(cache_dir, latest.sha256).decode("utf-8", "replace")
            except EvidenceError:
                pass
        if body and not latest.third_party:
            for url in js_urls(body):
                host = host_of(url)
                if host and not under_any(host, apexes):
                    candidates.setdefault(vendor_domain(host), latest.evidence_id)

        signal = "none"
        if new_domains:
            signal = "new_external_domain"
        elif latest.third_party and (changed or new) and body and form_access_suspected(body):
            signal = "form_access_suspected"

        if latest.has_sri == 1 and changed:
            verdict = "CONFLICT_UNRESOLVED"     # SRI should have blocked an altered file: evidence disagrees
        elif signal != "none":
            verdict = "ESCALATE"
        elif changed or new or (latest.third_party and not has_baseline) or latest.sha256 is None:
            verdict = "MONITOR"
        else:
            verdict = "BENIGN"
        ids = sorted({s.evidence_id for s in seen} | (set(json.loads(old["evidence_ids"])) if old is not None else set()))
        rows.append({"asset_id": key[0], "script_url": latest.url, "sha256_hash": latest.sha256,
                     "has_sri": latest.has_sri, "csp_covered": latest.csp_covered, "hash_changed": int(changed),
                     "behavior_risk_signal": signal, "h_script_verdict": verdict, "evidence_ids": ids,
                     "third_party": latest.third_party, "parent_url": latest.parent_url})
    return rows, candidates
