"""Phase 3 orchestrator: collect (audited, evidence-recorded) -> classify -> graph -> risk -> persist."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Optional

import networkx as nx

from core.belief_engine import Signal, combine
from core.evidence_store import canonical_json, require_evidence, to_iso_utc, utc_now_iso
from core.local_ai import LocalAI, load_local_ai
from core.policy_guard import PolicyGuard, check_and_log, get_guard
from db import PROJECT_ROOT
from phase3 import classify
from phase3.brief import write_brief
from phase3.extract import extract, host_of
from phase3.mapper import expand_fourth_party, map_bank_dns
from phase3.model import Assumptions, under_any, vendor_domain
from phase3.passive import Collector
from phase3.risk import Cascade, Edge
from phase3.scripts import assess_scripts

PHASE = 3
_OWN_RULES = ("dangling_cname", "dangling_cname_takeover", "takeover_fingerprint_match")
_MODES = {"hosting": "outage", "dns": "outage", "cdn": "outage", "api_call": "outage", "authentication": "both",
          "script_execution": "compromise", "data_flow": "compromise", "has_vuln": "compromise"}


@dataclass
class Phase3Report:
    scan_id: str
    counts: dict = field(default_factory=dict)
    skipped: dict = field(default_factory=dict)
    loss: dict = field(default_factory=dict)
    method: dict = field(default_factory=dict)
    chokepoints: list = field(default_factory=list)
    concentration: list = field(default_factory=list)
    unverified_candidates: list = field(default_factory=list)
    txt_account_hints: list = field(default_factory=list)
    degraded_ai: list = field(default_factory=list)
    assumptions: dict = field(default_factory=dict)
    brief: str = ""

    def to_dict(self):
        return asdict(self)


def _id(prefix: str, *parts) -> str:
    return f"{prefix}_" + hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()[:20]


def run_phase3(conn, scan_id: str, *, input_scan_ids=None, cache_dir=None, ai: Optional[LocalAI] = None,
               resolver=None, ripestat=None, guard: Optional[PolicyGuard] = None,
               assumptions: Optional[Assumptions] = None, now=None) -> Phase3Report:
    guard, ai, a = guard or get_guard(), ai or load_local_ai(), assumptions or Assumptions()
    cache_dir = cache_dir or PROJECT_ROOT / "data" / "replay_cache"
    scan = conn.execute("SELECT * FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
    if scan is None:
        raise ValueError(f"unknown scan_id {scan_id!r}; create it with core.policy_guard.start_scan")
    scope = guard.scope(scan["scope_id"])
    check_and_log(conn, scan_id, PHASE, "phase3", scope.scope_id, "offline_scan", guard=guard, raise_on_block=True)
    inputs = list(dict.fromkeys(input_scan_ids or [scan_id]))
    now = now or _when(scan["started_at"])    # age decay is relative to the scan, so re-runs match
    apexes = scope.apexes or tuple(sorted({host for host, _ in scope.allowed_targets}))
    report = Phase3Report(scan_id, degraded_ai=list(ai.degraded) + (["mock_ai"] if ai.is_mock else []))

    # -- origin anchors: only inventory hosts under the scope apexes may anchor anything
    assets = {r["canonical_key"]: r for r in conn.execute(
        "SELECT * FROM assets WHERE scope_id=? AND entity_type='fqdn' AND ownership_status IN "
        "('CONFIRMED_OWNED','SHADOW_CANDIDATE')", (scope.scope_id,)) if under_any(r["canonical_key"], apexes)}
    by_id = {r["asset_id"]: r for r in assets.values()}

    # -- stages 1 and 2: collection (commits evidence and audit rows as it goes)
    ex = extract(conn, inputs, cache_dir, apexes, assets)
    col = Collector(conn, scan_id, inputs, replay=bool(scan["replay_mode"]), cache_dir=cache_dir, guard=guard,
                    resolver=resolver, ripestat=ripestat)
    dns_obs, findings, report.txt_account_hints = map_bank_dns(col, assets, apexes, ex.doms)
    observations = ex.observations + dns_obs
    observations += expand_fourth_party(col, observations, apexes)
    script_rows, candidates = assess_scripts(conn, scan_id, scope.scope_id, ex.scripts, cache_dir, apexes)

    # -- stage 3: vendor register
    register: dict[tuple, list] = {}
    for o in observations:
        register.setdefault((vendor_domain(o.host), o.origin_asset_id, o.anchor_type, o.tier), []).append(o)
    domains: dict[str, list] = {}
    for (domain, *_), seen in register.items():
        domains.setdefault(domain, []).extend(seen)
    roles = {}
    for domain, seen in sorted(domains.items()):
        name, category = classify.vendor_role(ai, domain, [" > ".join(o.hop_chain) for o in seen],
                                              sorted({o.evidence_id for o in seen}))
        holder = next((o.holder for o in seen if o.holder), None)
        roles[domain] = (holder if name == domain and holder else name, category)
    report.unverified_candidates = classify.filter_candidates(ai, sorted(set(candidates) - set(domains)), apexes)

    def confidence(seen) -> float:
        signals = [Signal(o.group, a.llr_runtime if o.group == "urlscan_render" else a.llr_dns, o.evidence_id,
                          _when(o.observed_at)) for o in seen]
        return combine(signals, 0.5, now=now).p_belief

    # -- stage 4: typed graph
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}
    seeds: dict[str, dict] = {}

    def node(kind, key, label, *, weight=0.0, **meta):
        nid = _id("n", scan_id, kind, key)
        nodes.setdefault(nid, {"type": kind, "label": label, "weight": weight, "meta": meta})
        return nid

    def edge(src, dst, kind, p, ids, redundancy=None):
        if src == dst:
            return
        e = edges.setdefault((src, dst, kind), {"p": 0.0, "ids": set(), "red": redundancy})
        e["p"] = max(e["p"], min(1.0, p))
        e["ids"].update(ids)

    def asset_node(asset):
        return node("BankAsset", asset["asset_id"], asset["canonical_key"], asset_id=asset["asset_id"],
                    ownership=asset["ownership_status"])

    tier_of = {d: min(o.tier for o in seen) for d, seen in domains.items()}

    def provider_node(domain):
        third = tier_of.get(domain, 4) == 3
        nid = node("ThirdPartyVendor" if third else "FourthPartyProvider", domain, domain,
                   name=roles.get(domain, (domain,))[0], category=roles.get(domain, ("", "saas"))[1])
        seeds[nid] = {"outage": a.outage_third if third else a.outage_fourth, "compromise": a.compromise_vendor}
        return nid

    scripts = {(r["asset_id"], r["script_url"]): r for r in script_rows}

    def script_node(asset_id, url):
        row = scripts[(asset_id, url)]
        nid = node("ExternalScript", f"{asset_id}|{url}", url, verdict=row["h_script_verdict"],
                   third_party=row["third_party"], has_sri=row["has_sri"], csp_covered=row["csp_covered"])
        seeds[nid] = {"compromise": a.script_compromise[row["h_script_verdict"]]}
        return nid

    for (asset_id, url), row in scripts.items():
        asset, parent = by_id[asset_id], row["parent_url"]
        src = script_node(asset_id, parent) if parent and (asset_id, parent) in scripts else asset_node(asset)
        edge(src, script_node(asset_id, url), "script_execution", a.ownership_p[asset["ownership_status"]],
             row["evidence_ids"])

    for o in observations:
        if not o.kind:
            continue
        domain, asset = vendor_domain(o.host), by_id[o.origin_asset_id]
        p_own, p_k = a.ownership_p[asset["ownership_status"]], confidence([o])
        dst = provider_node(domain)
        redundancy = o.redundancy
        if o.script_url and (o.origin_asset_id, o.script_url) in scripts:
            src, p = script_node(o.origin_asset_id, o.script_url), p_k      # vendor behind the script
        elif o.tier == 4 and o.src_host and not under_any(o.src_host, apexes):
            src, p = provider_node(vendor_domain(o.src_host)), p_k
        else:
            src, p = asset_node(asset), p_own * p_k                          # p_eff = p_own * p_k
        edge(src, dst, o.kind, p, [o.evidence_id], redundancy)

    # Phase 2 results become vulnerability nodes
    marks = ",".join("?" * len(inputs))
    for v in conn.execute(f"SELECT * FROM vulnerabilities WHERE scan_id IN ({marks}) AND verdict IN "
                          "('CONFIRMED_AFFECTED','POSSIBLE','CONFLICT_UNRESOLVED')", inputs):
        asset = by_id.get(v["asset_id"])
        if asset is None:
            continue
        nid = node("Vulnerability", v["id"], v["cve_id"], source_id=v["id"], verdict=v["verdict"])
        exploit = v["epss"] if v["epss"] is not None else a.vuln_no_epss
        seeds[nid] = {"compromise": max(exploit, a.vuln_kev_floor) if v["kev"] else exploit}
        edge(asset_node(asset), nid, "has_vuln", a.ownership_p[asset["ownership_status"]] * v["p_belief"],
             json.loads(v["evidence_ids"]))
    stored = [dict(m) for m in conn.execute(
        f"SELECT * FROM misconfigurations WHERE scan_id IN ({marks}) AND severity IN ('high','critical','HIGH','CRITICAL') "
        f"AND COALESCE(ai_triage_verdict,'')<>'likely_fp' AND rule_id NOT IN (?,?,?)", [*inputs, *_OWN_RULES])]
    for f in findings:
        stored.append({**f, "id": _id("mc", scan_id, f["asset_id"], f["rule_id"], f["summary"]),
                       "evidence_ids": json.dumps(sorted(set(f["evidence_ids"])))})
    for m in stored:
        asset = by_id.get(m["asset_id"])
        if asset is None or m["severity"].lower() not in ("high", "critical"):
            continue
        nid = node("Vulnerability", m["id"], m["rule_id"], source_id=m["id"], verdict="MISCONFIGURATION")
        seeds[nid] = {"compromise": a.takeover if m["rule_id"] == "dangling_cname_takeover" else a.misconfig_high}
        edge(asset_node(asset), nid, "has_vuln", a.ownership_p[asset["ownership_status"]], json.loads(m["evidence_ids"]))

    # journey bindings
    journeys: dict[str, float] = {}
    bound, unbound = 0, 0
    for host, asset in sorted(assets.items()):
        nid = _id("n", scan_id, "BankAsset", asset["asset_id"])
        if nid not in nodes:
            continue
        ids = [r[0] for r in conn.execute(
            f"SELECT evidence_id FROM evidence WHERE asset_id=? AND scan_id IN ({marks},?) ORDER BY evidence_id LIMIT 3",
            [asset["asset_id"], *inputs, scan_id])]
        if not ids:
            ids = sorted({i for (s, _, _), e in edges.items() if s == nid for i in e["ids"]})[:3]
        routes = [r[0] for r in conn.execute(f"SELECT route FROM apis WHERE asset_id=? AND scan_id IN ({marks})",
                                             [asset["asset_id"], *inputs])]
        tags = classify.journeys_for(ai, asset, routes, ids)
        bound, unbound = bound + bool(tags), unbound + (not tags)
        for tag in tags:
            jid = node("BankingJourney", tag, tag, weight=a.journey_weights[tag])
            journeys[jid] = a.journey_weights[tag]
            edge(jid, nid, "hosting", 1.0, ids)
            edges[(jid, nid, "hosting")]["mode"] = "both"

    # -- stage 5: deterministic risk
    edge_list = []
    for (src, dst, kind), e in sorted(edges.items()):
        mode = e.get("mode", _MODES[kind])
        e.update(mode=mode, id=_id("e", scan_id, src, dst, kind))
        red = f"{src}:{e['red']}" if e["red"] else None
        if red:
            nodes[src]["meta"].setdefault("redundancy_groups", {}).setdefault(e["red"], []).append(e["id"])
        edge_list.append(Edge(e["id"], src, dst, e["p"],
                              frozenset({"outage", "compromise"}) if mode == "both" else frozenset({mode}), red))
    cascade = Cascade(edge_list, seeds, journeys, exact_limit=a.exact_limit, samples=a.mc_samples, seed=a.mc_seed)

    node_ids: dict[str, set] = {}
    for (src, dst, _), e in edges.items():
        node_ids.setdefault(src, set()).update(e["ids"])
        node_ids.setdefault(dst, set()).update(e["ids"])

    rankings = []
    for mode in ("outage", "compromise"):
        report.method[mode] = cascade.method(mode)
        base = cascade.journey_probabilities(mode)
        report.loss[mode] = cascade.loss(base)
        graph = cascade.graph(mode)
        for nid in sorted(graph.nodes):
            info, meta = nodes[nid], nodes[nid]["meta"]
            options = []
            if info["type"] in ("ThirdPartyVendor", "FourthPartyProvider"):
                up = sorted(nodes[n]["label"] for n in nx.ancestors(graph, nid) if n in journeys)
                if len(up) >= 2:
                    alone = sorted(nodes[j]["label"] for j in cascade.single_point(mode, nid))
                    meta.setdefault("concentration", {})[mode] = {"upstream_of": up, "single_point_for": alone}
                    report.concentration.append({"provider": info["label"], "tier": tier_of.get(info["label"], 4),
                                                 "mode": mode, "journeys": up, "single_point_for": alone,
                                                 "evidence_ids": sorted(node_ids.get(nid, []))[:6]})
                if mode == "outage":
                    incoming = {d["edge"].id: 1 - a.failover_effect for _, _, d in graph.in_edges(nid, data=True)}
                    options.append(("provider_failover", {"edge_scale": incoming}))
            elif mode == "compromise" and info["type"] == "ExternalScript" and meta["third_party"] \
                    and not (meta["has_sri"] == 1 and meta["csp_covered"] == 1):
                own = {d["edge"].id: 1 - a.csp_sri_effect for _, _, d in graph.out_edges(nid, data=True)}
                options.append(("csp_sri_lock", {"edge_scale": own, "seed_scale": {nid: 1 - a.csp_sri_effect}}))
            elif mode == "compromise" and info["type"] == "Vulnerability":
                options.append(("patch_cve", {"seed_scale": {nid: 0.0}}))
            if info["type"] == "BankAsset" and meta["ownership"] == "SHADOW_CANDIDATE":
                touching = [*graph.in_edges(nid, data=True), *graph.out_edges(nid, data=True)]
                options.append(("remove_shadow_asset", {"edge_scale": {d["edge"].id: 0.0 for _, _, d in touching}}))
            for intervention, kwargs in options:
                before, after, affected = cascade.leverage(mode, baseline=base, **kwargs)
                if before - after > 1e-12:
                    rankings.append((nid, intervention, mode, before, after, sorted(nodes[j]["label"] for j in affected)))
    report.concentration.sort(key=lambda c: (-len(c["single_point_for"]), c["mode"], c["provider"]))
    rankings.sort(key=lambda r: (-(r[3] - r[4]), r[2], nodes[r[0]]["label"], r[1]))
    report.chokepoints = [{"target": nodes[n]["label"], "intervention": i, "mode": m, "leverage": b - c,
                           "journeys": j, "evidence_ids": sorted(node_ids.get(n, []))[:6]}
                          for n, i, m, b, c, j in rankings]

    # -- persist atomically; re-running a scan replaces its Phase 3 rows
    with conn:
        for table in ("chokepoint_rankings", "graph_edges", "graph_nodes", "script_inventory", "vendors"):
            conn.execute(f"DELETE FROM {table} WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM misconfigurations WHERE scan_id=? AND rule_id IN (?,?,?)", (scan_id, *_OWN_RULES))
        for m in stored:
            if m.get("rule_id") in _OWN_RULES:
                require_evidence(conn, json.loads(m["evidence_ids"]))
                conn.execute("INSERT OR IGNORE INTO misconfigurations (id,scan_id,asset_id,category,scanner_source,rule_id,"
                             "severity,summary,evidence_ids,observed_at) VALUES (?,?,?,'dns_email','dns_tls_rules',?,?,?,?,?)",
                             (m["id"], scan_id, m["asset_id"], m["rule_id"], m["severity"], m["summary"],
                              m["evidence_ids"], utc_now_iso()))
        vendor_ids = {}
        for (domain, asset_id, anchor, tier), seen in sorted(register.items()):
            ids = require_evidence(conn, sorted({o.evidence_id for o in seen}))
            vid = _id("v", scan_id, domain, asset_id, anchor, tier)
            chain = min((o.hop_chain for o in seen), key=lambda c: (len(c), c))
            vendor_ids.setdefault((domain, asset_id), vid)
            conn.execute("INSERT INTO vendors VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                         (vid, scan_id, domain, roles[domain][0], tier, roles[domain][1], asset_id, anchor,
                          canonical_json(list(chain)), confidence(seen), canonical_json(ids)))
        for r in script_rows:
            host = host_of(r["script_url"])
            vid = vendor_ids.get((vendor_domain(host), r["asset_id"])) if r["third_party"] else None
            conn.execute("INSERT INTO script_inventory VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                         (_id("s", scan_id, r["asset_id"], r["script_url"]), scan_id, r["asset_id"], vid, r["script_url"],
                          r["sha256_hash"], r["has_sri"], r["csp_covered"], r["hash_changed"], r["behavior_risk_signal"],
                          r["h_script_verdict"], canonical_json(require_evidence(conn, r["evidence_ids"]))))
        for nid, n in nodes.items():
            conn.execute("INSERT INTO graph_nodes VALUES (?,?,?,?,?,?)",
                         (nid, scan_id, n["type"], n["label"], n["weight"],
                          canonical_json({**n["meta"], "seed": seeds.get(nid, {})})))
        for (src, dst, kind), e in sorted(edges.items()):
            conn.execute("INSERT INTO graph_edges VALUES (?,?,?,?,?,?,?,?)",
                         (e["id"], scan_id, src, dst, kind, e["mode"], e["p"],
                          canonical_json(require_evidence(conn, sorted(e["ids"])))))
        for nid, intervention, mode, before, after, affected in rankings:
            conn.execute("INSERT INTO chokepoint_rankings VALUES (?,?,?,?,?,?,?,?,?)",
                         (_id("c", scan_id, nid, intervention, mode), scan_id, nid, intervention, mode, before, after,
                          before - after, canonical_json(affected)))

    report.counts = {"vendors": len(register), "vendor_domains": len(domains), "scripts": len(script_rows),
                     "nodes": len(nodes), "edges": len(edges), "chokepoints": len(rankings),
                     "new_findings": len(findings), "assets_bound_to_journeys": bound}
    report.skipped = {**ex.skipped, "assets_without_journey": unbound, "lookups_blocked": col.blocked,
                      "lookup_errors": col.errors, "replay_misses": col.replay_misses}
    report.assumptions = {k: (dict(v) if hasattr(v, "items") else v) for k, v in vars(a).items()}
    report.brief = write_brief(ai, {"loss": report.loss, "method": report.method, "chokepoints": report.chokepoints,
                                    "concentration": report.concentration})
    return report


def _when(value):
    from datetime import datetime
    try:
        iso = to_iso_utc(value)
    except ValueError:
        return None
    return datetime.fromisoformat(iso.replace("Z", "+00:00")) if iso else None
