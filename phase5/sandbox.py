"""Sanctioned Mock Bank Sandbox & Closed-Loop Verification Demo (Scope B).

Executes exclusively under `mock_bank_sandbox` (`sandbox_operational`) on allowlisted
sandbox targets (e.g., `127.0.0.1:8080` AltoroJ / Mirage Mock Bank Twin).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from core.evidence_store import canonical_json, sha256_hex
from core.local_ai import LocalAI, load_local_ai
from core.policy_guard import complete_scan, start_scan, utc_now_iso
from phase5.config import DEFAULT_SANDBOX_TARGET, Phase5Config
from phase5.guardrail import DualScopeGuardrail
from phase5.integrations import close_remediated_deliveries
from phase5.pipeline import run_phase5


@dataclass
class MockBankState:
    target: str = DEFAULT_SANDBOX_TARGET
    patched: bool = False

    @property
    def headers(self) -> dict[str, str]:
        if not self.patched:
            return {
                "Server": "Apache-Coyote/1.1",
                "X-Powered-By": "AltoroJ-MockBank/2.0",
                "Content-Type": "text/html; charset=utf-8",
            }
        return {
            "Server": "Mirage-Hardened-Edge",
            "Content-Type": "text/html; charset=utf-8",
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self' 'sha384-9vK2xQpLmN8rT4wZ6yB1cD3eF5gH7jK9mP0qR2sT4uV6wX8yZ0aB1cD2eF3gH4'; "
                "object-src 'none'; frame-ancestors 'none'"
            ),
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }

    @property
    def jquery_version(self) -> str:
        return "3.7.1" if self.patched else "3.4.1"

    @property
    def payment_script_has_sri(self) -> bool:
        return self.patched

    @property
    def payment_script_csp_covered(self) -> bool:
        return self.patched

    @property
    def debug_endpoint_exposed(self) -> bool:
        return not self.patched


def probe_live_sandbox_http(url: str, timeout_s: float = 3.0) -> Optional[dict[str, Any]]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mirage-Sandbox-Validator/1.0"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(32768).decode("utf-8", errors="replace")
            return {"status": resp.status, "headers": hdrs, "body_snippet": body[:500]}
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def _safe_asset_id(scope_id: str, entity_type: str, canonical_key: str) -> str:
    return hashlib.sha256(f"{scope_id}:{entity_type}:{canonical_key.lower()}".encode("utf-8")).hexdigest()[:16]


def _insert_evidence(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    asset_id: Optional[str],
    source_name: str,
    source_group: str,
    source_url: str,
    excerpt: dict[str, Any],
) -> str:
    now = utc_now_iso()
    raw = canonical_json(excerpt).encode("utf-8")
    digest = sha256_hex(raw)
    ev_id = "ev_" + hashlib.sha256(f"{scan_id}:{source_name}:{source_url}:{digest}".encode("utf-8")).hexdigest()[:24]
    conn.execute(
        """
        INSERT OR IGNORE INTO evidence (
            evidence_id, scan_id, asset_id, source_name, source_group,
            source_url, source_observed_at, collected_at, raw_payload_sha256, excerpt_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (ev_id, scan_id, asset_id, source_name, source_group, source_url, now, now, digest, json.dumps(excerpt)),
    )
    return ev_id


def _clear_sandbox_scan_rows(conn: sqlite3.Connection, scan_id: str) -> None:
    conn.execute(
        "DELETE FROM integration_deliveries WHERE finding_id IN "
        "(SELECT id FROM prioritized_findings WHERE scan_id = ?)",
        (scan_id,),
    )
    for tbl in (
        "prioritized_findings",
        "owner_questions",
        "chokepoint_rankings",
        "graph_edges",
        "darkweb_mentions",
        "graph_nodes",
        "script_inventory",
        "vulnerabilities",
        "misconfigurations",
        "vendors",
        "technologies",
    ):
        conn.execute(f"DELETE FROM {tbl} WHERE scan_id = ?", (scan_id,))


def _safe_complete_scan(conn: sqlite3.Connection, scan_id: str) -> None:
    try:
        complete_scan(conn, scan_id)
    except Exception:
        conn.execute("UPDATE scans SET completed_at = ? WHERE scan_id = ?", (utc_now_iso(), scan_id))
        conn.commit()


def _seed_sandbox_scan_state(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    state: MockBankState,
    live_probe: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    scope_id = "mock_bank_sandbox"
    now = utc_now_iso()
    if not conn.execute("SELECT 1 FROM scans WHERE scan_id = ?", (scan_id,)).fetchone():
        start_scan(conn, scan_id, scope_id, replay_mode=False)

    _clear_sandbox_scan_rows(conn, scan_id)

    asset_id = _safe_asset_id(scope_id, "fqdn", state.target)
    conn.execute(
        """
        INSERT INTO assets (
            asset_id, scope_id, entity_type, canonical_key, apex_domain,
            ownership_status, environment, first_seen_at, last_seen_at
        ) VALUES (?, ?, 'fqdn', ?, ?, 'CONFIRMED_OWNED', 'prod', ?, ?)
        ON CONFLICT(asset_id) DO UPDATE SET last_seen_at = excluded.last_seen_at
        """,
        (asset_id, scope_id, state.target, state.target, now, now),
    )

    hdrs = {k.lower(): v for k, v in (live_probe["headers"] if live_probe else state.headers).items()}
    ev_http = _insert_evidence(
        conn,
        scan_id=scan_id,
        asset_id=asset_id,
        source_name="sandbox_validator",
        source_group="urlscan_render",
        source_url=f"http://{state.target}/payments/checkout",
        excerpt={"patched": state.patched, "headers": hdrs, "jquery": state.jquery_version},
    )

    j_node = f"gn_{scan_id}_journey_payments"
    a_node = f"gn_{scan_id}_asset_portal"
    conn.execute(
        "INSERT INTO graph_nodes (id, scan_id, node_type, label, journey_weight, metadata_json) "
        "VALUES (?, ?, 'BankingJourney', 'Payments_UPI', 1.0, ?)",
        (j_node, scan_id, json.dumps({"criticality": "tier1"})),
    )
    conn.execute(
        "INSERT INTO graph_nodes (id, scan_id, node_type, label, journey_weight, metadata_json) "
        "VALUES (?, ?, 'BankAsset', ?, 0.0, ?)",
        (a_node, scan_id, state.target, json.dumps({"asset_id": asset_id})),
    )
    conn.execute(
        "INSERT INTO graph_edges (id, scan_id, src_node_id, dst_node_id, edge_kind, propagation_mode, probability, evidence_ids) "
        "VALUES (?, ?, ?, ?, 'hosting', 'both', 0.95, ?)",
        (f"ge_{scan_id}_j_a", scan_id, j_node, a_node, json.dumps([ev_http])),
    )

    tech_id = f"tech_{scan_id}_jquery"
    conn.execute(
        """
        INSERT INTO technologies (
            id, scan_id, asset_id, product, cpe, purl, version, distro_tag,
            detection_source, confidence, evidence_ids
        ) VALUES (?, ?, ?, 'jQuery', ?, ?, ?, NULL, 'retirejs', 0.98, ?)
        """,
        (
            tech_id, scan_id, asset_id,
            f"cpe:2.3:a:jquery:jquery:{state.jquery_version}:*:*:*:*:*:*:*",
            f"pkg:npm/jquery@{state.jquery_version}",
            state.jquery_version,
            json.dumps([ev_http]),
        ),
    )

    v_id = f"vnd_{scan_id}_paywidget"
    conn.execute(
        """
        INSERT INTO vendors (
            id, scan_id, vendor_domain, vendor_name, tier, category,
            origin_asset_id, anchor_type, hop_chain_json, confidence, evidence_ids
        ) VALUES (?, ?, 'paywidget.sandbox.local', 'Sandbox PayWidget', 3, 'payment', ?, 'script_src', ?, 0.95, ?)
        """,
        (v_id, scan_id, asset_id, json.dumps([state.target, "paywidget.sandbox.local"]), json.dumps([ev_http])),
    )

    script_url = "https://paywidget.sandbox.local/v1/checkout.js"
    script_sha = hashlib.sha256(b"sandbox-checkout-js-v1").hexdigest()
    ev_script = _insert_evidence(
        conn, scan_id=scan_id, asset_id=asset_id,
        source_name="sandbox_validator", source_group="urlscan_render",
        source_url=script_url,
        excerpt={
            "script_url": script_url, "sha256": script_sha,
            "has_sri": state.payment_script_has_sri,
            "csp_covered": state.payment_script_csp_covered,
        },
    )
    conn.execute(
        """
        INSERT INTO script_inventory (
            id, scan_id, asset_id, vendor_id, script_url, sha256_hash,
            has_sri, csp_covered, hash_changed, behavior_risk_signal,
            h_script_verdict, evidence_ids
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            f"scr_{scan_id}_paywidget", scan_id, asset_id, v_id, script_url, script_sha,
            1 if state.payment_script_has_sri else 0,
            1 if state.payment_script_csp_covered else 0,
            0 if state.patched else 1,
            "none" if state.patched else "form_access_suspected",
            "BENIGN" if state.patched else "ESCALATE",
            json.dumps([ev_script]),
        ),
    )

    if not state.patched:
        ev_cve = _insert_evidence(
            conn, scan_id=scan_id, asset_id=asset_id,
            source_name="grype", source_group="vuln_db",
            source_url="https://nvd.nist.gov/vuln/detail/CVE-2020-11022",
            excerpt={"cve_id": "CVE-2020-11022", "product": "jQuery", "version": "3.4.1", "kev": True, "epss": 0.72},
        )
        conn.execute(
            """
            INSERT INTO vulnerabilities (
                id, scan_id, asset_id, tech_id, cve_id, grype_match_type,
                cvss_base, epss, kev, distro_backport_status, prerequisites_json,
                verdict, p_belief, p_lo, p_hi, conflict, evidence_ids
            ) VALUES (?, ?, ?, ?, 'CVE-2020-11022', 'exact-direct-match', 8.2, 0.72, 1, 'unfixed',
                      ?, 'CONFIRMED_AFFECTED', 0.94, 0.88, 0.98, 0.0, ?)
            """,
            (
                f"vuln_{scan_id}_cve_2020_11022", scan_id, asset_id, tech_id,
                json.dumps({"public_poc": True, "component": "jQuery.htmlPrefilter"}),
                json.dumps([ev_cve, ev_http]),
            ),
        )
        v_node = f"gn_{scan_id}_cve_2020_11022"
        conn.execute(
            "INSERT INTO graph_nodes (id, scan_id, node_type, label, journey_weight, metadata_json) "
            "VALUES (?, ?, 'Vulnerability', 'CVE-2020-11022', 0.0, ?)",
            (v_node, scan_id, json.dumps({"cve_id": "CVE-2020-11022"})),
        )
        conn.execute(
            "INSERT INTO graph_edges (id, scan_id, src_node_id, dst_node_id, edge_kind, propagation_mode, probability, evidence_ids) "
            "VALUES (?, ?, ?, ?, 'has_vuln', 'compromise', 0.72, ?)",
            (f"ge_{scan_id}_a_v", scan_id, a_node, v_node, json.dumps([ev_cve])),
        )
        conn.execute(
            """
            INSERT INTO chokepoint_rankings (
                id, scan_id, target_node_id, intervention_type, propagation_mode,
                baseline_loss, mitigated_loss, leverage_delta, affected_journeys_json
            ) VALUES (?, ?, ?, 'patch_cve', 'compromise', 0.82, 0.14, 0.68, ?)
            """,
            (f"cp_{scan_id}_cve", scan_id, v_node, json.dumps(["Payments_UPI"])),
        )

        if "content-security-policy" not in hdrs:
            conn.execute(
                """
                INSERT INTO misconfigurations (
                    id, scan_id, asset_id, category, scanner_source, rule_id,
                    severity, ai_triage_verdict, summary, evidence_ids, observed_at
                ) VALUES (?, ?, ?, 'http_header', 'nuclei_passive', 'missing-content-security-policy',
                          'high', 'verified_risk', 'Payment portal lacks Content-Security-Policy header.', ?, ?)
                """,
                (f"mis_{scan_id}_csp", scan_id, asset_id, json.dumps([ev_http]), now),
            )
        if "strict-transport-security" not in hdrs:
            conn.execute(
                """
                INSERT INTO misconfigurations (
                    id, scan_id, asset_id, category, scanner_source, rule_id,
                    severity, ai_triage_verdict, summary, evidence_ids, observed_at
                ) VALUES (?, ?, ?, 'http_header', 'nuclei_passive', 'missing-hsts',
                          'medium', 'verified_risk', 'Strict-Transport-Security header not set.', ?, ?)
                """,
                (f"mis_{scan_id}_hsts", scan_id, asset_id, json.dumps([ev_http]), now),
            )
        if state.debug_endpoint_exposed:
            ev_dbg = _insert_evidence(
                conn, scan_id=scan_id, asset_id=asset_id,
                source_name="sandbox_validator", source_group="urlscan_render",
                source_url=f"http://{state.target}/api/legacy/debug",
                excerpt={"route": "/api/legacy/debug", "http_status": 200, "exposed_config": True},
            )
            conn.execute(
                """
                INSERT INTO misconfigurations (
                    id, scan_id, asset_id, category, scanner_source, rule_id,
                    severity, ai_triage_verdict, summary, evidence_ids, observed_at
                ) VALUES (?, ?, ?, 'exposed_doc', 'nuclei_passive', 'exposed-legacy-debug-endpoint',
                          'critical', 'verified_risk', 'Unauthenticated /api/legacy/debug endpoint exposed on payment host.', ?, ?)
                """,
                (f"mis_{scan_id}_debug", scan_id, asset_id, json.dumps([ev_dbg]), now),
            )

    conn.commit()
    return {"scan_id": scan_id, "asset_id": asset_id, "patched": state.patched}


def run_closed_loop_demo(
    conn: sqlite3.Connection,
    *,
    target: str = DEFAULT_SANDBOX_TARGET,
    before_scan_id: str = "mock-demo-before",
    after_scan_id: str = "mock-demo-after",
    ai: Optional[LocalAI] = None,
    ai_mode: str = "auto",
    export_dir: Optional[Path] = None,
    policy_path: Optional[Path] = None,
    try_live_http: bool = False,
) -> dict[str, Any]:
    guardrail = DualScopeGuardrail(policy_path=policy_path)
    out_dir = Path(export_dir or Path("data/sandbox_demo"))
    out_dir.mkdir(parents=True, exist_ok=True)
    local_ai = ai if ai is not None else load_local_ai(mode=ai_mode)

    guardrail.enforce(
        conn,
        scan_id=before_scan_id,
        scope_id="mock_bank_sandbox",
        action_type="active_validate",
        target=target,
        module_name="phase5.sandbox",
    )

    live_before = probe_live_sandbox_http(f"http://{target}/") if try_live_http else None
    before_state = MockBankState(target=target, patched=False)
    _seed_sandbox_scan_state(conn, scan_id=before_scan_id, state=before_state, live_probe=live_before)

    before_cfg = Phase5Config(
        export_dir=out_dir / "before",
        policy_path=policy_path,
        live_dispatch=True,
        enable_llm_playbooks=True,
    )
    before_report = run_phase5(
        conn,
        before_scan_id,
        ai=local_ai,
        config=before_cfg,
        brief_path=out_dir / "before_brief.md",
    )
    _safe_complete_scan(conn, before_scan_id)

    guardrail.enforce(
        conn,
        scan_id=after_scan_id,
        scope_id="mock_bank_sandbox",
        action_type="remediate_target",
        target=target,
        module_name="phase5.sandbox",
    )
    applied_patches = [
        "Upgraded jQuery 3.4.1 -> 3.7.1 (resolved CVE-2020-11022)",
        "Pinned Subresource Integrity (SRI sha384) on paywidget.sandbox.local/v1/checkout.js",
        "Enforced strict Content-Security-Policy & HSTS max-age=31536000 headers",
        "Disabled public access to /api/legacy/debug endpoint",
    ]

    guardrail.enforce(
        conn,
        scan_id=after_scan_id,
        scope_id="mock_bank_sandbox",
        action_type="sandbox_rescan",
        target=target,
        module_name="phase5.sandbox",
    )
    after_state = MockBankState(target=target, patched=True)
    _seed_sandbox_scan_state(conn, scan_id=after_scan_id, state=after_state, live_probe=None)

    after_cfg = Phase5Config(
        export_dir=out_dir / "after",
        policy_path=policy_path,
        live_dispatch=True,
        enable_llm_playbooks=False,
    )
    after_report = run_phase5(
        conn,
        after_scan_id,
        ai=local_ai,
        config=after_cfg,
        brief_path=out_dir / "after_brief.md",
    )
    _safe_complete_scan(conn, after_scan_id)

    after_keys_remaining = {(f["finding_type"], f["title"]) for f in after_report["top_findings"]}
    remediated_ids = [
        f["id"]
        for f in before_report["top_findings"]
        if (f["finding_type"], f["title"]) not in after_keys_remaining
    ]
    closed_tickets = close_remediated_deliveries(conn, finding_ids=remediated_ids)

    before_br = float(before_report["blast_radius_index"])
    after_br = float(after_report["blast_radius_index"])
    reduction_pct = round(((before_br - after_br) / before_br * 100.0) if before_br > 0 else 0.0, 2)

    verification = {
        "scope_id": "mock_bank_sandbox",
        "scope_mode": "sandbox_operational",
        "target": target,
        "before_scan_id": before_scan_id,
        "after_scan_id": after_scan_id,
        "applied_patches": applied_patches,
        "before": {
            "total_findings": before_report["total_findings"],
            "ssvc_counts": before_report["ssvc_counts"],
            "blast_radius_index": before_br,
        },
        "after": {
            "total_findings": after_report["total_findings"],
            "ssvc_counts": after_report["ssvc_counts"],
            "blast_radius_index": after_br,
        },
        "delta": {
            "findings_remediated": len(remediated_ids),
            "act_findings_before": before_report["ssvc_counts"].get("Act", 0),
            "act_findings_after": after_report["ssvc_counts"].get("Act", 0),
            "blast_radius_reduction_pct": reduction_pct,
            "tickets_verified_closed": len(closed_tickets),
        },
        "closed_tickets": closed_tickets,
        "ai_status": before_report["ai_status"],
        "verified_at": utc_now_iso(),
    }

    (out_dir / "before_after_verification.json").write_text(
        json.dumps(verification, indent=2), encoding="utf-8"
    )
    return verification
