"""Enterprise RBAC, Guardrail #1 Scope Authorization Gate & Supplemental Schema.

Directly satisfies:
  * AU Bank Hackathon Roadmap Section 3 (Enterprise-ready: RBAC, audit trails, governance)
  * Evaluation Gate 6 (Safety & Governance: authorization enforcement, access controls)
  * Guardrail #1 (Only assess explicitly authorized organizations, domains, and IPs)
"""
from __future__ import annotations

import os
import sqlite3
from typing import Any, Optional

from core.policy_guard import utc_now_iso

# Enterprise RBAC role matrix
RBAC_ROLES: dict[str, dict[str, Any]] = {
    "CISO_READONLY": {
        "label": "CISO / Executive (Read-Only)",
        "permissions": {"read_dashboards", "read_evidence", "export_reports", "use_ai_analyst"},
        "description": "View all 6 dashboards, evidence proofs, compliance exports & AI Analyst. Blocked from triggering scans or mutations.",
    },
    "SOC_ANALYST": {
        "label": "SOC Analyst (Passive Ops)",
        "permissions": {
            "read_dashboards", "read_evidence", "export_reports", "use_ai_analyst",
            "launch_passive_scan", "resolve_owner_question", "update_vendor_status", "run_benchmarks",
        },
        "description": "Run authorized passive scans, resolve owner questions, track vendor remediation & run benchmarks. Blocked from sandbox active remediation.",
    },
    "ADMIN": {
        "label": "Security Admin (Full Sandbox + Policy)",
        "permissions": {
            "read_dashboards", "read_evidence", "export_reports", "use_ai_analyst",
            "launch_passive_scan", "resolve_owner_question", "update_vendor_status",
            "run_benchmarks", "run_sandbox_remediation", "authorize_custom_target",
        },
        "description": "Full operational control including Mock Bank sandbox closed-loop remediation & custom scope authorization. Passive-only bank guardrails remain hard-enforced.",
    },
}

DEFAULT_AUTHORIZED_DOMAINS: set[str] = {
    "au.bank.in",
    "aubank.in",
    "example.com",
    "kkbitehouse.in",
    "mockbank.local",
}

EXTRA_DDL = """
CREATE TABLE IF NOT EXISTS oss_dependencies (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  asset_id TEXT,
  ecosystem TEXT NOT NULL,
  package_name TEXT NOT NULL,
  detected_version TEXT,
  latest_version TEXT,
  is_outdated INTEGER NOT NULL DEFAULT 0,
  is_deprecated INTEGER NOT NULL DEFAULT 0,
  spdx_license TEXT,
  license_risk TEXT NOT NULL DEFAULT 'UNKNOWN',
  transitive_count INTEGER NOT NULL DEFAULT 0,
  transitive_sample_json JSON NOT NULL DEFAULT '[]',
  osv_vuln_ids_json JSON NOT NULL DEFAULT '[]',
  malicious_ids_json JSON NOT NULL DEFAULT '[]',
  detection_source TEXT NOT NULL,
  evidence_ids JSON NOT NULL DEFAULT '[]',
  observed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vendor_assessments (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  vendor_id TEXT NOT NULL,
  vendor_domain TEXT NOT NULL,
  business_criticality TEXT NOT NULL,
  vendor_cve_count INTEGER NOT NULL DEFAULT 0,
  vendor_cves_json JSON NOT NULL DEFAULT '[]',
  vendor_ioc_count INTEGER NOT NULL DEFAULT 0,
  vendor_breach_claims INTEGER NOT NULL DEFAULT 0,
  vendor_stealer_exposure INTEGER NOT NULL DEFAULT 0,
  risk_score REAL NOT NULL DEFAULT 0.0,
  remediation_status TEXT NOT NULL DEFAULT 'monitoring',
  remediation_notes TEXT,
  updated_by_role TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE(scan_id, vendor_id)
);
"""


def ensure_v5_tables(conn: sqlite3.Connection) -> None:
    """Idempotently create v5 Workstream D & E tables without touching existing Phase 0–6 tables."""
    conn.executescript(EXTRA_DDL)


def normalize_role(raw_role: Optional[str]) -> str:
    r = (raw_role or "SOC_ANALYST").strip().upper()
    return r if r in RBAC_ROLES else "CISO_READONLY"


def get_authorized_domains() -> list[str]:
    extra_raw = os.environ.get("MIRAGE_AUTHORIZED_DOMAINS", "")
    extras = {d.strip().lower() for d in extra_raw.split(",") if d.strip()}
    return sorted(DEFAULT_AUTHORIZED_DOMAINS | extras)


def log_governance_event(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    phase: int,
    module_name: str,
    target: str,
    action_type: str,
    decision: str,
    reason: str,
) -> None:
    try:
        conn.execute(
            "INSERT INTO policy_audit_log (scan_id, phase, module_name, target, action_type, decision, timestamp, reason) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, phase, module_name, target, action_type, decision, utc_now_iso(), reason[:300]),
        )
        conn.commit()
    except Exception:
        pass


class RBACDeniedError(PermissionError):
    def __init__(self, role: str, permission: str, detail: str) -> None:
        super().__init__(detail)
        self.role = role
        self.permission = permission
        self.detail = detail


def enforce_rbac(
    conn: sqlite3.Connection,
    *,
    role: Optional[str],
    permission: str,
    target: str,
    scan_id: str = "governance",
) -> str:
    """Verify RBAC permission; log every denial to SQLite `policy_audit_log` and raise RBACDeniedError."""
    norm_role = normalize_role(role)
    perms = RBAC_ROLES[norm_role]["permissions"]
    if permission not in perms:
        msg = (
            f"RBAC 403 Forbidden: role '{norm_role}' lacks permission '{permission}' for '{target}'. "
            f"Switch to SOC_ANALYST or ADMIN to perform this operation."
        )
        log_governance_event(
            conn,
            scan_id=scan_id,
            phase=0,
            module_name="rbac_guard",
            target=target,
            action_type="rbac_denied",
            decision="BLOCKED_BY_POLICY",
            reason=msg,
        )
        raise RBACDeniedError(norm_role, permission, msg)
    return norm_role


class ScopeAuthorizationError(PermissionError):
    pass


def enforce_target_authorization(
    conn: sqlite3.Connection,
    *,
    domain: str,
    apex: str,
    role: str,
    authorized_attestation: bool,
    allow_custom_authorized: bool = False,
    scan_id: str = "governance",
) -> None:
    """Enforce Guardrail #1: only explicitly authorized domains may be assessed."""
    allowlist = set(get_authorized_domains())
    is_allowlisted = (domain in allowlist) or (apex in allowlist) or any(domain.endswith("." + a) for a in allowlist)

    if not authorized_attestation:
        msg = (
            f"Guardrail #1 Blocked: explicit passive-assessment authorization attestation is required before scanning '{domain}'."
        )
        log_governance_event(
            conn, scan_id=scan_id, phase=0, module_name="scope_authorization_guard",
            target=domain, action_type="scope_authorization", decision="BLOCKED_BY_POLICY", reason=msg,
        )
        raise ScopeAuthorizationError(msg)

    if not is_allowlisted:
        if not allow_custom_authorized or "authorize_custom_target" not in RBAC_ROLES[role]["permissions"]:
            msg = (
                f"Guardrail #1 Blocked: '{domain}' is outside the competition authorized allowlist "
                f"({', '.join(sorted(allowlist))}). Only ADMIN with explicit custom-scope authorization may assess non-allowlisted domains."
            )
            log_governance_event(
                conn, scan_id=scan_id, phase=0, module_name="scope_authorization_guard",
                target=domain, action_type="scope_authorization", decision="BLOCKED_BY_POLICY", reason=msg,
            )
            raise ScopeAuthorizationError(msg)

    log_governance_event(
        conn, scan_id=scan_id, phase=0, module_name="scope_authorization_guard",
        target=domain, action_type="scope_authorization", decision="ALLOWED",
        reason=f"Authorized passive-only scope approved by role={role} (allowlisted={is_allowlisted}, attested={authorized_attestation})",
    )
