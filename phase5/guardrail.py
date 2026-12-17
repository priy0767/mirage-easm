"""Dual-Scope Execution Guardrail for Mirage Phase 5.

Enforces hard code-level separation backed by the signed TARGET_POLICY manifest:
  * Scope A — au_bank_real (passive_readonly):
      Permits deterministic prioritization, SSVC tiering, read-only Owner Questions,
      and offline audit exports (SARIF / CEF / compliance / simulated_readonly previews).
      HARD-BLOCKS active validation, live ticketing/SOAR pushes, remediation writes,
      and active rescans, logging every blocked attempt to `policy_audit_log`.
  * Scope B — mock_bank_sandbox (sandbox_operational):
      Unlocks active validation, live ticket dispatch, closed-loop remediation,
      and post-fix rescanning strictly on allowlisted sandbox targets.
"""
from __future__ import annotations

import inspect
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from core.policy_guard import PolicyViolation, get_guard, utc_now_iso

READONLY_ACTIONS = frozenset({
    "offline_prioritize",
    "owner_question_emit",
    "owner_question_resolve",
    "export_sarif",
    "export_cef",
    "export_compliance",
    "simulate_ticket_preview",
})

OPERATIONAL_ACTIONS = frozenset({
    "active_probe",
    "active_validate",
    "ticket_push",
    "live_ticket_push",
    "remediate_target",
    "sandbox_rescan",
})


class ScopeBoundaryViolation(PolicyViolation):
    """Raised when an operational Phase 5 action is attempted on a passive_readonly scope or unallowlisted target."""

    def __init__(self, reason: Any) -> None:
        if hasattr(reason, "decision") and hasattr(reason, "reason"):
            super().__init__(reason)
        else:
            self.decision = "BLOCKED_BY_POLICY"
            self.reason = str(reason)
            Exception.__init__(self, f"BLOCKED_BY_POLICY: {self.reason}")


@dataclass(frozen=True)
class ScopeStatus:
    scope_id: str
    scope_mode: str
    allow_active_probes: bool
    allow_live_ticketing: bool
    allowed_phases: tuple[int, ...]
    allowed_targets: tuple[str, ...]
    policy_sha256: str


def _audit_log(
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
    conn.execute(
        """
        INSERT INTO policy_audit_log
            (scan_id, phase, module_name, target, action_type, decision, timestamp, reason)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (scan_id, int(phase), module_name, target, action_type, decision, utc_now_iso(), reason),
    )
    conn.commit()


def _extract_scope_dict(guard: Any, scope_id: str) -> tuple[dict[str, Any], str]:
    """Read scope configuration and policy hash from PolicyGuard across Phase 0 versions."""
    policy_hash = (
        getattr(guard, "policy_sha256", None)
        or getattr(guard, "policy_hash", None)
        or getattr(guard, "sha256", None)
        or "0" * 64
    )
    raw_scope = None
    if hasattr(guard, "scopes") and isinstance(guard.scopes, dict):
        raw_scope = guard.scopes.get(scope_id)
    elif hasattr(guard, "policy") and isinstance(guard.policy, dict):
        raw_scope = guard.policy.get("scopes", {}).get(scope_id)
    elif hasattr(guard, "get_scope"):
        raw_scope = guard.get_scope(scope_id)

    if raw_scope is None:
        raise ScopeBoundaryViolation(f"Unknown scope_id {scope_id!r} in TARGET_POLICY manifest")

    if isinstance(raw_scope, dict):
        return raw_scope, str(policy_hash)

    return (
        {
            "mode": getattr(raw_scope, "mode", "passive_readonly"),
            "allowed_phases": list(getattr(raw_scope, "allowed_phases", ())),
            "allow_active_probes": bool(getattr(raw_scope, "allow_active_probes", False)),
            "allow_live_ticketing": bool(getattr(raw_scope, "allow_live_ticketing", False)),
            "allowed_targets": list(getattr(raw_scope, "allowed_targets", ())),
            "primary_apexes": list(getattr(raw_scope, "primary_apexes", ())),
            "legacy_apexes": list(getattr(raw_scope, "legacy_apexes", ())),
        },
        str(policy_hash),
    )


def _normalize_target_hostport(target: str) -> str:
    t = target.strip().lower()
    for prefix in ("https://", "http://"):
        if t.startswith(prefix):
            t = t[len(prefix):]
    return t.split("/", 1)[0]


class DualScopeGuardrail:
    """Hard dual-scope boundary enforcing signed TARGET_POLICY rules for Phase 5."""

    def __init__(self, policy_path: Optional[Path] = None) -> None:
        if policy_path is not None:
            sig = inspect.signature(get_guard)
            if "policy_path" in sig.parameters:
                self._guard = get_guard(policy_path=policy_path)
            else:
                self._guard = get_guard(policy_path)
        else:
            self._guard = get_guard()

    def scope_status(self, scope_id: str) -> ScopeStatus:
        cfg, p_hash = _extract_scope_dict(self._guard, scope_id)
        return ScopeStatus(
            scope_id=scope_id,
            scope_mode=str(cfg.get("mode", "passive_readonly")),
            allow_active_probes=bool(cfg.get("allow_active_probes", False)),
            allow_live_ticketing=bool(cfg.get("allow_live_ticketing", False)),
            allowed_phases=tuple(int(p) for p in cfg.get("allowed_phases", ())),
            allowed_targets=tuple(
                (f"{str(t[0]).strip().lower()}:{t[1]}" if t[1] is not None else str(t[0]).strip().lower())
                if isinstance(t, (tuple, list)) and len(t) == 2
                else _normalize_target_hostport(str(t))
                for t in cfg.get("allowed_targets", ())
            ),
            policy_sha256=p_hash,
        )

    def resolve_scan_scope(self, conn: sqlite3.Connection, scan_id: str) -> ScopeStatus:
        row = conn.execute(
            "SELECT scope_id, scope_mode FROM scans WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
        if not row:
            raise ScopeBoundaryViolation(f"Scan {scan_id!r} not found in scans table; cannot verify scope boundary")
        scope_id, db_mode = row[0], row[1]
        status = self.scope_status(scope_id)
        if status.scope_mode != db_mode:
            raise ScopeBoundaryViolation(
                f"Scope mode mismatch for scan {scan_id!r}: DB has {db_mode!r}, policy has {status.scope_mode!r}"
            )
        return status

    def enforce(
        self,
        conn: sqlite3.Connection,
        *,
        scan_id: str,
        scope_id: str,
        action_type: str,
        target: str,
        module_name: str = "phase5.guardrail",
    ) -> ScopeStatus:
        """Authorize or hard-block a Phase 5 action and write a mandatory `policy_audit_log` row."""
        status = self.scope_status(scope_id)

        if action_type in READONLY_ACTIONS:
            _audit_log(
                conn,
                scan_id=scan_id,
                phase=5,
                module_name=module_name,
                target=target,
                action_type=action_type,
                decision="ALLOWED",
                reason=f"Read-only Phase 5 operation permitted under scope_mode={status.scope_mode}",
            )
            return status

        if status.scope_mode != "sandbox_operational" or 5 not in status.allowed_phases:
            reason = (
                f"HARD-BLOCKED: action={action_type!r} forbidden on scope={scope_id!r} "
                f"(mode={status.scope_mode!r}, allowed_phases={list(status.allowed_phases)}). "
                "Real AU Bank assets are strictly locked to passive_readonly."
            )
            _audit_log(
                conn,
                scan_id=scan_id,
                phase=5,
                module_name=module_name,
                target=target,
                action_type=action_type,
                decision="BLOCKED_BY_POLICY",
                reason=reason,
            )
            raise ScopeBoundaryViolation(reason)

        if action_type in ("active_probe", "active_validate", "remediate_target", "sandbox_rescan"):
            if not status.allow_active_probes:
                reason = f"HARD-BLOCKED: allow_active_probes=false on scope={scope_id!r}"
                _audit_log(
                    conn, scan_id=scan_id, phase=5, module_name=module_name,
                    target=target, action_type=action_type,
                    decision="BLOCKED_BY_POLICY", reason=reason,
                )
                raise ScopeBoundaryViolation(reason)

            norm = _normalize_target_hostport(target)
            allowed = set(status.allowed_targets)
            allowed_hosts = {a.split(":")[0] for a in allowed}
            if norm not in allowed and norm.split(":")[0] not in allowed_hosts:
                reason = (
                    f"HARD-BLOCKED: target={target!r} (normalized={norm!r}) is not in "
                    f"sandbox allowed_targets={sorted(allowed)}"
                )
                _audit_log(
                    conn, scan_id=scan_id, phase=5, module_name=module_name,
                    target=target, action_type=action_type,
                    decision="BLOCKED_BY_POLICY", reason=reason,
                )
                raise ScopeBoundaryViolation(reason)

        elif action_type in ("ticket_push", "live_ticket_push"):
            if not status.allow_live_ticketing:
                reason = f"HARD-BLOCKED: allow_live_ticketing=false on scope={scope_id!r}"
                _audit_log(
                    conn, scan_id=scan_id, phase=5, module_name=module_name,
                    target=target, action_type=action_type,
                    decision="BLOCKED_BY_POLICY", reason=reason,
                )
                raise ScopeBoundaryViolation(reason)

        else:
            reason = f"HARD-BLOCKED: unknown Phase 5 action_type={action_type!r}"
            _audit_log(
                conn, scan_id=scan_id, phase=5, module_name=module_name,
                target=target, action_type=action_type,
                decision="BLOCKED_BY_POLICY", reason=reason,
            )
            raise ScopeBoundaryViolation(reason)

        _audit_log(
            conn,
            scan_id=scan_id,
            phase=5,
            module_name=module_name,
            target=target,
            action_type=action_type,
            decision="ALLOWED",
            reason=f"Operational Phase 5 action permitted on sandbox scope={scope_id!r}",
        )
        return status
