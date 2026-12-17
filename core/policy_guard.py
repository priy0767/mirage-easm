"""core/policy_guard.py — Dual-Scope execution boundary (Phase 0 §1).

Every connector, scanner and integration calls :func:`check_and_log` *before* it
does anything outbound. The decision is written to ``policy_audit_log`` (allowed
or blocked) and returned as a :class:`PolicyDecision`.

    from core.policy_guard import check_and_log, start_scan

    scan_id = start_scan(conn, "scan-001", "au_bank_real")
    d = check_and_log(conn, scan_id, 1, "certspotter", "au.bank.in", "passive_query")
    if not d:                       # PolicyDecision is falsy when blocked
        return
    ...
    check_and_log(conn, scan_id, 2, "nuclei", "https://au.bank.in", "active_probe",
                  raise_on_block=True)          # -> PolicyViolation, logged as BLOCKED_BY_POLICY

Rules (evaluated in this order, first failure blocks):
  1. Unknown scope / unknown action_type / scan-scope mismatch      -> blocked
  2. Phase not in the scope's ``allowed_phases``                    -> blocked
  3. active_probe or ticket_push aimed at au.bank.in / aubank.in
     (or any subdomain), *whatever scope the caller claims*         -> blocked (hard lock)
  4. active_probe / ticket_push when the scope forbids it           -> blocked
  5. active_probe / ticket_push on a target that is not in the
     scope's ``allowed_targets`` allowlist (or not host-shaped)     -> blocked
  6. Otherwise                                                      -> allowed

Fail-closed: if the audit row cannot be written, :class:`PolicyAuditError` is
raised and the caller must not proceed ("no audit, no action").

Integrity: the policy file is hashed (SHA-256) for ``scans.policy_hash``; if
``MIRAGE_POLICY_HMAC_KEY`` is set, a detached HMAC-SHA256 signature
(``target_policy.json.sig``) must verify before the policy is loaded. Regardless
of signing, loader invariants keep the real bank permanently passive_readonly.

CLI:   python -m core.policy_guard sign|verify|show [--policy PATH]
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import hmac
import json
import logging
import os
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import urlsplit

from core.identity import (
    BANK_APEXES,
    IdentityError,
    is_under,
    normalize_hostname,
    split_host_port,
)

log = logging.getLogger("mirage.policy_guard")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = PROJECT_ROOT / "config" / "target_policy.json"
POLICY_KEY_ENV = "MIRAGE_POLICY_HMAC_KEY"

ALLOWED = "ALLOWED"
BLOCKED = "BLOCKED_BY_POLICY"

PASSIVE_ACTIONS = frozenset({"passive_query", "offline_scan"})
ACTIVE_ACTIONS = frozenset({"active_probe", "ticket_push"})
ALL_ACTIONS = PASSIVE_ACTIONS | ACTIVE_ACTIONS

REAL_BANK_SCOPE = "au_bank_real"
SANDBOX_SCOPE = "mock_bank_sandbox"

# Invariants that hold no matter what the JSON file says.
_LOCKED_APEXES = frozenset(BANK_APEXES)
_MAX_TARGET_LOG_CHARS = 2048


class PolicyIntegrityError(RuntimeError):
    """The policy file is malformed, tampered with, or violates a hard invariant."""


class PolicyViolation(PermissionError):
    """Raised by check_and_log(..., raise_on_block=True) when an action is blocked."""

    def __init__(self, decision: "PolicyDecision") -> None:
        super().__init__(f"{decision.decision}: {decision.reason}")
        self.decision = decision


class PolicyAuditError(RuntimeError):
    """The decision could not be persisted to policy_audit_log; the action must not proceed."""


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    decision: str            # ALLOWED | BLOCKED_BY_POLICY
    reason: str
    scope_id: Optional[str]
    audit_id: Optional[int]

    def __bool__(self) -> bool:  # `if not check_and_log(...): return`
        return self.allowed

    def raise_if_blocked(self) -> "PolicyDecision":
        if not self.allowed:
            raise PolicyViolation(self)
        return self


@dataclass(frozen=True)
class ScopePolicy:
    scope_id: str
    mode: str
    allowed_phases: frozenset[int]
    allow_active_probes: bool
    allow_live_ticketing: bool
    primary_apexes: tuple[str, ...]
    legacy_apexes: tuple[str, ...]
    org_selectors: tuple[str, ...]
    banned_bare_selectors: tuple[str, ...]
    max_passive_vendor_hops: Optional[int]
    allowed_targets: tuple[tuple[str, Optional[int]], ...]  # (host, port|None)

    @property
    def apexes(self) -> tuple[str, ...]:
        return self.primary_apexes + self.legacy_apexes

    def target_allowlisted(self, host: str, port: Optional[int]) -> bool:
        """Entries without a port match only default ports; entries with a port match exactly."""
        return (host, port) in self.allowed_targets


# --------------------------------------------------------------------------- helpers


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def policy_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sign_policy_bytes(raw: bytes, key: bytes) -> str:
    return hmac.new(key, raw, hashlib.sha256).hexdigest()


def verify_policy_signature(raw: bytes, signature_hex: str, key: bytes) -> bool:
    return hmac.compare_digest(sign_policy_bytes(raw, key), signature_hex.strip().lower())


def _safe_target(target: Any) -> str:
    """Redact credentials / query strings before a target is written to the audit log."""
    text = str(target)
    if "://" in text:
        try:
            p = urlsplit(text)
            host = p.hostname or ""
            netloc = f"[{host}]" if ":" in host else host
            if p.port:
                netloc += f":{p.port}"
            text = f"{p.scheme}://{netloc}{p.path}" + ("?<redacted>" if p.query else "")
        except ValueError:
            text = text.split("?", 1)[0]
    return text[:_MAX_TARGET_LOG_CHARS]


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise PolicyIntegrityError(msg)


def _parse_scope(scope_id: str, raw: Mapping[str, Any]) -> ScopePolicy:
    _require(isinstance(raw, Mapping), f"scope '{scope_id}' must be an object")
    for key in ("mode", "allowed_phases", "allow_active_probes", "allow_live_ticketing"):
        _require(key in raw, f"scope '{scope_id}' is missing '{key}'")
    phases = raw["allowed_phases"]
    _require(
        isinstance(phases, list) and all(isinstance(p, int) and not isinstance(p, bool) and 0 <= p <= 6 for p in phases),
        f"scope '{scope_id}': allowed_phases must be a list of ints in 0..6",
    )
    for flag in ("allow_active_probes", "allow_live_ticketing"):
        _require(isinstance(raw[flag], bool), f"scope '{scope_id}': {flag} must be a boolean")

    def _apexes(key: str) -> tuple[str, ...]:
        try:
            return tuple(normalize_hostname(x) for x in raw.get(key, []))
        except IdentityError as exc:
            raise PolicyIntegrityError(f"scope '{scope_id}': bad value in {key}: {exc}") from exc

    targets: list[tuple[str, Optional[int]]] = []
    for entry in raw.get("allowed_targets", []):
        try:
            targets.append(split_host_port(entry))
        except IdentityError as exc:
            raise PolicyIntegrityError(f"scope '{scope_id}': bad allowed_targets entry {entry!r}: {exc}") from exc

    hops = raw.get("max_passive_vendor_hops")
    _require(hops is None or (isinstance(hops, int) and not isinstance(hops, bool) and hops >= 0),
             f"scope '{scope_id}': max_passive_vendor_hops must be a non-negative int")
    return ScopePolicy(
        scope_id=scope_id,
        mode=str(raw["mode"]),
        allowed_phases=frozenset(phases),
        allow_active_probes=raw["allow_active_probes"],
        allow_live_ticketing=raw["allow_live_ticketing"],
        primary_apexes=_apexes("primary_apexes"),
        legacy_apexes=_apexes("legacy_apexes"),
        org_selectors=tuple(str(s) for s in raw.get("org_selectors", [])),
        banned_bare_selectors=tuple(str(s) for s in raw.get("banned_bare_selectors", [])),
        max_passive_vendor_hops=hops,
        allowed_targets=tuple(targets),
    )


# --------------------------------------------------------------------------- guard


class PolicyGuard:
    """Immutable view of a validated target_policy.json."""

    def __init__(self, policy: Mapping[str, Any], *, policy_hash: str, signature_verified: bool = False) -> None:
        _require(isinstance(policy, Mapping) and isinstance(policy.get("scopes"), Mapping),
                 "policy must be an object with a 'scopes' object")
        self.policy_version = str(policy.get("policy_version", "unknown"))
        self.policy_hash = policy_hash
        self.signature_verified = signature_verified
        self._scopes: dict[str, ScopePolicy] = {
            sid: _parse_scope(sid, body) for sid, body in policy["scopes"].items()
        }
        self._check_invariants()

    # -- construction ---------------------------------------------------------

    @classmethod
    def from_file(
        cls,
        path: Path | str = DEFAULT_POLICY_PATH,
        *,
        hmac_key: Optional[bytes] = None,
        signature_path: Optional[Path | str] = None,
    ) -> "PolicyGuard":
        path = Path(path)
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise PolicyIntegrityError(f"cannot read policy file {path}: {exc}") from exc
        if hmac_key is None and os.environ.get(POLICY_KEY_ENV):
            hmac_key = os.environ[POLICY_KEY_ENV].encode("utf-8")
        verified = False
        if hmac_key is not None:
            sig_path = Path(signature_path) if signature_path else path.with_name(path.name + ".sig")
            try:
                signature = sig_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise PolicyIntegrityError(f"policy signature required but unreadable ({sig_path}): {exc}") from exc
            if not verify_policy_signature(raw, signature, hmac_key):
                raise PolicyIntegrityError(f"policy signature mismatch for {path}: file was modified or signed with another key")
            verified = True
        else:
            log.warning("target_policy.json signature NOT verified (set %s to enforce signing)", POLICY_KEY_ENV)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PolicyIntegrityError(f"policy file is not valid JSON: {exc}") from exc
        return cls(doc, policy_hash=policy_sha256(raw), signature_verified=verified)

    def _check_invariants(self) -> None:
        real = self._scopes.get(REAL_BANK_SCOPE)
        sandbox = self._scopes.get(SANDBOX_SCOPE)
        _require(real is not None, f"policy must define scope '{REAL_BANK_SCOPE}'")
        _require(sandbox is not None, f"policy must define scope '{SANDBOX_SCOPE}'")
        _require(real.mode == "passive_readonly", f"'{REAL_BANK_SCOPE}' must stay passive_readonly")
        _require(not real.allow_active_probes, f"'{REAL_BANK_SCOPE}' must not allow active probes")
        _require(not real.allow_live_ticketing, f"'{REAL_BANK_SCOPE}' must not allow live ticketing")
        _require(sandbox.mode == "sandbox_operational", f"'{SANDBOX_SCOPE}' must be sandbox_operational")
        _require(_LOCKED_APEXES <= set(real.apexes),
                 f"'{REAL_BANK_SCOPE}' must list {sorted(_LOCKED_APEXES)} as primary/legacy apexes")
        for host, _port in sandbox.allowed_targets:
            _require(not self._is_real_bank_host(host),
                     f"sandbox allowlist must never contain real-bank host '{host}'")

    # -- queries --------------------------------------------------------------

    @property
    def scopes(self) -> Mapping[str, ScopePolicy]:
        return dict(self._scopes)

    def scope(self, scope_id: str) -> ScopePolicy:
        try:
            return self._scopes[scope_id]
        except KeyError:
            raise PolicyIntegrityError(f"unknown scope '{scope_id}'") from None

    @property
    def real_bank_apexes(self) -> tuple[str, ...]:
        return self._scopes[REAL_BANK_SCOPE].apexes

    def _is_real_bank_host(self, host: str) -> bool:
        apexes = set(self.real_bank_apexes) | _LOCKED_APEXES
        return any(is_under(host, a) for a in apexes)

    def is_real_bank_target(self, target: str) -> bool:
        """True if ``target`` (host, host:port or URL) is au.bank.in / aubank.in or a subdomain."""
        try:
            host, _ = split_host_port(target)
        except IdentityError:
            return False
        return self._is_real_bank_host(host)

    def is_selector_allowed(self, selector: str, *, extra_allowed: Iterable[str] = ()) -> bool:
        """Negative-selector filter for CTI / dark-web queries (Phase 0 §2).

        Bare ``AU`` / ``au`` / ``AUB`` (any case) is always rejected. Otherwise the
        selector must be a configured org selector, a seed apex (or subdomain of
        one), or in ``extra_allowed`` (e.g. Phase 3 vendor apexes).
        """
        scope = self._scopes[REAL_BANK_SCOPE]
        text = " ".join(str(selector).split())
        low = text.lower()
        if not low or low in {b.lower() for b in scope.banned_bare_selectors}:
            return False
        if low in {s.lower() for s in scope.org_selectors}:
            return True
        allowed_domains = list(scope.apexes)
        for extra in extra_allowed:
            try:
                allowed_domains.append(normalize_hostname(extra))
            except IdentityError:
                if low == " ".join(str(extra).split()).lower():
                    return True
        try:
            host, _ = split_host_port(text)
        except IdentityError:
            return False
        return any(is_under(host, d) for d in allowed_domains)

    # -- the decision ---------------------------------------------------------

    def evaluate(self, scope_id: str, phase: int, target: str, action_type: str) -> tuple[bool, str]:
        """Pure policy decision (no I/O): returns ``(allowed, reason)``."""
        scope = self._scopes.get(scope_id)
        if scope is None:
            return False, f"unknown scope '{scope_id}'"
        if action_type not in ALL_ACTIONS:
            return False, f"unknown action_type '{action_type}'"
        if isinstance(phase, bool) or not isinstance(phase, int) or phase not in scope.allowed_phases:
            return False, f"phase {phase!r} is not permitted in scope '{scope_id}' ({scope.mode})"

        if action_type in ACTIVE_ACTIONS:
            if self.is_real_bank_target(target):
                return False, (
                    f"hard lock: {action_type} against au.bank.in / aubank.in is never permitted "
                    f"(real bank is passive_readonly)"
                )
            permitted = scope.allow_active_probes if action_type == "active_probe" else scope.allow_live_ticketing
            if not permitted:
                return False, f"scope '{scope_id}' ({scope.mode}) does not allow {action_type}"
            try:
                host, port = split_host_port(target)
            except IdentityError:
                return False, f"{action_type} target is not a recognizable host/URL, failing closed"
            if not scope.target_allowlisted(host, port):
                return False, f"{action_type} target '{host}{f':{port}' if port else ''}' is not in the '{scope_id}' allowlist"
            return True, f"{action_type} permitted on allowlisted sandbox target"

        return True, f"{action_type} permitted in scope '{scope_id}' ({scope.mode})"

    def check_and_log(
        self,
        conn: sqlite3.Connection,
        scan_id: str,
        phase: int,
        module_name: str,
        target: str,
        action_type: str,
        *,
        scope_id: Optional[str] = None,
        raise_on_block: bool = False,
        commit: bool = True,
    ) -> PolicyDecision:
        """Decide, write the audit row, and return the decision.

        ``scope_id`` is normally omitted: it is read from the ``scans`` row, so a
        module cannot claim a more permissive scope than its scan was started with.
        If both are given and disagree, the action is blocked.
        """
        try:
            row = conn.execute("SELECT scope_id FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        except sqlite3.Error as exc:
            raise PolicyAuditError(f"could not read scans table, refusing to proceed: {exc}") from exc
        scan_scope = row[0] if row else None
        if scan_scope is not None and scope_id is not None and scope_id != scan_scope:
            effective, allowed, reason = scan_scope, False, (
                f"scope mismatch: caller claimed '{scope_id}' but scan '{scan_id}' belongs to '{scan_scope}'"
            )
        else:
            effective = scan_scope or scope_id
            if effective is None:
                allowed, reason = False, f"unknown scan '{scan_id}' and no scope_id supplied"
            else:
                allowed, reason = self.evaluate(effective, phase, target, action_type)

        decision = ALLOWED if allowed else BLOCKED
        try:
            cur = conn.execute(
                "INSERT INTO policy_audit_log (scan_id, phase, module_name, target, action_type, decision, timestamp, reason) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    phase if isinstance(phase, int) and not isinstance(phase, bool) else -1,
                    str(module_name)[:128],
                    _safe_target(target),
                    str(action_type)[:64],
                    decision,
                    utc_now_iso(),
                    reason,
                ),
            )
            audit_id = cur.lastrowid
            if commit:
                conn.commit()
        except sqlite3.Error as exc:
            raise PolicyAuditError(f"could not write policy_audit_log, refusing to proceed: {exc}") from exc

        result = PolicyDecision(allowed, decision, reason, effective, audit_id)
        if not allowed:
            log.warning("BLOCKED %s on %s by %s (scan=%s): %s", action_type, _safe_target(target), module_name, scan_id, reason)
        if raise_on_block:
            result.raise_if_blocked()
        return result

    def start_scan(
        self,
        conn: sqlite3.Connection,
        scan_id: str,
        scope_id: str,
        *,
        replay_mode: bool = False,
        commit: bool = True,
    ) -> str:
        """Insert a ``scans`` row whose scope_mode and policy_hash come from the policy, not the caller."""
        scope = self.scope(scope_id)
        conn.execute(
            "INSERT INTO scans (scan_id, scope_id, scope_mode, policy_hash, replay_mode, started_at) VALUES (?, ?, ?, ?, ?, ?)",
            (scan_id, scope_id, scope.mode, self.policy_hash, 1 if replay_mode else 0, utc_now_iso()),
        )
        if commit:
            conn.commit()
        return scan_id


# --------------------------------------------------------------------------- module-level API


@functools.lru_cache(maxsize=4)
def _cached_guard(path: str) -> PolicyGuard:
    return PolicyGuard.from_file(path)


def get_guard(path: Path | str = DEFAULT_POLICY_PATH) -> PolicyGuard:
    """Process-wide cached guard for the default (or given) policy file."""
    return _cached_guard(str(Path(path).resolve()))


def reset_guard_cache() -> None:
    _cached_guard.cache_clear()


def check_and_log(
    conn: sqlite3.Connection,
    scan_id: str,
    phase: int,
    module_name: str,
    target: str,
    action_type: str,
    *,
    scope_id: Optional[str] = None,
    guard: Optional[PolicyGuard] = None,
    raise_on_block: bool = False,
    commit: bool = True,
) -> PolicyDecision:
    """Module-level convenience wrapper around :meth:`PolicyGuard.check_and_log`.

    Note: the audit row is committed immediately (``commit=True``) so that a
    decision survives a rollback of the caller's own work. That also commits any
    pending changes on ``conn``; use a dedicated connection or ``commit=False``
    if that matters.
    """
    g = guard or get_guard()
    return g.check_and_log(
        conn, scan_id, phase, module_name, target, action_type,
        scope_id=scope_id, raise_on_block=raise_on_block, commit=commit,
    )


def start_scan(
    conn: sqlite3.Connection,
    scan_id: str,
    scope_id: str,
    *,
    replay_mode: bool = False,
    guard: Optional[PolicyGuard] = None,
    commit: bool = True,
) -> str:
    return (guard or get_guard()).start_scan(conn, scan_id, scope_id, replay_mode=replay_mode, commit=commit)


def complete_scan(conn: sqlite3.Connection, scan_id: str, *, commit: bool = True) -> None:
    conn.execute("UPDATE scans SET completed_at = ? WHERE scan_id = ?", (utc_now_iso(), scan_id))
    if commit:
        conn.commit()


# --------------------------------------------------------------------------- CLI


def _main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m core.policy_guard", description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=["sign", "verify", "show"])
    ap.add_argument("--policy", default=str(DEFAULT_POLICY_PATH))
    args = ap.parse_args(argv)
    policy_path = Path(args.policy)
    key_text = os.environ.get(POLICY_KEY_ENV)
    if args.command in ("sign", "verify") and not key_text:
        print(f"error: set {POLICY_KEY_ENV} first", file=sys.stderr)
        return 2
    if args.command == "sign":
        sig = sign_policy_bytes(policy_path.read_bytes(), key_text.encode("utf-8"))
        sig_path = policy_path.with_name(policy_path.name + ".sig")
        sig_path.write_text(sig + "\n", encoding="utf-8")
        print(f"wrote {sig_path}")
        return 0
    try:
        guard = PolicyGuard.from_file(policy_path)
    except PolicyIntegrityError as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    print(f"policy_version={guard.policy_version} sha256={guard.policy_hash} signature_verified={guard.signature_verified}")
    if args.command == "show":
        for sid, sc in guard.scopes.items():
            print(f"  {sid}: mode={sc.mode} phases={sorted(sc.allowed_phases)} "
                  f"active={sc.allow_active_probes} ticketing={sc.allow_live_ticketing}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
