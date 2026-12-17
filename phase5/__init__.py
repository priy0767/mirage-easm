"""Mirage Phase 5 — Prioritize & Operationalize.

Turns Phases 1–4 SQLite telemetry into:
  * Hard dual-scope execution boundary (passive_readonly vs. sandbox_operational)
  * 100% deterministic multi-factor risk scores + CISA SSVC decisions (zero LLM risk math)
  * Local Qwen3-4B-Instruct-2507 evidence-cited remediation playbooks & dual-sided Owner Questions
  * Hash-deduplicated Jira / ServiceNow / Slack / OASIS SARIF 2.1.0 / SIEM CEF integrations
  * Regulatory audit packs (RBI IT Outsourcing, PCI DSS v4.0.1 6.4.3 & 11.6.1, CERT-In 6h brief)
  * Sanctioned Mock Bank Sandbox closed-loop verification demo (Before vs. After blast radius)
"""
from phase5.config import Phase5Config
from phase5.guardrail import DualScopeGuardrail, ScopeBoundaryViolation
from phase5.pipeline import run_phase5
from phase5.sandbox import run_closed_loop_demo

__all__ = [
    "DualScopeGuardrail",
    "Phase5Config",
    "ScopeBoundaryViolation",
    "run_closed_loop_demo",
    "run_phase5",
]
