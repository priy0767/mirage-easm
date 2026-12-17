"""Configuration and deterministic constants for Mirage Phase 5."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional

DEFAULT_EXPORT_DIR = Path("data/phase5_exports")
DEFAULT_SANDBOX_TARGET = "127.0.0.1:8080"

# Exact deterministic weights from Mirage Phase 5 specification:
# PriorityScore = 100 * p_belief * (0.25*S_exploit + 0.25*S_impact + 0.20*S_exposure + 0.15*S_threat + 0.15*S_cvss)
SCORE_WEIGHTS: dict[str, float] = {
    "exploit": 0.25,
    "impact": 0.25,
    "exposure": 0.20,
    "threat": 0.15,
    "cvss": 0.15,
}

SSVC_SLA_MAP: dict[str, dict[str, str]] = {
    "Act": {
        "sla": "24-72 hrs",
        "jira_priority": "P1 - Critical",
        "servicenow_urgency": "1 - High",
        "action": "Immediate Jira/ServiceNow P1 ticket, SOC/Slack alert, emergency patch or WAF virtual patch",
    },
    "Attend": {
        "sla": "7-14 days",
        "jira_priority": "P2 - High",
        "servicenow_urgency": "2 - Medium",
        "action": "Scheduled engineering ticket, vendor notification, compensating controls (CSP/SRI/failover)",
    },
    "Track*": {
        "sla": "30 days",
        "jira_priority": "P3 - Medium",
        "servicenow_urgency": "3 - Low",
        "action": "Emit Owner Verification Question and monitor snapshot drift",
    },
    "Track": {
        "sla": "Standard patch cycle",
        "jira_priority": "P4 - Low",
        "servicenow_urgency": "3 - Low",
        "action": "Log in inventory and re-evaluate automatically on next scan",
    },
}

ENV_EXPOSURE: dict[str, float] = {
    "prod": 1.00,
    "uat": 0.75,
    "qa": 0.75,
    "dev": 0.75,
    "testing": 0.75,
    "sandbox": 0.75,
    "shadow": 0.75,
    "unknown": 0.75,
    "legacy": 0.50,
}

SEVERITY_TO_CVSS: dict[str, float] = {
    "critical": 9.5,
    "high": 7.8,
    "medium": 5.3,
    "low": 2.8,
    "info": 1.0,
    "informational": 1.0,
}


@dataclass(frozen=True)
class Phase5Config:
    export_dir: Path = DEFAULT_EXPORT_DIR
    policy_path: Optional[Path] = None
    max_llm_playbooks: int = 12
    enable_llm_playbooks: bool = True
    live_dispatch: bool = False
    dispatch_targets: tuple[str, ...] = ("jira", "servicenow", "slack", "defectdojo_sarif", "siem_cef")
    jira_webhook_url: Optional[str] = field(default_factory=lambda: os.environ.get("MIRAGE_JIRA_URL") or None)
    servicenow_webhook_url: Optional[str] = field(default_factory=lambda: os.environ.get("MIRAGE_SERVICENOW_URL") or None)
    slack_webhook_url: Optional[str] = field(default_factory=lambda: os.environ.get("MIRAGE_SLACK_WEBHOOK") or None)
    http_timeout_s: float = 10.0

    @classmethod
    def from_env(
        cls,
        *,
        export_dir: Optional[Path] = None,
        policy_path: Optional[Path] = None,
        live_dispatch: bool = False,
        max_llm_playbooks: int = 12,
        enable_llm_playbooks: bool = True,
        env: Optional[Mapping[str, str]] = None,
    ) -> "Phase5Config":
        src = env if env is not None else os.environ
        return cls(
            export_dir=export_dir or DEFAULT_EXPORT_DIR,
            policy_path=policy_path,
            max_llm_playbooks=max_llm_playbooks,
            enable_llm_playbooks=enable_llm_playbooks,
            live_dispatch=live_dispatch,
            jira_webhook_url=src.get("MIRAGE_JIRA_URL") or None,
            servicenow_webhook_url=src.get("MIRAGE_SERVICENOW_URL") or None,
            slack_webhook_url=src.get("MIRAGE_SLACK_WEBHOOK") or None,
        )
