"""Mirage Unified Platform v5 — Complete AU Bank Roadmap Compliance Edition."""
from dashboard.api import create_dashboard_app
from dashboard.chatbot import answer_mirage_chat
from dashboard.live_scanner import (
    ScanJobManager,
    compute_real_image_hashes,
    evaluate_cve_belief,
    get_ai_runtime_status,
    get_configured_connectors,
    probe_live_ai,
    solve_supply_chain_cascade,
)
from dashboard.oss_intel import (
    classify_spdx_license_risk,
    extract_oss_candidates,
    query_deps_dev_package,
    query_osv_batch,
)
from dashboard.queries import (
    get_evidence_detail,
    get_phase1_dashboard,
    get_phase2_dashboard,
    get_phase3_dashboard,
    get_phase4_dashboard,
    get_phase5_dashboard,
    get_phase6_dashboard,
    list_scans,
)
from dashboard.rbac import (
    RBAC_ROLES,
    RBACDeniedError,
    ScopeAuthorizationError,
    enforce_rbac,
    enforce_target_authorization,
    ensure_v5_tables,
    get_authorized_domains,
)

__all__ = [
    "RBACDeniedError",
    "RBAC_ROLES",
    "ScanJobManager",
    "ScopeAuthorizationError",
    "answer_mirage_chat",
    "classify_spdx_license_risk",
    "compute_real_image_hashes",
    "create_dashboard_app",
    "enforce_rbac",
    "enforce_target_authorization",
    "ensure_v5_tables",
    "evaluate_cve_belief",
    "extract_oss_candidates",
    "get_ai_runtime_status",
    "get_authorized_domains",
    "get_configured_connectors",
    "get_evidence_detail",
    "get_phase1_dashboard",
    "get_phase2_dashboard",
    "get_phase3_dashboard",
    "get_phase4_dashboard",
    "get_phase5_dashboard",
    "get_phase6_dashboard",
    "list_scans",
    "probe_live_ai",
    "query_deps_dev_package",
    "query_osv_batch",
    "solve_supply_chain_cascade",
]
