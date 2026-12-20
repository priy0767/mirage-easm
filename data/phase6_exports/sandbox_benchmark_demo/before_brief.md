# Phase 5 Prioritization & Operationalization Brief (`mock-demo-before`)

- **Scope:** `mock_bank_sandbox` (`sandbox_operational`)
- **Dual-Scope Guardrail:** `allow_active_probes=True`, `allow_live_ticketing=True`
- **AI Engine:** mode=`live`, llm=`llama-server`, is_mock=`False` (Zero LLM risk scoring; deterministic CISA SSVC)

## CISA SSVC Decision Summary
- **Act (24–72 hrs):** 2
- **Attend (7–14 days):** 3
- **Track* (30 days / Owner Verification):** 0
- **Track (Standard cycle):** 0
- **Total Prioritized Findings:** 5

## Top Prioritized Findings
- **[Act] 78.3/100** (`script_drift` | status=`open` | SLA=`24-72 hrs`) — Third-party script risk (ESCALATE) on 127.0.0.1:8080: https://paywidget.sandbox.local/v1/checkout.js (Journeys: Payments_UPI) [ev_67e252f1daf6f3f0f06aa18b]
- **[Act] 77.4/100** (`cve` | status=`open` | SLA=`24-72 hrs`) — CVE-2020-11022 on jQuery (3.4.1) @ 127.0.0.1:8080 (Journeys: Payments_UPI) [ev_e4d1921cd22f5dbe25bdc8e3, ev_13fb27b89120c0882ead663f]
- **[Attend] 63.1/100** (`misconfiguration` | status=`open` | SLA=`7-14 days`) — [exposed_doc] exposed-legacy-debug-endpoint @ 127.0.0.1:8080 (Journeys: Payments_UPI) [ev_af3678d62f62f49521718397]
- **[Attend] 53.2/100** (`misconfiguration` | status=`open` | SLA=`7-14 days`) — [http_header] missing-hsts @ 127.0.0.1:8080 (Journeys: Payments_UPI) [ev_13fb27b89120c0882ead663f]
- **[Attend] 53.2/100** (`misconfiguration` | status=`open` | SLA=`7-14 days`) — [http_header] missing-content-security-policy @ 127.0.0.1:8080 (Journeys: Payments_UPI) [ev_13fb27b89120c0882ead663f]

## Dual-Sided Owner Verification Queue (0 Phase 5 questions)
- None emitted in Phase 5.

## Enterprise Integrations & Compliance Exports
- Deliveries recorded: `{'new_deliveries': 11, 'deduplicated_skipped': 0, 'sent': 9, 'simulated_readonly': 2, 'failed': 0}`
- OASIS SARIF 2.1.0 (DefectDojo): `data\phase6_exports\sandbox_benchmark_demo\before\mock-demo-before_defectdojo.sarif.json`
- SIEM CEF / NDJSON: `data\phase6_exports\sandbox_benchmark_demo\before\mock-demo-before_siem.cef`
- Compliance Audit Pack (RBI / PCI DSS v4.0.1 / CERT-In 6h): `data\phase6_exports\sandbox_benchmark_demo\before\mock-demo-before_compliance_pack.md`
