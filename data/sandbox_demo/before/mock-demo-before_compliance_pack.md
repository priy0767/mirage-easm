# Mirage Regulatory Compliance Pack (`mock-demo-before`)

- **Scope:** `mock_bank_sandbox` (`sandbox_operational`)
- **Generated (UTC):** 2026-12-17T14:40:24Z

## 1. RBI IT Outsourcing (2023)
- Vendor links discovered: **1** (Tier-3: 1, Tier-4: 0)
- Prioritized vendor risks: **0**

## 2. PCI DSS v4.0.1 (Req 6.4.3 & 11.6.1)
- External scripts inventoried: **1** (missing SRI: 1, missing CSP: 1, hash drift: 1)
- HTTP header & script integrity gaps: **3**
  - [Act] Third-party script risk (ESCALATE) on 127.0.0.1:8080: https://paywidget.sandbox.local/v1/checkout.js (score=78.26) [ev_67e252f1daf6f3f0f06aa18b]
  - [Attend] [http_header] missing-hsts @ 127.0.0.1:8080 (score=53.2) [ev_13fb27b89120c0882ead663f]
  - [Attend] [http_header] missing-content-security-policy @ 127.0.0.1:8080 (score=53.2) [ev_13fb27b89120c0882ead663f]

## 3. CERT-In 6-Hour Incident Reporting Triage Brief
> Passive external telemetry only. Unverified leak-site claims MUST be corroborated against internal SIEM/EDR logs before formal CERT-In incident submission. Zero PII stored.
- Active threat IOCs: **0**
- SSVC `Act` items: **2**
- Unverified dark-web claims pending SOC review: **0**
  - [Act / open] Third-party script risk (ESCALATE) on 127.0.0.1:8080: https://paywidget.sandbox.local/v1/checkout.js [ev_67e252f1daf6f3f0f06aa18b]
  - [Act / open] CVE-2020-11022 on jQuery (3.4.1) @ 127.0.0.1:8080 [ev_e4d1921cd22f5dbe25bdc8e3, ev_13fb27b89120c0882ead663f]
