# Mirage Regulatory Compliance Pack (`au-bank-in-1219-153522`)

- **Scope:** `au_bank_real` (`passive_readonly`)
- **Generated (UTC):** 2026-12-19T15:52:53Z

## 1. RBI IT Outsourcing (2023)
- Vendor links discovered: **8** (Tier-3: 6, Tier-4: 2)
- Prioritized vendor risks: **7**
  - [Act] Supply-chain chokepoint: nlsmtp (nlsmtp.com) (provider_failover) (score=58.97, SLA=24-72 hrs) [ev_4d9833c4bec32f868ef29454]
  - [Act] Supply-chain chokepoint: trsmtp (trsmtp.com) (provider_failover) (score=58.97, SLA=24-72 hrs) [ev_4d9833c4bec32f868ef29454]
  - [Act] Supply-chain chokepoint: exclaimer (exclaimer.net) (provider_failover) (score=58.72, SLA=24-72 hrs) [ev_f672ae032bbaca5cc210696a]
  - [Act] Supply-chain chokepoint: zoho (zoho.in) (provider_failover) (score=58.72, SLA=24-72 hrs) [ev_f672ae032bbaca5cc210696a]
  - [Act] Supply-chain chokepoint: trendmicro (trendmicro.com) (provider_failover) (score=58.72, SLA=24-72 hrs) [ev_76789b4a37f062d9ad8ed3a5]
  - [Act] Supply-chain chokepoint: zsend (zsend.in) (provider_failover) (score=58.72, SLA=24-72 hrs) [ev_f672ae032bbaca5cc210696a]
  - [Attend] Upstream vendor threat exposure: trendmicro.com (Tier 3 email) (score=58.5, SLA=7-14 days) [ev_76789b4a37f062d9ad8ed3a5, ev_67b2688548c77b9edc60b68b]

## 2. PCI DSS v4.0.1 (Req 6.4.3 & 11.6.1)
- External scripts inventoried: **0** (missing SRI: 0, missing CSP: 0, hash drift: 0)
- HTTP header & script integrity gaps: **0**

## 3. CERT-In 6-Hour Incident Reporting Triage Brief
> Passive external telemetry only. Unverified leak-site claims MUST be corroborated against internal SIEM/EDR logs before formal CERT-In incident submission. Zero PII stored.
- Active threat IOCs: **0**
- SSVC `Act` items: **6**
- Unverified dark-web claims pending SOC review: **0**
  - [Act / open] Supply-chain chokepoint: nlsmtp (nlsmtp.com) (provider_failover) [ev_4d9833c4bec32f868ef29454]
  - [Act / open] Supply-chain chokepoint: trsmtp (trsmtp.com) (provider_failover) [ev_4d9833c4bec32f868ef29454]
  - [Act / open] Supply-chain chokepoint: exclaimer (exclaimer.net) (provider_failover) [ev_f672ae032bbaca5cc210696a]
  - [Act / open] Supply-chain chokepoint: zoho (zoho.in) (provider_failover) [ev_f672ae032bbaca5cc210696a]
  - [Act / open] Supply-chain chokepoint: trendmicro (trendmicro.com) (provider_failover) [ev_76789b4a37f062d9ad8ed3a5]
  - [Act / open] Supply-chain chokepoint: zsend (zsend.in) (provider_failover) [ev_f672ae032bbaca5cc210696a]
