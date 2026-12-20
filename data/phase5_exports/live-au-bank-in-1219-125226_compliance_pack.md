# Mirage Regulatory Compliance Pack (`live-au-bank-in-1219-125226`)

- **Scope:** `au_bank_real` (`passive_readonly`)
- **Generated (UTC):** 2026-12-19T13:10:17Z

## 1. RBI IT Outsourcing (2023)
- Vendor links discovered: **8** (Tier-3: 6, Tier-4: 2)
- Prioritized vendor risks: **5**
  - [Act] Supply-chain chokepoint: zsend (zsend.in) (provider_failover) (score=66.38, SLA=24-72 hrs) [ev_1dec1782915582f2cf0a4854]
  - [Act] Supply-chain chokepoint: trendmicro (trendmicro.com) (provider_failover) (score=66.38, SLA=24-72 hrs) [ev_5c675781f24f70910f42628f]
  - [Act] Supply-chain chokepoint: microsoft 365 (outlook.com) (provider_failover) (score=66.38, SLA=24-72 hrs) [ev_1dec1782915582f2cf0a4854]
  - [Act] Supply-chain chokepoint: zoho (zoho.in) (provider_failover) (score=66.38, SLA=24-72 hrs) [ev_1dec1782915582f2cf0a4854]
  - [Attend] Upstream vendor threat exposure: trendmicro.com (Tier 3 email) (score=56.34, SLA=7-14 days) [ev_5c675781f24f70910f42628f, ev_fb44f2f55a09ec19c2059781]

## 2. PCI DSS v4.0.1 (Req 6.4.3 & 11.6.1)
- External scripts inventoried: **0** (missing SRI: 0, missing CSP: 0, hash drift: 0)
- HTTP header & script integrity gaps: **2**
  - [Track*] [http_header] exposed-mgmt-ports @ 104.18.6.127 (score=18.35) [ev_be132417ed21eefa34576073]
  - [Track*] [http_header] exposed-mgmt-ports @ 104.18.7.127 (score=18.35) [ev_b1b3c91f225cd4556825cb12]

## 3. CERT-In 6-Hour Incident Reporting Triage Brief
> Passive external telemetry only. Unverified leak-site claims MUST be corroborated against internal SIEM/EDR logs before formal CERT-In incident submission. Zero PII stored.
- Active threat IOCs: **0**
- SSVC `Act` items: **4**
- Unverified dark-web claims pending SOC review: **0**
  - [Act / open] Supply-chain chokepoint: zsend (zsend.in) (provider_failover) [ev_1dec1782915582f2cf0a4854]
  - [Act / open] Supply-chain chokepoint: trendmicro (trendmicro.com) (provider_failover) [ev_5c675781f24f70910f42628f]
  - [Act / open] Supply-chain chokepoint: microsoft 365 (outlook.com) (provider_failover) [ev_1dec1782915582f2cf0a4854]
  - [Act / open] Supply-chain chokepoint: zoho (zoho.in) (provider_failover) [ev_1dec1782915582f2cf0a4854]
