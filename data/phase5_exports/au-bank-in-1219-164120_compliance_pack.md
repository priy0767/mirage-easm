# Mirage Regulatory Compliance Pack (`au-bank-in-1219-164120`)

- **Scope:** `au_bank_real` (`passive_readonly`)
- **Generated (UTC):** 2026-12-20T03:58:37Z

## 1. RBI IT Outsourcing (2023)
- Vendor links discovered: **13** (Tier-3: 12, Tier-4: 1)
- Prioritized vendor risks: **7**
  - [Act] Upstream vendor threat exposure: trendmicro.com (Tier 3 email) (score=65.41, SLA=24-72 hrs) [ev_3c3052f5ac6b2e9c8c20ea67, ev_cd3b24eaef466c6289e2f461, ev_65977426af8f8338796f609a]
  - [Act] Supply-chain chokepoint: ves (ves.io) (provider_failover) (score=60.28, SLA=24-72 hrs) [ev_ff7ab8b8d44642b9f5bbd659]
  - [Act] Supply-chain chokepoint: aws (amazonaws.com) (provider_failover) (score=60.22, SLA=24-72 hrs) [ev_c051730c36d9cc0879c54918]
  - [Act] Supply-chain chokepoint: cloudflare (cloudflare.net) (provider_failover) (score=60.14, SLA=24-72 hrs) [ev_1b6522fbf2e5dc127929ac9f]
  - [Act] Supply-chain chokepoint: trend micro (trendmicro.com) (provider_failover) (score=59.71, SLA=24-72 hrs) [ev_3c3052f5ac6b2e9c8c20ea67]
  - [Act] Supply-chain chokepoint: zoho zsend (zsend.in) (provider_failover) (score=59.69, SLA=24-72 hrs) [ev_08aa8cc6d134f7282b441c2f]
  - [Act] Supply-chain chokepoint: zoho (zoho.in) (provider_failover) (score=59.65, SLA=24-72 hrs) [ev_08aa8cc6d134f7282b441c2f]

## 2. PCI DSS v4.0.1 (Req 6.4.3 & 11.6.1)
- External scripts inventoried: **0** (missing SRI: 0, missing CSP: 0, hash drift: 0)
- HTTP header & script integrity gaps: **7**
  - [Track*] [http_header] exposed-mgmt-ports @ 104.19.237.20 (score=29.62) [ev_917701db87169537ef958cdb]
  - [Track*] [http_header] exposed-mgmt-ports @ 104.19.236.20 (score=29.62) [ev_b97fbd67ed441f004de57abd]
  - [Track*] [http_header] exposed-mgmt-ports @ 159.60.134.138 (score=19.67) [ev_85462ba38fd7c5028a14db41]
  - [Track*] [http_header] exposed-mgmt-ports @ 104.18.7.127 (score=18.35) [ev_d50b561877088aab55cb65f8]
  - [Track*] [http_header] exposed-mgmt-ports @ 104.18.194.66 (score=18.35) [ev_a1856e640beb650aed9f804e]
  - [Track*] [http_header] exposed-mgmt-ports @ 104.18.6.127 (score=18.35) [ev_6029cf3e23e4c7d2e992d7cf]
  - [Track*] [http_header] exposed-mgmt-ports @ 104.18.195.66 (score=18.35) [ev_1cd399f8ddc7c8d1eae55d4a]

## 3. CERT-In 6-Hour Incident Reporting Triage Brief
> Passive external telemetry only. Unverified leak-site claims MUST be corroborated against internal SIEM/EDR logs before formal CERT-In incident submission. Zero PII stored.
- Active threat IOCs: **3**
- SSVC `Act` items: **7**
- Unverified dark-web claims pending SOC review: **7**
  - [Act / open] Upstream vendor threat exposure: trendmicro.com (Tier 3 email) [ev_3c3052f5ac6b2e9c8c20ea67, ev_cd3b24eaef466c6289e2f461, ev_65977426af8f8338796f609a]
  - [Act / open] Supply-chain chokepoint: ves (ves.io) (provider_failover) [ev_ff7ab8b8d44642b9f5bbd659]
  - [Act / open] Supply-chain chokepoint: aws (amazonaws.com) (provider_failover) [ev_c051730c36d9cc0879c54918]
  - [Act / open] Supply-chain chokepoint: cloudflare (cloudflare.net) (provider_failover) [ev_1b6522fbf2e5dc127929ac9f]
  - [Act / open] Supply-chain chokepoint: trend micro (trendmicro.com) (provider_failover) [ev_3c3052f5ac6b2e9c8c20ea67]
  - [Act / open] Supply-chain chokepoint: zoho zsend (zsend.in) (provider_failover) [ev_08aa8cc6d134f7282b441c2f]
  - [Act / open] Supply-chain chokepoint: zoho (zoho.in) (provider_failover) [ev_08aa8cc6d134f7282b441c2f]
  - [Track* / owner_review] [UNVERIFIED_CLAIM] ransomware_claim targeting au.bank.in (alphv) [ev_5c30fed113bd235f01e2256a]
  - [Track* / owner_review] [UNVERIFIED_CLAIM] brand_mention targeting au.bank.in (not-a-bank/open-banking-tracker-data) [ev_f05247a86770cfa4858f839b]
  - [Track* / owner_review] [UNVERIFIED_CLAIM] brand_mention targeting au.bank.in (activemerchant/active_merchant) [ev_89e6b87d881c810f6fe6144e]
