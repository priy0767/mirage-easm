# Mirage Regulatory Compliance Pack (`au-bank-in-1220-055406`)

- **Scope:** `au_bank_real` (`passive_readonly`)
- **Generated (UTC):** 2026-12-20T06:32:30Z

## 1. RBI IT Outsourcing (2023)
- Vendor links discovered: **19** (Tier-3: 18, Tier-4: 1)
- Prioritized vendor risks: **4**
  - [Act] Upstream vendor threat exposure: trendmicro.com (Tier 3 email) (score=64.15, SLA=24-72 hrs) [ev_52d987db1344a96500881b6d, ev_2aa17149fa60c26dc74a2a00, ev_4ad9010dea260d6b14f6cfcf]
  - [Act] Supply-chain chokepoint: cloudflare (cloudflareinsights.com) (provider_failover) (score=59.1, SLA=24-72 hrs) [ev_bfffcd6792dc78baef024234]
  - [Act] Supply-chain chokepoint: aws (amazonaws.com) (provider_failover) (score=59.05, SLA=24-72 hrs) [ev_5242a2a12a660af25c8d3852]
  - [Act] Supply-chain chokepoint: ves (ves.io) (provider_failover) (score=59.0, SLA=24-72 hrs) [ev_c890378c73e100258591492e]

## 2. PCI DSS v4.0.1 (Req 6.4.3 & 11.6.1)
- External scripts inventoried: **7** (missing SRI: 6, missing CSP: 4, hash drift: 0)
- HTTP header & script integrity gaps: **16**
  - [Act] Third-party script risk (ESCALATE) on au.bank.in: https://www.au.bank.in/etc.clientlibs/aubank/components/appPage/customerfeedback/clientlibs.lc-ff82c1be70e0176d2774e280af6b82a8-lc.min.js (score=71.3) [ev_360220ffa16d628c2557a0ee]
  - [Act] Third-party script risk (ESCALATE) on au.bank.in: https://www.au.bank.in/cdn-cgi/challenge-platform/h/g/scripts/jsd/d39f91d70ce1/main.js (score=71.3) [ev_360220ffa16d628c2557a0ee]
  - [Act] Third-party script risk (ESCALATE) on aubank.in: https://assets.adobedtm.com/8e068bb67c90/07a78f6404f1/launch-5e1bff55b076.min.js (score=70.36) [ev_bfffcd6792dc78baef024234]
  - [Act] Third-party script risk (ESCALATE) on aubank.in: https://static.cloudflareinsights.com/beacon.min.js/vcd15cbe7772f49c399c6a5babf22c1241717689176015 (score=68.56) [ev_bfffcd6792dc78baef024234]
  - [Act] Third-party script risk (MONITOR) on aubank.in: https://www.aubank.in/assets/js/bootstrap.min.js (score=53.1) [ev_bfffcd6792dc78baef024234]
  - [Act] Third-party script risk (MONITOR) on aubank.in: https://www.aubank.in/assets/js/jquery.touchSwipe.min.js (score=53.1) [ev_bfffcd6792dc78baef024234]
  - [Act] Third-party script risk (MONITOR) on aubank.in: https://www.aubank.in/assets/js/jquery.min.js (score=53.1) [ev_bfffcd6792dc78baef024234]
  - [Track*] [http_header] missing-csp @ au.bank.in (score=35.74) [ev_2a1b26c90a4880c23158295d]
  - [Track*] [http_header] missing-clickjack-guard @ au.bank.in (score=31.61) [ev_2a1b26c90a4880c23158295d]
  - [Track*] [http_header] exposed-mgmt-ports @ 104.19.237.20 (score=29.62) [ev_380e2036cf2a3e3872c657d4]

## 3. CERT-In 6-Hour Incident Reporting Triage Brief
> Passive external telemetry only. Unverified leak-site claims MUST be corroborated against internal SIEM/EDR logs before formal CERT-In incident submission. Zero PII stored.
- Active threat IOCs: **3**
- SSVC `Act` items: **11**
- Unverified dark-web claims pending SOC review: **8**
  - [Act / open] Third-party script risk (ESCALATE) on au.bank.in: https://www.au.bank.in/etc.clientlibs/aubank/components/appPage/customerfeedback/clientlibs.lc-ff82c1be70e0176d2774e280af6b82a8-lc.min.js [ev_360220ffa16d628c2557a0ee]
  - [Act / open] Third-party script risk (ESCALATE) on au.bank.in: https://www.au.bank.in/cdn-cgi/challenge-platform/h/g/scripts/jsd/d39f91d70ce1/main.js [ev_360220ffa16d628c2557a0ee]
  - [Act / open] Third-party script risk (ESCALATE) on aubank.in: https://assets.adobedtm.com/8e068bb67c90/07a78f6404f1/launch-5e1bff55b076.min.js [ev_bfffcd6792dc78baef024234]
  - [Act / open] Third-party script risk (ESCALATE) on aubank.in: https://static.cloudflareinsights.com/beacon.min.js/vcd15cbe7772f49c399c6a5babf22c1241717689176015 [ev_bfffcd6792dc78baef024234]
  - [Act / open] Upstream vendor threat exposure: trendmicro.com (Tier 3 email) [ev_52d987db1344a96500881b6d, ev_2aa17149fa60c26dc74a2a00, ev_4ad9010dea260d6b14f6cfcf]
  - [Act / open] Supply-chain chokepoint: cloudflare (cloudflareinsights.com) (provider_failover) [ev_bfffcd6792dc78baef024234]
  - [Act / open] Supply-chain chokepoint: aws (amazonaws.com) (provider_failover) [ev_5242a2a12a660af25c8d3852]
  - [Act / open] Supply-chain chokepoint: ves (ves.io) (provider_failover) [ev_c890378c73e100258591492e]
  - [Act / open] Third-party script risk (MONITOR) on aubank.in: https://www.aubank.in/assets/js/bootstrap.min.js [ev_bfffcd6792dc78baef024234]
  - [Act / open] Third-party script risk (MONITOR) on aubank.in: https://www.aubank.in/assets/js/jquery.touchSwipe.min.js [ev_bfffcd6792dc78baef024234]
