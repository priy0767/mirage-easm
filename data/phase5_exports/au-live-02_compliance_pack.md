# Mirage Regulatory Compliance Pack (`au-live-02`)

- **Scope:** `au_bank_real` (`passive_readonly`)
- **Generated (UTC):** 2026-12-17T14:36:15Z

## 1. RBI IT Outsourcing (2023)
- Vendor links discovered: **26** (Tier-3: 22, Tier-4: 4)
- Prioritized vendor risks: **6**
  - [Act] Upstream vendor threat exposure: trendmicro.com (Tier 3 cdn_waf) (score=68.37, SLA=24-72 hrs) [ev_14d5a7ca5da4836b01743b39, ev_d992524a42d4848a765d386e]
  - [Act] Upstream vendor threat exposure: domaincontrol.com (Tier 3 cdn_waf) (score=68.37, SLA=24-72 hrs) [ev_ed201ccb1d4f707927148282, ev_190cedadd786d404c6ce4010, ev_112485e20a1c5b4acf9fc442]
  - [Act] Upstream vendor threat exposure: zoho.in (Tier 3 crm_chat) (score=68.37, SLA=24-72 hrs) [ev_1fca0de9fdee74cc24e65961, ev_faa38471abc75297fe96a5a4]
  - [Act] Upstream vendor threat exposure: amazonses.com (Tier 3 email) (score=68.37, SLA=24-72 hrs) [ev_1fca0de9fdee74cc24e65961, ev_1e8777fdec02eefc87dd476c]
  - [Act] Upstream vendor threat exposure: transmail.net.in (Tier 3 email) (score=66.51, SLA=24-72 hrs) [ev_1fca0de9fdee74cc24e65961, ev_9b3d6cca29176d0975c61d11]
  - [Attend] Upstream vendor threat exposure: exclaimer.net (Tier 3 email) (score=53.56, SLA=7-14 days) [ev_1fca0de9fdee74cc24e65961, ev_c8caab0656a2d5aa04d8ede4]

## 2. PCI DSS v4.0.1 (Req 6.4.3 & 11.6.1)
- External scripts inventoried: **0** (missing SRI: 0, missing CSP: 0, hash drift: 0)
- HTTP header & script integrity gaps: **0**

## 3. CERT-In 6-Hour Incident Reporting Triage Brief
> Passive external telemetry only. Unverified leak-site claims MUST be corroborated against internal SIEM/EDR logs before formal CERT-In incident submission. Zero PII stored.
- Active threat IOCs: **5**
- SSVC `Act` items: **8**
- Unverified dark-web claims pending SOC review: **3**
  - [Act / open] Upstream vendor threat exposure: trendmicro.com (Tier 3 cdn_waf) [ev_14d5a7ca5da4836b01743b39, ev_d992524a42d4848a765d386e]
  - [Act / open] Upstream vendor threat exposure: domaincontrol.com (Tier 3 cdn_waf) [ev_ed201ccb1d4f707927148282, ev_190cedadd786d404c6ce4010, ev_112485e20a1c5b4acf9fc442]
  - [Act / open] Upstream vendor threat exposure: zoho.in (Tier 3 crm_chat) [ev_1fca0de9fdee74cc24e65961, ev_faa38471abc75297fe96a5a4]
  - [Act / open] Upstream vendor threat exposure: amazonses.com (Tier 3 email) [ev_1fca0de9fdee74cc24e65961, ev_1e8777fdec02eefc87dd476c]
  - [Act / open] Upstream vendor threat exposure: transmail.net.in (Tier 3 email) [ev_1fca0de9fdee74cc24e65961, ev_9b3d6cca29176d0975c61d11]
  - [Act / open] [CORROBORATED_SIGNAL] brand_mention targeting zoho.in (Kudelski) [ev_968912330653358c19a24ba3, ev_faa38471abc75297fe96a5a4]
  - [Act / open] [tls_cert] cert-expiring @ au.bank.in [ev_f5e2f7891447a570847ea75a]
  - [Act / open] [tls_cert] cert-expiring @ aubank.in [ev_e4090fc765cddb3859186ec6]
  - [Track* / owner_review] [UNVERIFIED_CLAIM] ransomware_claim targeting aubank.in (alphv) [ev_3694ee4d286dd96e38321e20]
  - [Track* / owner_review] [UNVERIFIED_CLAIM] brand_mention targeting AU Small Finance Bank (Scarlettgroup) [ev_09c58e3ca6f4755c19d2433d]
