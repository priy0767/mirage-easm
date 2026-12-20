# Mirage Regulatory Compliance Pack (`au-live-04`)

- **Scope:** `au_bank_real` (`passive_readonly`)
- **Generated (UTC):** 2026-12-18T07:00:24Z

## 1. RBI IT Outsourcing (2023)
- Vendor links discovered: **26** (Tier-3: 22, Tier-4: 4)
- Prioritized vendor risks: **6**
  - [Act] Upstream vendor threat exposure: trendmicro.com (Tier 3 cdn_waf) (score=70.66, SLA=24-72 hrs) [ev_2fcb0a9c137c5e3bd2cf689c, ev_3ae9b638e607fae985021102]
  - [Act] Upstream vendor threat exposure: domaincontrol.com (Tier 3 cdn_waf) (score=70.66, SLA=24-72 hrs) [ev_6f710b53237dcc8988d7f488, ev_44bde79d811f07e507a6d3f7, ev_63f5262931ab203fe7697e62]
  - [Act] Upstream vendor threat exposure: amazonses.com (Tier 3 email) (score=70.66, SLA=24-72 hrs) [ev_6b250bad248f66becf0676f6, ev_836349768bd32125dcaa07b5]
  - [Act] Upstream vendor threat exposure: zoho.in (Tier 3 crm_chat) (score=70.66, SLA=24-72 hrs) [ev_6b250bad248f66becf0676f6, ev_45ea9c4b8f898003eafafbfe]
  - [Act] Upstream vendor threat exposure: transmail.net.in (Tier 3 email) (score=68.8, SLA=24-72 hrs) [ev_6b250bad248f66becf0676f6, ev_1f63aeb9d5303c5f192c5f73]
  - [Attend] Upstream vendor threat exposure: exclaimer.net (Tier 3 email) (score=55.84, SLA=7-14 days) [ev_6b250bad248f66becf0676f6, ev_83f73e417c461829266150de]

## 2. PCI DSS v4.0.1 (Req 6.4.3 & 11.6.1)
- External scripts inventoried: **0** (missing SRI: 0, missing CSP: 0, hash drift: 0)
- HTTP header & script integrity gaps: **0**

## 3. CERT-In 6-Hour Incident Reporting Triage Brief
> Passive external telemetry only. Unverified leak-site claims MUST be corroborated against internal SIEM/EDR logs before formal CERT-In incident submission. Zero PII stored.
- Active threat IOCs: **5**
- SSVC `Act` items: **7**
- Unverified dark-web claims pending SOC review: **3**
  - [Act / open] [CORROBORATED_SIGNAL] phishing_kit targeting zoho.in (Kudelski) [ev_729afc0ed5ce2557225cc900, ev_45ea9c4b8f898003eafafbfe]
  - [Act / open] [CORROBORATED_SIGNAL] ransomware_claim targeting zoho.in (Unknown APT Group(s) / Threat Actor (s)) [ev_b110f523a9da5a307527c764, ev_45ea9c4b8f898003eafafbfe]
  - [Act / open] Upstream vendor threat exposure: trendmicro.com (Tier 3 cdn_waf) [ev_2fcb0a9c137c5e3bd2cf689c, ev_3ae9b638e607fae985021102]
  - [Act / open] Upstream vendor threat exposure: domaincontrol.com (Tier 3 cdn_waf) [ev_6f710b53237dcc8988d7f488, ev_44bde79d811f07e507a6d3f7, ev_63f5262931ab203fe7697e62]
  - [Act / open] Upstream vendor threat exposure: amazonses.com (Tier 3 email) [ev_6b250bad248f66becf0676f6, ev_836349768bd32125dcaa07b5]
  - [Act / open] Upstream vendor threat exposure: zoho.in (Tier 3 crm_chat) [ev_6b250bad248f66becf0676f6, ev_45ea9c4b8f898003eafafbfe]
  - [Act / open] Upstream vendor threat exposure: transmail.net.in (Tier 3 email) [ev_6b250bad248f66becf0676f6, ev_1f63aeb9d5303c5f192c5f73]
  - [Track* / owner_review] [UNVERIFIED_CLAIM] ransomware_claim targeting aubank.in (alphv) [ev_0f24f20a7e8c4d2a0ed30ed9]
  - [Track* / owner_review] [UNVERIFIED_CLAIM] brand_mention targeting AU Small Finance Bank (Scarlettgroup) [ev_73f5ad85d58ac7983911e74e]
  - [Track* / owner_review] [UNVERIFIED_CLAIM] brand_mention targeting au.bank.in (Scarlettgroup) [ev_4326752b009321e93781f702]
