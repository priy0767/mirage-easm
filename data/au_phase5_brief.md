# Phase 5 Prioritization & Operationalization Brief (`au-live-02`)

- **Scope:** `au_bank_real` (`passive_readonly`)
- **Dual-Scope Guardrail:** `allow_active_probes=False`, `allow_live_ticketing=False`
- **AI Engine:** mode=`live`, llm=`llama-server`, is_mock=`False` (Zero LLM risk scoring; deterministic CISA SSVC)

## CISA SSVC Decision Summary
- **Act (24–72 hrs):** 8
- **Attend (7–14 days):** 18
- **Track* (30 days / Owner Verification):** 7
- **Track (Standard cycle):** 0
- **Total Prioritized Findings:** 33

## Top Prioritized Findings
- **[Act] 68.4/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: trendmicro.com (Tier 3 cdn_waf) (Journeys: Perimeter) [ev_14d5a7ca5da4836b01743b39, ev_d992524a42d4848a765d386e]
- **[Act] 68.4/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: domaincontrol.com (Tier 3 cdn_waf) (Journeys: Perimeter) [ev_ed201ccb1d4f707927148282, ev_190cedadd786d404c6ce4010, ev_112485e20a1c5b4acf9fc442]
- **[Act] 68.4/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: zoho.in (Tier 3 crm_chat) (Journeys: Perimeter) [ev_1fca0de9fdee74cc24e65961, ev_faa38471abc75297fe96a5a4]
- **[Act] 68.4/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: amazonses.com (Tier 3 email) (Journeys: Perimeter) [ev_1fca0de9fdee74cc24e65961, ev_1e8777fdec02eefc87dd476c]
- **[Act] 66.5/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: transmail.net.in (Tier 3 email) (Journeys: Perimeter) [ev_1fca0de9fdee74cc24e65961, ev_9b3d6cca29176d0975c61d11]
- **[Act] 63.3/100** (`darkweb_threat` | status=`open` | SLA=`24-72 hrs`) — [CORROBORATED_SIGNAL] brand_mention targeting zoho.in (Kudelski) (Journeys: Perimeter) [ev_968912330653358c19a24ba3, ev_faa38471abc75297fe96a5a4]
- **[Act] 57.6/100** (`misconfiguration` | status=`open` | SLA=`24-72 hrs`) — [tls_cert] cert-expiring @ au.bank.in (Journeys: Perimeter) [ev_f5e2f7891447a570847ea75a]
- **[Act] 57.6/100** (`misconfiguration` | status=`open` | SLA=`24-72 hrs`) — [tls_cert] cert-expiring @ aubank.in (Journeys: Perimeter) [ev_e4090fc765cddb3859186ec6]
- **[Attend] 54.0/100** (`cve` | status=`open` | SLA=`7-14 days`) — CVE-2020-11022 on jQuery (1.12.4) @ strapi-netbanking.cug.au.bank.in (Journeys: NetBanking) [ev_2f6a97de37d0b2d5cbb932f6, ev_f8f51eeeb6b20058424585fc]
- **[Attend] 53.6/100** (`vendor_risk` | status=`open` | SLA=`7-14 days`) — Upstream vendor threat exposure: exclaimer.net (Tier 3 email) (Journeys: Perimeter) [ev_1fca0de9fdee74cc24e65961, ev_c8caab0656a2d5aa04d8ede4]
- **[Attend] 53.2/100** (`cve` | status=`open` | SLA=`7-14 days`) — CVE-2020-11023 on jQuery (1.12.4) @ strapi-netbanking.cug.au.bank.in (Journeys: NetBanking) [ev_1c9b5da7823538b5c4e34e5e, ev_f8f51eeeb6b20058424585fc]
- **[Attend] 52.9/100** (`misconfiguration` | status=`open` | SLA=`7-14 days`) — [tls_cert] cert-expiring @ website-logs.au.bank.in (Journeys: Perimeter) [ev_9352f09a93d04d6150fdb114]
- **[Attend] 52.9/100** (`misconfiguration` | status=`open` | SLA=`7-14 days`) — [tls_cert] cert-expiring @ ww1.au.bank.in (Journeys: Perimeter) [ev_590e3e2262bf1b367b8726ba]
- **[Attend] 52.9/100** (`misconfiguration` | status=`open` | SLA=`7-14 days`) — [tls_cert] cert-expiring @ web-api.au.bank.in (Journeys: Perimeter) [ev_42791e7018ac9cb26d7ece7e]
- **[Attend] 52.9/100** (`misconfiguration` | status=`open` | SLA=`7-14 days`) — [tls_cert] cert-expiring @ mcard.au.bank.in (Journeys: Perimeter) [ev_1b361c5fb3d0860e39ee48e7]

## Dual-Sided Owner Verification Queue (7 Phase 5 questions)
- `oq5_6f1ef390ba938298` (finding `pf_7bdba6d9d2cf8b39`): Did the ransomware group ALPHV threaten to leak data from aubank.in, as indicated by evidence ev_3694ee4d286dd96e38321e20? [supporting: ev_3694ee4d286dd96e38321e20]
- `oq5_cf0981eb6dcbd0c4` (finding `pf_7948ccc66963756b`): Does the domain 'au.bank.in' exhibit evidence of brand impersonation by mimicking AU Small Finance Bank, as indicated in the provided evidence? [supporting: ev_09c58e3ca6f4755c19d2433d]
- `oq5_8c8455ab5d5fdf8e` (finding `pf_c7d9bcfe79999c8d`): Does the domain 'au.bank.in' represent a known brand impersonation or misrepresentation of AU Small Finance Bank, based on the provided evidence? [supporting: ev_7c165ba43effe98a7337d82f]
- `oq5_433efd60f47ca6ee` (finding `pf_009b91577ae72a4c`): Is there evidence of a darkweb mention linking 'au.bank.in' to ransomware activity, as indicated by the API entry? [supporting: ev_3694ee4d286dd96e38321e20]
- `oq5_cd21b4718088665d` (finding `pf_89b180e3966e8a20`): Is there evidence of unauthorized mentions of au.bank.in in darkweb threat intelligence feeds, and does this indicate a potential exposure risk? [supporting: ev_9cb40afcf6a173b8e5add445]
- `oq5_23e9161767480a9b` (finding `pf_a5e3d5cb091ae214`): Is there evidence of a domain name or subdomain reference to 'aubank.in' or similar variants in publicly available threat intelligence feeds, and does this indicate a potential misconfiguration or domain spoofing risk for au.bank.in? [supporting: ev_4fe36d34c2bbb0aa7c99d1af]
- `oq5_11d0bde9032efbb1` (finding `pf_b639730b42a1e8d4`): Is there evidence of a darkweb mention linking au.bank.in to AU Small Finance Bank in ransomware threat intelligence? [supporting: ev_7c165ba43effe98a7337d82f]

## Enterprise Integrations & Compliance Exports
- Deliveries recorded: `{'new_deliveries': 44, 'deduplicated_skipped': 0, 'sent': 0, 'simulated_readonly': 44, 'failed': 0}`
- OASIS SARIF 2.1.0 (DefectDojo): `data\phase5_exports\au-live-02_defectdojo.sarif.json`
- SIEM CEF / NDJSON: `data\phase5_exports\au-live-02_siem.cef`
- Compliance Audit Pack (RBI / PCI DSS v4.0.1 / CERT-In 6h): `data\phase5_exports\au-live-02_compliance_pack.md`
