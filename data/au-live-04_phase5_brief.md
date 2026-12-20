# Phase 5 Prioritization & Operationalization Brief (`au-live-04`)

- **Scope:** `au_bank_real` (`passive_readonly`)
- **Dual-Scope Guardrail:** `allow_active_probes=False`, `allow_live_ticketing=False`
- **AI Engine:** mode=`live`, llm=`llama-server`, is_mock=`False` (Zero LLM risk scoring; deterministic CISA SSVC)

## CISA SSVC Decision Summary
- **Act (24–72 hrs):** 7
- **Attend (7–14 days):** 1
- **Track* (30 days / Owner Verification):** 3
- **Track (Standard cycle):** 0
- **Total Prioritized Findings:** 11

## Top Prioritized Findings
- **[Act] 77.2/100** (`darkweb_threat` | status=`open` | SLA=`24-72 hrs`) — [CORROBORATED_SIGNAL] phishing_kit targeting zoho.in (Kudelski) (Journeys: Perimeter) [ev_729afc0ed5ce2557225cc900, ev_45ea9c4b8f898003eafafbfe]
- **[Act] 77.1/100** (`darkweb_threat` | status=`open` | SLA=`24-72 hrs`) — [CORROBORATED_SIGNAL] ransomware_claim targeting zoho.in (Unknown APT Group(s) / Threat Actor (s)) (Journeys: Perimeter) [ev_b110f523a9da5a307527c764, ev_45ea9c4b8f898003eafafbfe]
- **[Act] 70.7/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: trendmicro.com (Tier 3 cdn_waf) (Journeys: Perimeter) [ev_2fcb0a9c137c5e3bd2cf689c, ev_3ae9b638e607fae985021102]
- **[Act] 70.7/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: domaincontrol.com (Tier 3 cdn_waf) (Journeys: Perimeter) [ev_6f710b53237dcc8988d7f488, ev_44bde79d811f07e507a6d3f7, ev_63f5262931ab203fe7697e62]
- **[Act] 70.7/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: amazonses.com (Tier 3 email) (Journeys: Perimeter) [ev_6b250bad248f66becf0676f6, ev_836349768bd32125dcaa07b5]
- **[Act] 70.7/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: zoho.in (Tier 3 crm_chat) (Journeys: Perimeter) [ev_6b250bad248f66becf0676f6, ev_45ea9c4b8f898003eafafbfe]
- **[Act] 68.8/100** (`vendor_risk` | status=`open` | SLA=`24-72 hrs`) — Upstream vendor threat exposure: transmail.net.in (Tier 3 email) (Journeys: Perimeter) [ev_6b250bad248f66becf0676f6, ev_1f63aeb9d5303c5f192c5f73]
- **[Attend] 55.8/100** (`vendor_risk` | status=`open` | SLA=`7-14 days`) — Upstream vendor threat exposure: exclaimer.net (Tier 3 email) (Journeys: Perimeter) [ev_6b250bad248f66becf0676f6, ev_83f73e417c461829266150de]
- **[Track*] 65.1/100** (`darkweb_threat` | status=`owner_review` | SLA=`30 days`) — [UNVERIFIED_CLAIM] ransomware_claim targeting aubank.in (alphv) (Journeys: Perimeter) [ev_0f24f20a7e8c4d2a0ed30ed9]
- **[Track*] 42.9/100** (`darkweb_threat` | status=`owner_review` | SLA=`30 days`) — [UNVERIFIED_CLAIM] brand_mention targeting AU Small Finance Bank (Scarlettgroup) (Journeys: Perimeter) [ev_73f5ad85d58ac7983911e74e]
- **[Track*] 42.9/100** (`darkweb_threat` | status=`owner_review` | SLA=`30 days`) — [UNVERIFIED_CLAIM] brand_mention targeting au.bank.in (Scarlettgroup) (Journeys: Perimeter) [ev_4326752b009321e93781f702]

## Dual-Sided Owner Verification Queue (3 Phase 5 questions)
- `oq5_147cdae025631304` (finding `pf_8aebfc179d5cc45d`): Does the evidence indicate a ransomware threat specifically targeting aubank.in by the alphv group, based on public data references? [supporting: ev_0f24f20a7e8c4d2a0ed30ed9]
- `oq5_438f9a736c6eaabf` (finding `pf_32421b0b94e94661`): Does the domain 'au.bank.in' in the evidence indicate a spoofing or impersonation attempt targeting AU Small Finance Bank, based on the provided brand mention? [supporting: ev_73f5ad85d58ac7983911e74e]
- `oq5_3e8bd9356430d62a` (finding `pf_a92a3ecc924ff42b`): Does the domain 'au.bank.in' represent a spoofing attempt targeting AU Small Finance Bank, based on the evidence provided? [supporting: ev_4326752b009321e93781f702]

## Enterprise Integrations & Compliance Exports
- Deliveries recorded: `{'new_deliveries': 24, 'deduplicated_skipped': 0, 'sent': 0, 'simulated_readonly': 24, 'failed': 0}`
- OASIS SARIF 2.1.0 (DefectDojo): `data\phase5_exports\au-live-04_defectdojo.sarif.json`
- SIEM CEF / NDJSON: `data\phase5_exports\au-live-04_siem.cef`
- Compliance Audit Pack (RBI / PCI DSS v4.0.1 / CERT-In 6h): `data\phase5_exports\au-live-04_compliance_pack.md`
