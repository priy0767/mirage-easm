# Phase 4 Threat Intelligence Brief (`au-live-04`)

100% passive & lawful clearnet telemetry. Leak-site claims remain `UNVERIFIED_CLAIM` until independently corroborated.

## Active Threat IOCs (5 active; 0 CDN/RIOT IPs suppressed)
- **C2** `transmail.net.in` via `otx` (conf=0.79) [ev_1f63aeb9d5303c5f192c5f73]
- **MALWARE_HOST** `trendmicro.com` via `otx` (conf=0.92) [ev_3ae9b638e607fae985021102]
- **C2** `domaincontrol.com` via `otx` ({'id': 'Virus:Win32/Triusor.A', 'display_name': 'Virus:Win32/Triusor.A', 'target': '/malware/Virus:Win32/Triusor.A'}) (conf=0.92) [ev_44bde79d811f07e507a6d3f7]
- **C2** `amazonses.com` via `otx` ({'id': 'APT 10', 'display_name': 'APT 10', 'target': None}) (conf=0.92) [ev_836349768bd32125dcaa07b5]
- **PHISHING** `zoho.in` via `otx` ({'id': 'SystemBC', 'display_name': 'SystemBC', 'target': None}) (conf=0.92) [ev_45ea9c4b8f898003eafafbfe]

## Dark-Web & Leak-Site Mentions (5 relevant; 21 'AU' noise collisions filtered)
- **CORROBORATED_SIGNAL** (`phishing_kit`) on `zoho.in` via `otx_pulse` (Kudelski, p=0.97) [ev_729afc0ed5ce2557225cc900, ev_45ea9c4b8f898003eafafbfe]
- **CORROBORATED_SIGNAL** (`ransomware_claim`) on `zoho.in` via `otx_pulse` (Unknown APT Group(s) / Threat Actor (s), p=0.98) [ev_b110f523a9da5a307527c764, ev_45ea9c4b8f898003eafafbfe]
- **UNVERIFIED_CLAIM** (`brand_mention`) on `AU Small Finance Bank` via `ransomware_live` (Scarlettgroup, p=0.61) [ev_73f5ad85d58ac7983911e74e]
- **UNVERIFIED_CLAIM** (`brand_mention`) on `au.bank.in` via `ransomware_live` (Scarlettgroup, p=0.61) [ev_4326752b009321e93781f702]
- **UNVERIFIED_CLAIM** (`ransomware_claim`) on `aubank.in` via `ransomware_live` (alphv, p=0.83) [ev_0f24f20a7e8c4d2a0ed30ed9]

## Infostealer Exposure (Aggregate Counts Only — Zero PII Stored)
- `au.bank.in`: employees=0, users=321, 3rd-party=0, delta=+0 [ev_5203320bf4c45f2a24016338]
- `aubank.in`: employees=54, users=7115, 3rd-party=298, delta=+0 [ev_4b259d40c63b99269dc3d228]
- `amazonses.com`: employees=0, users=0, 3rd-party=0, delta=+0 [ev_50cd5035e2d6492855931115]
- `domaincontrol.com`: employees=0, users=7, 3rd-party=0, delta=+0 [ev_63f5262931ab203fe7697e62]
- `exclaimer.net`: employees=0, users=13, 3rd-party=0, delta=+0 [ev_83f73e417c461829266150de]
- `mail2india.org`: employees=0, users=0, 3rd-party=0, delta=+0 [ev_ed617013f9f12ab2763c91c9]
- `nlsmtp.com`: employees=0, users=0, 3rd-party=0, delta=+0 [ev_67f14dfd63bad511b7e50337]

## Banking Journey Impact (NetworkX Supply-Chain Correlation)
- No upstream Banking Journey paths impacted.

## CERT-In 6-Hour SLA Drift Alerts (5)
- **new_malicious_ioc** (`otx:amazonses.com`) [ev_836349768bd32125dcaa07b5]
- **new_darkweb_threat_claim** (`otx_pulse:zoho.in:Kudelski`) [ev_729afc0ed5ce2557225cc900, ev_45ea9c4b8f898003eafafbfe]
- **new_vendor_breach_claim** (`otx_pulse:zoho.in:Unknown APT Group(s) / Threat Actor (s)`) [ev_b110f523a9da5a307527c764, ev_45ea9c4b8f898003eafafbfe]
- **new_darkweb_threat_claim** (`ransomware_live:AU Small Finance Bank:Scarlettgroup`) [ev_73f5ad85d58ac7983911e74e]
- **new_darkweb_threat_claim** (`ransomware_live:au.bank.in:Scarlettgroup`) [ev_4326752b009321e93781f702]
