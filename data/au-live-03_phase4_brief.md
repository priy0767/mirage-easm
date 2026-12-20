# Phase 4 Threat Intelligence Brief (`au-live-03`)

100% passive & lawful clearnet telemetry. Leak-site claims remain `UNVERIFIED_CLAIM` until independently corroborated.

## Active Threat IOCs (5 active; 0 CDN/RIOT IPs suppressed)
- **C2** `domaincontrol.com` via `otx` ({'id': 'Virus:Win32/Triusor.A', 'display_name': 'Virus:Win32/Triusor.A', 'target': '/malware/Virus:Win32/Triusor.A'}) (conf=0.92) [ev_ccfa27b3850ac66ba6cb5520]
- **MALWARE_HOST** `trendmicro.com` via `otx` (conf=0.92) [ev_5cf1301c06b7f6ee4a1cb0ee]
- **C2** `transmail.net.in` via `otx` (conf=0.79) [ev_17474ba324506c09c97a020b]
- **PHISHING** `akamai.net` via `otx` ({'id': 'Trojan:Win32/SmokeLoader', 'display_name': 'Trojan:Win32/SmokeLoader', 'target': '/malware/Trojan:Win32/SmokeLoader'}) (conf=0.92) [ev_fa132d1f137ef5bd27a34a56]
- **PHISHING** `zoho.in` via `otx` ({'id': 'SystemBC', 'display_name': 'SystemBC', 'target': None}) (conf=0.92) [ev_a3b6615013a2d2529dd64116]

## Dark-Web & Leak-Site Mentions (14 relevant; 12 'AU' noise collisions filtered)
- **CORROBORATED_SIGNAL** (`brand_mention`) on `trendmicro.com` via `otx_pulse` (unknown actor, p=0.93) [ev_db0284396cad6ef8251006d8, ev_5cf1301c06b7f6ee4a1cb0ee]
- **CORROBORATED_SIGNAL** (`brand_mention`) on `zoho.in` via `otx_pulse` (Unknown APT Group(s) / Threat Actor (s), p=0.93) [ev_a64b1395937e815050ef2ec4, ev_a3b6615013a2d2529dd64116]
- **CORROBORATED_SIGNAL** (`brand_mention`) on `zoho.in` via `otx_pulse` (Kudelski, p=0.93) [ev_e510c9a3540fc66f00c21145, ev_a3b6615013a2d2529dd64116]
- **CORROBORATED_SIGNAL** (`brand_mention`) on `zoho.in` via `otx_pulse` (Bad, p=0.93) [ev_9db28434eb0be76724b6c598, ev_a3b6615013a2d2529dd64116]
- **CORROBORATED_SIGNAL** (`brand_mention`) on `zoho.in` via `otx_pulse` (Unknown APT Group(s) / Threat Actor (s), p=0.93) [ev_f7917b557775bbd2afc043bc, ev_a3b6615013a2d2529dd64116]
- **CORROBORATED_SIGNAL** (`brand_mention`) on `akamai.net` via `otx_pulse` (unknown actor, p=0.93) [ev_9b552c094681995f6cc40254, ev_fa132d1f137ef5bd27a34a56]
- **CORROBORATED_SIGNAL** (`brand_mention`) on `akamai.net` via `otx_pulse` (Looking, p=0.93) [ev_4719f175ac3941a6555d42fa, ev_fa132d1f137ef5bd27a34a56]
- **CORROBORATED_SIGNAL** (`brand_mention`) on `akamai.net` via `otx_pulse` (Ze, p=0.93) [ev_5c091987906e643264b860ea, ev_fa132d1f137ef5bd27a34a56]
- **UNVERIFIED_CLAIM** (`ransomware_claim`) on `AU Small Finance Bank` via `ransomware_live` (Scarlettgroup, p=0.83) [ev_070dcb932759175c7a54cc24]
- **UNVERIFIED_CLAIM** (`ransomware_claim`) on `au.bank.in` via `ransomware_live` (Scarlettgroup, p=0.83) [ev_a08381e888e76462fbcce9db]
- **UNVERIFIED_CLAIM** (`ransomware_claim`) on `aubank.in` via `ransomware_live` (alphv, p=0.83) [ev_bb6e21ad3cca8380f1ebfab0]
- **UNVERIFIED_CLAIM** (`ransomware_claim`) on `outlook.com` via `ransomware_live` (emperador, p=0.83) [ev_4b88b4cb2257de9df4abf25b]
- **UNVERIFIED_CLAIM** (`ransomware_claim`) on `outlook.com` via `ransomware_live` (qiulong, p=0.83) [ev_01da3fc053dd4884214751e6]
- **UNVERIFIED_CLAIM** (`ransomware_claim`) on `outlook.com` via `ransomware_live` (8base, p=0.83) [ev_aa6bfe684f90feb57c6ed126]

## Infostealer Exposure (Aggregate Counts Only — Zero PII Stored)
- `au.bank.in`: employees=0, users=321, 3rd-party=0, delta=+0 [ev_d24f4068ea9946836a957594]
- `aubank.in`: employees=54, users=7115, 3rd-party=298, delta=+0 [ev_75919fa8045e771011593eed]
- `domaincontrol.com`: employees=0, users=7, 3rd-party=0, delta=+0 [ev_6cc909ffa946fd9924ef49cd]
- `exclaimer.net`: employees=0, users=13, 3rd-party=0, delta=+0 [ev_ec78a2f37caabd12eef6130a]
- `mail2india.org`: employees=0, users=0, 3rd-party=0, delta=+0 [ev_ba0457f9206c6869e879e2cf]
- `nlsmtp.com`: employees=0, users=0, 3rd-party=0, delta=+0 [ev_bde9d0a36c10409eaa3463ea]

## Banking Journey Impact (NetworkX Supply-Chain Correlation)
- No upstream Banking Journey paths impacted.

## CERT-In 6-Hour SLA Drift Alerts (10)
- **new_active_phishing_ioc** (`otx:akamai.net`) [ev_fa132d1f137ef5bd27a34a56]
- **new_darkweb_threat_claim** (`otx_pulse:trendmicro.com:anon`) [ev_db0284396cad6ef8251006d8, ev_5cf1301c06b7f6ee4a1cb0ee]
- **new_darkweb_threat_claim** (`otx_pulse:akamai.net:anon`) [ev_9b552c094681995f6cc40254, ev_fa132d1f137ef5bd27a34a56]
- **new_darkweb_threat_claim** (`otx_pulse:akamai.net:Looking`) [ev_4719f175ac3941a6555d42fa, ev_fa132d1f137ef5bd27a34a56]
- **new_darkweb_threat_claim** (`otx_pulse:akamai.net:Ze`) [ev_5c091987906e643264b860ea, ev_fa132d1f137ef5bd27a34a56]
- **new_darkweb_threat_claim** (`ransomware_live:AU Small Finance Bank:Scarlettgroup`) [ev_070dcb932759175c7a54cc24]
- **new_darkweb_threat_claim** (`ransomware_live:au.bank.in:Scarlettgroup`) [ev_a08381e888e76462fbcce9db]
- **new_vendor_breach_claim** (`ransomware_live:outlook.com:emperador`) [ev_4b88b4cb2257de9df4abf25b]
- **new_vendor_breach_claim** (`ransomware_live:outlook.com:qiulong`) [ev_01da3fc053dd4884214751e6]
- **new_vendor_breach_claim** (`ransomware_live:outlook.com:8base`) [ev_aa6bfe684f90feb57c6ed126]
