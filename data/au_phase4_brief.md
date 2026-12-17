# Phase 4 Threat Intelligence Brief (`au-live-02`)

100% passive & lawful clearnet telemetry. Leak-site claims remain `UNVERIFIED_CLAIM` until independently corroborated.

## Active Threat IOCs (5 active; 0 CDN/RIOT IPs suppressed)
- **C2** `transmail.net.in` via `otx` (conf=0.79) [ev_9b3d6cca29176d0975c61d11]
- **PHISHING** `zoho.in` via `otx` ({'id': 'SystemBC', 'display_name': 'SystemBC', 'target': None}) (conf=0.92) [ev_faa38471abc75297fe96a5a4]
- **MALWARE_HOST** `trendmicro.com` via `otx` (conf=0.92) [ev_d992524a42d4848a765d386e]
- **C2** `amazonses.com` via `otx` ({'id': 'APT 10', 'display_name': 'APT 10', 'target': None}) (conf=0.92) [ev_1e8777fdec02eefc87dd476c]
- **C2** `domaincontrol.com` via `otx` ({'id': 'Virus:Win32/Triusor.A', 'display_name': 'Virus:Win32/Triusor.A', 'target': '/malware/Virus:Win32/Triusor.A'}) (conf=0.92) [ev_190cedadd786d404c6ce4010]

## Dark-Web & Leak-Site Mentions (4 relevant; 22 'AU' noise collisions filtered)
- **CORROBORATED_SIGNAL** (`brand_mention`) on `zoho.in` via `otx_pulse` (Kudelski, p=0.93) [ev_968912330653358c19a24ba3, ev_faa38471abc75297fe96a5a4]
- **UNVERIFIED_CLAIM** (`brand_mention`) on `AU Small Finance Bank` via `ransomware_live` (Scarlettgroup, p=0.61) [ev_09c58e3ca6f4755c19d2433d]
- **UNVERIFIED_CLAIM** (`brand_mention`) on `au.bank.in` via `ransomware_live` (Scarlettgroup, p=0.61) [ev_7c165ba43effe98a7337d82f]
- **UNVERIFIED_CLAIM** (`ransomware_claim`) on `aubank.in` via `ransomware_live` (alphv, p=0.83) [ev_3694ee4d286dd96e38321e20]

## Infostealer Exposure (Aggregate Counts Only — Zero PII Stored)
- `au.bank.in`: employees=0, users=321, 3rd-party=0, delta=+0 [ev_9cb40afcf6a173b8e5add445]
- `aubank.in`: employees=54, users=7115, 3rd-party=298, delta=+0 [ev_4fe36d34c2bbb0aa7c99d1af]
- `amazonses.com`: employees=0, users=0, 3rd-party=0, delta=+0 [ev_83474e72123c8f9c822f13b9]
- `domaincontrol.com`: employees=0, users=7, 3rd-party=0, delta=+0 [ev_112485e20a1c5b4acf9fc442]
- `exclaimer.net`: employees=0, users=13, 3rd-party=0, delta=+0 [ev_c8caab0656a2d5aa04d8ede4]
- `mail2india.org`: employees=0, users=0, 3rd-party=0, delta=+0 [ev_7a2bd492fd662547e8288125]
- `nlsmtp.com`: employees=0, users=0, 3rd-party=0, delta=+0 [ev_f1b2536bd4b58f8dfc5a4094]

## Banking Journey Impact (NetworkX Supply-Chain Correlation)
- No upstream Banking Journey paths impacted.

## CERT-In 6-Hour SLA Drift Alerts (9)
- **new_malicious_ioc** (`otx:transmail.net.in`) [ev_9b3d6cca29176d0975c61d11]
- **new_active_phishing_ioc** (`otx:zoho.in`) [ev_faa38471abc75297fe96a5a4]
- **new_malicious_ioc** (`otx:trendmicro.com`) [ev_d992524a42d4848a765d386e]
- **new_malicious_ioc** (`otx:amazonses.com`) [ev_1e8777fdec02eefc87dd476c]
- **new_malicious_ioc** (`otx:domaincontrol.com`) [ev_190cedadd786d404c6ce4010]
- **new_darkweb_threat_claim** (`otx_pulse:zoho.in:Kudelski`) [ev_968912330653358c19a24ba3, ev_faa38471abc75297fe96a5a4]
- **new_darkweb_threat_claim** (`ransomware_live:AU Small Finance Bank:Scarlettgroup`) [ev_09c58e3ca6f4755c19d2433d]
- **new_darkweb_threat_claim** (`ransomware_live:au.bank.in:Scarlettgroup`) [ev_7c165ba43effe98a7337d82f]
- **new_darkweb_threat_claim** (`ransomware_live:aubank.in:alphv`) [ev_3694ee4d286dd96e38321e20]
