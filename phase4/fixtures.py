"""Offline AU Bank Phase 4 Threat Intelligence replay fixtures (zero network calls)."""
from __future__ import annotations

from typing import Any


def build_phase4_replay_fixtures() -> dict[str, Any]:
    """Return realistic offline fixtures exercising every Phase 4 feed, noise filter, & guardrail."""
    return {
        "http": {
            # 1. URLhaus: Active phishing kit on lookalike domain + malicious script hash
            "urlhaus:domain:au-bank-kyc-verify.xyz": {
                "query_status": "is_host",
                "host": "au-bank-kyc-verify.xyz",
                "firstseen": "2026-12-14 08:15:00 UTC",
                "urls": [
                    {
                        "url": "https://au-bank-kyc-verify.xyz/login/kyc-update",
                        "url_status": "online",
                        "date_added": "2026-12-14 08:15:00 UTC",
                        "tags": ["phishing", "indian-bank", "au0101-clone"],
                    }
                ],
            },
            "urlhaus:sha256:" + ("d" * 64): {
                "query_status": "is_payload",
                "signature": "Magecart",
                "firstseen": "2026-12-15 03:00:00 UTC",
                "urls": [{"tags": ["magecart", "skimmer"], "date_added": "2026-12-15 03:00:00 UTC"}],
            },
            # 2. ThreatFox: C2 indicator on lookalike IP & Magecart script hash
            "threatfox:198.51.100.77": {
                "query_status": "ok",
                "data": [
                    {
                        "ioc": "198.51.100.77",
                        "threat_type": "botnet_cc",
                        "malware_printable": "RedLine Stealer",
                        "confidence_level": 90,
                        "first_seen": "2026-12-13 14:00:00 UTC",
                        "last_seen": "2026-12-16 09:00:00 UTC",
                    }
                ],
            },
            "threatfox:" + ("d" * 64): {
                "query_status": "ok",
                "data": [
                    {
                        "ioc": "d" * 64,
                        "threat_type": "payload",
                        "malware_printable": "Magecart JS Skimmer",
                        "confidence_level": 95,
                        "first_seen": "2026-12-15 03:00:00 UTC",
                    }
                ],
            },
            # 3. AlienVault OTX: Banking phishing campaign pulse on lookalike domain
            "otx:domain:au-bank-kyc-verify.xyz": {
                "pulse_info": {
                    "count": 2,
                    "pulses": [
                        {
                            "id": "pulse-au-phish-2026",
                            "name": "AU Small Finance Bank KYC Phishing Campaign Dec 2026",
                            "description": "Active phishing kit impersonating AU 0101 NetBanking targeting Indian banking customers.",
                            "adversary": "FIN-Phish-IN",
                            "tags": ["phishing", "banking", "credential-harvesting"],
                            "malware_families": ["AU0101-PhishKit"],
                            "created": "2026-12-14T09:00:00Z",
                            "modified": "2026-12-16T06:00:00Z",
                        }
                    ],
                }
            },
            # 4. GreyNoise Community: Cloudflare CDN IP (RIOT=true -> benign_riot) + Scanner IP (noise=true)
            "greynoise:104.18.12.34": {
                "ip": "104.18.12.34",
                "noise": False,
                "riot": True,
                "classification": "benign",
                "name": "Cloudflare",
                "last_seen": "2026-12-16",
                "message": "Success",
            },
            "greynoise:198.51.100.77": {
                "ip": "198.51.100.77",
                "noise": True,
                "riot": False,
                "classification": "malicious",
                "name": "unknown",
                "last_seen": "2026-12-16",
                "message": "Success",
            },
            # 5. AbuseIPDB: High score on Cloudflare shared IP (MUST be suppressed by GreyNoise RIOT!) + bad lookalike IP
            "abuseipdb:104.18.12.34": {
                "data": {
                    "ipAddress": "104.18.12.34",
                    "abuseConfidenceScore": 85,
                    "totalReports": 42,
                    "isp": "Cloudflare, Inc.",
                    "usageType": "Content Delivery Network",
                    "lastReportedAt": "2026-12-16T05:00:00Z",
                }
            },
            "abuseipdb:198.51.100.77": {
                "data": {
                    "ipAddress": "198.51.100.77",
                    "abuseConfidenceScore": 92,
                    "totalReports": 115,
                    "isp": "Bulletproof Offshore Hosting",
                    "usageType": "Data Center/Web Hosting/Transit",
                    "lastReportedAt": "2026-12-16T07:00:00Z",
                }
            },
            # 6. Ransomware.live API v2:
            #    (a) Unverified leak-site claim against a Phase 3 vendor (`razorpay.com` or `zoho.in`)
            #    (b) Obvious non-bank "AU" collision (Australian gov agency) to verify noise drop!
            "ransomware_live:au small finance bank": [
                {
                    "victim": "Australian Government Department of Gold Bullion (AU)",
                    "group": "LockBit",
                    "website": "mining.gov.au",
                    "description": "Claimed compromise of Canberra Australia mining portal (.gov.au).",
                    "discovered": "2026-12-12T10:00:00Z",
                }
            ],
            "ransomware_live:razorpay.com": [
                {
                    "victim": "Razorpay Payment Gateway Partner Portal",
                    "group": "Akira",
                    "website": "razorpay.com",
                    "description": "Unverified ransomware claim alleging exfiltrated merchant integration logs from razorpay.com.",
                    "discovered": "2026-12-15T18:30:00Z",
                }
            ],
            # 7. Hudson Rock Cavalier OSINT API (with deliberate fake PII fields to prove PII-stripping!)
            "hudson_rock:au.bank.in": {
                "employees": 4,
                "users": 19,
                "third_parties": 7,
                "last_employee_compromised": "2026-12-10T11:20:00Z",
                # Deliberate forbidden PII fields that Phase 4 MUST strip before evidence/DB!
                "passwords": ["SECRET_SHOULD_NEVER_BE_STORED_123"],
                "emails": ["victim.employee@au.bank.in"],
                "stealers": [{"username": "jdoe", "password": "PLAINTEXT_LEAK_PASSWORD"}],
            },
            "hudson_rock:aubank.in": {
                "employees": 11,
                "users": 64,
                "third_parties": 12,
                "last_employee_compromised": "2026-11-28T09:10:00Z",
            },
            # 8. Ahmia.fi clearnet Tor index (HTML clearnet results — NEVER visits .onion)
            "ahmia:au 0101": (
                "<html><body><ol class='searchResults'>"
                "<li class='result'><h4>AU 0101 NetBanking Phishing Kit v3</h4>"
                "<p>Fresh AU Small Finance Bank scampage and OTP grabber kit for au.bank.in.</p>"
                "<cite>http://exampledarkmarket1234.onion/kits/au0101</cite></li>"
                "<li class='result'><h4>Sydney Australia Travel Forum</h4>"
                "<p>Best hotels in Melbourne Australia and Sydney .com.au tips.</p>"
                "<cite>http://exampletravel5678.onion/aus</cite></li>"
                "</ol></body></html>"
            ),
        }
    }
