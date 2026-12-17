"""Offline AU Bank dual-apex passive replay fixtures for tests and offline judging demos."""
from __future__ import annotations

import io
from typing import Any


def _make_png(variant: str) -> bytes:
    from PIL import Image, ImageDraw

    img = Image.new("RGB", (256, 160), (245, 245, 250))
    draw = ImageDraw.Draw(img)
    if variant == "au_official":
        draw.rectangle([0, 0, 256, 36], fill=(92, 22, 114))
        draw.rectangle([16, 8, 96, 28], fill=(242, 140, 24))
        draw.rectangle([32, 52, 224, 140], fill=(255, 255, 255), outline=(92, 22, 114), width=3)
        draw.rectangle([48, 68, 208, 86], fill=(220, 220, 232))
        draw.rectangle([48, 94, 208, 112], fill=(220, 220, 232))
        draw.rectangle([80, 118, 176, 134], fill=(92, 22, 114))
    elif variant == "au_clone":
        draw.rectangle([0, 0, 256, 36], fill=(96, 26, 118))
        draw.rectangle([16, 8, 96, 28], fill=(238, 136, 28))
        draw.rectangle([32, 52, 224, 140], fill=(253, 253, 255), outline=(96, 26, 118), width=3)
        draw.rectangle([48, 68, 208, 86], fill=(218, 218, 230))
        draw.rectangle([48, 94, 208, 112], fill=(218, 218, 230))
        draw.rectangle([82, 118, 174, 134], fill=(96, 26, 118))
    elif variant == "unrelated":
        draw.rectangle([0, 0, 256, 160], fill=(15, 60, 40))
        for x in range(0, 256, 32):
            draw.polygon([(x, 0), (x + 16, 160), (x + 32, 0)], fill=(230, 210, 40))
    else:
        draw.rectangle([0, 0, 256, 160], fill=(255, 255, 255))

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def build_au_bank_replay_fixtures() -> dict[str, Any]:
    au_png = _make_png("au_official")
    clone_png = _make_png("au_clone")
    unrelated_png = _make_png("unrelated")
    favicon_au = b"AU_BANK_FAVICON_V1_ICO_BYTES"

    uuid_apex = "11111111-1111-4111-8111-111111111111"
    uuid_legacy = "22222222-2222-4222-8222-222222222222"
    uuid_nb = "33333333-3333-4333-8333-333333333333"
    uuid_uat_login = "44444444-4444-4444-8444-444444444444"
    uuid_los2 = "55555555-5555-4555-8555-555555555555"
    uuid_clone = "66666666-6666-4666-8666-666666666666"
    uuid_conflict = "77777777-7777-4777-8777-777777777777"
    uuid_unrelated = "88888888-8888-4888-8888-888888888888"

    urlscan_search_au = {
        "results": [
            {"_id": uuid_apex, "task": {"uuid": uuid_apex, "domain": "au.bank.in", "url": "https://au.bank.in/", "time": "2026-12-10T09:00:00Z"}, "page": {"domain": "au.bank.in"}},
            {"_id": uuid_nb, "task": {"uuid": uuid_nb, "domain": "netbanking.au.bank.in", "url": "https://netbanking.au.bank.in/login", "time": "2026-12-11T10:00:00Z"}, "page": {"domain": "netbanking.au.bank.in"}},
            {"_id": uuid_uat_login, "task": {"uuid": uuid_uat_login, "domain": "uat-login.au.bank.in", "url": "https://uat-login.au.bank.in/", "time": "2026-12-12T10:00:00Z"}, "page": {"domain": "uat-login.au.bank.in"}},
            {"_id": uuid_los2, "task": {"uuid": uuid_los2, "domain": "los2.au.bank.in", "url": "https://los2.au.bank.in/", "time": "2026-12-12T11:00:00Z"}, "page": {"domain": "los2.au.bank.in"}},
            {"_id": uuid_clone, "task": {"uuid": uuid_clone, "domain": "au-bank-kyc-verify.xyz", "url": "https://au-bank-kyc-verify.xyz/login", "time": "2026-12-13T11:00:00Z"}, "page": {"domain": "au-bank-kyc-verify.xyz"}},
            {"_id": uuid_conflict, "task": {"uuid": uuid_conflict, "domain": "au-verify-conflict.example", "url": "https://au-verify-conflict.example/login", "time": "2026-12-13T12:00:00Z"}, "page": {"domain": "au-verify-conflict.example"}},
            {"_id": uuid_unrelated, "task": {"uuid": uuid_unrelated, "domain": "unrelated-neighbor.example", "url": "https://unrelated-neighbor.example/", "time": "2026-12-13T12:00:00Z"}, "page": {"domain": "unrelated-neighbor.example"}},
        ]
    }
    urlscan_search_legacy = {
        "results": [
            {"_id": uuid_legacy, "task": {"uuid": uuid_legacy, "domain": "aubank.in", "url": "https://aubank.in/", "time": "2026-12-10T09:30:00Z"}, "page": {"domain": "au.bank.in"}},
        ]
    }

    result_apex = {
        "task": {"uuid": uuid_apex, "url": "https://au.bank.in/", "time": "2026-12-10T09:00:00Z"},
        "page": {"domain": "au.bank.in", "title": "AU Small Finance Bank | Personal & Business Banking", "status": "200"},
        "data": {
            "requests": [
                {
                    "request": {
                        "frameId": "F1", "type": "Document", "documentURL": "https://au.bank.in/",
                        "request": {"url": "https://au.bank.in/", "method": "GET"},
                    },
                    "response": {
                        "type": "Document",
                        "response": {
                            "url": "https://au.bank.in/",
                            "status": 200,
                            "headers": {
                                "Server": "nginx/1.24.0 (Ubuntu)",
                                "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
                                "Content-Type": "text/html; charset=utf-8",
                            },
                        },
                        "body": "<html><head><title>AU Small Finance Bank | Personal & Business Banking</title></head><body>AU 0101</body></html>",
                    },
                },
                {
                    "request": {
                        "frameId": "F1", "type": "XHR", "documentURL": "https://au.bank.in/",
                        "request": {"url": "https://au.bank.in/api/v2/rates/deposit", "method": "GET"},
                    },
                    "response": {
                        "type": "XHR",
                        "response": {
                            "url": "https://au.bank.in/api/v2/rates/deposit",
                            "status": 200,
                            "headers": {"Content-Type": "application/json"},
                        },
                    },
                },
            ]
        },
    }

    result_legacy = {
        "task": {"uuid": uuid_legacy, "url": "https://aubank.in/", "time": "2026-12-10T09:30:00Z"},
        "page": {"domain": "au.bank.in", "title": "AU Small Finance Bank", "status": "200"},
        "data": {
            "requests": [
                {
                    "requests": [
                        {
                            "frameId": "F1", "type": "Document", "documentURL": "https://aubank.in/",
                            "request": {"url": "https://aubank.in/", "method": "GET"},
                        },
                        {
                            "frameId": "F1", "type": "Document", "documentURL": "https://au.bank.in/",
                            "redirectResponse": {"url": "https://aubank.in/", "status": 301},
                            "request": {"url": "https://au.bank.in/", "method": "GET"},
                        },
                    ],
                    "request": {
                        "frameId": "F1", "type": "Document", "documentURL": "https://au.bank.in/",
                        "redirectResponse": {"url": "https://aubank.in/", "status": 301},
                        "request": {"url": "https://au.bank.in/", "method": "GET"},
                    },
                    "response": {
                        "type": "Document",
                        "response": {
                            "url": "https://au.bank.in/",
                            "status": 200,
                            "headers": {"Location": "https://au.bank.in/", "Strict-Transport-Security": "max-age=31536000; preload"},
                        },
                    },
                }
            ]
        },
    }

    result_nb = {
        "task": {"uuid": uuid_nb, "url": "https://netbanking.au.bank.in/login", "time": "2026-12-11T10:00:00Z"},
        "page": {"domain": "netbanking.au.bank.in", "title": "AU 0101 NetBanking Login", "status": "200"},
        "data": {
            "requests": [
                {
                    "request": {
                        "frameId": "F1", "type": "Document", "documentURL": "https://netbanking.au.bank.in/login",
                        "request": {"url": "https://netbanking.au.bank.in/login", "method": "GET"},
                    },
                    "response": {
                        "type": "Document",
                        "response": {
                            "url": "https://netbanking.au.bank.in/login",
                            "status": 200,
                            "headers": {
                                "Server": "nginx/1.18.0 (Ubuntu)",
                                "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
                                "Content-Type": "text/html",
                            },
                        },
                        "body": "<html><head><title>AU 0101 NetBanking Login</title></head><body><script src='https://checkout.razorpay.com/v1/checkout.js'></script></body></html>",
                    },
                },
                {
                    "request": {
                        "frameId": "F1", "type": "Script", "documentURL": "https://netbanking.au.bank.in/login",
                        "request": {"url": "https://checkout.razorpay.com/v1/checkout.js", "method": "GET"},
                    },
                    "response": {
                        "type": "Script",
                        "hash": "a" * 64,
                        "response": {
                            "url": "https://checkout.razorpay.com/v1/checkout.js",
                            "status": 200,
                            "headers": {"Content-Type": "application/javascript"},
                        },
                    },
                },
                {
                    "request": {
                        "frameId": "F1", "type": "Script", "documentURL": "https://netbanking.au.bank.in/login",
                        "request": {"url": "https://netbanking.au.bank.in/static/app.js", "method": "GET"},
                    },
                    "response": {
                        "type": "Script",
                        "hash": "b" * 64,
                        "response": {
                            "url": "https://netbanking.au.bank.in/static/app.js",
                            "status": 200,
                            "headers": {"Content-Type": "application/javascript"},
                        },
                        "body": "fetch('/api/v2/auth/otp'); fetch('/graphql');",
                    },
                },
                {
                    "request": {
                        "frameId": "F1", "type": "XHR", "documentURL": "https://netbanking.au.bank.in/login",
                        "request": {"url": "https://netbanking.au.bank.in/api/v2/upi/validate", "method": "POST"},
                    },
                    "response": {
                        "type": "XHR",
                        "response": {
                            "url": "https://netbanking.au.bank.in/api/v2/upi/validate",
                            "status": 200,
                            "headers": {"Content-Type": "application/json"},
                        },
                    },
                },
            ]
        },
    }

    result_uat_login = {
        "task": {"uuid": uuid_uat_login, "url": "https://uat-login.au.bank.in/", "time": "2026-12-12T10:00:00Z"},
        "page": {"domain": "uat-login.au.bank.in", "title": "AU 0101 NetBanking Login", "status": "200"},
        "data": {
            "requests": [
                {
                    "request": {
                        "frameId": "F1", "type": "Document", "documentURL": "https://uat-login.au.bank.in/",
                        "request": {"url": "https://uat-login.au.bank.in/", "method": "GET"},
                    },
                    "response": {
                        "type": "Document",
                        "response": {
                            "url": "https://uat-login.au.bank.in/",
                            "status": 200,
                            "headers": {"Strict-Transport-Security": "max-age=31536000; preload"},
                        },
                    },
                }
            ]
        },
    }

    result_los2 = {
        "task": {"uuid": uuid_los2, "url": "https://los2.au.bank.in/", "time": "2026-12-12T11:00:00Z"},
        "page": {"domain": "los2.au.bank.in", "title": "Loan Origination Portal", "status": "200"},
        "data": {
            "requests": [
                {
                    "request": {
                        "frameId": "F1", "type": "Document", "documentURL": "https://los2.au.bank.in/",
                        "request": {"url": "https://los2.au.bank.in/", "method": "GET"},
                    },
                    "response": {
                        "type": "Document",
                        "response": {"url": "https://los2.au.bank.in/", "status": 200, "headers": {}},
                    },
                }
            ]
        },
    }

    result_clone = {
        "task": {"uuid": uuid_clone, "url": "https://au-bank-kyc-verify.xyz/login", "time": "2026-12-13T11:00:00Z"},
        "page": {"domain": "au-bank-kyc-verify.xyz", "title": "AU 0101 KYC Update Urgent", "status": "200"},
        "data": {
            "requests": [
                {
                    "request": {
                        "frameId": "F1", "type": "Document", "documentURL": "https://au-bank-kyc-verify.xyz/login",
                        "request": {"url": "https://au-bank-kyc-verify.xyz/login", "method": "GET"},
                    },
                    "response": {
                        "type": "Document",
                        "response": {"url": "https://au-bank-kyc-verify.xyz/login", "status": 200, "headers": {}},
                    },
                }
            ]
        },
    }

    result_conflict = {
        "task": {"uuid": uuid_conflict, "url": "https://au-verify-conflict.example/login", "time": "2026-12-13T12:00:00Z"},
        "page": {"domain": "au-verify-conflict.example", "title": "AU 0101 Portal", "status": "200"},
        "data": {
            "requests": [
                {
                    "request": {
                        "frameId": "F1", "type": "Document", "documentURL": "https://au-verify-conflict.example/login",
                        "request": {"url": "https://au-verify-conflict.example/login", "method": "GET"},
                    },
                    "response": {
                        "type": "Document",
                        "response": {"url": "https://au-verify-conflict.example/login", "status": 200, "headers": {}},
                    },
                }
            ]
        },
    }

    result_unrelated = {
        "task": {"uuid": uuid_unrelated, "url": "https://unrelated-neighbor.example/", "time": "2026-12-13T12:00:00Z"},
        "page": {"domain": "unrelated-neighbor.example", "title": "Random Bakery Blog", "status": "200"},
        "data": {
            "requests": [
                {
                    "request": {
                        "frameId": "F1", "type": "Document", "documentURL": "https://unrelated-neighbor.example/",
                        "request": {"url": "https://unrelated-neighbor.example/", "method": "GET"},
                    },
                    "response": {
                        "type": "Document",
                        "response": {"url": "https://unrelated-neighbor.example/", "status": 200, "headers": {}},
                    },
                }
            ]
        },
    }

    dom_nb = (
        "<!doctype html><html><head><title>AU 0101 NetBanking Login</title></head>"
        "<body><form action='/api/v2/auth/login'><input name='user'/><input type='password'/></form>"
        "<script src='https://checkout.razorpay.com/v1/checkout.js'></script>"
        "<script src='https://netbanking.au.bank.in/static/app.js'></script></body></html>"
    )
    dom_apex = (
        "<!doctype html><html><head><title>AU Small Finance Bank | Personal & Business Banking</title></head>"
        "<body><h1>AU Small Finance Bank</h1><a href='https://netbanking.au.bank.in/login'>Login</a></body></html>"
    )
    dom_uat_login = (
        "<!doctype html><html><head><title>AU 0101 NetBanking Login</title></head>"
        "<body><h1>AU 0101 NetBanking</h1><form><input type='password'/></form></body></html>"
    )
    dom_los2 = (
        "<!doctype html><html><head><title>Loan Origination Portal</title></head>"
        "<body><h1>Production Customer Loan Portal</h1></body></html>"
    )
    dom_clone = (
        "<!doctype html><html><head><title>AU 0101 KYC Update Urgent</title></head>"
        "<body><h1>AU Small Finance Bank KYC</h1><form><input type='password'/></form></body></html>"
    )

    certspotter_au = [
        {
            "dns_names": ["au.bank.in", "www.au.bank.in", "netbanking.au.bank.in"],
            "issuer": {"friendly_name": "DigiCert Global G2 TLS RSA SHA256 2020 CA1"},
            "org": "AU Small Finance Bank Limited",
            "not_before": "2026-06-01T00:00:00Z",
            "not_after": "2027-06-01T00:00:00Z",
            "key_type": "RSA",
            "key_bits": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "cert_sha256": "1" * 64,
        },
        {
            "dns_names": ["uat-login.au.bank.in", "los2.au.bank.in"],
            "issuer": {"friendly_name": "DigiCert Global G2 TLS RSA SHA256 2020 CA1"},
            "org": "AU Small Finance Bank Limited",
            "not_before": "2026-09-01T00:00:00Z",
            "not_after": "2027-09-01T00:00:00Z",
            "key_type": "RSA",
            "key_bits": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "cert_sha256": "2" * 64,
        },
    ]
    crtsh_au = [
        {
            "id": 99001,
            "name_value": "au.bank.in\nnetbanking.au.bank.in",
            "issuer_name": "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
            "org": "AU Small Finance Bank Limited",
            "not_before": "2026-06-01T00:00:00Z",
            "not_after": "2027-06-01T00:00:00Z",
            "cert_sha256": "1" * 64,
        }
    ]
    certspotter_legacy = [
        {
            "dns_names": ["aubank.in", "www.aubank.in"],
            "issuer": {"friendly_name": "DigiCert Global G2 TLS RSA SHA256 2020 CA1"},
            "org": "AU Small Finance Bank Limited",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "key_type": "RSA",
            "key_bits": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "cert_sha256": "3" * 64,
        },
        {
            "dns_names": ["uat-cards.aubank.in"],
            "issuer": {"friendly_name": "Let's Encrypt Staging CA"},
            "org": "",
            "not_before": "2026-11-01T00:00:00Z",
            "not_after": "2027-01-30T00:00:00Z",
            "key_type": "ECDSA",
            "key_bits": 256,
            "signature_algorithm": "ecdsa-with-SHA256",
            "cert_sha256": "4" * 64,
        },
    ]

    wayback_legacy = [
        ["original", "timestamp", "statuscode", "mimetype"],
        ["https://legacy-portal.aubank.in/api/v1/loans/status", "20240501120000", "200", "application/json"],
        ["https://aubank.in/soap/branch.wsdl", "20250201120000", "200", "text/xml"],
    ]

    dns_map = {
        "au.bank.in": {
            "rcode": "NOERROR",
            "records": {
                "A": ["104.18.12.34"], "AAAA": [], "CNAME": [],
                "MX": ["au-bank-in.mail.protection.outlook.com"],
                "NS": ["ns1.cloudflare.com", "ns2.cloudflare.com"],
                "TXT": ["v=spf1 include:spf.protection.outlook.com -all"],
            },
            "dmarc": ["v=DMARC1; p=reject; rua=mailto:dmarc@au.bank.in"],
        },
        "www.au.bank.in": {
            "rcode": "NOERROR",
            "records": {"A": ["104.18.12.34"], "AAAA": [], "CNAME": ["au.bank.in"], "MX": [], "NS": [], "TXT": []},
            "cname_rcode": "NOERROR",
        },
        "netbanking.au.bank.in": {
            "rcode": "NOERROR",
            "records": {"A": ["23.45.67.89"], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []},
        },
        "uat-login.au.bank.in": {
            "rcode": "NOERROR",
            "records": {"A": ["23.45.67.90"], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []},
        },
        "los2.au.bank.in": {
            "rcode": "NOERROR",
            "records": {"A": ["104.18.12.34"], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []},
        },
        "aubank.in": {
            "rcode": "NOERROR",
            "records": {
                "A": ["104.18.12.34"], "AAAA": [], "CNAME": [],
                "MX": ["aubank-in.mail.protection.outlook.com"],
                "NS": ["ns1.cloudflare.com"],
                "TXT": ["v=spf1 include:spf.protection.outlook.com ~all"],
            },
            "dmarc": ["v=DMARC1; p=quarantine"],
        },
        "www.aubank.in": {
            "rcode": "NOERROR",
            "records": {"A": ["104.18.12.34"], "AAAA": [], "CNAME": ["aubank.in"], "MX": [], "NS": [], "TXT": []},
            "cname_rcode": "NOERROR",
        },
        "uat-cards.aubank.in": {
            "rcode": "NOERROR",
            "records": {"A": [], "AAAA": [], "CNAME": ["au-uat-cards.azurewebsites.net"], "MX": [], "NS": [], "TXT": []},
            "cname_rcode": "NXDOMAIN",
        },
        "legacy-portal.aubank.in": {
            "rcode": "NXDOMAIN",
            "records": {"A": [], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []},
        },
        "au-bank-kyc-verify.xyz": {
            "rcode": "NOERROR",
            "records": {"A": ["198.51.100.77"], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []},
        },
        "au-verify-conflict.example": {
            "rcode": "NOERROR",
            "records": {"A": ["104.18.12.34"], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []},
        },
        "unrelated-neighbor.example": {
            "rcode": "NOERROR",
            "records": {"A": ["203.0.113.55"], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []},
        },
    }

    http_map: dict[str, Any] = {
        "certspotter:au.bank.in": certspotter_au,
        "crtsh:au.bank.in": crtsh_au,
        "certspotter:aubank.in": certspotter_legacy,
        "crtsh:aubank.in": [],
        "urlscan_search:au.bank.in": urlscan_search_au,
        "urlscan_search:aubank.in": urlscan_search_legacy,
        f"urlscan_result:{uuid_apex}": result_apex,
        f"urlscan_dom:{uuid_apex}": dom_apex,
        f"urlscan_shot:{uuid_apex}": au_png,
        f"urlscan_result:{uuid_legacy}": result_legacy,
        f"urlscan_dom:{uuid_legacy}": dom_apex,
        f"urlscan_shot:{uuid_legacy}": au_png,
        f"urlscan_result:{uuid_nb}": result_nb,
        f"urlscan_dom:{uuid_nb}": dom_nb,
        f"urlscan_shot:{uuid_nb}": au_png,
        f"urlscan_result:{uuid_uat_login}": result_uat_login,
        f"urlscan_dom:{uuid_uat_login}": dom_uat_login,
        f"urlscan_shot:{uuid_uat_login}": au_png,
        f"urlscan_result:{uuid_los2}": result_los2,
        f"urlscan_dom:{uuid_los2}": dom_los2,
        f"urlscan_shot:{uuid_los2}": au_png,
        f"urlscan_result:{uuid_clone}": result_clone,
        f"urlscan_dom:{uuid_clone}": dom_clone,
        f"urlscan_shot:{uuid_clone}": clone_png,
        f"urlscan_result:{uuid_conflict}": result_conflict,
        f"urlscan_dom:{uuid_conflict}": dom_clone,
        f"urlscan_shot:{uuid_conflict}": clone_png,
        f"urlscan_result:{uuid_unrelated}": result_unrelated,
        f"urlscan_dom:{uuid_unrelated}": "<html><head><title>Random Bakery Blog</title></head><body>Bread</body></html>",
        f"urlscan_shot:{uuid_unrelated}": unrelated_png,
        "wayback:au.bank.in": [["original", "timestamp", "statuscode", "mimetype"]],
        "wayback:aubank.in": wayback_legacy,
        "internetdb:104.18.12.34": {"ip": "104.18.12.34", "ports": [80, 443], "cpes": [], "hostnames": ["au.bank.in"], "tags": ["cdn"]},
        "ripestat:104.18.12.34": {"data": {"asns": ["13335"], "prefix": "104.16.0.0/13", "holder": "CLOUDFLARENET"}},
        "internetdb:23.45.67.89": {"ip": "23.45.67.89", "ports": [443], "cpes": ["cpe:/a:igor_sysoev:nginx:1.18.0"], "hostnames": ["netbanking.au.bank.in"], "tags": []},
        "ripestat:23.45.67.89": {"data": {"asns": ["20940"], "prefix": "23.32.0.0/11", "holder": "AKAMAI-ASN1"}},
        "internetdb:23.45.67.90": {"ip": "23.45.67.90", "ports": [443], "cpes": [], "hostnames": ["uat-login.au.bank.in"], "tags": []},
        "ripestat:23.45.67.90": {"data": {"asns": ["20940"], "prefix": "23.32.0.0/11", "holder": "AKAMAI-ASN1"}},
        "internetdb:198.51.100.77": {"ip": "198.51.100.77", "ports": [80, 443], "cpes": [], "hostnames": [], "tags": []},
        "ripestat:198.51.100.77": {"data": {"asns": ["64512"], "prefix": "198.51.100.0/24", "holder": "BULLETPROOF-HOST-OFFSHORE"}},
        "internetdb:203.0.113.55": {"ip": "203.0.113.55", "ports": [80], "cpes": [], "hostnames": [], "tags": []},
        "ripestat:203.0.113.55": {"data": {"asns": ["64513"], "prefix": "203.0.113.0/24", "holder": "GENERIC-SHARED-HOSTING"}},
    }

    return {
        "http": http_map,
        "dns": dns_map,
        "favicons": {uuid_apex: favicon_au, uuid_nb: favicon_au, uuid_clone: favicon_au},
        "extra_ct_foreign": {
            "au-bank-kyc-verify.xyz": {"org": "Anonymous Offshore Proxy LLC", "issuer": "ZeroSSL"},
        },
    }
