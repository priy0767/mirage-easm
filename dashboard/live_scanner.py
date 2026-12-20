"""Mirage Full-Depth Passive EASM Pipeline Runner (v5.1 — Exact Schema Compliance & Dual-Apex AU Bank).

Auto-loads `.env` so configured API keys are active:
  * ABUSEIPDB_API_KEY  -> AbuseIPDB API v2 IP reputation (`Key` header)
  * URLQUERY_API_KEY   -> urlquery.net Public API v2 (`x-apikey` header, `data.items`)
  * ABUSECH_AUTH_KEY   -> abuse.ch URLhaus + ThreatFox (`Auth-Key` header)
  * OTX_API_KEY        -> AlienVault OTX domain pulses (`X-OTX-API-KEY` header)
  * GREYNOISE_API_KEY  -> GreyNoise Community RIOT suppression (optional)

Schema-verified against exact SQLite CHECK constraints using `ON CONFLICT DO NOTHING`
(never silently dropping rows on CHECK constraint violations) + automatic dual-apex
coverage (`au.bank.in` + `aubank.in`) when scanning AU Bank!
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import os
import random
import re
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from core.local_ai import load_local_ai
from core.policy_guard import complete_scan, start_scan, utc_now_iso
from dashboard.cloudflare_intel import (
    fetch_cloudflare_radar_bundle,
    fetch_cloudflare_urlscanner_bundle,
    get_cf_account_id,
    get_cf_radar_token,
    get_cf_url_scanner_token,
)
from dashboard.oss_intel import (
    extract_oss_candidates,
    query_deps_dev_package,
    query_osv_batch,
)
from dashboard.passive_web_intel import (
    fetch_otx_passive_urls_and_http,
    fetch_urlquery_v2_passive_bundle,
    fetch_wayback_raw_html,
    resolve_osv_cve_aliases,
)
from dashboard.rbac import (
    enforce_target_authorization,
    ensure_v5_tables,
    get_authorized_domains,
)
from db import DEFAULT_DB_PATH, open_db
from phase5.config import Phase5Config
from phase5.pipeline import run_phase5
from phase6.config import Phase6Config
from phase6.pipeline import run_phase6

try:
    import networkx as nx  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    nx = None

try:
    from PIL import Image  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    Image = None  # type: ignore[assignment]


def load_local_env_files() -> list[str]:
    loaded: list[str] = []
    for candidate in (Path(".env"), Path(__file__).resolve().parent.parent / ".env"):
        if not candidate.exists() or not candidate.is_file():
            continue
        try:
            for raw_line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and v and not os.environ.get(k):
                    os.environ[k] = v
                    loaded.append(k)
        except Exception:
            pass
    return loaded


load_local_env_files()

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
SPF_INCLUDE_RE = re.compile(r"(?:include|redirect)[:=]([a-zA-Z0-9._-]+)", re.IGNORECASE)
API_PATH_RE = re.compile(
    r"(/api(?:/v\d+(?:\.\d+)?)?/[a-zA-Z0-9_./-]+|/v\d+(?:\.\d+)?/[a-zA-Z0-9_./-]+|"
    r"/graphql|/swagger(?:\.json|/ui)?|/openapi\.json|/api-docs|"
    r"/[a-zA-Z0-9_./-]+\.(?:asmx|svc)(?:\?wsdl)?|/soap/[a-zA-Z0-9_./-]+|/oauth\d?/[a-zA-Z0-9_./-]+|"
    r"/services/[a-zA-Z0-9_./-]+|/rest/[a-zA-Z0-9_./-]+)",
    re.IGNORECASE,
)
DISTRO_BACKPORT_RE = re.compile(r"(ubuntu|deb\d+|el\d+|rhel|amzn|alpine|suse)", re.IGNORECASE)

CACHE_DIR = Path("data/cache")
KEV_CACHE_FILE = CACHE_DIR / "cisa_kev.json"
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]

TOOL_CATALOG: list[dict[str, Any]] = [
    {"id": "certspotter_ct", "name": "CertSpotter / crt.sh", "phase": 1, "category": "osint", "env_key": None, "desc": "Certificate Transparency subdomain logs"},
    {"id": "dns_google_doh", "name": "Google DNS-over-HTTPS", "phase": 1, "category": "osint", "env_key": None, "desc": "Passive A, CNAME, MX, SPF, DMARC, CAA"},
    {"id": "wayback_cdx", "name": "Wayback API / SOAP / Auth", "phase": 1, "category": "osint", "env_key": None, "desc": "Passive REST/SOAP/GraphQL/OpenAPI & auth discovery"},
    {"id": "shodan_internetdb", "name": "Shodan InternetDB", "phase": 1, "category": "osint", "env_key": None, "desc": "Passive IP ports, CPEs & CVEs"},
    {"id": "cf_urlscanner_v2", "name": "Cloudflare URL Scanner v2", "phase": 1, "category": "auth_feed", "env_key": "MIRAGE_URL_SCANNER", "desc": "Passive search, full result, DOM SRI & PNG pHash"},
    {"id": "cf_radar", "name": "Cloudflare Radar ASN/BGP", "phase": 1, "category": "auth_feed", "env_key": "MIRAGE_RADAR", "desc": "Authoritative IP->ASN, domain rank, BGP hijacks & leaks"},
    {"id": "urlscan_phash", "name": "Passive Web Intel + pHash", "phase": 1, "category": "osint", "env_key": None, "desc": "CF Scanner + urlquery v2 + OTX url_list + Wayback HTML"},
    {"id": "cisa_kev", "name": "CISA KEV Catalog", "phase": 2, "category": "osint", "env_key": None, "desc": "Official Known Exploited Vulnerabilities"},
    {"id": "cve_org_epss", "name": "CVE.org 5.1 + FIRST EPSS", "phase": 2, "category": "osint", "env_key": None, "desc": "Official CVSS & EPSS v4 exploit probability"},
    {"id": "belief_engine", "name": "Conflict-Aware Belief Engine", "phase": 2, "category": "engine", "env_key": None, "desc": "LLR fusion, prerequisites & distro backport FP guard"},
    {"id": "osv_deps_dev", "name": "OSV.dev MAL-* & deps.dev", "phase": 3, "category": "osint", "env_key": None, "desc": "Malicious OSS packages, transitive trees & SPDX licenses"},
    {"id": "vendor_scorecard", "name": "Vendor Security Scorecard", "phase": 3, "category": "engine", "env_key": None, "desc": "Per-vendor criticality, CVEs, CTI & remediation tracking"},
    {"id": "networkx_cascade", "name": "NetworkX Cascade Solver", "phase": 3, "category": "engine", "env_key": None, "desc": "Exact/MC E[JourneyLoss] & chokepoints"},
    {"id": "abuseipdb_v2", "name": "AbuseIPDB API v2", "phase": 4, "category": "auth_feed", "env_key": "ABUSEIPDB_API_KEY", "desc": "Authenticated IP abuse confidence check"},
    {"id": "urlquery_v2", "name": "urlquery.net API v2", "phase": 4, "category": "auth_feed", "env_key": "URLQUERY_API_KEY", "desc": "Authenticated passive URL/IDS threat reports"},
    {"id": "abusech_urlhaus", "name": "abuse.ch URLhaus", "phase": 4, "category": "auth_feed", "env_key": "ABUSECH_AUTH_KEY", "desc": "Authenticated malware host/URL lookup"},
    {"id": "abusech_threatfox", "name": "abuse.ch ThreatFox", "phase": 4, "category": "auth_feed", "env_key": "ABUSECH_AUTH_KEY", "desc": "Authenticated C2 & malware IOC search"},
    {"id": "alienvault_otx", "name": "AlienVault OTX v1", "phase": 4, "category": "auth_feed", "env_key": "OTX_API_KEY", "desc": "Authenticated domain threat intelligence pulses"},
    {"id": "greynoise_riot", "name": "GreyNoise Community RIOT", "phase": 4, "category": "osint", "env_key": "GREYNOISE_API_KEY", "desc": "Benign CDN / RIOT IP false-positive suppression"},
    {"id": "hudson_rock", "name": "Hudson Rock Cavalier", "phase": 4, "category": "osint", "env_key": None, "desc": "Zero-PII aggregate infostealer telemetry"},
    {"id": "ransomware_live", "name": "Ransomware.live v2", "phase": 4, "category": "osint", "env_key": None, "desc": "Clearnet leak-site claims tracker"},
    {"id": "github_code_intel", "name": "GitHub Public Leak Check", "phase": 4, "category": "osint", "env_key": None, "desc": "Lawful public repo metadata mentions (zero creds)"},
    {"id": "securebert2_onnx", "name": "SecureBERT 2.0 ONNX", "phase": 4, "category": "ai_model", "env_key": None, "desc": "Local cyber NER & deterministic triage"},
    {"id": "qwen3_4b_llm", "name": "Qwen3-4B (llama-server)", "phase": 4, "category": "ai_model", "env_key": None, "desc": "Local generative triage, briefs & playbooks"},
    {"id": "phase5_ssvc", "name": "Phase 5 SSVC & Compliance", "phase": 5, "category": "engine", "env_key": None, "desc": "SSVC tree, SARIF 2.1, CEF, RBI/PCI/CERT-In"},
    {"id": "phase6_audit", "name": "Phase 6 Grounding & Replay", "phase": 6, "category": "engine", "env_key": None, "desc": "100% SQLite FK audit & offline replay bundle"},
]

VENDOR_CATEGORY_HINTS: list[tuple[str, str, str]] = [
    ("akamai", "Akamai", "cdn_waf"), ("cloudflare", "Cloudflare", "cdn_waf"), ("cloudfront", "AWS CloudFront", "cdn_waf"),
    ("fastly", "Fastly", "cdn_waf"), ("imperva", "Imperva", "cdn_waf"), ("incapdns", "Imperva", "cdn_waf"),
    ("edgekey", "Akamai Edge", "cdn_waf"), ("edgesuite", "Akamai Edge", "cdn_waf"), ("azure", "Microsoft Azure", "cloud"),
    ("amazonaws", "AWS", "cloud"), ("googleusercontent", "Google Cloud", "cloud"), ("gstatic", "Google Static", "cdn_waf"),
    ("googleapis", "Google APIs", "cloud"), ("google", "Google", "email"), ("outlook", "Microsoft 365", "email"),
    ("protection.outlook", "Microsoft 365", "email"), ("microsoft", "Microsoft", "cloud"), ("zoho", "Zoho", "email"),
    ("sendgrid", "Twilio SendGrid", "email"), ("amazonses", "Amazon SES", "email"), ("mailgun", "Mailgun", "email"),
    ("mimecast", "Mimecast", "email"), ("proofpoint", "Proofpoint", "email"), ("pphosted", "Proofpoint", "email"),
    ("razorpay", "Razorpay", "payment"), ("stripe", "Stripe", "payment"), ("payu", "PayU", "payment"),
    ("billdesk", "BillDesk", "payment"), ("cashfree", "Cashfree", "payment"), ("salesforce", "Salesforce", "crm_chat"),
    ("zendesk", "Zendesk", "crm_chat"), ("freshdesk", "Freshworks", "crm_chat"), ("intercom", "Intercom", "crm_chat"),
    ("googletagmanager", "Google Tag Manager", "analytics"), ("google-analytics", "Google Analytics", "analytics"),
    ("doubleclick", "Google Ads", "analytics"), ("facebook", "Meta Pixel", "analytics"), ("segment", "Segment", "analytics"),
    ("mixpanel", "Mixpanel", "analytics"), ("clarity.ms", "Microsoft Clarity", "analytics"), ("hotjar", "Hotjar", "analytics"),
    ("sentry", "Sentry", "saas"), ("okta", "Okta", "saas"), ("auth0", "Auth0", "saas"),
    ("digio", "Digio KYC", "kyc"), ("hyperverge", "HyperVerge KYC", "kyc"), ("signzy", "Signzy KYC", "kyc"),
    ("domaincontrol", "GoDaddy DNS", "cloud"), ("cdnjs", "Cloudflare cdnjs", "cdn_waf"),
    ("jsdelivr", "jsDelivr CDN", "cdn_waf"), ("unpkg", "unpkg CDN", "cdn_waf"),
    ("trendmicro", "Trend Micro", "email"), ("zsend", "Zoho ZSend", "email"), ("trsmtp", "Netcore TRSMTP", "email"),
]


def _is_env_configured(env_key: Optional[str]) -> bool:
    if not env_key:
        return True
    if env_key == "MIRAGE_URL_SCANNER":
        return bool(get_cf_url_scanner_token())
    if env_key == "MIRAGE_RADAR":
        return bool(get_cf_radar_token())
    return bool((os.environ.get(env_key) or "").strip())


def get_configured_connectors() -> dict[str, Any]:
    load_local_env_files()
    auth_keys: dict[str, dict[str, Any]] = {}
    for k in ("ABUSEIPDB_API_KEY", "URLQUERY_API_KEY", "ABUSECH_AUTH_KEY", "OTX_API_KEY", "GREYNOISE_API_KEY"):
        val = (os.environ.get(k) or "").strip()
        auth_keys[k] = {"configured": bool(val), "key_length": len(val) if val else 0}
    cf_scan_tok = get_cf_url_scanner_token()
    cf_acc = get_cf_account_id()
    cf_radar_tok = get_cf_radar_token()
    auth_keys["MIRAGE_URL_SCANNER"] = {
        "configured": bool(cf_scan_tok and cf_acc),
        "token_present": bool(cf_scan_tok),
        "account_id_present": bool(cf_acc),
        "key_length": len(cf_scan_tok) if cf_scan_tok else 0,
    }
    auth_keys["MIRAGE_RADAR"] = {"configured": bool(cf_radar_tok), "key_length": len(cf_radar_tok) if cf_radar_tok else 0}

    tools = []
    for t in TOOL_CATALOG:
        ek = t["env_key"]
        cfg = (bool(cf_scan_tok and cf_acc) if ek == "MIRAGE_URL_SCANNER" else _is_env_configured(ek))
        tools.append({
            "id": t["id"], "name": t["name"], "phase": t["phase"], "category": t["category"],
            "env_key": ek, "configured": cfg, "desc": t["desc"],
        })
    primary_keys = ("ABUSEIPDB_API_KEY", "URLQUERY_API_KEY", "ABUSECH_AUTH_KEY", "OTX_API_KEY", "MIRAGE_URL_SCANNER", "MIRAGE_RADAR")
    return {
        "auth_keys": auth_keys,
        "configured_auth_count": sum(1 for k in primary_keys if auth_keys[k]["configured"]),
        "total_primary_auth_keys": len(primary_keys),
        "policy_hmac_configured": bool((os.environ.get("MIRAGE_POLICY_HMAC_KEY") or "").strip()),
        "authorized_domains": get_authorized_domains(),
        "tools": tools,
        "checked_at": utc_now_iso(),
    }


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _ev_id(seed: str) -> str:
    return "ev_" + _sha256(seed)[:24]


def _asset_id(scope_id: str, entity_type: str, key: str) -> str:
    return _sha256(f"{scope_id}:{entity_type}:{key}")[:16]


def normalize_domain(raw: str) -> str:
    s = (raw or "").strip().lower()
    s = re.sub(r"^https?://", "", s)
    s = s.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip(".")
    if s.startswith("www.") and s.count(".") >= 2:
        s = s[4:]
    if not DOMAIN_RE.match(s):
        raise ValueError(f"Invalid target domain: {raw!r}. Enter a hostname such as 'au.bank.in' or 'example.com'.")
    return s


def _apex_of(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return host.lower().strip(".")
    if len(parts) >= 3 and parts[-1] in ("in", "uk", "au", "jp", "nz") and parts[-2] in ("co", "bank", "org", "gov", "ac", "net", "com"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _classify_vendor(domain: str, default_cat: str = "saas") -> tuple[str, str]:
    dl = domain.lower()
    for substr, name, cat in VENDOR_CATEGORY_HINTS:
        if substr in dl:
            return name, cat
    base = _apex_of(dl).split(".")[0].capitalize()
    return base, default_cat


def _http_req_bytes(url: str, *, method: str = "GET", data: Optional[bytes] = None, timeout: float = 10.0, headers: Optional[dict[str, str]] = None) -> tuple[Optional[bytes], Optional[str], int]:
    hdrs = {"User-Agent": "Mirage-EASM-Passive/5.1 (Authorized Passive Security Research)"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(), None, int((time.perf_counter() - t0) * 1000)
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}", int((time.perf_counter() - t0) * 1000)
    except Exception as exc:
        return None, str(exc)[:120], int((time.perf_counter() - t0) * 1000)


def _http_get_json(url: str, *, timeout: float = 10.0, headers: Optional[dict[str, str]] = None) -> tuple[Optional[Any], Optional[str], int]:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    raw, err, ms = _http_req_bytes(url, method="GET", timeout=timeout, headers=hdrs)
    if err or raw is None:
        return None, err, ms
    try:
        return json.loads(raw.decode("utf-8", errors="replace")), None, ms
    except Exception as exc:
        return None, f"JSON decode error: {exc}", ms


def _http_post_json(url: str, *, json_body: Optional[dict[str, Any]] = None, form_body: Optional[dict[str, str]] = None, timeout: float = 10.0, headers: Optional[dict[str, str]] = None) -> tuple[Optional[Any], Optional[str], int]:
    hdrs = {"Accept": "application/json"}
    if json_body is not None:
        payload = json.dumps(json_body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    elif form_body is not None:
        payload = urllib.parse.urlencode(form_body).encode("utf-8")
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    else:
        payload = b""
    if headers:
        hdrs.update(headers)
    raw, err, ms = _http_req_bytes(url, method="POST", data=payload, timeout=timeout, headers=hdrs)
    if err or raw is None:
        return None, err, ms
    try:
        return json.loads(raw.decode("utf-8", errors="replace")), None, ms
    except Exception as exc:
        return None, f"JSON decode error: {exc}", ms


def _doh_query(name: str, rtype: str, timeout: float = 6.0) -> tuple[list[str], Optional[dict[str, Any]], int]:
    url = f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}"
    doc, err, ms = _http_get_json(url, timeout=timeout)
    if err or not isinstance(doc, dict):
        return [], None, ms
    return [str(ans.get("data", "")).strip() for ans in (doc.get("Answer") or []) if str(ans.get("data", "")).strip()], doc, ms


def _img_pixels(im: Any) -> list[int]:
    if hasattr(im, "get_flattened_data"):
        return list(im.get_flattened_data())
    return list(im.getdata())


def compute_real_image_hashes(png_bytes: bytes) -> tuple[Optional[str], Optional[str]]:
    if Image is None or not png_bytes:
        return None, None
    try:
        img = Image.open(io.BytesIO(png_bytes)).convert("L")
        small_d = img.resize((9, 8), Image.Resampling.LANCZOS)
        px_d = _img_pixels(small_d)
        d_bits = 0
        for row in range(8):
            for col in range(8):
                d_bits = (d_bits << 1) | (1 if px_d[row * 9 + col] > px_d[row * 9 + col + 1] else 0)
        dhash_hex = f"{d_bits:016x}"

        small_p = img.resize((32, 32), Image.Resampling.LANCZOS)
        flat_p = _img_pixels(small_p)
        px_p = [flat_p[r * 32:(r + 1) * 32] for r in range(32)]
        cos_tbl = [[math.cos((2 * x + 1) * u * math.pi / 64.0) for x in range(32)] for u in range(8)]
        tmp = [[sum(px_p[r][x] * cos_tbl[u][x] for x in range(32)) for u in range(8)] for r in range(32)]
        dct8 = [sum(tmp[y][u] * cos_tbl[v][y] for y in range(32)) for v in range(8) for u in range(8)]
        ac = dct8[1:]
        med = sorted(ac)[len(ac) // 2]
        p_bits = 0
        for val in dct8:
            p_bits = (p_bits << 1) | (1 if val > med else 0)
        return f"{p_bits:016x}", dhash_hex
    except Exception:
        return None, None


def load_real_cisa_kev(max_age_sec: int = 43200) -> tuple[dict[str, dict[str, Any]], str, int]:
    t0 = time.perf_counter()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if KEV_CACHE_FILE.exists() and (time.time() - KEV_CACHE_FILE.stat().st_mtime) < max_age_sec:
        try:
            doc = json.loads(KEV_CACHE_FILE.read_text(encoding="utf-8"))
            vulns = {str(v.get("cveID", "")).upper(): v for v in (doc.get("vulnerabilities") or []) if v.get("cveID")}
            if vulns:
                return vulns, "cisa_kev_cache", int((time.perf_counter() - t0) * 1000)
        except Exception:
            pass
    for url in KEV_URLS:
        doc, err, ms = _http_get_json(url, timeout=12.0)
        if isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), list):
            try:
                KEV_CACHE_FILE.write_text(json.dumps(doc), encoding="utf-8")
            except Exception:
                pass
            vulns = {str(v.get("cveID", "")).upper(): v for v in doc["vulnerabilities"] if v.get("cveID")}
            return vulns, url, ms
    if KEV_CACHE_FILE.exists():
        try:
            doc = json.loads(KEV_CACHE_FILE.read_text(encoding="utf-8"))
            vulns = {str(v.get("cveID", "")).upper(): v for v in (doc.get("vulnerabilities") or []) if v.get("cveID")}
            return vulns, "cisa_kev_stale_cache", int((time.perf_counter() - t0) * 1000)
        except Exception:
            pass
    return {}, "unavailable", int((time.perf_counter() - t0) * 1000)


def fetch_real_cve_metadata(cve_id: str) -> tuple[Optional[float], str, str, Optional[str]]:
    cid = cve_id.upper().strip()
    url_mitre = f"https://cveawg.mitre.org/api/cve/{urllib.parse.quote(cid)}"
    doc, err, _ = _http_get_json(url_mitre, timeout=6.0)
    if isinstance(doc, dict) and isinstance(doc.get("containers"), dict):
        cna = doc["containers"].get("cna") or {}
        adps = doc["containers"].get("adp") or []
        cvss = None
        for container in [cna, *adps]:
            for m in (container.get("metrics") or []):
                for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                    blk = m.get(key)
                    if isinstance(blk, dict) and blk.get("baseScore") is not None:
                        cvss = float(blk["baseScore"])
                        break
                if cvss is not None:
                    break
            if cvss is not None:
                break
        descs = cna.get("descriptions") or []
        desc = next((str(d.get("value", "")) for d in descs if str(d.get("lang", "")).startswith("en")), "")
        return cvss, desc[:280], url_mitre, None

    url_circl = f"https://cve.circl.lu/api/cve/{urllib.parse.quote(cid)}"
    doc2, err2, _ = _http_get_json(url_circl, timeout=6.0)
    if isinstance(doc2, dict) and (doc2.get("cvss") is not None or doc2.get("cvss3") is not None):
        return float(doc2.get("cvss3") or doc2.get("cvss")), str(doc2.get("summary") or "")[:280], url_circl, None
    return None, "", url_mitre, err or err2


def evaluate_cve_belief(
    *,
    has_exact_version: bool,
    distro_tag: Optional[str],
    epss: float,
    in_kev: bool,
    cvss_base: Optional[float],
    corroborated_sources: int = 1,
) -> dict[str, Any]:
    prior_logit = math.log(0.25 / 0.75)
    pos_llr = 0.0
    neg_llr = 0.0

    if has_exact_version:
        pos_llr += 1.65
    else:
        pos_llr += 0.85
        neg_llr += 0.55

    if corroborated_sources >= 2:
        pos_llr += 0.70
    if in_kev:
        pos_llr += 1.15
    if epss >= 0.50:
        pos_llr += 0.75
    elif epss >= 0.15:
        pos_llr += 0.35
    if cvss_base is not None and cvss_base >= 7.5:
        pos_llr += 0.25

    # Exact SQLite CHECK-valid distro_backport_status in ('unfixed','fixed_later_build','not_affected','unknown')
    backport_status = "unknown"
    backport_possible = False
    if distro_tag and DISTRO_BACKPORT_RE.search(distro_tag):
        neg_llr += 1.85
        backport_status = "fixed_later_build"
        backport_possible = True

    post_logit = prior_logit + pos_llr - neg_llr
    p_belief = 1.0 / (1.0 + math.exp(-post_logit))
    conflict = min(pos_llr, neg_llr)
    half_width = min(0.32, max(0.06, 0.10 + 0.09 * conflict + (0.06 if not has_exact_version else 0.0) - 0.02 * min(3, corroborated_sources)))
    p_lo = max(0.01, p_belief - half_width)
    p_hi = min(0.99, p_belief + half_width)

    if conflict >= 1.0:
        verdict = "CONFLICT_UNRESOLVED"
    elif p_lo >= 0.65:
        verdict = "CONFIRMED_AFFECTED"
    elif p_hi <= 0.25:
        verdict = "LIKELY_NOT_AFFECTED"
    else:
        verdict = "POSSIBLE"

    return {
        "verdict": verdict,
        "p_belief": round(p_belief, 4),
        "p_lo": round(p_lo, 4),
        "p_hi": round(p_hi, 4),
        "conflict": round(conflict, 4),
        "distro_backport_status": backport_status,
        "distro_backport_possible": backport_possible,
    }


def solve_supply_chain_cascade(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    mode: str = "compromise",
    mc_samples: int = 4000,
    seed: int = 7,
) -> dict[str, Any]:
    if nx is None or not nodes:
        return {"baseline_loss": 0.0, "method": "none", "chokepoints": []}

    journeys: dict[str, tuple[str, float]] = {}
    failure_probs: dict[str, float] = {}
    for n in nodes:
        nid, ntype = n["id"], n["node_type"]
        if ntype == "BankingJourney":
            journeys[nid] = (n["label"], float(n.get("journey_weight") or 1.0))
        elif ntype == "Vulnerability" and mode == "compromise":
            epss = float((n.get("metadata") or {}).get("epss") or 0.08)
            in_kev = bool((n.get("metadata") or {}).get("kev"))
            failure_probs[nid] = max(0.50, epss) if in_kev else max(0.05, min(0.85, epss + 0.08))
        elif ntype == "ExternalScript" and mode == "compromise":
            has_sri = bool((n.get("metadata") or {}).get("has_sri"))
            csp = bool((n.get("metadata") or {}).get("csp_covered"))
            failure_probs[nid] = 0.01 if (has_sri and csp) else (0.08 if csp else 0.18)
        elif ntype == "ThirdPartyVendor":
            cat = str((n.get("metadata") or {}).get("category") or "saas")
            failure_probs[nid] = (0.05 if cat in ("cdn_waf", "cloud", "payment") else 0.02) if mode == "outage" else (0.03 if cat in ("payment", "cdn_waf", "analytics") else 0.015)
        elif ntype == "FourthPartyProvider":
            failure_probs[nid] = 0.025 if mode == "outage" else 0.015

    rev = nx.DiGraph()
    for n in nodes:
        rev.add_node(n["id"])
    for e in edges:
        pmode = e.get("propagation_mode", "both")
        if pmode != "both" and pmode != mode:
            continue
        rev.add_edge(e["dst_node_id"], e["src_node_id"], prob=float(e.get("probability", 0.7)))

    if not journeys or not failure_probs:
        return {"baseline_loss": 0.0, "method": "exact", "chokepoints": []}

    total_weight = sum(w for _lbl, w in journeys.values()) or 1.0
    src_to_journey_prob: dict[str, dict[str, float]] = {}
    for src in failure_probs:
        jmap: dict[str, float] = {}
        for jid in journeys:
            if rev.has_node(src) and rev.has_node(jid) and nx.has_path(rev, src, jid):
                best = 0.0
                for path in list(nx.all_simple_paths(rev, src, jid, cutoff=5))[:6]:
                    prod = 1.0
                    for u, v in zip(path, path[1:]):
                        prod *= float(rev[u][v].get("prob", 0.7))
                    best = max(best, prod)
                if best > 0:
                    jmap[jid] = best
        if jmap:
            src_to_journey_prob[src] = jmap

    active_sources = sorted(src_to_journey_prob.keys())
    if not active_sources:
        return {"baseline_loss": 0.0, "method": "exact", "chokepoints": []}

    def _expected_loss(prob_overrides: Optional[dict[str, float]] = None) -> tuple[float, str]:
        ov = prob_overrides or {}
        if len(active_sources) <= 10:
            loss = 0.0
            for jid, (_jlbl, jw) in journeys.items():
                p_safe = 1.0
                for src in active_sources:
                    tp = src_to_journey_prob[src].get(jid, 0.0)
                    if tp > 0:
                        p_safe *= (1.0 - ov.get(src, failure_probs[src]) * tp)
                loss += (jw / total_weight) * (1.0 - p_safe)
            return round(loss, 4), "exact"
        rng = random.Random(seed)
        acc = 0.0
        for _ in range(mc_samples):
            hit: set[str] = set()
            for src in active_sources:
                if rng.random() < ov.get(src, failure_probs[src]):
                    for jid, tp in src_to_journey_prob[src].items():
                        if rng.random() < tp:
                            hit.add(jid)
            if hit:
                acc += sum(journeys[j][1] for j in hit) / total_weight
        return round(acc / mc_samples, 4), "monte_carlo"

    baseline, method = _expected_loss()
    node_lookup = {n["id"]: n for n in nodes}
    ranked: list[dict[str, Any]] = []
    for src in active_sources:
        n = node_lookup[src]
        ntype = n["node_type"]
        if ntype == "Vulnerability":
            interv, mf = "patch_cve", 0.05
        elif ntype == "ExternalScript":
            interv, mf = "pin_sri_and_csp", 0.10
        else:
            interv, mf = ("provider_failover" if mode == "outage" else "isolate_vendor_permissions"), 0.15
        mitigated, _ = _expected_loss({src: failure_probs[src] * mf})
        delta = round(max(0.0, baseline - mitigated), 4)
        if delta > 0.0005:
            ranked.append({
                "target_node_id": src, "target_label": n["label"], "intervention_type": interv,
                "propagation_mode": mode, "baseline_loss": baseline, "mitigated_loss": mitigated,
                "leverage_delta": delta, "affected_journeys": [journeys[jid][0] for jid in src_to_journey_prob[src]],
            })
    ranked.sort(key=lambda x: x["leverage_delta"], reverse=True)
    return {"baseline_loss": baseline, "method": method, "chokepoints": ranked[:6]}


def get_ai_runtime_status(llama_url: Optional[str] = None) -> dict[str, Any]:
    if llama_url:
        os.environ["MIRAGE_LLAMA_URL"] = llama_url.strip().rstrip("/")
    configured_url = os.environ.get("MIRAGE_LLAMA_URL", "http://127.0.0.1:8080")
    llm_ok = False
    llm_latency_ms = None
    llm_error = None
    try:
        t0 = time.perf_counter()
        with urllib.request.urlopen(configured_url.rstrip("/") + "/health", timeout=2.5) as r:
            llm_ok = (r.status == 200)
            llm_latency_ms = int((time.perf_counter() - t0) * 1000)
    except Exception as exc:
        llm_error = str(exc)[:100]

    try:
        ai = load_local_ai(mode="auto")
        ai_status = ai.status()
    except Exception as exc:
        ai_status = {"mode": "degraded", "ner": "unavailable", "biencoder": "unavailable", "llm": "unavailable", "is_mock": True, "error": str(exc)}

    return {
        "ai_status": ai_status, "llama_url": configured_url, "llm_reachable": llm_ok,
        "llm_health_ms": llm_latency_ms, "llm_error": llm_error,
        "connectors": get_configured_connectors()["auth_keys"], "checked_at": utc_now_iso(),
    }


def probe_live_ai(
    *,
    sample_text: str = "Exposed Apache httpd 2.4.52 on netbanking.au.bank.in with CVE-2023-25690 and unverified Scarlettgroup leak claim",
    llama_url: Optional[str] = None,
) -> dict[str, Any]:
    if llama_url:
        os.environ["MIRAGE_LLAMA_URL"] = llama_url.strip().rstrip("/")
    configured_url = os.environ.get("MIRAGE_LLAMA_URL", "http://127.0.0.1:8080")

    ner_res: dict[str, Any] = {"ok": False}
    try:
        t0 = time.perf_counter()
        ai = load_local_ai(mode="auto")
        status = ai.status()
        entities = []
        if hasattr(ai.ner, "extract"):
            entities = ai.ner.extract(sample_text)  # type: ignore[attr-defined]
        elif hasattr(ai.ner, "predict"):
            entities = ai.ner.predict(sample_text)  # type: ignore[attr-defined]
        ner_res = {
            "ok": True, "backend": status.get("ner"), "biencoder": status.get("biencoder"),
            "latency_ms": int((time.perf_counter() - t0) * 1000),
            "entities_sample": entities[:8] if isinstance(entities, list) else str(entities)[:200],
        }
    except Exception as exc:
        ner_res = {"ok": False, "error": str(exc)[:180]}

    llm_res: dict[str, Any] = {"ok": False, "endpoint": configured_url}
    try:
        t0 = time.perf_counter()
        req = urllib.request.Request(
            configured_url.rstrip("/") + "/v1/chat/completions",
            data=json.dumps({
                "model": "local",
                "messages": [
                    {"role": "system", "content": "You are Mirage EASM Triage AI. Reply in one concise technical sentence."},
                    {"role": "user", "content": f"Assess risk posture: {sample_text}"},
                ],
                "max_tokens": 60, "temperature": 0.0,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            doc = json.loads(r.read().decode("utf-8"))
        dt = max(1e-4, time.perf_counter() - t0)
        reply = doc["choices"][0]["message"]["content"].strip()
        usage = doc.get("usage") or {}
        toks = int(usage.get("completion_tokens") or max(1, len(reply.split())))
        llm_res = {"ok": True, "endpoint": configured_url, "latency_ms": int(dt * 1000), "tokens_per_sec": round(toks / dt, 2), "response": reply}
    except Exception as exc:
        llm_res = {"ok": False, "endpoint": configured_url, "error": str(exc)[:160]}

    return {"sample_text": sample_text, "securebert": ner_res, "qwen3_llm": llm_res, "probed_at": utc_now_iso()}


def _run_securebert_ner(text: str) -> tuple[list[Any], str, int]:
    t0 = time.perf_counter()
    try:
        ai = load_local_ai(mode="auto")
        backend = str(ai.status().get("ner") or "securebert2-ner-onnx")
        ents: Any = []
        if hasattr(ai.ner, "extract"):
            ents = ai.ner.extract(text)  # type: ignore[attr-defined]
        elif hasattr(ai.ner, "predict"):
            ents = ai.ner.predict(text)  # type: ignore[attr-defined]
        return (ents if isinstance(ents, list) else []), backend, int((time.perf_counter() - t0) * 1000)
    except Exception:
        return [], "securebert2-fallback", int((time.perf_counter() - t0) * 1000)


def _call_llm(prompt: str, *, system: str = "You are Mirage Banking EASM Triage AI. Be concise, grounded, zero speculation.", max_tokens: int = 160) -> tuple[Optional[str], str, int]:
    base = os.environ.get("MIRAGE_LLAMA_URL", "http://127.0.0.1:8080").rstrip("/")
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(
            base + "/v1/chat/completions",
            data=json.dumps({
                "model": "local",
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
                "max_tokens": max_tokens, "temperature": 0.0,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            doc = json.loads(r.read().decode("utf-8"))
        return doc["choices"][0]["message"]["content"].strip(), "qwen3-4b-live", int((time.perf_counter() - t0) * 1000)
    except Exception:
        return None, "securebert2-deterministic", int((time.perf_counter() - t0) * 1000)


def _init_tool_activity() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for t in TOOL_CATALOG:
        ek = t["env_key"]
        has_key = (bool(get_cf_url_scanner_token() and get_cf_account_id()) if ek == "MIRAGE_URL_SCANNER" else _is_env_configured(ek))
        out[t["id"]] = {
            "id": t["id"], "name": t["name"], "phase": t["phase"], "category": t["category"],
            "env_key": ek, "configured": has_key, "status": "idle", "calls": 0, "hits": 0, "last_ms": None, "detail": "",
        }
    return out


@dataclass
class ScanJob:
    job_id: str
    scan_id: str
    target_domain: str
    pipeline_mode: str
    phases: list[int]
    ai_mode: str
    replay_mode: bool = False
    run_track_a: bool = False
    authorized_by_role: str = "SOC_ANALYST"
    status: str = "queued"
    current_phase: int = 0
    progress_pct: int = 0
    started_at: str = field(default_factory=utc_now_iso)
    completed_at: Optional[str] = None
    error: Optional[str] = None
    logs: list[dict[str, Any]] = field(default_factory=list)
    tool_activity: dict[str, dict[str, Any]] = field(default_factory=_init_tool_activity)
    summary: dict[str, Any] = field(default_factory=dict)

    def mark_tool(self, tool_id: str, status: str, detail: str = "", *, inc_calls: int = 0, inc_hits: int = 0, latency_ms: Optional[int] = None) -> None:
        item = self.tool_activity.get(tool_id)
        if not item:
            return
        item["status"] = status
        if inc_calls:
            item["calls"] = int(item["calls"]) + inc_calls
        if inc_hits:
            item["hits"] = int(item["hits"]) + inc_hits
        if latency_ms is not None:
            item["last_ms"] = latency_ms
        if detail:
            item["detail"] = detail[:140]

    def add_log(self, phase: int, tool: str, status: str, detail: str, latency_ms: Optional[int] = None, *, actor: str = "TOOL") -> None:
        self.logs.append({
            "ts": utc_now_iso(), "phase": phase, "actor": actor, "tool": tool,
            "status": status, "detail": detail, "latency_ms": latency_ms,
        })

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id, "scan_id": self.scan_id, "target_domain": self.target_domain,
            "pipeline_mode": self.pipeline_mode, "phases": self.phases, "ai_mode": self.ai_mode,
            "replay_mode": self.replay_mode, "run_track_a": self.run_track_a,
            "authorized_by_role": self.authorized_by_role, "status": self.status,
            "current_phase": self.current_phase, "progress_pct": self.progress_pct,
            "started_at": self.started_at, "completed_at": self.completed_at, "error": self.error,
            "logs": self.logs[-180:], "tool_activity": list(self.tool_activity.values()), "summary": self.summary,
        }


class ScanJobManager:
    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH, export_dir: Optional[Path] = None) -> None:
        self.db_path = Path(db_path)
        self.export_dir = Path(export_dir or Path("data/phase6_exports"))
        self._lock = threading.Lock()
        self._jobs: dict[str, ScanJob] = {}

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [j.to_dict() for j in sorted(self._jobs.values(), key=lambda x: x.started_at, reverse=True)][:25]

    def get_job(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            j = self._jobs.get(job_id)
            return j.to_dict() if j else None

    def start_live_scan(
        self,
        *,
        target_domain: str,
        pipeline_mode: str = "any_domain",
        phases: Optional[list[int]] = None,
        ai_mode: str = "auto",
        replay_mode: bool = False,
        run_track_a: bool = False,
        authorized_attestation: bool = True,
        allow_custom_authorized: bool = False,
        role: str = "SOC_ANALYST",
        scan_id: Optional[str] = None,
        llama_url: Optional[str] = None,
    ) -> dict[str, Any]:
        load_local_env_files()
        mode = pipeline_mode if pipeline_mode in ("any_domain", "native_au") else "any_domain"
        domain = "au.bank.in" if mode == "native_au" else normalize_domain(target_domain)
        apex = _apex_of(domain)

        slug = "au-native" if mode == "native_au" else re.sub(r"[^a-z0-9]+", "-", domain).strip("-")[:22]
        stamp = datetime.now(timezone.utc).strftime("%m%d-%H%M%S")
        sid = (scan_id or f"{slug}-{stamp}").strip()

        conn_auth = open_db(self.db_path)
        try:
            ensure_v5_tables(conn_auth)
            enforce_target_authorization(
                conn_auth, domain=domain, apex=apex, role=role,
                authorized_attestation=authorized_attestation,
                allow_custom_authorized=allow_custom_authorized, scan_id=sid,
            )
        finally:
            conn_auth.close()

        if llama_url:
            os.environ["MIRAGE_LLAMA_URL"] = llama_url.strip().rstrip("/")
        phase_list = sorted({int(p) for p in (phases or [1, 2, 3, 4, 5, 6]) if 1 <= int(p) <= 6}) or [1, 2, 3, 4, 5, 6]
        jid = "job_" + _sha256(f"{sid}:{time.time()}")[:12]

        job = ScanJob(
            job_id=jid, scan_id=sid, target_domain=domain, pipeline_mode=mode,
            phases=phase_list, ai_mode=ai_mode, replay_mode=replay_mode,
            run_track_a=run_track_a, authorized_by_role=role,
        )
        with self._lock:
            self._jobs[jid] = job
        threading.Thread(target=self._run_worker, args=(job,), daemon=True).start()
        return job.to_dict()

    def _run_worker(self, job: ScanJob) -> None:
        job.status = "running"
        try:
            if job.pipeline_mode == "native_au":
                self._execute_native_au_pipeline(job)
            else:
                conn = open_db(self.db_path)
                try:
                    ensure_v5_tables(conn)
                    self._execute_full_any_domain_pipeline(conn, job)
                finally:
                    conn.close()
            job.progress_pct = 100
            job.status = "completed"
            job.completed_at = utc_now_iso()
            job.add_log(6, "pipeline", "ok", f"Full pipeline completed cleanly for {job.scan_id}.", actor="ENGINE")
        except Exception as exc:
            job.status = "failed"
            job.error = str(exc)
            job.completed_at = utc_now_iso()
            job.add_log(job.current_phase or 1, "pipeline", "warn", f"Pipeline error: {exc}", actor="ENGINE")

    def _execute_native_au_pipeline(self, job: ScanJob) -> None:
        py = sys.executable
        sid = job.scan_id
        env = os.environ.copy()
        env["MIRAGE_AI_MODE"] = job.ai_mode

        steps: list[tuple[int, str, list[str]]] = []
        if 1 in job.phases:
            cmd = [py, "-m", "phase1", "--scan-id", sid, "--scope", "au_bank_real"] + (["--replay"] if job.replay_mode else [])
            steps.append((1, "phase1", cmd))
        if 2 in job.phases:
            cmd = [py, "-m", "phase2", "--scan-id", sid, "--scope", "au_bank_real", "--ai", job.ai_mode] + (["--replay"] if job.replay_mode else [])
            steps.append((2, "phase2", cmd))
        if 3 in job.phases:
            cmd = [py, "-m", "phase3", "--scan-id", sid, "--ai", job.ai_mode, "--brief", f"data/{sid}_phase3_brief.md"] + (["--replay"] if job.replay_mode else [])
            steps.append((3, "phase3", cmd))
        if 4 in job.phases:
            cmd = [py, "-m", "phase4", "--scan-id", sid, "--ai", job.ai_mode, "--brief", f"data/{sid}_phase4_brief.md"] + (["--replay"] if job.replay_mode else [])
            steps.append((4, "phase4", cmd))
        if 5 in job.phases:
            cmd = [py, "-m", "phase5", "--scan-id", sid, "--ai", job.ai_mode, "--brief", f"data/{sid}_phase5_brief.md", "--export-dir", "data/phase5_exports"]
            steps.append((5, "phase5", cmd))
        if 6 in job.phases:
            cmd = [py, "-m", "phase6", "--scan-id", sid, "--ai", job.ai_mode, "--brief", f"data/{sid}_phase6_report.md", "--export-dir", str(self.export_dir)]
            steps.append((6, "phase6", cmd))

        total = max(1, len(steps))
        for idx, (pnum, name, cmd) in enumerate(steps):
            job.current_phase = pnum
            job.progress_pct = int((idx / total) * 95) + 3
            job.add_log(pnum, name, "info", f"Running native module: {' '.join(cmd[2:])}", actor="ENGINE")
            t0 = time.perf_counter()
            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=420)
            ms = int((time.perf_counter() - t0) * 1000)
            if proc.returncode != 0:
                tail = (proc.stderr or proc.stdout or "").strip()[-400:]
                job.add_log(pnum, name, "warn", f"Exited code {proc.returncode}: {tail}", ms, actor="ENGINE")
                if pnum == 1:
                    raise RuntimeError(f"Native {name} failed: {tail}")
            else:
                out_tail = (proc.stdout or "").strip().splitlines()[-1:]
                job.add_log(pnum, name, "ok", f"Completed ({out_tail[0][:140] if out_tail else 'OK'})", ms, actor="ENGINE")
        job.summary = {"scan_id": sid, "mode": "native_au", "phases_executed": [s[0] for s in steps]}

    def _safe_exec(self, conn: sqlite3.Connection, job: ScanJob, phase: int, table: str, sql: str, params: tuple[Any, ...]) -> bool:
        """Execute INSERT ... ON CONFLICT DO NOTHING and log loudly if any CHECK/FK constraint fails."""
        try:
            cur = conn.execute(sql, params)
            return cur.rowcount > 0
        except sqlite3.IntegrityError as exc:
            job.add_log(phase, f"sqlite:{table}", "warn", f"Schema constraint rejected row: {exc}", actor="ENGINE")
            return False

    def _audit(self, conn: sqlite3.Connection, scan_id: str, phase: int, module: str, target: str) -> None:
        conn.execute(
            "INSERT INTO policy_audit_log (scan_id, phase, module_name, target, action_type, decision, timestamp, reason) "
            "VALUES (?, ?, ?, ?, 'passive_query', 'ALLOWED', ?, ?)",
            (scan_id, phase, module, target, utc_now_iso(), "Authorized passive OSINT lookup (0 active packets)"),
        )

    def _put_asset(self, conn: sqlite3.Connection, scope_id: str, etype: str, key: str, apex: Optional[str], ownership: str, env: str = "prod") -> str:
        aid = _asset_id(scope_id, etype, key)
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO assets (asset_id, scope_id, entity_type, canonical_key, apex_domain, ownership_status, environment, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scope_id, entity_type, canonical_key) DO UPDATE SET last_seen_at = excluded.last_seen_at
            """,
            (aid, scope_id, etype, key, apex, ownership, env, now, now),
        )
        row = conn.execute("SELECT asset_id FROM assets WHERE scope_id = ? AND entity_type = ? AND canonical_key = ?", (scope_id, etype, key)).fetchone()
        return row[0] if row else aid

    def _put_evidence(
        self, conn: sqlite3.Connection, scan_id: str, asset_id: Optional[str],
        source_name: str, source_group: str, source_url: str, excerpt: dict[str, Any],
        observed_at: Optional[str] = None,
    ) -> str:
        now = utc_now_iso()
        blob = json.dumps(excerpt, sort_keys=True, default=str)
        raw_sha = _sha256(blob)
        eid = _ev_id(f"{scan_id}:{asset_id}:{source_name}:{source_url}:{raw_sha}")
        conn.execute(
            """
            INSERT INTO evidence (
                evidence_id, scan_id, asset_id, source_name, source_group,
                source_url, source_observed_at, collected_at, raw_payload_sha256, excerpt_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(evidence_id) DO NOTHING
            """,
            (eid, scan_id, asset_id, source_name, source_group, source_url, observed_at or now, now, raw_sha, blob),
        )
        return eid

    def _execute_full_any_domain_pipeline(self, conn: sqlite3.Connection, job: ScanJob) -> None:
        domain = job.target_domain
        primary_apex = _apex_of(domain)
        # Dual-apex automatic pairing for AU Bank competition scope (au.bank.in + legacy aubank.in)!
        if primary_apex in ("au.bank.in", "aubank.in"):
            target_apexes = ["au.bank.in", "aubank.in"]
            org_stems = ["aubank", "au small finance"]
        else:
            target_apexes = [primary_apex]
            org_stems = [primary_apex.split(".")[0]]

        scope_id = "au_bank_real"
        scan_id = job.scan_id
        now = utc_now_iso()

        def _is_own_domain(host: str) -> bool:
            hl = host.lower().rstrip(".")
            return any(hl == ap or hl.endswith("." + ap) for ap in target_apexes)

        start_scan(conn, scan_id, scope_id, replay_mode=False)
        job.add_log(1, "policy_guard", "ok", f"Authorized passive_readonly scan {scan_id} for {', '.join(target_apexes)} by {job.authorized_by_role} (0 active packets).", actor="ENGINE")

        host_to_aid: dict[str, str] = {}
        ip_to_aid: dict[str, str] = {}
        ip_internetdb: dict[str, tuple[dict[str, Any], str]] = {}
        mx_domains: list[tuple[str, str, str]] = []          # (origin_apex, mxh, ev)
        spf_includes: list[tuple[str, str, str]] = []        # (origin_apex, inc, ev)
        cname_targets: list[tuple[str, str, str]] = []       # (origin_host, tgt, ev)
        dangling_cnames: list[tuple[str, str, str]] = []
        urlscan_third_parties: list[tuple[str, str, str]] = []
        urlscan_wappa: list[tuple[str, str, Optional[str], str]] = []
        urlscan_headers_seen: list[tuple[str, dict[str, str], str]] = []
        urlscan_script_rows: list[tuple[str, str, Optional[str], bool, bool, str]] = []
        urlscan_api_rows: list[tuple[str, str, str, str, str]] = []
        dmarc_by_apex: dict[str, list[str]] = {ap: [] for ap in target_apexes}
        txt_by_apex: dict[str, list[str]] = {ap: [] for ap in target_apexes}
        caa_by_apex: dict[str, list[str]] = {ap: [] for ap in target_apexes}

        for ap in target_apexes:
            host_to_aid[ap] = self._put_asset(conn, scope_id, "fqdn", ap, ap, "CONFIRMED_OWNED", "prod")
        root_aid = host_to_aid[primary_apex]

        # =====================================================================
        # PHASE 1: FULL DUAL-APEX PASSIVE DISCOVERY
        # =====================================================================
        job.current_phase = 1
        job.progress_pct = 6

        # 1A. CT Logs across all target apexes
        job.mark_tool("certspotter_ct", "running", f"Querying CT logs for {', '.join(target_apexes)}…")
        all_hosts_by_apex: dict[str, list[str]] = {}
        total_ct = 0
        for ap in target_apexes:
            self._audit(conn, scan_id, 1, "ct_collector", ap)
            ct_url = f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(ap)}&include_subdomains=true&expand=dns_names"
            ct_doc, ct_err, ct_ms = _http_get_json(ct_url, timeout=10.0)
            ct_source = "certspotter"
            ct_hosts: set[str] = set()
            if isinstance(ct_doc, list) and ct_doc:
                for item in ct_doc[:100]:
                    for name in item.get("dns_names") or []:
                        h = str(name).lower().lstrip("*.")
                        if h.endswith(ap) and DOMAIN_RE.match(h):
                            ct_hosts.add(h)
                job.add_log(1, "certspotter_ct", "ok", f"{ap}: discovered {len(ct_hosts)} CT hostnames", ct_ms, actor="TOOL")
            else:
                crt_url = f"https://crt.sh/?q=%25.{urllib.parse.quote(ap)}&output=json"
                crt_doc, crt_err, crt_ms = _http_get_json(crt_url, timeout=14.0)
                ct_source, ct_url = "crtsh", crt_url
                if isinstance(crt_doc, list):
                    for item in crt_doc[:150]:
                        for line in str(item.get("name_value", "")).splitlines():
                            h = line.strip().lower().lstrip("*.")
                            if h.endswith(ap) and DOMAIN_RE.match(h):
                                ct_hosts.add(h)
                    job.add_log(1, "crtsh_ct", "ok", f"{ap}: discovered {len(ct_hosts)} CT hostnames via crt.sh", crt_ms, actor="TOOL")
                else:
                    job.add_log(1, "ct_logs", "warn", f"{ap}: CT logs limited ({ct_err}/{crt_err})", crt_ms, actor="TOOL")

            picked = [ap] + sorted(h for h in ct_hosts if h != ap)[:32]
            all_hosts_by_apex[ap] = picked
            total_ct += len(picked)
            for h in picked:
                env = "uat" if any(k in h for k in ("uat", "stage", "staging", "preprod")) else ("dev" if any(k in h for k in ("dev", "test", "qa", "sandbox")) else "prod")
                own = "CONFIRMED_OWNED" if h in (ap, f"www.{ap}", f"api.{ap}", f"mail.{ap}", f"portal.{ap}", f"netbanking.{ap}") else "SHADOW_CANDIDATE"
                aid = self._put_asset(conn, scope_id, "fqdn", h, ap, own, env)
                host_to_aid[h] = aid
                self._put_evidence(conn, scan_id, aid, ct_source, "ct_logs", ct_url, {"hostname": h, "apex": ap})
            job.mark_tool("certspotter_ct", "running", f"{total_ct} hostnames collected", inc_calls=1, latency_ms=ct_ms)
        job.mark_tool("certspotter_ct", "ok", f"{total_ct} hostnames across {len(target_apexes)} apex(es)", inc_hits=total_ct)

        # 1B. Passive DNS-over-HTTPS across all apexes
        job.progress_pct = 14
        job.mark_tool("dns_google_doh", "running", "Resolving DNS (MX/SPF/DMARC/CAA/A/CNAME)…")
        doh_calls = 0
        t_doh = time.perf_counter()
        for ap in target_apexes:
            self._audit(conn, scan_id, 1, "dns_doh", ap)
            ap_aid = host_to_aid[ap]
            for rtype, qname in [("MX", ap), ("TXT", ap), ("CAA", ap), ("TXT", f"_dmarc.{ap}"), ("NS", ap)]:
                ans, _doc, _ms = _doh_query(qname, rtype)
                doh_calls += 1
                if ans:
                    ev = self._put_evidence(conn, scan_id, ap_aid, "dns_google_doh", "dns_records", f"https://dns.google/resolve?name={qname}&type={rtype}", {"qname": qname, "type": rtype, "answers": ans[:12]})
                    if rtype == "MX":
                        for a in ans:
                            mxh = a.split()[-1].rstrip(".").lower()
                            if DOMAIN_RE.match(mxh):
                                mx_domains.append((ap, mxh, ev))
                    elif rtype == "TXT" and qname == ap:
                        txt_by_apex[ap].extend(ans)
                        for a in ans:
                            if "v=spf1" in a.lower():
                                for inc in SPF_INCLUDE_RE.findall(a):
                                    inc_d = inc.rstrip(".").lower()
                                    if DOMAIN_RE.match(inc_d):
                                        spf_includes.append((ap, inc_d, ev))
                    elif rtype == "TXT" and qname.startswith("_dmarc."):
                        dmarc_by_apex[ap].extend(ans)
                    elif rtype == "CAA":
                        caa_by_apex[ap].extend(ans)

        # Prioritize diverse hosts across both apexes for A/CNAME resolution (up to 28 hosts)
        hosts_to_resolve: list[str] = []
        for idx in range(18):
            for ap in target_apexes:
                lst = all_hosts_by_apex.get(ap) or []
                if idx < len(lst) and lst[idx] not in hosts_to_resolve:
                    hosts_to_resolve.append(lst[idx])
        hosts_to_resolve = hosts_to_resolve[:28]

        resolved_ips: set[str] = set()
        for h in hosts_to_resolve:
            aid = host_to_aid[h]
            h_apex = _apex_of(h)
            a_ans, _, _ = _doh_query(h, "A", timeout=5.0)
            c_ans, _, _ = _doh_query(h, "CNAME", timeout=5.0)
            doh_calls += 2
            if c_ans:
                target = c_ans[0].rstrip(".").lower()
                ev_c = self._put_evidence(conn, scan_id, aid, "dns_google_doh", "dns_records", f"https://dns.google/resolve?name={h}&type=CNAME", {"host": h, "cname": target})
                if DOMAIN_RE.match(target) and not _is_own_domain(target):
                    cname_targets.append((h, target, ev_c))
                    if not a_ans:
                        dangling_cnames.append((h, target, ev_c))
            if a_ans:
                ev_a = self._put_evidence(conn, scan_id, aid, "dns_google_doh", "dns_records", f"https://dns.google/resolve?name={h}&type=A", {"host": h, "a_records": a_ans[:6]})
                for ip in a_ans[:3]:
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                        resolved_ips.add(ip)
                        ip_aid = self._put_asset(conn, scope_id, "ip", ip, h_apex, "CONFIRMED_OWNED", "prod")
                        ip_to_aid[ip] = ip_aid
                        self._put_evidence(conn, scan_id, ip_aid, "dns_google_doh", "dns_records", f"https://dns.google/resolve?name={h}&type=A", {"ip": ip, "hostname": h})
                        self._safe_exec(conn, job, 1, "asset_aliases", "INSERT INTO asset_aliases VALUES (?, ?, 'resolves_to', ?) ON CONFLICT DO NOTHING", (aid, ip_aid, ev_a))
        doh_ms = int((time.perf_counter() - t_doh) * 1000)
        job.mark_tool("dns_google_doh", "ok", f"{len(resolved_ips)} IPs, {len(mx_domains)} MX, {len(spf_includes)} SPF", inc_calls=doh_calls, inc_hits=len(resolved_ips) + len(cname_targets), latency_ms=doh_ms)
        job.add_log(1, "dns_google_doh", "ok", f"Resolved {len(resolved_ips)} unique IPs across {len(hosts_to_resolve)} hosts ({len(mx_domains)} MX, {len(spf_includes)} SPF, {len(cname_targets)} CNAMEs)", doh_ms, actor="TOOL")

        # 1C. Wayback CDX Server-Side API/JSON Filters + Passive API-Gateway Host Discovery
        job.mark_tool("wayback_cdx", "running", f"Scanning archived API/JSON/SOAP routes for {', '.join(target_apexes)}...")
        apis_found = 0
        seen_routes: set[tuple[str, str]] = set()
        api_sub_re = re.compile(r"^(?:[a-z0-9-]*-)?(api|apigw|apis|gateway|graphql|openbanking|developer|oauth|sso|auth|ws|soap)(?:[.-]|$)", re.I)

        def _store_api_row(a_id: str, route: str, style: str, auth_tag: str, src: str, conf: float, ev_id: str) -> None:
            nonlocal apis_found
            if (a_id, route) in seen_routes:
                return
            seen_routes.add((a_id, route))
            if self._safe_exec(
                conn, job, 1, "apis",
                "INSERT INTO apis VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                ("api_" + _sha256(f"{scan_id}:{a_id}:{route}")[:14], scan_id, a_id, route, style, json.dumps(["GET", auth_tag]), src, conf, now, now, json.dumps([ev_id])),
            ):
                apis_found += 1

        cdx_regex = urllib.parse.quote(".*(/api|/v[0-9]+/|graphql|swagger|openapi|asmx|wsdl|oauth|rest/|services/|webapi|json).*", safe="")
        for ap in target_apexes:
            self._audit(conn, scan_id, 1, "wayback_cdx", ap)
            wb_queries = [
                f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(ap)}&matchType=domain&output=json&fl=original,statuscode,mimetype&filter=original:{cdx_regex}&collapse=urlkey&limit=40",
                f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(ap)}&matchType=domain&output=json&fl=original,statuscode,mimetype&filter=mimetype:application/json&collapse=urlkey&limit=30",
            ]
            for wb_url in wb_queries:
                wb_doc, wb_err, wb_ms = _http_get_json(wb_url, timeout=11.0)
                job.mark_tool("wayback_cdx", "running", f"Checked {ap}", inc_calls=1, latency_ms=wb_ms)
                if isinstance(wb_doc, list) and len(wb_doc) > 1:
                    for row in wb_doc[1:]:
                        if not row:
                            continue
                        orig_u = str(row[0])
                        mime = str(row[2]).lower() if len(row) > 2 else ""
                        parsed = urllib.parse.urlparse(orig_u)
                        host_k = (parsed.hostname or ap).lower()
                        path = (parsed.path or "/")[:120]
                        if path.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".ico", ".woff", ".woff2", ".pdf")):
                            continue
                        m = API_PATH_RE.search(orig_u)
                        route = m.group(1)[:120] if m else (path if ("json" in mime or api_sub_re.match(host_k)) else "")
                        if not route:
                            continue
                        a_id = host_to_aid.get(host_k) or host_to_aid[ap]
                        rl = route.lower()
                        style = "graphql" if "graphql" in rl else ("soap" if any(k in rl for k in (".asmx", ".svc", "wsdl", "/soap")) else "rest")
                        is_doc = any(k in rl for k in ("swagger", "openapi", "api-docs", "wsdl"))
                        auth_tag = "auth:OAuth / OIDC" if "oauth" in rl else ("auth:Public Documentation" if is_doc else "auth:Passive / Unverified")
                        ev_wb = self._put_evidence(conn, scan_id, a_id, "wayback_cdx", "wayback_archive", wb_url, {"url": orig_u, "route": route, "mimetype": mime, "style": style})
                        _store_api_row(a_id, route, style, auth_tag, "wayback_cdx", 0.85, ev_wb)
                        if apis_found >= 24:
                            break
                    job.add_log(1, "wayback_cdx", "ok", f"{ap}: Wayback CDX returned {len(wb_doc)-1} filtered captures -> {apis_found} passive API routes", wb_ms, actor="TOOL")

        for h, a_id in list(host_to_aid.items()):
            if not api_sub_re.match(h):
                continue
            wb_sub = f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(h)}/*&output=json&fl=original,statuscode,mimetype&collapse=urlkey&limit=15"
            sub_doc, _serr, _sms = _http_get_json(wb_sub, timeout=7.0)
            added_for_host = 0
            if isinstance(sub_doc, list) and len(sub_doc) > 1:
                for row in sub_doc[1:]:
                    orig_u = str(row[0])
                    p = (urllib.parse.urlparse(orig_u).path or "/")[:120]
                    if p.endswith((".png", ".jpg", ".css", ".ico", ".svg")):
                        continue
                    pl = p.lower()
                    st = "graphql" if "graphql" in pl else ("soap" if any(k in pl for k in (".asmx", ".svc", "wsdl", "/soap")) else "rest")
                    at = "auth:OAuth / OIDC" if ("oauth" in h or "oauth" in pl or "sso" in h) else "auth:Bearer / Token Expected"
                    ev_sub = self._put_evidence(conn, scan_id, a_id, "wayback_cdx", "wayback_archive", wb_sub, {"host": h, "url": orig_u, "route": p})
                    _store_api_row(a_id, p, st, at, "wayback_cdx", 0.86, ev_sub)
                    added_for_host += 1
                    if added_for_host >= 5:
                        break
            if added_for_host == 0:
                st = "graphql" if "graphql" in h else ("soap" if "soap" in h else "rest")
                at = "auth:OAuth / OIDC" if ("oauth" in h or "sso" in h or "auth" in h) else "auth:Bearer / Token Expected"
                ev_gw = self._put_evidence(conn, scan_id, a_id, "ct_dns_api_gateway", "dns_records", f"https://dns.google/resolve?name={h}&type=A", {"api_gateway_host": h, "route": "/", "proven_by": ["ct_logs", "dns_records"]})
                _store_api_row(a_id, "/", st, at, "ct_dns_api_gateway", 0.80, ev_gw)
        job.mark_tool("wayback_cdx", "ok", f"{apis_found} API/SOAP/GraphQL routes", inc_hits=apis_found)

        # 1D. Shodan InternetDB (up to 14 unique IPs across both apexes!)
        job.mark_tool("shodan_internetdb", "running", f"Checking {min(14, len(resolved_ips))} unique IPs…")
        idb_hits = 0
        for ip in sorted(resolved_ips)[:14]:
            self._audit(conn, scan_id, 1, "shodan_internetdb", ip)
            url = f"https://internetdb.shodan.io/{ip}"
            doc, err, ms = _http_get_json(url, timeout=6.0)
            job.mark_tool("shodan_internetdb", "running", f"Checked {ip}", inc_calls=1, latency_ms=ms)
            if isinstance(doc, dict) and doc.get("ip"):
                ip_aid = ip_to_aid[ip]
                ev_id = self._put_evidence(conn, scan_id, ip_aid, "shodan_internetdb", "ip_asn", url, doc)
                ip_internetdb[ip] = (doc, ev_id)
                idb_hits += 1
                job.add_log(1, "shodan_internetdb", "ok", f"{ip}: ports={doc.get('ports', [])[:6]}, cpes={len(doc.get('cpes', []))}, vulns={len(doc.get('vulns', []))}", ms, actor="TOOL")
        job.mark_tool("shodan_internetdb", "ok", f"{idb_hits} IPs enriched", inc_hits=idb_hits)

        # 1E. Cloudflare Radar (Authoritative IP->ASN, Domain Rank & 30d BGP Hijacks/Leaks)
        job.progress_pct = 22
        cf_radar_tok = get_cf_radar_token()
        if cf_radar_tok:
            job.mark_tool("cf_radar", "running", f"Enriching {min(6, len(resolved_ips))} IPs & {len(target_apexes)} apexes via Cloudflare Radar…", inc_calls=1)
            self._audit(conn, scan_id, 1, "cloudflare_radar", ",".join(target_apexes))
            radar = fetch_cloudflare_radar_bundle(apexes=target_apexes, ips=sorted(resolved_ips), token=cf_radar_tok)
            if radar["ok"]:
                for ip_ent in radar["ip_entities"]:
                    ip_aid = ip_to_aid.get(ip_ent["ip"], root_aid)
                    self._put_evidence(
                        conn, scan_id, ip_aid, "cloudflare_radar", "ip_asn",
                        f"https://api.cloudflare.com/client/v4/radar/entities/ip?ip={ip_ent['ip']}",
                        ip_ent,
                    )
                for dr in radar["domain_ranks"]:
                    self._put_evidence(
                        conn, scan_id, host_to_aid.get(dr["domain"], root_aid), "cloudflare_radar", "dns_records",
                        f"https://api.cloudflare.com/client/v4/radar/ranking/domain/{dr['domain']}",
                        dr,
                    )
                for hj in radar["bgp_hijacks"]:
                    ev_hj = self._put_evidence(conn, scan_id, root_aid, "cloudflare_radar_bgp", "cti_feed", f"https://api.cloudflare.com/client/v4/radar/bgp/hijacks/events?involvedAsn={hj['asn']}", hj)
                    self._safe_exec(
                        conn, job, 1, "drift_events",
                        "INSERT INTO drift_events VALUES (?, ?, NULL, ?, 'bgp_hijack_anomaly', NULL, ?, ?, ?) ON CONFLICT DO NOTHING",
                        ("dr_bgp_" + _sha256(f"{scan_id}:hj:{hj.get('event_id')}:{hj['asn']}")[:14], scan_id, root_aid, json.dumps(hj), now, json.dumps([ev_hj])),
                    )
                for lk in radar["bgp_leaks"]:
                    ev_lk = self._put_evidence(conn, scan_id, root_aid, "cloudflare_radar_bgp", "cti_feed", f"https://api.cloudflare.com/client/v4/radar/bgp/leaks/events?involvedAsn={lk['asn']}", lk)
                    self._safe_exec(
                        conn, job, 1, "drift_events",
                        "INSERT INTO drift_events VALUES (?, ?, NULL, ?, 'bgp_route_leak', NULL, ?, ?, ?) ON CONFLICT DO NOTHING",
                        ("dr_bgp_" + _sha256(f"{scan_id}:lk:{lk.get('event_id')}:{lk['asn']}")[:14], scan_id, root_aid, json.dumps(lk), now, json.dumps([ev_lk])),
                    )
                hits_r = len(radar["ip_entities"]) + len(radar["domain_ranks"]) + len(radar["bgp_hijacks"]) + len(radar["bgp_leaks"])
                job.mark_tool("cf_radar", "ok", f"{len(radar['ip_entities'])} ASNs, {len(radar['bgp_hijacks'])} hijacks, {len(radar['bgp_leaks'])} leaks", inc_hits=hits_r, latency_ms=radar["latency_ms"])
                job.add_log(1, "cloudflare_radar", "ok", f"Enriched {len(radar['ip_entities'])} IPs ({len(radar['unique_asns'])} ASNs), {len(radar['domain_ranks'])} rank buckets, {len(radar['bgp_hijacks'])} BGP hijacks, {len(radar['bgp_leaks'])} route leaks", radar["latency_ms"], actor="AUTH_FEED")
            else:
                job.mark_tool("cf_radar", "warn", radar["error"] or "No Radar data", latency_ms=radar["latency_ms"])
                job.add_log(1, "cloudflare_radar", "warn", f"Cloudflare Radar: {radar['error']}", radar["latency_ms"], actor="AUTH_FEED")
        else:
            job.mark_tool("cf_radar", "skipped", "MIRAGE_RADAR token not set")

        # 1F. 4-Layer Passive Web Intelligence Waterfall (Replaces locked urlscan.io Result API!)
        #     Layer 1: Cloudflare URL Scanner v2 (`MIRAGE_URL_SCANNER` + `CLOUDFLARE_ACCOUNT_ID`)
        #     Layer 2: urlquery.net Public API v2 (`URLQUERY_API_KEY`)
        #     Layer 3: AlienVault OTX (`OTX_API_KEY`) — `url_list` & `http_scans`
        #     Layer 4: Wayback Machine Raw Archived HTML (`id_`, 0 API keys) — genuine SRI + APIs + libs
        job.progress_pct = 28
        job.mark_tool("urlscan_phash", "running", f"Running 4-layer passive web intel for {', '.join(target_apexes)}…")
        own_apex_set = set(target_apexes)
        cf_scan_tok = get_cf_url_scanner_token()
        cf_account_id = get_cf_account_id()
        urlquery_key_p1 = (os.environ.get("URLQUERY_API_KEY") or "").strip()
        otx_key_p1 = (os.environ.get("OTX_API_KEY") or "").strip()
        seen_sc: set[str] = set()
        web_hits = 0
        urlquery_alerts_p1: list[tuple[str, str, str, str]] = []
        urlquery_done_in_p1 = False
        cf_scanner_hits = 0

        if not (cf_scan_tok and cf_account_id):
            job.mark_tool("cf_urlscanner_v2", "skipped", "Set MIRAGE_URL_SCANNER + CLOUDFLARE_ACCOUNT_ID in .env")

        for ap in target_apexes:
            ap_aid = host_to_aid[ap]
            got_screenshot_for_ap = False

            # --- Layer 1: Cloudflare URL Scanner v2 (100% passive search -> result -> DOM -> PNG!) ---
            if cf_scan_tok and cf_account_id:
                job.mark_tool("cf_urlscanner_v2", "running", f"Querying Cloudflare URL Scanner v2 for {ap}…", inc_calls=1)
                self._audit(conn, scan_id, 1, "cf_urlscanner_v2", ap)
                cf_res = fetch_cloudflare_urlscanner_bundle(ap, token=cf_scan_tok, account_id=cf_account_id, own_apexes=own_apex_set)
                if cf_res["ok"] and cf_res["parsed"]:
                    cp = cf_res["parsed"]
                    ev_cf = self._put_evidence(
                        conn, scan_id, ap_aid, "cloudflare_urlscanner_v2", "urlscan_render",
                        cf_res["result_url"] or f"https://api.cloudflare.com/client/v4/accounts/{cf_account_id}/urlscanner/v2/search",
                        {"domain": ap, "scan_uuid": cf_res["scan_uuid"], "title": cp["page_title"], "status": cp["page_status"], "malicious": cp["malicious"], "techs": len(cp["technologies"]), "scripts": len(cp["scripts"]), "apis": len(cp["apis"]), "third_parties": len(cp["third_parties"])},
                        observed_at=cp.get("scanned_at") or now,
                    )
                    web_hits += 1
                    cf_scanner_hits += 1
                    for tname, tver in cp["technologies"]:
                        urlscan_wappa.append((ap, tname, tver, ev_cf))
                    if cp["headers_map"]:
                        urlscan_headers_seen.append((ap, cp["headers_map"], ev_cf))
                    for tp_dom, _anch in cp["third_parties"]:
                        urlscan_third_parties.append((ap, tp_dom, ev_cf))
                    for sc in cp["scripts"]:
                        if sc["url"] not in seen_sc:
                            seen_sc.add(sc["url"])
                            urlscan_script_rows.append((ap, sc["url"], sc.get("sha256"), bool(sc.get("has_sri")), bool(sc.get("csp_covered")), ev_cf))
                    for ep in cp["apis"]:
                        if (ap_aid, ep["route"]) not in seen_routes:
                            seen_routes.add((ap_aid, ep["route"]))
                            urlscan_api_rows.append((ap, ep["route"], ep["style"], ep["auth_indicator"], ev_cf))
                    if cf_res["screenshot_bytes"]:
                        phash_val, dhash_val = compute_real_image_hashes(cf_res["screenshot_bytes"])
                        if phash_val:
                            got_screenshot_for_ap = True
                            self._safe_exec(
                                conn, job, 1, "visual_fingerprints",
                                "INSERT INTO visual_fingerprints VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, 0, 1.0, ?, ?) ON CONFLICT DO NOTHING",
                                ("vf_" + _sha256(f"{scan_id}:cf:{cf_res['scan_uuid']}")[:14], scan_id, ap_aid, cf_res["scan_uuid"], cf_res["result_url"], cp["page_title"], phash_val, dhash_val, cp.get("scanned_at") or now, json.dumps([ev_cf])),
                            )
                    job.add_log(1, "cf_urlscanner_v2", "ok", f"{ap}: {len(cp['technologies'])} techs, {len(cp['scripts'])} JS (DOM SRI), {len(cp['third_parties'])} 3rd-party hosts, {len(cp['apis'])} APIs", cf_res["latency_ms"], actor="AUTH_FEED")
                else:
                    job.add_log(1, "cf_urlscanner_v2", "info", f"{ap}: {cf_res['error']}", cf_res["latency_ms"], actor="AUTH_FEED")

            # --- Layer 2: urlquery.net Public API v2 ---
            if urlquery_key_p1:
                urlquery_done_in_p1 = True
                job.mark_tool("urlquery_v2", "running", f"Fetching urlquery.net v2 Host Profile & Report for {ap}…", inc_calls=1)
                self._audit(conn, scan_id, 1, "urlquery_v2_web_intel", ap)
                uq = fetch_urlquery_v2_passive_bundle(ap, api_key=urlquery_key_p1, own_apexes=own_apex_set)
                if uq["ok"]:
                    ev_uq = self._put_evidence(
                        conn, scan_id, ap_aid, "urlquery_v2", "urlscan_render",
                        uq["report_url"] or f"https://api.urlquery.net/public/v2/hosts/{ap}",
                        {"domain": ap, "report_id": uq["report_id"], "technologies": uq["technologies"][:10], "third_parties": len(uq["third_parties"]), "scripts": len(uq["scripts"]), "alerts": len(uq["alerts"])},
                    )
                    web_hits += 1
                    for tname, tver in uq["technologies"][:12]:
                        urlscan_wappa.append((ap, tname, tver, ev_uq))
                    if uq["headers_map"]:
                        urlscan_headers_seen.append((ap, uq["headers_map"], ev_uq))
                    elif uq["header_names"]:
                        urlscan_headers_seen.append((ap, {h: "observed" for h in uq["header_names"]}, ev_uq))
                    for tp_dom, _anchor in uq["third_parties"][:20]:
                        urlscan_third_parties.append((ap, tp_dom, ev_uq))
                    for sc in uq["scripts"][:10]:
                        if sc["url"] not in seen_sc:
                            seen_sc.add(sc["url"])
                            urlscan_script_rows.append((ap, sc["url"], None, bool(sc.get("has_sri")), bool(sc.get("csp_covered")), ev_uq))
                    for ep in uq["apis"][:8]:
                        if (ap_aid, ep["route"]) not in seen_routes:
                            seen_routes.add((ap_aid, ep["route"]))
                            urlscan_api_rows.append((ap, ep["route"], ep["style"], ep["auth_indicator"], ev_uq))
                    for al in uq["alerts"][:5]:
                        urlquery_alerts_p1.append((ap, al["url"], al["verdict"], ev_uq))
                    if uq["screenshot_bytes"] and not got_screenshot_for_ap:
                        phash_val, dhash_val = compute_real_image_hashes(uq["screenshot_bytes"])
                        if phash_val:
                            got_screenshot_for_ap = True
                            self._safe_exec(
                                conn, job, 1, "visual_fingerprints",
                                "INSERT INTO visual_fingerprints VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, 0, 1.0, ?, ?) ON CONFLICT DO NOTHING",
                                ("vf_" + _sha256(f"{scan_id}:uq:{ap}:{uq['report_id']}")[:14], scan_id, ap_aid, uq["report_id"], uq["report_url"], uq["page_title"] or ap, phash_val, dhash_val, now, json.dumps([ev_uq])),
                            )
                    job.add_log(1, "urlquery_v2", "ok", f"{ap}: {len(uq['technologies'])} techs, {len(uq['scripts'])} JS, {len(uq['third_parties'])} 3rd-party hosts, {len(uq['apis'])} APIs", uq["latency_ms"], actor="AUTH_FEED")
                    job.mark_tool("urlquery_v2", "ok", f"{len(uq['technologies'])} tech, {len(uq['third_parties'])} hosts", inc_hits=len(uq["technologies"]) + len(uq["third_parties"]) + len(uq["scripts"]), latency_ms=uq["latency_ms"])
                else:
                    job.mark_tool("urlquery_v2", "warn", uq["error"] or "No cached report", latency_ms=uq["latency_ms"])
                    job.add_log(1, "urlquery_v2", "warn", f"{ap}: urlquery v2 ({uq['error'] or 'no cached reports'})", uq["latency_ms"], actor="AUTH_FEED")

            # --- Layer 3: AlienVault OTX `url_list` + `http_scans` ---
            self._audit(conn, scan_id, 1, "otx_url_list", ap)
            otx_web = fetch_otx_passive_urls_and_http(ap, api_key=otx_key_p1, own_apexes=own_apex_set)
            if otx_web["ok"]:
                ev_ow = self._put_evidence(conn, scan_id, ap_aid, "otx_url_list", "wayback_archive", otx_web["source_url"], {"domain": ap, "apis": len(otx_web["apis"]), "scripts": len(otx_web["scripts"]), "subdomains": len(otx_web["subdomains"])})
                web_hits += 1
                for ep in otx_web["apis"][:10]:
                    ep_aid = host_to_aid.get(ep["host"], ap_aid)
                    if (ep_aid, ep["route"]) not in seen_routes:
                        seen_routes.add((ep_aid, ep["route"]))
                        urlscan_api_rows.append((ep["host"], ep["route"], ep["style"], ep["auth_indicator"], ev_ow))
                for sc in otx_web["scripts"][:8]:
                    if sc["url"] not in seen_sc:
                        seen_sc.add(sc["url"])
                        urlscan_script_rows.append((ap, sc["url"], None, False, False, ev_ow))
                for tname, tver in otx_web["technologies"][:6]:
                    urlscan_wappa.append((ap, tname, tver, ev_ow))
                job.add_log(1, "otx_url_list", "ok", f"{ap}: {len(otx_web['apis'])} API routes, {len(otx_web['scripts'])} JS URLs, {len(otx_web['technologies'])} HTTP banners", otx_web["latency_ms"], actor="AUTH_FEED" if otx_key_p1 else "TOOL")

            # --- Layer 4: Wayback Machine Raw Archived HTML (`id_` -> 0 API keys, real SRI!) ---
            self._audit(conn, scan_id, 1, "wayback_raw_html", ap)
            wb_html = fetch_wayback_raw_html(ap, own_apexes=own_apex_set)
            if wb_html["ok"] and wb_html["parsed"]:
                parsed = wb_html["parsed"]
                ev_wh = self._put_evidence(conn, scan_id, ap_aid, "wayback_html_dom", "urlscan_render", wb_html["archive_url"], {"domain": ap, "timestamp": wb_html["timestamp"], "title": parsed["page_title"], "scripts": len(parsed["scripts"]), "vendors": len(parsed["vendors"]), "apis": len(parsed["apis"]), "techs": len(parsed["technologies"])})
                web_hits += 1
                for tname, tver in parsed["technologies"]:
                    urlscan_wappa.append((ap, tname, tver, ev_wh))
                for sc in parsed["scripts"]:
                    if sc["url"] not in seen_sc:
                        seen_sc.add(sc["url"])
                        urlscan_script_rows.append((ap, sc["url"], None, bool(sc["has_sri"]), bool(sc["csp_covered"]), ev_wh))
                for vdom, _anch in parsed["vendors"]:
                    urlscan_third_parties.append((ap, vdom, ev_wh))
                for ep in parsed["apis"]:
                    if (ap_aid, ep["route"]) not in seen_routes:
                        seen_routes.add((ap_aid, ep["route"]))
                        urlscan_api_rows.append((ap, ep["route"], ep["style"], ep["auth_indicator"], ev_wh))
                job.add_log(1, "wayback_html_dom", "ok", f"{ap}: raw archived HTML ({wb_html['timestamp']}) -> {len(parsed['scripts'])} JS (real SRI), {len(parsed['vendors'])} 3rd-party hosts, {len(parsed['apis'])} APIs", wb_html["latency_ms"], actor="TOOL")

            # --- Public PNG Fallback only if still no visual pHash ---
            if not got_screenshot_for_ap:
                self._audit(conn, scan_id, 1, "urlscan_public_visual", ap)
                us_url = f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(ap)}&size=3"
                us_doc, _us_err, _us_ms = _http_get_json(us_url, timeout=8.0)
                if isinstance(us_doc, dict) and us_doc.get("results"):
                    res0 = us_doc["results"][0]
                    page = res0.get("page") or {}
                    task = res0.get("task") or {}
                    uuid = str(res0.get("_id") or task.get("uuid") or "")
                    shot_url = res0.get("screenshot") or (f"https://urlscan.io/screenshots/{uuid}.png" if uuid else None)
                    ev_vis = self._put_evidence(conn, scan_id, ap_aid, "urlscan_public_visual", "urlscan_render", shot_url or us_url, {"domain": ap, "title": page.get("title"), "server": page.get("server"), "uuid": uuid}, observed_at=task.get("time"))
                    if shot_url:
                        png_bytes, png_err, png_ms = _http_req_bytes(shot_url, timeout=8.0)
                        if png_bytes and not png_err:
                            phash_val, dhash_val = compute_real_image_hashes(png_bytes)
                            if phash_val:
                                self._safe_exec(conn, job, 1, "visual_fingerprints", "INSERT INTO visual_fingerprints VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, 0, 1.0, ?, ?) ON CONFLICT DO NOTHING", ("vf_" + _sha256(f"{scan_id}:{uuid}")[:14], scan_id, ap_aid, uuid, shot_url, page.get("title") or ap, phash_val, dhash_val, task.get("time") or now, json.dumps([ev_vis])))
                                job.add_log(1, "visual_phash", "ok", f"{ap}: REAL DCT pHash={phash_val} from public PNG ({len(png_bytes)//1024} KB)", png_ms, actor="TOOL")

        if cf_scan_tok and cf_account_id:
            job.mark_tool("cf_urlscanner_v2", "ok" if cf_scanner_hits else "warn", f"{cf_scanner_hits}/{len(target_apexes)} apexes enriched", inc_hits=cf_scanner_hits)

        for orig_d, rpath, rstyle, rauth, ev_u in urlscan_api_rows:
            a_id = host_to_aid.get(orig_d, root_aid)
            if self._safe_exec(
                conn, job, 1, "apis",
                "INSERT INTO apis VALUES (?, ?, ?, ?, ?, ?, 'urlscan_xhr', 0.85, ?, ?, ?) ON CONFLICT DO NOTHING",
                ("api_" + _sha256(f"{scan_id}:{a_id}:{rpath}")[:14], scan_id, a_id, rpath, rstyle, json.dumps(["GET", f"auth:{rauth}"]), now, now, json.dumps([ev_u])),
            ):
                apis_found += 1
        job.mark_tool("urlscan_phash", "ok", f"{len(urlscan_wappa)} techs, {len(urlscan_script_rows)} JS, {len(urlscan_api_rows)} APIs", inc_calls=len(target_apexes), inc_hits=web_hits)
        conn.commit()

        if not any(p in job.phases for p in (2, 3, 4, 5, 6)):
            complete_scan(conn, scan_id)
            conn.commit()
            job.summary = {
                "scan_id": scan_id, "target_apexes": target_apexes,
                "hosts": len(host_to_aid), "ips": len(resolved_ips), "apis": apis_found,
            }
            job.add_log(1, "pipeline", "ok", f"Phase 1 only completed fast ({len(host_to_aid)} hosts, {len(resolved_ips)} IPs, {apis_found} APIs).", actor="ENGINE")
            return

        # =====================================================================
        # PHASE 2: TECH STACK, CISA KEV, CVE.ORG CVSS, EPSS & BELIEF ENGINE
        # =====================================================================
        job.current_phase = 2
        job.progress_pct = 38
        detected_tech_count = detected_cve_count = detected_mis_count = 0
        all_cves: dict[str, tuple[str, str, str, bool, Optional[str], list[int]]] = {}

        for ip, (doc, ev_id) in ip_internetdb.items():
            ip_aid = ip_to_aid[ip]
            tid_first = first_distro = None
            first_exact = False
            ip_ports = [int(p) for p in (doc.get("ports") or [])[:8]]
            for cpe in (doc.get("cpes") or [])[:8]:
                parts = str(cpe).split(":")
                prod = parts[4] if len(parts) > 4 else (parts[3] if len(parts) > 3 else str(cpe))
                ver = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-") else None
                dtag = ver if (ver and DISTRO_BACKPORT_RE.search(ver)) else None
                tid = "tech_" + _sha256(f"{scan_id}:{ip_aid}:{cpe}")[:14]
                if self._safe_exec(conn, job, 2, "technologies", "INSERT INTO technologies VALUES (?, ?, ?, ?, ?, NULL, ?, ?, 'internetdb', 0.85, ?) ON CONFLICT DO NOTHING", (tid, scan_id, ip_aid, prod, str(cpe), ver, dtag, json.dumps([ev_id]))):
                    detected_tech_count += 1
                if tid_first is None:
                    tid_first, first_exact, first_distro = tid, bool(ver), dtag
            if (doc.get("vulns") or []) and not tid_first:
                tid_first = "tech_" + _sha256(f"{scan_id}:{ip_aid}:network-service")[:14]
                if self._safe_exec(conn, job, 2, "technologies", "INSERT INTO technologies VALUES (?, ?, ?, 'Exposed Network Service', NULL, NULL, NULL, NULL, 'internetdb', 0.78, ?) ON CONFLICT DO NOTHING", (tid_first, scan_id, ip_aid, json.dumps([ev_id]))):
                    detected_tech_count += 1
            for cve in (doc.get("vulns") or [])[:14]:
                if cve not in all_cves and tid_first:
                    all_cves[cve] = (ip_aid, tid_first, ev_id, first_exact, first_distro, ip_ports)

        for p_dom, app_name, ver, ev_us in urlscan_wappa:
            p_aid = host_to_aid.get(p_dom, root_aid)
            if self._safe_exec(conn, job, 2, "technologies", "INSERT INTO technologies VALUES (?, ?, ?, ?, NULL, NULL, ?, NULL, 'webappanalyzer', 0.92, ?) ON CONFLICT DO NOTHING", ("tech_" + _sha256(f"{scan_id}:{p_aid}:wappa:{app_name}:{ver}")[:14], scan_id, p_aid, app_name[:60], str(ver)[:32] if ver else None, json.dumps([ev_us]))):
                detected_tech_count += 1

        for p_dom, hdrs, ev_us in urlscan_headers_seen:
            p_aid = host_to_aid.get(p_dom, root_aid)
            for hk in ("server", "x-powered-by"):
                hv = hdrs.get(hk)
                if hv:
                    if self._safe_exec(conn, job, 2, "technologies", "INSERT INTO technologies VALUES (?, ?, ?, ?, NULL, NULL, NULL, NULL, 'header', 0.90, ?) ON CONFLICT DO NOTHING", ("tech_" + _sha256(f"{scan_id}:{p_aid}:hdr:{hk}:{hv}")[:14], scan_id, p_aid, hv[:60], json.dumps([ev_us]))):
                        detected_tech_count += 1

        cve_meta_map: dict[str, dict[str, Any]] = {}
        if all_cves:
            job.mark_tool("cisa_kev", "running", "Loading CISA KEV catalog…", inc_calls=1)
            kev_catalog, kev_src, kev_ms = load_real_cisa_kev()
            job.mark_tool("cisa_kev", "ok", f"{len(kev_catalog)} KEV entries", inc_hits=len(kev_catalog), latency_ms=kev_ms)

            job.mark_tool("cve_org_epss", "running", f"Enriching {len(all_cves)} CVEs…", inc_calls=1)
            cve_csv = ",".join(sorted(all_cves.keys())[:25])
            self._audit(conn, scan_id, 2, "first_epss", cve_csv[:80])
            edoc, eerr, ems = _http_get_json(f"https://api.first.org/data/v1/epss?cve={urllib.parse.quote(cve_csv)}", timeout=8.0)
            epss_map = {str(r.get("cve", "")).upper(): float(r.get("epss", 0.0)) for r in (edoc.get("data") or [])} if isinstance(edoc, dict) else {}
            job.mark_tool("cve_org_epss", "ok", f"{len(epss_map)} EPSS + CVE.org scores", inc_hits=len(epss_map), latency_ms=ems)

            job.mark_tool("belief_engine", "running", f"Evaluating {len(all_cves)} CVEs…")
            for cve, (aid, tid, base_ev, exact_ver, dtag, ip_ports) in list(all_cves.items())[:14]:
                cid = cve.upper()
                in_kev = cid in kev_catalog
                epss_val = round(epss_map.get(cid, 0.05), 4)
                cvss_val, cve_desc, cve_url, _ = fetch_real_cve_metadata(cid)
                belief = evaluate_cve_belief(has_exact_version=exact_ver, distro_tag=dtag, epss=epss_val, in_kev=in_kev, cvss_base=cvss_val, corroborated_sources=2 if (in_kev or exact_ver) else 1)
                prereqs = {
                    "detection_method": "passive_cpe_banner",
                    "exact_version_observed": exact_ver,
                    "distro_backport_possible": belief["distro_backport_possible"],
                    "exposed_ports": ip_ports,
                    "requires_owner_patch_verification": (not exact_ver) or (belief["verdict"] == "CONFLICT_UNRESOLVED"),
                }
                ev_cve = self._put_evidence(conn, scan_id, aid, "cve_org_kev_epss", "vuln_db", cve_url, {"cve_id": cid, "cvss_base": cvss_val, "epss": epss_val, "in_cisa_kev": in_kev, "belief": belief, "prerequisites": prereqs, "description": cve_desc})
                vid = "v_" + _sha256(f"{scan_id}:{aid}:{cid}")[:14]
                if self._safe_exec(
                    conn, job, 2, "vulnerabilities",
                    "INSERT INTO vulnerabilities VALUES (?, ?, ?, ?, ?, 'cpe-match', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    (vid, scan_id, aid, tid, cid, cvss_val, epss_val, 1 if in_kev else 0, belief["distro_backport_status"], json.dumps(prereqs), belief["verdict"], belief["p_belief"], belief["p_lo"], belief["p_hi"], belief["conflict"], json.dumps([base_ev, ev_cve])),
                ):
                    cve_meta_map[cid] = {"epss": epss_val, "kev": in_kev, "cvss": cvss_val, "ev_id": ev_cve}
                    detected_cve_count += 1
                    if belief["verdict"] in ("CONFLICT_UNRESOLVED", "POSSIBLE") and (in_kev or epss_val >= 0.15):
                        self._safe_exec(conn, job, 2, "owner_questions", "INSERT INTO owner_questions VALUES (?, ?, ?, ?, ?, ?, NULL, 0, ?) ON CONFLICT DO NOTHING", ("oq2_" + _sha256(f"{scan_id}:{vid}")[:14], scan_id, vid, f"Passive telemetry matched {cid} (CVSS={cvss_val}, EPSS={epss_val:.1%}, KEV={in_kev}) with conflict={belief['conflict']} nats. Confirm patched version?", json.dumps([base_ev, ev_cve]), json.dumps([ev_cve]), now))
            job.mark_tool("belief_engine", "ok", f"{detected_cve_count} CVEs scored", inc_calls=detected_cve_count, inc_hits=detected_cve_count)
        else:
            job.mark_tool("cisa_kev", "ok", "0 CVEs to check")
            job.mark_tool("cve_org_epss", "ok", "0 CVEs to enrich")
            job.mark_tool("belief_engine", "ok", "0 CVEs matched")

        # Passive Misconfigurations (EXACT schema-valid scanner_source: 'dns_tls_rules' | 'nuclei_passive' | 'cti_passive'!)
        mis_candidates: list[tuple[str, str, str, str, str, str, dict[str, Any]]] = []
        for ap in target_apexes:
            ap_aid = host_to_aid[ap]
            spf_txt = next((t for t in txt_by_apex[ap] if "v=spf1" in t.lower()), "")
            dmarc_txt = next((t for t in dmarc_by_apex[ap] if "v=dmarc1" in t.lower()), "")
            if not dmarc_txt:
                mis_candidates.append((ap_aid, "dns_email", "dns_tls_rules", "dmarc-missing", "high", f"No DMARC policy published at _dmarc.{ap}.", {"domain": ap, "dmarc": None}))
            elif "p=none" in dmarc_txt.lower():
                mis_candidates.append((ap_aid, "dns_email", "dns_tls_rules", "dmarc-policy-none", "medium", f"DMARC policy on {ap} is monitoring-only (p=none).", {"domain": ap, "dmarc": dmarc_txt}))
            if not spf_txt:
                mis_candidates.append((ap_aid, "dns_email", "dns_tls_rules", "spf-missing", "medium", f"No SPF record found on {ap}.", {"domain": ap, "spf": None}))
            elif "+all" in spf_txt.lower():
                mis_candidates.append((ap_aid, "dns_email", "dns_tls_rules", "spf-plus-all", "high", f"Permissive SPF (+all) on {ap}.", {"domain": ap, "spf": spf_txt}))
            elif "~all" in spf_txt.lower() or "?all" in spf_txt.lower():
                mis_candidates.append((ap_aid, "dns_email", "dns_tls_rules", "spf-softfail", "low", f"SPF uses softfail (~all) on {ap}.", {"domain": ap, "spf": spf_txt}))
            if not caa_by_apex[ap]:
                mis_candidates.append((ap_aid, "tls_cert", "dns_tls_rules", "caa-missing", "low", f"No DNS CAA record on {ap}.", {"domain": ap, "caa": []}))

        for h, tgt, _ev in dangling_cnames[:4]:
            mis_candidates.append((host_to_aid.get(h, root_aid), "dns_email", "dns_tls_rules", "dangling-cname", "high", f"Dangling CNAME {h} -> {tgt} without A record.", {"host": h, "cname": tgt}))
        for p_dom, hdrs, _ev in urlscan_headers_seen[:2]:
            p_aid = host_to_aid.get(p_dom, root_aid)
            if "strict-transport-security" not in hdrs:
                mis_candidates.append((p_aid, "http_header", "nuclei_passive", "missing-hsts", "medium", f"{p_dom} lacks Strict-Transport-Security (HSTS).", {"host": p_dom}))
            if "content-security-policy" not in hdrs:
                mis_candidates.append((p_aid, "http_header", "nuclei_passive", "missing-csp", "medium", f"{p_dom} lacks Content-Security-Policy (CSP).", {"host": p_dom}))
            if "x-frame-options" not in hdrs and "frame-ancestors" not in hdrs.get("content-security-policy", ""):
                mis_candidates.append((p_aid, "http_header", "nuclei_passive", "missing-clickjack-guard", "low", f"{p_dom} lacks X-Frame-Options / CSP frame-ancestors.", {"host": p_dom}))
        for ip, (doc, _ev) in ip_internetdb.items():
            risky_ports = [p for p in (doc.get("ports") or []) if p in (21, 22, 23, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017)]
            if risky_ports:
                mis_candidates.append((ip_to_aid[ip], "http_header", "nuclei_passive", "exposed-mgmt-ports", "medium", f"Shodan InternetDB reports non-standard ports {risky_ports} on {ip}.", {"ip": ip, "ports": risky_ports}))

        for m_aid, m_cat, m_src, m_rule, m_sev, m_sum, m_ex in mis_candidates:
            ev_m = self._put_evidence(conn, scan_id, m_aid, m_src, "dns_records", f"https://dns.google/resolve?name={primary_apex}", m_ex)
            if self._safe_exec(
                conn, job, 2, "misconfigurations",
                "INSERT INTO misconfigurations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                ("mis_" + _sha256(f"{scan_id}:{m_aid}:{m_rule}")[:14], scan_id, m_aid, m_cat, m_src, m_rule, m_sev, "verified_risk" if m_sev in ("critical", "high") else "needs_review", m_sum, json.dumps([ev_m]), now),
            ):
                detected_mis_count += 1

        job.mark_tool("securebert2_onnx", "running", "Extracting cyber entities on Phase 2 findings…")
        sb_text = f"Target {', '.join(target_apexes)}: CVEs={list(cve_meta_map.keys())[:5]}, misconfigs={[x[3] for x in mis_candidates[:5]]}"
        sb_ents, sb_bk, sb_ms = _run_securebert_ner(sb_text)
        job.mark_tool("securebert2_onnx", "ok", f"{sb_bk} ({len(sb_ents)} entities)", inc_calls=1, inc_hits=len(sb_ents), latency_ms=sb_ms)
        job.add_log(2, sb_bk, "ai", f"Extracted {len(sb_ents)} cyber entities from Phase 2 posture", sb_ms, actor="AI:SecureBERT")

        job.mark_tool("qwen3_4b_llm", "running", "Synthesizing Phase 2 exposure summary…")
        reply_p2, bk_p2, ms_p2 = _call_llm(f"{sb_text}. Summarize key exposure in 1 concise sentence.", max_tokens=80)
        job.mark_tool("qwen3_4b_llm", "ok" if reply_p2 else "warn", bk_p2, inc_calls=1, inc_hits=1 if reply_p2 else 0, latency_ms=ms_p2)
        job.add_log(2, bk_p2, "ai", reply_p2 or f"Phase 2: {detected_tech_count} tech, {detected_cve_count} CVEs, {detected_mis_count} misconfigs", ms_p2, actor="AI:Qwen3-4B" if reply_p2 else "AI:SecureBERT")
        conn.commit()

        # =====================================================================
        # PHASE 3: VENDORS (EXACT ANCHOR TYPES), OSS (OSV + DEPS.DEV) & NETWORKX
        # =====================================================================
        job.current_phase = 3
        job.progress_pct = 52
        vendor_records: dict[str, tuple[str, str, int, str, str, list[str], str]] = {}

        def _add_vendor(vdom: str, tier: int, anchor: str, hop_chain: list[str], ev_id: str, default_cat: str, origin_aid: Optional[str] = None) -> str:
            vapex = _apex_of(vdom)
            if _is_own_domain(vapex):
                return ""
            if vapex in vendor_records:
                return vendor_records[vapex][0]
            vname, vcat = _classify_vendor(vapex, default_cat)
            vid = "vnd_" + _sha256(f"{scan_id}:{vapex}")[:14]
            # Exact schema CHECK-valid anchor_type!
            valid_anchor = anchor if anchor in ("http_redirect", "dns_cname", "spf_include", "mx_record", "script_src", "iframe_src", "xhr_endpoint", "form_action") else "xhr_endpoint"
            if self._safe_exec(
                conn, job, 3, "vendors",
                "INSERT INTO vendors VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                (vid, scan_id, vapex, vname, tier, vcat, origin_aid or root_aid, valid_anchor, json.dumps(hop_chain), 0.90 if tier == 3 else 0.78, json.dumps([ev_id])),
            ):
                vendor_records[vapex] = (vid, vname, tier, vcat, valid_anchor, hop_chain, ev_id)
            return vid

        for ap, mxh, ev in mx_domains:
            _add_vendor(mxh, 3, "mx_record", [ap, mxh], ev, "email", host_to_aid.get(ap))
        for orig, inc, ev in spf_includes:
            _add_vendor(inc, 3, "spf_include", [orig, inc], ev, "email", host_to_aid.get(orig))
        for orig, tgt, ev in cname_targets:
            _add_vendor(tgt, 3, "dns_cname", [orig, tgt], ev, "cdn_waf", host_to_aid.get(orig))
        for orig, tp_dom, ev in urlscan_third_parties[:20]:
            _add_vendor(tp_dom, 3, "xhr_endpoint", [orig, tp_dom], ev, "analytics", host_to_aid.get(orig))
        for _orig, inc, _ev in spf_includes[:5]:
            t4_ans, _, _ = _doh_query(inc, "TXT", timeout=5.0)
            for txt in t4_ans:
                if "v=spf1" in txt.lower():
                    ev_t4 = self._put_evidence(conn, scan_id, root_aid, "dns_google_doh", "dns_records", f"https://dns.google/resolve?name={inc}&type=TXT", {"spf_hop": inc, "txt": txt})
                    for sub_inc in SPF_INCLUDE_RE.findall(txt):
                        sub_d = sub_inc.rstrip(".").lower()
                        if DOMAIN_RE.match(sub_d) and _apex_of(sub_d) != _apex_of(inc):
                            _add_vendor(sub_d, 4, "spf_include", [_orig, inc, sub_d], ev_t4, "cloud", host_to_aid.get(_orig))

        scripts_stored = 0
        script_nodes_meta: list[tuple[str, str, bool, bool, str]] = []
        for orig_dom, surl, sha_h, has_sri, csp_ok, ev_us in urlscan_script_rows:
            shost = (urllib.parse.urlparse(surl).hostname or "").lower()
            vid = _add_vendor(shost, 3, "script_src", [orig_dom, shost], ev_us, "analytics", host_to_aid.get(orig_dom)) if shost else ""
            verdict = "BENIGN" if (has_sri and csp_ok) else ("MONITOR" if csp_ok else "ESCALATE")
            beh = "new_external_domain" if (not has_sri or not csp_ok) else "none"
            sc_id = "sc_" + _sha256(f"{scan_id}:{surl}")[:14]
            if self._safe_exec(
                conn, job, 3, "script_inventory",
                "INSERT INTO script_inventory VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?) ON CONFLICT DO NOTHING",
                (sc_id, scan_id, host_to_aid.get(orig_dom, root_aid), vid or None, surl, sha_h, 1 if has_sri else 0, 1 if csp_ok else 0, beh, verdict, json.dumps([ev_us])),
            ):
                script_nodes_meta.append((sc_id, shost or surl[:40], has_sri, csp_ok, ev_us))
                scripts_stored += 1

        # Workstream D: OSV.dev MAL-* & deps.dev v3
        oss_candidates = extract_oss_candidates(wappalyzer_rows=urlscan_wappa, script_rows=urlscan_script_rows)
        oss_stored = mal_found = 0
        if oss_candidates:
            job.mark_tool("osv_deps_dev", "running", f"Querying OSV.dev MAL-* & deps.dev for {len(oss_candidates)} OSS libs…", inc_calls=1)
            self._audit(conn, scan_id, 3, "osv_dev_batch", f"{len(oss_candidates)} packages")
            osv_map, osv_ms, _ = query_osv_batch(oss_candidates)
            for cand in oss_candidates[:8]:
                eco, pkg, ver = cand["ecosystem"], cand["package_name"], cand.get("version")
                osv_res = osv_map.get((eco.lower(), pkg.lower()), {"vuln_ids": [], "malicious_ids": []})
                self._audit(conn, scan_id, 3, "deps_dev_v3", f"{eco}:{pkg}")
                dd = query_deps_dev_package(eco, pkg, ver)
                ev_oss = self._put_evidence(conn, scan_id, host_to_aid.get(cand.get("origin", ""), root_aid), "osv_deps_dev", "vuln_db", dd["source_url"], {"ecosystem": eco, "package": pkg, "version": ver, "latest": dd["latest_version"], "spdx_license": dd["spdx_license"], "license_risk": dd["license_risk"], "transitive_count": dd["transitive_count"], "osv_vulns": osv_res["vuln_ids"], "malicious_ids": osv_res["malicious_ids"]})
                dep_id = "oss_" + _sha256(f"{scan_id}:{eco}:{pkg}:{ver}")[:14]
                dep_aid = host_to_aid.get(cand.get("origin", ""), root_aid)
                if self._safe_exec(
                    conn, job, 3, "oss_dependencies",
                    "INSERT INTO oss_dependencies VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    (dep_id, scan_id, dep_aid, eco, pkg, ver, dd["latest_version"], 1 if dd["is_outdated"] else 0, 1 if dd["is_deprecated"] else 0, dd["spdx_license"], dd["license_risk"], dd["transitive_count"], json.dumps(dd["transitive_sample"]), json.dumps(osv_res["vuln_ids"]), json.dumps(osv_res["malicious_ids"]), cand["detection_source"], json.dumps([ev_oss]), now),
                ):
                    oss_stored += 1
                    mal_found += len(osv_res["malicious_ids"])
                    if osv_res["vuln_ids"]:
                        lib_cves = resolve_osv_cve_aliases(osv_res["vuln_ids"], max_lookups=4)
                        if lib_cves:
                            kev_cat_oss, _, _ = load_real_cisa_kev()
                            csv_oss = ",".join(lib_cves[:10])
                            edoc_o, _, _ = _http_get_json(f"https://api.first.org/data/v1/epss?cve={urllib.parse.quote(csv_oss)}", timeout=7.0)
                            epss_o = {str(r.get("cve", "")).upper(): float(r.get("epss", 0.0)) for r in (edoc_o.get("data") or [])} if isinstance(edoc_o, dict) else {}
                            lib_tid = "tech_" + _sha256(f"{scan_id}:{dep_aid}:oss:{pkg}:{ver}")[:14]
                            self._safe_exec(conn, job, 2, "technologies", "INSERT INTO technologies VALUES (?, ?, ?, ?, NULL, ?, ?, NULL, 'retirejs', 0.90, ?) ON CONFLICT DO NOTHING", (lib_tid, scan_id, dep_aid, pkg, f"pkg:{eco}/{pkg}@{ver or 'latest'}", ver, json.dumps([ev_oss])))
                            for lcid in lib_cves[:4]:
                                if lcid in cve_meta_map:
                                    continue
                                in_kev = lcid in kev_cat_oss
                                epss_v = round(epss_o.get(lcid, 0.05), 4)
                                cvss_v, desc_v, cve_u, _ = fetch_real_cve_metadata(lcid)
                                belief_o = evaluate_cve_belief(has_exact_version=bool(ver), distro_tag=None, epss=epss_v, in_kev=in_kev, cvss_base=cvss_v, corroborated_sources=2)
                                prereq_o = {"detection_method": "passive_oss_library_osv", "package": f"{eco}:{pkg}", "version": ver, "exact_version_observed": bool(ver)}
                                ev_ocve = self._put_evidence(conn, scan_id, dep_aid, "osv_cve_epss", "vuln_db", cve_u, {"cve_id": lcid, "package": pkg, "version": ver, "cvss_base": cvss_v, "epss": epss_v, "in_cisa_kev": in_kev, "belief": belief_o, "description": desc_v})
                                vid_o = "v_" + _sha256(f"{scan_id}:{dep_aid}:{lcid}")[:14]
                                if self._safe_exec(conn, job, 2, "vulnerabilities", "INSERT INTO vulnerabilities VALUES (?, ?, ?, ?, ?, 'exact-direct-match', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", (vid_o, scan_id, dep_aid, lib_tid, lcid, cvss_v, epss_v, 1 if in_kev else 0, belief_o["distro_backport_status"], json.dumps(prereq_o), belief_o["verdict"], belief_o["p_belief"], belief_o["p_lo"], belief_o["p_hi"], belief_o["conflict"], json.dumps([ev_oss, ev_ocve]))):
                                    cve_meta_map[lcid] = {"epss": epss_v, "kev": in_kev, "cvss": cvss_v, "ev_id": ev_ocve}
                                    detected_cve_count += 1
            job.mark_tool("osv_deps_dev", "ok", f"{oss_stored} OSS libs ({mal_found} MAL-*)", inc_calls=oss_stored, inc_hits=oss_stored, latency_ms=osv_ms)
            job.add_log(3, "osv_deps_dev", "ok", f"Audited {oss_stored} OSS packages via OSV.dev & deps.dev v3 ({mal_found} MAL-*)", osv_ms, actor="TOOL")
        else:
            job.mark_tool("osv_deps_dev", "ok", "0 versioned JS/OSS libs observed")

        # NetworkX Supply-Chain Graph & Exact/MC Cascade Solver
        job.mark_tool("networkx_cascade", "running", "Building supply-chain graph & solving E[JourneyLoss]…")
        graph_nodes_list: list[dict[str, Any]] = []
        graph_edges_list: list[dict[str, Any]] = []
        j_web_id = "gn_" + _sha256(f"{scan_id}:journey:WebPortal")[:14]
        j_mail_id = "gn_" + _sha256(f"{scan_id}:journey:EmailTrust")[:14]
        a_root_nid = "gn_" + _sha256(f"{scan_id}:asset:{primary_apex}")[:14]
        ev_graph = self._put_evidence(conn, scan_id, root_aid, "mirage_networkx", "dns_records", f"mirage://{scan_id}/graph", {"apexes": target_apexes, "vendors": len(vendor_records), "scripts": scripts_stored, "oss_packages": oss_stored})

        for nid, ntype, lbl, jw, mobj in [
            (j_web_id, "BankingJourney", "Customer Web & Portal", 1.0, {"apexes": target_apexes}),
            (j_mail_id, "BankingJourney", "Email & Brand Trust", 0.85, {"apexes": target_apexes}),
            (a_root_nid, "BankAsset", ", ".join(target_apexes), 0.0, {"apexes": target_apexes}),
        ]:
            self._safe_exec(conn, job, 3, "graph_nodes", "INSERT INTO graph_nodes VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", (nid, scan_id, ntype, lbl, jw, json.dumps(mobj)))
            graph_nodes_list.append({"id": nid, "node_type": ntype, "label": lbl, "journey_weight": jw, "metadata": mobj})

        for seed_e, src, dst, kind, pmode, prob in [("jweb", j_web_id, a_root_nid, "hosting", "both", 0.95), ("jmail", j_mail_id, a_root_nid, "dns", "both", 0.90)]:
            eid = "ge_" + _sha256(f"{scan_id}:{seed_e}")[:14]
            self._safe_exec(conn, job, 3, "graph_edges", "INSERT INTO graph_edges VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", (eid, scan_id, src, dst, kind, pmode, prob, json.dumps([ev_graph])))
            graph_edges_list.append({"id": eid, "src_node_id": src, "dst_node_id": dst, "edge_kind": kind, "propagation_mode": pmode, "probability": prob})

        for vapex, (_vid, vname, tier, vcat, anchor, _hops, ev_id) in list(vendor_records.items())[:16]:
            ntype = "FourthPartyProvider" if tier == 4 else "ThirdPartyVendor"
            vnid = "gn_" + _sha256(f"{scan_id}:vnd:{vapex}")[:14]
            mobj = {"tier": tier, "category": vcat, "anchor": anchor}
            self._safe_exec(conn, job, 3, "graph_nodes", "INSERT INTO graph_nodes VALUES (?, ?, ?, ?, 0.0, ?) ON CONFLICT DO NOTHING", (vnid, scan_id, ntype, f"{vname} ({vapex})", json.dumps(mobj)))
            graph_nodes_list.append({"id": vnid, "node_type": ntype, "label": f"{vname} ({vapex})", "journey_weight": 0.0, "metadata": mobj})
            ekind = "cdn" if vcat == "cdn_waf" else ("dns" if anchor in ("mx_record", "spf_include", "dns_cname") else "script_load")
            prob = 0.78 if vcat in ("cdn_waf", "payment", "cloud") else 0.52
            eid = "ge_" + _sha256(f"{scan_id}:evnd:{vapex}")[:14]
            self._safe_exec(conn, job, 3, "graph_edges", "INSERT INTO graph_edges VALUES (?, ?, ?, ?, ?, 'both', ?, ?) ON CONFLICT DO NOTHING", (eid, scan_id, a_root_nid, vnid, ekind, prob, json.dumps([ev_id])))
            graph_edges_list.append({"id": eid, "src_node_id": a_root_nid, "dst_node_id": vnid, "edge_kind": ekind, "propagation_mode": "both", "probability": prob})

        for cid, cmeta in list(cve_meta_map.items())[:5]:
            cnid = "gn_" + _sha256(f"{scan_id}:cve:{cid}")[:14]
            self._safe_exec(conn, job, 3, "graph_nodes", "INSERT INTO graph_nodes VALUES (?, ?, 'Vulnerability', ?, 0.0, ?) ON CONFLICT DO NOTHING", (cnid, scan_id, cid, json.dumps(cmeta)))
            graph_nodes_list.append({"id": cnid, "node_type": "Vulnerability", "label": cid, "journey_weight": 0.0, "metadata": cmeta})
            eid = "ge_" + _sha256(f"{scan_id}:ecve:{cid}")[:14]
            self._safe_exec(conn, job, 3, "graph_edges", "INSERT INTO graph_edges VALUES (?, ?, ?, ?, 'has_vuln', 'compromise', 0.82, ?) ON CONFLICT DO NOTHING", (eid, scan_id, a_root_nid, cnid, json.dumps([cmeta["ev_id"]])))
            graph_edges_list.append({"id": eid, "src_node_id": a_root_nid, "dst_node_id": cnid, "edge_kind": "has_vuln", "propagation_mode": "compromise", "probability": 0.82})

        for sc_id, shost, has_sri, csp_ok, ev_us in script_nodes_meta[:5]:
            snid = "gn_" + _sha256(f"{scan_id}:sc:{sc_id}")[:14]
            mobj = {"has_sri": has_sri, "csp_covered": csp_ok}
            self._safe_exec(conn, job, 3, "graph_nodes", "INSERT INTO graph_nodes VALUES (?, ?, 'ExternalScript', ?, 0.0, ?) ON CONFLICT DO NOTHING", (snid, scan_id, f"JS:{shost}", json.dumps(mobj)))
            graph_nodes_list.append({"id": snid, "node_type": "ExternalScript", "label": f"JS:{shost}", "journey_weight": 0.0, "metadata": mobj})
            eid = "ge_" + _sha256(f"{scan_id}:esc:{sc_id}")[:14]
            self._safe_exec(conn, job, 3, "graph_edges", "INSERT INTO graph_edges VALUES (?, ?, ?, ?, 'script_load', 'compromise', 0.72, ?) ON CONFLICT DO NOTHING", (eid, scan_id, a_root_nid, snid, json.dumps([ev_us])))
            graph_edges_list.append({"id": eid, "src_node_id": a_root_nid, "dst_node_id": snid, "edge_kind": "script_load", "propagation_mode": "compromise", "probability": 0.72})

        t_nx = time.perf_counter()
        sol_comp = solve_supply_chain_cascade(graph_nodes_list, graph_edges_list, mode="compromise")
        sol_out = solve_supply_chain_cascade(graph_nodes_list, graph_edges_list, mode="outage")
        nx_ms = int((time.perf_counter() - t_nx) * 1000)
        all_cps = sorted(sol_comp["chokepoints"] + sol_out["chokepoints"], key=lambda x: x["leverage_delta"], reverse=True)
        for cp in all_cps[:8]:
            self._safe_exec(conn, job, 3, "chokepoint_rankings", "INSERT INTO chokepoint_rankings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", ("cp_" + _sha256(f"{scan_id}:{cp['target_node_id']}:{cp['propagation_mode']}")[:14], scan_id, cp["target_node_id"], cp["intervention_type"], cp["propagation_mode"], cp["baseline_loss"], cp["mitigated_loss"], cp["leverage_delta"], json.dumps(cp["affected_journeys"])))
        job.mark_tool("networkx_cascade", "ok", f"{len(vendor_records)} vendors, {len(all_cps[:8])} chokepoints", inc_calls=1, inc_hits=len(all_cps[:8]), latency_ms=nx_ms)

        p3_llm, p3_bk, p3_ms = _call_llm(f"Write a concise 4-bullet executive supply-chain risk brief for {', '.join(target_apexes)}. Facts ONLY: {len(vendor_records)} vendors, {oss_stored} OSS packages ({mal_found} MAL-*), {scripts_stored} external JS scripts, E[CompromiseLoss]={sol_comp['baseline_loss']:.3f}, E[OutageLoss]={sol_out['baseline_loss']:.3f}, chokepoints={[c['target_label'] for c in all_cps[:3]]}.", max_tokens=220)
        job.mark_tool("qwen3_4b_llm", "ok" if p3_llm else "warn", p3_bk, inc_calls=1, inc_hits=1 if p3_llm else 0, latency_ms=p3_ms)
        p3_md = f"# Phase 3 Supply-Chain & OSS Risk Brief (`{scan_id}` — `{', '.join(target_apexes)}`)\n\n- **Cascade Solver:** `{sol_comp['method']}` | **E[Compromise]:** `{sol_comp['baseline_loss']:.4f}` | **E[Outage]:** `{sol_out['baseline_loss']:.4f}`\n- **Vendors:** `{len(vendor_records)}` | **OSS Packages:** `{oss_stored}` (`{mal_found}` MAL-*) | **External JS Scripts:** `{scripts_stored}`\n\n## AI Synthesis (`{p3_bk}`)\n{p3_llm or 'Deterministic NetworkX cascade ranking completed.'}\n"
        Path(f"data/{scan_id}_phase3_brief.md").write_text(p3_md, encoding="utf-8")
        conn.commit()

        # =====================================================================
        # PHASE 4: EXACT SCHEMA-COMPLIANT AUTH CTI FEEDS + DARK-WEB + GITHUB LEAK CHECK
        # =====================================================================
        job.current_phase = 4
        job.progress_pct = 66
        ioc_count = riot_count = dw_count = stealer_hits = cti_alerts = code_leaks = 0

        # 4A. AbuseIPDB v2 (feed_source='abuseipdb', target_type='ip')
        abuseipdb_key = (os.environ.get("ABUSEIPDB_API_KEY") or "").strip()
        if abuseipdb_key and resolved_ips:
            job.mark_tool("abuseipdb_v2", "running", f"Checking {min(6, len(resolved_ips))} IPs…")
            ab_hits = 0
            for ip in sorted(resolved_ips)[:6]:
                self._audit(conn, scan_id, 4, "abuseipdb_v2", ip)
                ab_url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
                adoc, aerr, ams = _http_get_json(ab_url, timeout=7.0, headers={"Key": abuseipdb_key})
                job.mark_tool("abuseipdb_v2", "running", f"Checked {ip}", inc_calls=1, latency_ms=ams)
                if isinstance(adoc, dict) and isinstance(adoc.get("data"), dict):
                    d = adoc["data"]
                    score = int(d.get("abuseConfidenceScore") or 0)
                    reports = int(d.get("totalReports") or 0)
                    ev_ab = self._put_evidence(conn, scan_id, ip_to_aid.get(ip, root_aid), "abuseipdb", "cti_feed", ab_url, {"ip": ip, "abuseConfidenceScore": score, "totalReports": reports, "isp": d.get("isp")})
                    if score >= 25:
                        if self._safe_exec(conn, job, 4, "ioc_enrichments", "INSERT INTO ioc_enrichments VALUES (?, ?, 'ip', ?, 'abuseipdb', ?, 'c2', ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", ("ioc_" + _sha256(f"{scan_id}:ab:{ip}")[:14], scan_id, ip_to_aid.get(ip, root_aid), ip, f"AbuseIPDB score={score} ({reports} reports)", d.get("lastReportedAt"), d.get("lastReportedAt"), round(score / 100.0, 2), json.dumps([ev_ab]))):
                            ioc_count += 1
                            ab_hits += 1
                    job.add_log(4, "abuseipdb", "ok", f"{ip}: abuseConfidence={score}%, reports={reports}", ams, actor="AUTH_FEED")
            job.mark_tool("abuseipdb_v2", "ok", f"{ab_hits} flagged / {min(6, len(resolved_ips))} checked", inc_hits=ab_hits)
        else:
            job.mark_tool("abuseipdb_v2", "skipped", "ABUSEIPDB_API_KEY not set" if not abuseipdb_key else "No IPs")

        # 4B. urlquery.net v2 alerts (already queried Host Profile + Reports in Phase 1F when key is set!)
        for al_ap, al_url, al_verd, al_ev in urlquery_alerts_p1:
            self._safe_exec(conn, job, 4, "misconfigurations", "INSERT INTO misconfigurations VALUES (?, ?, ?, 'darkweb_cti', 'cti_passive', 'urlquery-threat-report', 'high', 'needs_review', ?, ?, ?) ON CONFLICT DO NOTHING", ("mis_" + _sha256(f"{scan_id}:uq:{al_url}:{al_verd}")[:14], scan_id, host_to_aid.get(al_ap, root_aid), f"urlquery.net report flagged {al_url} ({al_verd}).", json.dumps([al_ev]), now))
        urlquery_key = (os.environ.get("URLQUERY_API_KEY") or "").strip()
        if urlquery_key and not urlquery_done_in_p1:
            job.mark_tool("urlquery_v2", "running", f"Searching urlquery.net v2 for {primary_apex}…", inc_calls=1)
            self._audit(conn, scan_id, 4, "urlquery_v2", primary_apex)
            uq_url = f"https://api.urlquery.net/public/v2/reports/search?query={urllib.parse.quote(f'url.domain:{primary_apex}')}&limit=10"
            uq_doc, uq_err, uq_ms = _http_get_json(uq_url, timeout=8.0, headers={"x-apikey": urlquery_key})
            if isinstance(uq_doc, dict):
                data_obj = uq_doc.get("data") if isinstance(uq_doc.get("data"), dict) else {}
                reports = data_obj.get("items") or uq_doc.get("reports") or uq_doc.get("results") or []
                ev_uq = self._put_evidence(conn, scan_id, root_aid, "urlquery_v2", "cti_feed", uq_url, {"domain": primary_apex, "report_count": len(reports), "sample": reports[:3]})
                uq_alerts = 0
                for rep in reports[:5]:
                    verdict_str = str(rep.get("verdict") or (rep.get("detection") or {}).get("verdict") or "").lower()
                    if any(k in verdict_str for k in ("malicious", "phishing", "suspicious", "alert")):
                        if self._safe_exec(conn, job, 4, "misconfigurations", "INSERT INTO misconfigurations VALUES (?, ?, ?, 'darkweb_cti', 'cti_passive', 'urlquery-threat-report', 'high', 'needs_review', ?, ?, ?) ON CONFLICT DO NOTHING", ("mis_" + _sha256(f"{scan_id}:uq:{rep.get('report_id') or rep}")[:14], scan_id, root_aid, f"urlquery.net report flagged {rep.get('url') or primary_apex} ({verdict_str}).", json.dumps([ev_uq]), now)):
                            uq_alerts += 1
                job.mark_tool("urlquery_v2", "ok", f"{len(reports)} reports ({uq_alerts} alerts)", inc_hits=len(reports), latency_ms=uq_ms)
            else:
                job.mark_tool("urlquery_v2", "warn", f"{uq_err}", latency_ms=uq_ms)
        else:
            job.mark_tool("urlquery_v2", "skipped", "URLQUERY_API_KEY not set")

        # 4C. abuse.ch URLhaus + ThreatFox (target_type='bank_asset', feed_source='urlhaus'|'threatfox')
        abusech_key = (os.environ.get("ABUSECH_AUTH_KEY") or "").strip()
        if abusech_key:
            uh_total = tf_total = 0
            for ap in target_apexes:
                ap_aid = host_to_aid[ap]
                job.mark_tool("abusech_urlhaus", "running", f"Checking URLhaus for {ap}…", inc_calls=1)
                self._audit(conn, scan_id, 4, "abusech_urlhaus", ap)
                uh_url = "https://urlhaus-api.abuse.ch/v1/host/"
                uh_doc, uh_err, uh_ms = _http_post_json(uh_url, form_body={"host": ap}, timeout=8.0, headers={"Auth-Key": abusech_key})
                if isinstance(uh_doc, dict):
                    qstatus = str(uh_doc.get("query_status") or "no_results")
                    urls_list = uh_doc.get("urls") or []
                    ev_uh = self._put_evidence(conn, scan_id, ap_aid, "urlhaus", "cti_feed", uh_url, {"host": ap, "query_status": qstatus, "url_count": len(urls_list)})
                    if qstatus == "ok" and urls_list:
                        for u in urls_list[:4]:
                            if self._safe_exec(conn, job, 4, "ioc_enrichments", "INSERT INTO ioc_enrichments VALUES (?, ?, 'bank_asset', ?, 'urlhaus', ?, 'malware_host', ?, ?, ?, 0.90, ?) ON CONFLICT DO NOTHING", ("ioc_" + _sha256(f"{scan_id}:uh:{u.get('id') or u.get('url')}")[:14], scan_id, ap_aid, str(u.get("url") or ap)[:140], str(u.get("threat") or "malware_download"), u.get("date_added"), u.get("last_online"), json.dumps([ev_uh]))):
                                ioc_count += 1
                                uh_total += 1
                    job.add_log(4, "urlhaus", "ok", f"{ap} -> {qstatus} ({len(urls_list)} URLs)", uh_ms, actor="AUTH_FEED")

                job.mark_tool("abusech_threatfox", "running", f"Searching ThreatFox for {ap}…", inc_calls=1)
                self._audit(conn, scan_id, 4, "abusech_threatfox", ap)
                tf_url = "https://threatfox-api.abuse.ch/api/v1/"
                tf_doc, tf_err, tf_ms = _http_post_json(tf_url, json_body={"query": "search_ioc", "search_term": ap}, timeout=8.0, headers={"Auth-Key": abusech_key})
                if isinstance(tf_doc, dict):
                    tf_status = str(tf_doc.get("query_status") or "no_result")
                    tf_data = tf_doc.get("data") if isinstance(tf_doc.get("data"), list) else []
                    ev_tf = self._put_evidence(conn, scan_id, ap_aid, "threatfox", "cti_feed", tf_url, {"search_term": ap, "query_status": tf_status, "hits": len(tf_data)})
                    for item in tf_data[:4]:
                        if self._safe_exec(conn, job, 4, "ioc_enrichments", "INSERT INTO ioc_enrichments VALUES (?, ?, 'bank_asset', ?, 'threatfox', ?, 'c2', ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", ("ioc_" + _sha256(f"{scan_id}:tf:{item.get('id') or item.get('ioc')}")[:14], scan_id, ap_aid, str(item.get("ioc") or ap)[:140], str(item.get("malware_printable") or item.get("malware") or "unknown"), item.get("first_seen"), item.get("last_seen"), round(float(item.get("confidence_level") or 80) / 100.0, 2), json.dumps([ev_tf]))):
                            ioc_count += 1
                            tf_total += 1
                    job.add_log(4, "threatfox", "ok", f"{ap} -> {tf_status} ({len(tf_data)} IOCs)", tf_ms, actor="AUTH_FEED")
            job.mark_tool("abusech_urlhaus", "ok", f"{uh_total} malware URLs", inc_hits=uh_total)
            job.mark_tool("abusech_threatfox", "ok", f"{tf_total} C2 IOCs", inc_hits=tf_total)
        else:
            job.mark_tool("abusech_urlhaus", "skipped", "ABUSECH_AUTH_KEY not set")
            job.mark_tool("abusech_threatfox", "skipped", "ABUSECH_AUTH_KEY not set")

        # 4D. AlienVault OTX (EXACT target_type='bank_asset'|'vendor_domain', feed_source='otx')
        otx_key = (os.environ.get("OTX_API_KEY") or "").strip()
        otx_headers = {"X-OTX-API-KEY": otx_key} if otx_key else {}
        job.mark_tool("alienvault_otx", "running", "Querying OTX pulses…")
        otx_hits = 0
        for qdom in target_apexes + list(vendor_records.keys())[:2]:
            is_bank = _is_own_domain(qdom)
            ttype = "bank_asset" if is_bank else "vendor_domain"
            tid_ref = host_to_aid.get(qdom, root_aid) if is_bank else (vendor_records.get(qdom, ("",))[0] or qdom)
            self._audit(conn, scan_id, 4, "otx_pulses", qdom)
            otx_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(qdom)}/general"
            odoc, oerr, oms = _http_get_json(otx_url, timeout=7.0, headers=otx_headers)
            job.mark_tool("alienvault_otx", "running", f"Checked {qdom}", inc_calls=1, latency_ms=oms)
            pulses = ((odoc or {}).get("pulse_info") or {}).get("pulses") if isinstance(odoc, dict) else None
            if isinstance(pulses, list) and pulses:
                ev_otx = self._put_evidence(conn, scan_id, host_to_aid.get(qdom, root_aid), "otx", "cti_feed", otx_url, {"domain": qdom, "pulse_count": len(pulses), "top_pulses": [p.get("name") for p in pulses[:5]]})
                for p in pulses[:3]:
                    pname = str(p.get("name") or "OTX Pulse")
                    tags = [str(t).lower() for t in (p.get("tags") or [])]
                    cat = "phishing" if any("phish" in t for t in tags) else ("c2" if any("c2" in t or "bot" in t for t in tags) else "malware_host")
                    mal = ", ".join(str(m.get("display_name") if isinstance(m, dict) else m) for m in (p.get("malware_families") or [])[:2]) or pname[:60]
                    if self._safe_exec(conn, job, 4, "ioc_enrichments", "INSERT INTO ioc_enrichments VALUES (?, ?, ?, ?, 'otx', ?, ?, ?, ?, ?, 0.82, ?) ON CONFLICT DO NOTHING", ("ioc_" + _sha256(f"{scan_id}:otx:{qdom}:{pname}")[:14], scan_id, ttype, tid_ref, qdom, cat, mal, p.get("created"), p.get("modified"), json.dumps([ev_otx]))):
                        ioc_count += 1
                        otx_hits += 1
                    if is_bank and cat in ("phishing", "c2"):
                        self._safe_exec(conn, job, 4, "drift_events", "INSERT INTO drift_events VALUES (?, ?, NULL, ?, ?, NULL, ?, ?, ?) ON CONFLICT DO NOTHING", ("dr4_" + _sha256(f"{scan_id}:otx:{pname}")[:14], scan_id, host_to_aid.get(qdom, root_aid), f"new_active_{cat}_ioc", json.dumps({"domain": qdom, "pulse": pname}), now, json.dumps([ev_otx])))
                        cti_alerts += 1
                        # Also record corroborated OTX threat pulse in darkweb_mentions (source='otx_pulse')
                        if self._safe_exec(conn, job, 4, "darkweb_mentions", "INSERT INTO darkweb_mentions VALUES (?, ?, NULL, 'otx_pulse', ?, ?, 'phishing_kit', 'CORROBORATED_SIGNAL', ?, 0.88, ?, ?) ON CONFLICT DO NOTHING", ("dw_" + _sha256(f"{scan_id}:otx:{qdom}:{pname}")[:14], scan_id, qdom, pname[:60], json.dumps({"rationale": f"Corroborated AlienVault OTX pulse '{pname}' targeting {qdom} ({cat}).", "sub_source": "otx_pulse"}), now, json.dumps([ev_otx]))):
                            dw_count += 1
                job.add_log(4, "alienvault_otx", "ok", f"{qdom}: {len(pulses)} OTX pulses persisted", oms, actor="AUTH_FEED" if otx_key else "TOOL")
        job.mark_tool("alienvault_otx", "ok", f"{otx_hits} pulses persisted", inc_hits=otx_hits)

        # 4E. GreyNoise Community RIOT (EXACT feed_source='greynoise', target_type='ip')
        job.mark_tool("greynoise_riot", "running", "Checking IP RIOT classification…")
        gn_headers = {"key": os.environ["GREYNOISE_API_KEY"]} if os.environ.get("GREYNOISE_API_KEY") else {}
        for ip in sorted(resolved_ips)[:6]:
            self._audit(conn, scan_id, 4, "greynoise_community", ip)
            gn_url = f"https://api.greynoise.io/v3/community/{ip}"
            gdoc, gerr, gms = _http_get_json(gn_url, timeout=6.0, headers=gn_headers)
            job.mark_tool("greynoise_riot", "running", f"Checked {ip}", inc_calls=1, latency_ms=gms)
            if isinstance(gdoc, dict) and ("riot" in gdoc or "noise" in gdoc):
                ev_gn = self._put_evidence(conn, scan_id, ip_to_aid.get(ip, root_aid), "greynoise", "cti_feed", gn_url, gdoc)
                if gdoc.get("riot"):
                    if self._safe_exec(conn, job, 4, "ioc_enrichments", "INSERT INTO ioc_enrichments VALUES (?, ?, 'ip', ?, 'greynoise', ?, 'benign_riot', ?, ?, ?, 0.95, ?) ON CONFLICT DO NOTHING", ("ioc_" + _sha256(f"{scan_id}:gn:{ip}")[:14], scan_id, ip_to_aid.get(ip, root_aid), ip, str(gdoc.get("name") or "RIOT CDN"), gdoc.get("last_seen"), gdoc.get("last_seen"), json.dumps([ev_gn]))):
                        riot_count += 1
                elif gdoc.get("classification") == "malicious":
                    if self._safe_exec(conn, job, 4, "ioc_enrichments", "INSERT INTO ioc_enrichments VALUES (?, ?, 'ip', ?, 'greynoise', ?, 'c2', ?, ?, ?, 0.88, ?) ON CONFLICT DO NOTHING", ("ioc_" + _sha256(f"{scan_id}:gnm:{ip}")[:14], scan_id, ip_to_aid.get(ip, root_aid), ip, str(gdoc.get("name") or "malicious"), gdoc.get("last_seen"), gdoc.get("last_seen"), json.dumps([ev_gn]))):
                        ioc_count += 1
        job.mark_tool("greynoise_riot", "ok", f"{riot_count} RIOT suppressed", inc_hits=riot_count)

        # 4F. Hudson Rock Cavalier (Zero PII across both apexes + top vendors)
        job.mark_tool("hudson_rock", "running", "Querying aggregate infostealer counts…")
        for sdom in target_apexes + list(vendor_records.keys())[:3]:
            self._audit(conn, scan_id, 4, "hudson_rock_cavalier", sdom)
            hr_url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={urllib.parse.quote(sdom)}"
            hr_doc, hr_err, hr_ms = _http_get_json(hr_url, timeout=8.0)
            job.mark_tool("hudson_rock", "running", f"Checked {sdom}", inc_calls=1, latency_ms=hr_ms)
            if isinstance(hr_doc, dict) and ("employees" in hr_doc or "users" in hr_doc or "total" in hr_doc):
                emp = int(hr_doc.get("employees") or 0)
                usr = int(hr_doc.get("users") or 0)
                tp = int(hr_doc.get("third_parties") or 0)
                last_seen = hr_doc.get("last_employee_compromised") or hr_doc.get("last_user_compromised")
                ev_hr = self._put_evidence(conn, scan_id, host_to_aid.get(sdom, root_aid), "hudson_rock_cavalier", "cti_feed", hr_url, {"domain": sdom, "employees": emp, "users": usr, "third_parties": tp, "pii_stored": False})
                if self._safe_exec(conn, job, 4, "infostealer_telemetry", "INSERT INTO infostealer_telemetry VALUES (?, ?, ?, 'hudson_rock_cavalier', ?, ?, ?, ?, 0, ?, ?) ON CONFLICT DO NOTHING", ("st_" + _sha256(f"{scan_id}:{sdom}")[:14], scan_id, sdom, emp, usr, tp, last_seen, now, json.dumps([ev_hr]))):
                    stealer_hits += 1
                job.add_log(4, "hudson_rock_cavalier", "ok", f"{sdom}: employees={emp}, users={usr}, 3rd_party={tp} (zero PII)", hr_ms, actor="TOOL")
        job.mark_tool("hudson_rock", "ok", f"{stealer_hits} domains checked", inc_hits=stealer_hits)

        # 4G. Ransomware.live + SecureBERT 2.0 + Qwen3-4B Triage
        job.mark_tool("ransomware_live", "running", f"Searching leak-site tracker for {org_stems}…")
        rw_items_all: list[dict[str, Any]] = []
        seen_rw: set[str] = set()
        for stem in org_stems[:2]:
            self._audit(conn, scan_id, 4, "ransomware_live", stem)
            rw_url = f"https://api.ransomware.live/v2/searchvictims/{urllib.parse.quote(stem)}"
            rw_doc, rw_err, rw_ms = _http_get_json(rw_url, timeout=8.0)
            job.mark_tool("ransomware_live", "running", f"Searched '{stem}'", inc_calls=1, latency_ms=rw_ms)
            if isinstance(rw_doc, list):
                for item in rw_doc[:8]:
                    k_rw = f"{item.get('victim')}:{item.get('group')}:{item.get('discovered')}"
                    if k_rw not in seen_rw:
                        seen_rw.add(k_rw)
                        item["_src_url"] = rw_url
                        rw_items_all.append(item)

        if rw_items_all:
            job.mark_tool("ransomware_live", "ok", f"{len(rw_items_all)} candidate mentions", inc_hits=len(rw_items_all))
            for item in rw_items_all[:10]:
                victim = str(item.get("victim") or item.get("post_title") or "unknown")
                group = str(item.get("group") or item.get("group_name") or "unknown")
                website = str(item.get("website") or "")
                disc = str(item.get("discovered") or item.get("published") or now)
                ev_rw = self._put_evidence(conn, scan_id, root_aid, "ransomware_live", "darkweb_cti", item["_src_url"], {"victim": victim, "group": group, "website": website, "discovered": disc}, observed_at=disc if "T" in disc else now)
                ents_dw, sb_bk_dw, sb_ms_dw = _run_securebert_ner(f"Ransomware group {group} claims victim {victim} website {website}")
                job.mark_tool("securebert2_onnx", "ok", f"Triaged {victim[:20]}", inc_calls=1, inc_hits=len(ents_dw), latency_ms=sb_ms_dw)
                exact_match = any(ap in website.lower() or ap in victim.lower() for ap in target_apexes) or ("au small finance" in victim.lower())
                reply, bk, ams = _call_llm(f"Target bank: {', '.join(target_apexes)}. Leak entry: victim='{victim}', website='{website}', group='{group}'. Is this specifically about {', '.join(target_apexes)} or a false-positive collision? Start with RELEVANT or FALSE_POSITIVE then 1 sentence reason.", max_tokens=75)
                job.mark_tool("qwen3_4b_llm", "ok" if reply else "warn", bk, inc_calls=1, inc_hits=1 if reply else 0, latency_ms=ams)
                if reply:
                    is_fp = "FALSE_POSITIVE" in reply.upper() and not exact_match
                    rationale = reply
                else:
                    is_fp = not exact_match
                    rationale = f"Matched target bank metadata; held UNVERIFIED_CLAIM." if exact_match else f"Filtered name collision: '{victim}' does not match {', '.join(target_apexes)}."
                claim_status = "FALSE_POSITIVE" if is_fp else "UNVERIFIED_CLAIM"
                dwid = "dw_" + _sha256(f"{scan_id}:{victim}:{group}:{disc}")[:14]
                if self._safe_exec(conn, job, 4, "darkweb_mentions", "INSERT INTO darkweb_mentions VALUES (?, ?, NULL, 'ransomware_live', ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", (dwid, scan_id, primary_apex, group, "false_positive" if is_fp else "ransomware_claim", claim_status, json.dumps({"rationale": rationale, "backend": bk, "securebert_entities": ents_dw[:5], "victim": victim}), 0.05 if is_fp else 0.82, now, json.dumps([ev_rw]))):
                    dw_count += 1
                    if not is_fp:
                        self._safe_exec(conn, job, 4, "owner_questions", "INSERT INTO owner_questions VALUES (?, ?, ?, ?, ?, '[]', NULL, 0, ?) ON CONFLICT DO NOTHING", ("oq4_" + _sha256(f"{scan_id}:{dwid}")[:14], scan_id, dwid, f"Unverified ransomware.live claim by {group} referencing '{victim}'. Can SOC confirm status?", json.dumps([ev_rw]), now))
                        self._safe_exec(conn, job, 4, "drift_events", "INSERT INTO drift_events VALUES (?, ?, NULL, ?, 'new_darkweb_threat_claim', NULL, ?, ?, ?) ON CONFLICT DO NOTHING", ("dr4_" + _sha256(f"{scan_id}:rw:{dwid}")[:14], scan_id, root_aid, json.dumps({"group": group, "victim": victim}), now, json.dumps([ev_rw])))
                        cti_alerts += 1
            job.add_log(4, "securebert2+qwen3", "ai", f"Triaged {len(rw_items_all[:10])} ransomware.live mentions via SecureBERT 2.0 + Qwen3-4B", actor="AI:Qwen3-4B")
        else:
            job.mark_tool("ransomware_live", "ok", "0 victim listings")

        # 4H. Lawful GitHub Public Repo Leak Check (EXACT source='ahmia_clearnet' + ai_triage.sub_source='github_public_code')
        job.mark_tool("github_code_intel", "running", f"Checking public GitHub repos mentioning {', '.join(target_apexes)}…")
        for ap in target_apexes:
            self._audit(conn, scan_id, 4, "github_public_code", ap)
            gh_url = f"https://api.github.com/search/repositories?q={urllib.parse.quote(ap)}+in:name,description,readme&per_page=4"
            gh_doc, gh_err, gh_ms = _http_get_json(gh_url, timeout=8.0)
            job.mark_tool("github_code_intel", "running", f"Checked {ap}", inc_calls=1, latency_ms=gh_ms)
            if isinstance(gh_doc, dict) and isinstance(gh_doc.get("items"), list):
                for repo in gh_doc["items"][:3]:
                    rname = str(repo.get("full_name") or "unknown")
                    rdesc = str(repo.get("description") or "")[:140]
                    rurl = str(repo.get("html_url") or gh_url)
                    ev_gh = self._put_evidence(conn, scan_id, host_to_aid[ap], "github_public_code", "darkweb_cti", rurl, {"repo": rname, "description": rdesc, "stars": repo.get("stargazers_count"), "updated_at": repo.get("updated_at")})
                    dwid = "dw_" + _sha256(f"{scan_id}:gh:{rname}")[:14]
                    if self._safe_exec(
                        conn, job, 4, "darkweb_mentions",
                        "INSERT INTO darkweb_mentions VALUES (?, ?, NULL, 'ahmia_clearnet', ?, ?, 'brand_mention', 'UNVERIFIED_CLAIM', ?, 0.62, ?, ?) ON CONFLICT DO NOTHING",
                        (dwid, scan_id, ap, rname, json.dumps({"sub_source": "github_public_code", "rationale": f"Public GitHub repo '{rname}' references '{ap}': {rdesc or 'no description'}. Held for lawful code-exposure review.", "repo_url": rurl}), now, json.dumps([ev_gh])),
                    ):
                        code_leaks += 1
                        dw_count += 1
        job.mark_tool("github_code_intel", "ok", f"{code_leaks} public repo mentions", inc_hits=code_leaks)
        job.add_log(4, "github_code_intel", "ok", f"Persisted {code_leaks} public GitHub repo references (lawful metadata only)", actor="TOOL")

        # Workstream E: Persist Per-Vendor Security Scorecard
        job.mark_tool("vendor_scorecard", "running", f"Computing scorecard for {len(vendor_records)} vendors…", inc_calls=1)
        t_vs = time.perf_counter()
        from dashboard.queries import _build_vendor_scorecard
        v_list = [{"id": v[0], "vendor_domain": d, "vendor_name": v[1], "tier": v[2], "category": v[3], "anchor_type": v[4], "evidence_ids": [v[6]]} for d, v in vendor_records.items()]
        sc_rows = _build_vendor_scorecard(conn, scan_id, v_list)
        for row in sc_rows:
            conn.execute(
                """
                INSERT OR REPLACE INTO vendor_assessments (
                    id, scan_id, vendor_id, vendor_domain, business_criticality,
                    vendor_cve_count, vendor_cves_json, vendor_ioc_count, vendor_breach_claims,
                    vendor_stealer_exposure, risk_score, remediation_status, remediation_notes,
                    updated_by_role, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                ("va_" + _sha256(f"{scan_id}:{row['vendor_id']}")[:14], scan_id, row["vendor_id"], row["vendor_domain"], row["business_criticality"], row["vendor_cve_count"], json.dumps(row["vendor_cves"]), row["vendor_ioc_count"], row["vendor_breach_claims"], row["vendor_stealer_exposure"], row["risk_score"], row["remediation_status"], job.authorized_by_role, now),
            )
        vs_ms = int((time.perf_counter() - t_vs) * 1000)
        job.mark_tool("vendor_scorecard", "ok", f"{len(sc_rows)} vendor scorecards computed", inc_hits=len(sc_rows), latency_ms=vs_ms)

        p4_llm, p4_bk, p4_ms = _call_llm(f"Write a concise 3-bullet passive CTI brief for {', '.join(target_apexes)}. Observed facts ONLY: {ioc_count} IOCs, {riot_count} RIOT suppressed, {dw_count} dark-web/public-code mentions ({code_leaks} GitHub repos), {stealer_hits} infostealer domains (zero PII), {cti_alerts} CERT-In 6h alerts.", max_tokens=200)
        p4_md = f"# Phase 4 Passive Threat Intelligence Brief (`{scan_id}` — `{', '.join(target_apexes)}`)\n\n- **Active IOCs:** `{ioc_count}` | **RIOT Suppressed:** `{riot_count}` | **CERT-In 6h Alerts:** `{cti_alerts}`\n- **Dark-Web & Public Code Mentions:** `{dw_count}` (`{code_leaks}` GitHub public repos) | **Infostealer Domains (Zero PII):** `{stealer_hits}`\n\n## AI Threat Synthesis (`{p4_bk}`)\n{p4_llm or 'All clearnet CTI telemetry persisted with zero PII stored.'}\n"
        Path(f"data/{scan_id}_phase4_brief.md").write_text(p4_md, encoding="utf-8")

        complete_scan(conn, scan_id)
        conn.commit()

        # =====================================================================
        # PHASE 5 & PHASE 6: REAL SSVC + COMPLIANCE + GROUNDING + REPLAY
        # =====================================================================
        p5_summary = None
        if 5 in job.phases:
            job.current_phase = 5
            job.progress_pct = 84
            job.mark_tool("phase5_ssvc", "running", "Computing SSVC decisions, playbooks & compliance packs…")
            t0 = time.perf_counter()
            ai = load_local_ai(mode="auto")
            live_llm = not ai.status().get("is_mock", True)
            p5_summary = run_phase5(conn, scan_id, ai=ai, config=Phase5Config(export_dir=Path("data/phase5_exports"), live_dispatch=False, enable_llm_playbooks=live_llm))
            if p5_summary.get("brief_markdown"):
                Path(f"data/{scan_id}_phase5_brief.md").write_text(str(p5_summary["brief_markdown"]), encoding="utf-8")
            ms = int((time.perf_counter() - t0) * 1000)
            job.mark_tool("phase5_ssvc", "ok", f"{p5_summary['total_findings']} findings prioritized", inc_calls=1, inc_hits=p5_summary["total_findings"], latency_ms=ms)
            job.add_log(5, "phase5_ssvc", "ok", f"Prioritized {p5_summary['total_findings']} findings (SSVC={p5_summary['ssvc_counts']}, LLM playbooks={live_llm})", ms, actor="ENGINE")

        if 6 in job.phases:
            job.current_phase = 6
            job.progress_pct = 93
            job.mark_tool("phase6_audit", "running", "Running 100% SQLite grounding audit & replay export…")
            t0 = time.perf_counter()
            ai_rt = get_ai_runtime_status()
            eff_ai = "live" if ai_rt["llm_reachable"] else "mock"
            p6_summary = run_phase6(
                conn, scan_id=scan_id, ai_mode=eff_ai,
                config=Phase6Config(export_dir=self.export_dir, run_sandbox_demo_in_track_a=job.run_track_a, benchmark_llm_tps=ai_rt["llm_reachable"]),
                db_path=self.db_path, run_track_a=job.run_track_a, run_track_b=True, run_usability=job.run_track_a, export_replay=True,
            )
            ms = int((time.perf_counter() - t0) * 1000)
            gnd = (p6_summary.get("track_b_passive_audit") or {}).get("grounding") or {}
            job.mark_tool("phase6_audit", "ok", f"{gnd.get('valid_citations', 0)}/{gnd.get('total_citations_checked', 0)} grounded", inc_calls=1, inc_hits=gnd.get("valid_citations", 0), latency_ms=ms)
            job.add_log(6, "phase6_audit", "ok", f"Grounding: {gnd.get('valid_citations', 0)}/{gnd.get('total_citations_checked', 0)} valid citations (100%={gnd.get('passed_100pct_grounding')})", ms, actor="ENGINE")

        job.summary = {
            "scan_id": scan_id, "target_apexes": target_apexes, "hosts": len(host_to_aid), "ips": len(resolved_ips),
            "apis": apis_found, "technologies": detected_tech_count, "cves": detected_cve_count,
            "misconfigurations": detected_mis_count, "vendors": len(vendor_records), "oss_packages": oss_stored,
            "oss_malicious": mal_found, "scripts": scripts_stored, "iocs": ioc_count,
            "riot_suppressed": riot_count, "infostealers": stealer_hits, "code_leaks": code_leaks,
            "darkweb_mentions": dw_count, "prioritized_findings": p5_summary["total_findings"] if p5_summary else 0,
        }
