"""Phase 1 strictly passive collectors.

HARD GUARDRAILS:
1. Every outbound passive lookup passes through ``core.policy_guard.check_and_log(..., action_type="passive_query")``.
2. ZERO direct HTTP/TLS/TCP connections to bank hosts (`au.bank.in`, `aubank.in`, or subdomains).
3. URLScan.io uses ONLY archived GET endpoints (`/api/v1/search/`, `/api/v1/result/{uuid}/`,
   `/dom/{uuid}/`, `/screenshots/{uuid}.png`). `POST /api/v1/scan` is strictly forbidden.
4. urlquery.net Public API v2 uses ONLY archived GET endpoints (`/public/v2/reports/search`,
   `/public/v2/reports/related`, `/public/v2/reports/{report_id}`,
   `/public/v2/reports/{report_id}/screenshot`). `/submissions` and `/monitoring/pages` are strictly forbidden.
5. When ``replay_mode=True``, collectors read ONLY from supplied fixtures or ``ReplayIndex`` and
   never touch the network (fail-closed).
6. Saved replay payloads match the exact input contracts expected by Phase 2 (`phase2/captures.py`)
   and Phase 3 (`phase3/extract.py`).
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from core.identity import IdentityError, normalize_hostname, strip_wildcard
from core.policy_guard import PolicyGuard, check_and_log
from phase1.config import Phase1Config, ReplayIndex, TokenBucket, classify_ip_cloud, match_dangling_cname_provider

log = logging.getLogger("mirage.phase1.collectors")

_API_ROUTE_IN_JS = re.compile(
    r"""["'`](/(?:api|v[1-9]|rest|graphql|gql|soap|oauth|auth|services|gateway|netbanking|kyc|upi|cards|payments)[a-zA-Z0-9._/\-]{0,120})["'`]""",
    re.IGNORECASE,
)
_WAYBACK_API_HINT = re.compile(
    r"^/(?:api|v[1-9]|rest|graphql|gql|soap|services|ws|oauth|auth|gateway|openapi|swagger)(?:/|$)",
    re.IGNORECASE,
)


class ForbiddenEndpointError(PermissionError):
    """Raised if code attempts to hit a forbidden active endpoint (e.g. URLScan /scan or urlquery /submissions)."""


def _assert_not_forbidden_url(url: str) -> None:
    low = url.lower()
    if "urlscan.io" in low and "/api/v1/scan" in low:
        raise ForbiddenEndpointError("URLScan POST /api/v1/scan is strictly forbidden in Mirage")
    if "urlquery.net" in low and ("/submissions" in low or "/monitoring/pages" in low):
        raise ForbiddenEndpointError("urlquery.net active submission/monitoring endpoints are strictly forbidden in Mirage")


@dataclass
class CTEntry:
    hostname: str
    dns_names: list[str]
    issuer: str = ""
    org: str = ""
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    key_type: str = "RSA"
    key_bits: int = 2048
    signature_algorithm: str = "sha256WithRSAEncryption"
    sha256: Optional[str] = None
    source_name: str = "certspotter"
    source_url: Optional[str] = None
    observed_at: Optional[str] = None
    raw: dict[str, Any] = field(default_factory=dict)

    def to_phase2_tls_payload(self) -> dict[str, Any]:
        """Exact shape consumed by phase2/captures.py (`'not_after' in doc`)."""
        return {
            "hostname": self.hostname,
            "dns_names": self.dns_names,
            "issuer": self.issuer,
            "org": self.org,
            "not_before": self.not_before,
            "not_after": self.not_after or "",
            "key_type": self.key_type,
            "key_bits": self.key_bits,
            "signature_algorithm": self.signature_algorithm,
            "sha256": self.sha256,
        }


@dataclass
class DNSRecordSet:
    hostname: str
    rcode: str = "NOERROR"
    records: dict[str, list[str]] = field(default_factory=lambda: {
        "A": [], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []
    })
    dmarc: list[str] = field(default_factory=list)
    cname_rcode: Optional[str] = None
    dangling_provider: Optional[str] = None
    observed_at: Optional[str] = None

    def to_phase2_dns_payload(self) -> dict[str, Any]:
        """Exact shape consumed by phase2/captures.py (`'records' in doc`)."""
        return {
            "name": self.hostname,
            "rcode": self.rcode,
            "records": self.records,
            "dmarc": self.dmarc,
            "cname_rcode": self.cname_rcode,
            "dangling_provider": self.dangling_provider,
        }


@dataclass
class IPIntel:
    ip: str
    asn: Optional[str] = None
    asn_holder: Optional[str] = None
    prefix: Optional[str] = None
    cloud_provider: Optional[str] = None
    internetdb: Optional[dict[str, Any]] = None
    ripestat: Optional[dict[str, Any]] = None
    observed_at: Optional[str] = None


@dataclass
class ArchivedURLScan:
    """Normalized archived web capture from URLScan.io or urlquery.net (Phase 2 & Phase 3 compatible)."""
    uuid: str
    page_host: str
    page_url: str
    result_doc: dict[str, Any]
    dom_html: Optional[str] = None
    screenshot_bytes: Optional[bytes] = None
    favicon_bytes: Optional[bytes] = None
    observed_at: Optional[str] = None
    result_url: str = ""
    dom_url: str = ""
    source_name: str = "urlscan"       # urlscan | urlquery
    is_search_summary_only: bool = False


@dataclass
class DiscoveredAPI:
    host: str
    route: str
    api_style: str           # rest | soap | graphql | unknown
    methods: list[str]
    discovery_source: str    # urlscan_xhr | wayback_cdx | js_route_extractor
    confidence: float
    evidence_hint: str = ""


def _infer_api_style(route: str, content_type: str = "") -> str:
    low = route.lower()
    ct = content_type.lower()
    if "graphql" in low or low.rstrip("/").endswith("/gql"):
        return "graphql"
    if "soap" in low or low.endswith(".asmx") or low.endswith(".wsdl") or "xml" in ct:
        return "soap"
    if any(tok in low for tok in ("/api/", "/v1/", "/v2/", "/v3/", "/rest/", "/oauth", "/auth/", "/kyc/", "/upi/")) or "json" in ct:
        return "rest"
    return "unknown"


def _normalize_headers_any(raw_headers: Any) -> dict[str, str]:
    """Normalize headers whether given as a dict or as a list of {name, value} / [k, v] pairs."""
    if isinstance(raw_headers, dict):
        return {str(k): str(v) for k, v in raw_headers.items() if k is not None}
    out: dict[str, str] = {}
    if isinstance(raw_headers, list):
        for item in raw_headers:
            if isinstance(item, dict):
                k = item.get("name") or item.get("key")
                v = item.get("value")
                if k:
                    out[str(k)] = "" if v is None else str(v)
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                out[str(item[0])] = str(item[1])
    return out


def _synthesize_urlscan_doc_from_search_hit(item: dict[str, Any], uuid: str, host: str) -> dict[str, Any]:
    """Build a minimal Phase 2/3-compatible result_doc from a public URLScan /search/ hit when /result/ is 403."""
    task = item.get("task") or {}
    page = item.get("page") or {}
    entry_url = str(task.get("url") or page.get("url") or f"https://{host}/")
    final_url = str(page.get("url") or entry_url)
    observed = task.get("time") or ""
    status = page.get("status")
    try:
        status_int = int(status) if status is not None else 200
    except (TypeError, ValueError):
        status_int = 200
    headers: dict[str, str] = {}
    if page.get("server"):
        headers["Server"] = str(page["server"])
    if page.get("mimeType"):
        headers["Content-Type"] = str(page["mimeType"])
    if final_url and final_url != entry_url:
        headers["Location"] = final_url

    req_entry: dict[str, Any] = {
        "request": {
            "frameId": "F1",
            "type": "Document",
            "documentURL": final_url,
            "request": {"url": final_url, "method": "GET"},
        },
        "response": {
            "type": "Document",
            "response": {
                "url": final_url,
                "status": status_int,
                "headers": headers,
            },
        },
    }
    if final_url != entry_url:
        req_entry["requests"] = [
            {
                "frameId": "F1", "type": "Document", "documentURL": entry_url,
                "request": {"url": entry_url, "method": "GET"},
            },
            {
                "frameId": "F1", "type": "Document", "documentURL": final_url,
                "redirectResponse": {"url": entry_url, "status": 301},
                "request": {"url": final_url, "method": "GET"},
            },
        ]

    return {
        "task": {"uuid": uuid, "url": entry_url, "domain": host, "time": observed},
        "page": {
            "domain": page.get("domain") or host,
            "url": final_url,
            "title": page.get("title") or "",
            "status": str(status_int),
            "server": page.get("server") or "",
            "ip": page.get("ip") or "",
            "asn": page.get("asn") or "",
            "asnname": page.get("asnname") or "",
        },
        "data": {"requests": [req_entry]},
        "_mirage_source": "urlscan_search_summary",
    }


def _urlquery_report_to_result_doc(
    report: dict[str, Any],
    *,
    report_id: str,
    fallback_host: str,
    fallback_url: str,
    observed_at: Optional[str],
) -> tuple[dict[str, Any], Optional[str]]:
    """Convert a urlquery.net v2 report JSON into the Phase 2/3 URLScan-compatible result_doc + optional DOM HTML."""
    overview = report.get("overview") if isinstance(report.get("overview"), dict) else report
    url_obj = overview.get("url") or report.get("url")
    final_obj = overview.get("final_url") or overview.get("final") or report.get("final_url")

    def _extract_url(val: Any) -> str:
        if isinstance(val, str):
            return val
        if isinstance(val, dict):
            return str(val.get("addr") or val.get("url") or val.get("raw") or "")
        return ""

    entry_url = _extract_url(url_obj) or fallback_url or f"https://{fallback_host}/"
    final_url = _extract_url(final_obj) or entry_url
    try:
        final_host = normalize_hostname(urlsplit(final_url if "://" in final_url else f"https://{final_url}").hostname or fallback_host)
    except (ValueError, IdentityError):
        final_host = fallback_host

    page_obj = overview.get("page") if isinstance(overview.get("page"), dict) else {}
    title = str(overview.get("title") or page_obj.get("title") or report.get("title") or "")
    status_raw = overview.get("status_code") or overview.get("status") or page_obj.get("status") or 200
    try:
        status_int = int(status_raw)
    except (TypeError, ValueError):
        status_int = 200

    dom_html: Optional[str] = None
    for dom_candidate in (
        report.get("dom"),
        (report.get("page") or {}).get("dom") if isinstance(report.get("page"), dict) else None,
        (report.get("content") or {}).get("dom") if isinstance(report.get("content"), dict) else None,
    ):
        if isinstance(dom_candidate, str) and dom_candidate.strip():
            dom_html = dom_candidate
            break

    normalized_reqs: list[dict[str, Any]] = []
    seen_main_doc = False

    # 1. HTTP transactions (`http` in urlquery v2 Report Document, or `transactions` / `requests`)
    raw_http = (
        report.get("http")
        or report.get("http_transactions")
        or report.get("transactions")
        or (report.get("data") or {}).get("http")
        or []
    )
    if isinstance(raw_http, dict):
        raw_http = raw_http.get("transactions") or raw_http.get("items") or []

    for idx, tx in enumerate(raw_http if isinstance(raw_http, list) else []):
        if not isinstance(tx, dict):
            continue
        req_part = tx.get("request") if isinstance(tx.get("request"), dict) else tx
        resp_part = tx.get("response") if isinstance(tx.get("response"), dict) else tx

        tx_url = _extract_url(req_part.get("url") or tx.get("url") or resp_part.get("url"))
        if not tx_url or not tx_url.startswith(("http://", "https://")):
            continue
        method = str(req_part.get("method") or tx.get("method") or "GET").upper()
        tx_status = resp_part.get("status_code") or resp_part.get("status") or tx.get("status_code") or 200
        try:
            tx_status_int = int(tx_status)
        except (TypeError, ValueError):
            tx_status_int = 200
        resp_headers = _normalize_headers_any(resp_part.get("headers") or tx.get("response_headers"))
        ct = next((v.lower() for k, v in resp_headers.items() if k.lower() == "content-type"), "")
        raw_rtype = str(tx.get("resource_type") or tx.get("type") or "").lower()
        path_low = urlsplit(tx_url).path.lower()

        if idx == 0 and not seen_main_doc:
            rtype = "Document"
            seen_main_doc = True
        elif raw_rtype in ("script", "javascript") or path_low.endswith(".js") or "javascript" in ct:
            rtype = "Script"
        elif raw_rtype in ("xhr", "fetch") or "application/json" in ct or _WAYBACK_API_HINT.search(path_low):
            rtype = "XHR"
        elif raw_rtype == "document" or "text/html" in ct:
            rtype = "Document"
        else:
            rtype = raw_rtype.capitalize() if raw_rtype else "Other"

        body = resp_part.get("body") or tx.get("body") or ""
        sha256_val = str(
            resp_part.get("sha256") or tx.get("sha256")
            or (resp_part.get("hash") or {}).get("sha256") if isinstance(resp_part.get("hash"), dict) else resp_part.get("hash") or ""
        ).lower()

        req_record: dict[str, Any] = {
            "request": {
                "frameId": "F1",
                "type": rtype,
                "documentURL": final_url,
                "request": {"url": tx_url, "method": method},
            },
            "response": {
                "type": rtype,
                "hash": sha256_val if re.fullmatch(r"[0-9a-f]{64}", sha256_val) else "",
                "response": {
                    "url": tx_url,
                    "status": tx_status_int,
                    "headers": resp_headers,
                },
                "body": body if isinstance(body, str) else "",
            },
        }
        if rtype == "Document" and tx_url == final_url and final_url != entry_url:
            req_record["request"]["redirectResponse"] = {"url": entry_url, "status": 301}
        normalized_reqs.append(req_record)

    # 2. JavaScript section (`javascript` / `scripts` in urlquery v2 Report Document)
    raw_js = report.get("javascript") or report.get("scripts") or []
    if isinstance(raw_js, dict):
        raw_js = raw_js.get("items") or raw_js.get("scripts") or []
    seen_script_urls = {
        (r.get("request", {}).get("request") or {}).get("url")
        for r in normalized_reqs
        if (r.get("request") or {}).get("type") == "Script"
    }
    for js_item in raw_js if isinstance(raw_js, list) else []:
        if not isinstance(js_item, dict):
            continue
        js_url = _extract_url(js_item.get("url") or js_item.get("src"))
        if not js_url or not js_url.startswith(("http://", "https://")) or js_url in seen_script_urls:
            continue
        seen_script_urls.add(js_url)
        js_sha = str(js_item.get("sha256") or js_item.get("hash") or "").lower()
        js_body = js_item.get("content") or js_item.get("code") or js_item.get("body") or ""
        normalized_reqs.append({
            "request": {
                "frameId": "F1",
                "type": "Script",
                "documentURL": final_url,
                "request": {"url": js_url, "method": "GET"},
            },
            "response": {
                "type": "Script",
                "hash": js_sha if re.fullmatch(r"[0-9a-f]{64}", js_sha) else "",
                "response": {
                    "url": js_url,
                    "status": 200,
                    "headers": {"Content-Type": "application/javascript"},
                },
                "body": js_body if isinstance(js_body, str) else "",
            },
        })

    # Ensure at least one Document entry exists so Phase 2/3 can anchor the host
    if not normalized_reqs:
        hdrs: dict[str, str] = {}
        if final_url != entry_url:
            hdrs["Location"] = final_url
        normalized_reqs.append({
            "request": {
                "frameId": "F1",
                "type": "Document",
                "documentURL": final_url,
                "request": {"url": final_url, "method": "GET"},
            },
            "response": {
                "type": "Document",
                "response": {"url": final_url, "status": status_int, "headers": hdrs},
            },
        })

    result_doc = {
        "task": {"uuid": report_id, "url": entry_url, "domain": fallback_host, "time": observed_at or ""},
        "page": {
            "domain": final_host,
            "url": final_url,
            "title": title,
            "status": str(status_int),
        },
        "data": {"requests": normalized_reqs},
        "_mirage_source": "urlquery_v2",
    }
    return result_doc, dom_html


def extract_apis_from_urlscan(doc: dict[str, Any], host: str) -> list[DiscoveredAPI]:
    """Extract candidate REST/SOAP/GraphQL routes from archived URLScan / urlquery XHR/Fetch & JS responses."""
    found: dict[str, DiscoveredAPI] = {}
    requests = (doc.get("data") or {}).get("requests") or []
    for entry in requests:
        req_wrap = entry.get("request") or {}
        req = req_wrap.get("request") or {}
        resp_wrap = entry.get("response") or {}
        resp = resp_wrap.get("response") or {}
        url = req.get("url") or resp.get("url") or ""
        if not url.startswith(("http://", "https://")):
            continue
        parts = urlsplit(url)
        try:
            req_host = normalize_hostname(parts.hostname or "")
        except IdentityError:
            continue
        if req_host != host:
            continue
        rtype = (req_wrap.get("type") or resp_wrap.get("type") or "").lower()
        method = str(req.get("method") or "GET").upper()
        headers = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
        ct = headers.get("content-type", "")
        path = parts.path or "/"

        if rtype in ("xhr", "fetch") or _WAYBACK_API_HINT.search(path):
            style = _infer_api_style(path, ct)
            if path in found:
                if method not in found[path].methods:
                    found[path].methods.append(method)
            else:
                found[path] = DiscoveredAPI(
                    host=host, route=path, api_style=style, methods=[method],
                    discovery_source="urlscan_xhr", confidence=0.85 if rtype in ("xhr", "fetch") else 0.70,
                )

        body = resp_wrap.get("body") or ""
        if isinstance(body, str) and body and (rtype == "script" or path.lower().endswith(".js")):
            for match in _API_ROUTE_IN_JS.findall(body[:200_000]):
                clean_route = match.split("?", 1)[0]
                if clean_route not in found:
                    found[clean_route] = DiscoveredAPI(
                        host=host, route=clean_route, api_style=_infer_api_style(clean_route),
                        methods=["GET"], discovery_source="js_route_extractor", confidence=0.60,
                    )
    return list(found.values())


def extract_apis_from_wayback(urls: list[str], host: str) -> list[DiscoveredAPI]:
    """Extract candidate API routes from archived Wayback CDX URLs for ``host``."""
    found: dict[str, DiscoveredAPI] = {}
    for raw_url in urls:
        try:
            parts = urlsplit(raw_url if "://" in raw_url else f"https://{raw_url}")
            uhost = normalize_hostname(parts.hostname or "")
        except (ValueError, IdentityError):
            continue
        if uhost != host:
            continue
        path = parts.path or "/"
        if _WAYBACK_API_HINT.search(path) and path not in found:
            found[path] = DiscoveredAPI(
                host=host, route=path, api_style=_infer_api_style(path),
                methods=["GET"], discovery_source="wayback_cdx", confidence=0.65,
            )
    return list(found.values())


def parse_bbot_passive_jsonl(path: Path) -> list[str]:
    """Parse subdomains from an offline BBOT passive JSONL export (never executes active BBOT)."""
    hosts: list[str] = []
    if not path.is_file():
        return hosts
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get("type") in ("DNS_NAME", "URL", "URL_UNVERIFIED"):
            data = row.get("data") or row.get("host") or ""
            try:
                hosts.append(normalize_hostname(strip_wildcard(str(data))))
            except IdentityError:
                continue
    return sorted(set(hosts))


class PassiveCollector:
    """Policy-gated, rate-limited, replay-capable passive collector for Phase 1."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        scan_id: str,
        config: Phase1Config,
        *,
        replay_mode: bool = False,
        guard: Optional[PolicyGuard] = None,
        fixtures: Optional[dict[str, Any]] = None,
        http_get: Optional[Callable[[str, dict[str, str], float], bytes]] = None,
        dns_resolve: Optional[Callable[[str, str], tuple[str, list[str]]]] = None,
    ) -> None:
        self.conn = conn
        self.scan_id = scan_id
        self.config = config
        self.replay_mode = replay_mode
        self.guard = guard
        self.fixtures = fixtures or {}
        self.replay_index = ReplayIndex(config.cache_dir)
        self._http_get = http_get or self._live_http_get
        self._dns_resolve = dns_resolve or self._live_dns_resolve
        self._buckets: dict[str, TokenBucket] = {}
        self.stats = {"passive_queries": 0, "blocked": 0, "cache_hits": 0, "errors": 0, "replay_misses": 0}
        self.warnings: list[str] = []

    def _bucket(self, source_key: str) -> TokenBucket:
        if source_key not in self._buckets:
            self._buckets[source_key] = self.config.bucket_for(source_key)
        return self._buckets[source_key]

    def _gate(self, module_name: str, target: str) -> bool:
        dec = check_and_log(
            self.conn, self.scan_id, 1, module_name, target, "passive_query",
            guard=self.guard, raise_on_block=False,
        )
        if not dec:
            self.stats["blocked"] += 1
            return False
        self.stats["passive_queries"] += 1
        return True

    def _live_http_get(self, url: str, headers: dict[str, str], timeout_s: float) -> bytes:
        _assert_not_forbidden_url(url)
        req_headers = {"User-Agent": self.config.user_agent, **headers}
        req = urllib.request.Request(url, headers=req_headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return resp.read()

    def _live_dns_resolve(self, name: str, rtype: str) -> tuple[str, list[str]]:
        try:
            import dns.exception  # type: ignore
            import dns.resolver  # type: ignore
        except ImportError:
            return "unavailable", []
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(self.config.dns_resolvers)
        resolver.lifetime = self.config.dns_timeout_s
        try:
            ans = resolver.resolve(name, rtype, lifetime=self.config.dns_timeout_s)
        except dns.resolver.NXDOMAIN:
            return "nxdomain", []
        except dns.resolver.NoAnswer:
            return "nodata", []
        except dns.exception.DNSException:
            return "error", []
        if rtype == "TXT":
            return "ok", [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
        if rtype == "MX":
            return "ok", [r.exchange.to_text().rstrip(".").lower() for r in ans]
        return "ok", [r.to_text().rstrip(".").lower() for r in ans]

    def _fetch_bytes(
        self,
        *,
        source_key: str,
        target: str,
        cache_key: str,
        url: str,
        headers: Optional[dict[str, str]] = None,
    ) -> Optional[bytes]:
        _assert_not_forbidden_url(url)
        if not self._gate(source_key, target):
            return None

        if cache_key in (self.fixtures.get("http") or {}):
            val = self.fixtures["http"][cache_key]
            self.stats["cache_hits"] += 1
            if isinstance(val, bytes):
                return val
            if isinstance(val, str):
                return val.encode("utf-8")
            return json.dumps(val).encode("utf-8")

        cached = self.replay_index.get(cache_key)
        if cached is not None:
            self.stats["cache_hits"] += 1
            return cached[0]

        if self.replay_mode:
            self.stats["replay_misses"] += 1
            return None

        if not self.config.disable_rate_limit_sleep:
            self._bucket(source_key).acquire()
        try:
            raw = self._http_get(url, headers or {}, self.config.http_timeout_s)
        except ForbiddenEndpointError:
            raise
        except Exception as exc:
            self.stats["errors"] += 1
            self.warnings.append(f"{source_key}({target}): {exc}")
            log.warning("Passive fetch failed for %s (%s): %s", source_key, target, exc)
            return None

        self.replay_index.put(cache_key, raw, meta={"url": url, "source": source_key})
        return raw

    def fetch_ct_entries(self, domain: str) -> tuple[list[CTEntry], list[tuple[str, str, bytes]]]:
        """Query CertSpotter and crt.sh (same independence group: ct_logs)."""
        entries: list[CTEntry] = []
        raw_blobs: list[tuple[str, str, bytes]] = []
        seen_keys: set[tuple[str, str, str]] = set()

        cs_url = (
            f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}"
            f"&include_subdomains=true&expand=dns_names&expand=issuer&expand=cert"
        )
        cs_headers = {}
        cs_key = self.config.api_key("certspotter")
        if cs_key:
            cs_headers["Authorization"] = f"Bearer {cs_key}"
        cs_bytes = self._fetch_bytes(
            source_key="certspotter", target=domain, cache_key=f"certspotter:{domain}",
            url=cs_url, headers=cs_headers,
        )
        if cs_bytes:
            raw_blobs.append(("certspotter", cs_url, cs_bytes))
            try:
                rows = json.loads(cs_bytes.decode("utf-8", "replace"))
            except ValueError:
                rows = []
            if isinstance(rows, list):
                for item in rows:
                    dns_names = []
                    for n in (item.get("dns_names") or []):
                        if isinstance(n, str) and n.strip():
                            try:
                                dns_names.append(normalize_hostname(strip_wildcard(n)))
                            except IdentityError:
                                continue
                    issuer_obj = item.get("issuer") or {}
                    issuer_str = issuer_obj.get("friendly_name") or issuer_obj.get("name") or str(issuer_obj)
                    subject_org = item.get("org") or (item.get("subject") or {}).get("organization") or ""
                    for host in dns_names:
                        dedupe = ("certspotter", host, str(item.get("cert_sha256") or item.get("not_after") or ""))
                        if dedupe in seen_keys:
                            continue
                        seen_keys.add(dedupe)
                        entries.append(CTEntry(
                            hostname=host,
                            dns_names=dns_names,
                            issuer=issuer_str,
                            org=subject_org,
                            not_before=item.get("not_before"),
                            not_after=item.get("not_after"),
                            key_type=item.get("key_type") or "RSA",
                            key_bits=int(item.get("key_bits") or 2048),
                            signature_algorithm=item.get("signature_algorithm") or "sha256WithRSAEncryption",
                            sha256=item.get("cert_sha256"),
                            source_name="certspotter",
                            source_url=cs_url,
                            observed_at=item.get("not_before"),
                            raw=item,
                        ))

        crt_url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
        crt_bytes = self._fetch_bytes(
            source_key="crtsh", target=domain, cache_key=f"crtsh:{domain}", url=crt_url,
        )
        if crt_bytes:
            raw_blobs.append(("crtsh", crt_url, crt_bytes))
            try:
                rows = json.loads(crt_bytes.decode("utf-8", "replace"))
            except ValueError:
                rows = []
            if isinstance(rows, list):
                for item in rows:
                    raw_names = str(item.get("name_value") or item.get("common_name") or "").splitlines()
                    cleaned: list[str] = []
                    for rn in raw_names:
                        try:
                            cleaned.append(normalize_hostname(strip_wildcard(rn)))
                        except IdentityError:
                            continue
                    issuer_name = str(item.get("issuer_name") or "")
                    org_val = str(item.get("org") or "")
                    for host in cleaned:
                        dedupe = ("crtsh", host, str(item.get("id") or item.get("not_after") or ""))
                        if dedupe in seen_keys:
                            continue
                        seen_keys.add(dedupe)
                        entries.append(CTEntry(
                            hostname=host,
                            dns_names=cleaned,
                            issuer=issuer_name,
                            org=org_val,
                            not_before=item.get("not_before"),
                            not_after=item.get("not_after"),
                            key_type=item.get("key_type") or "RSA",
                            key_bits=int(item.get("key_bits") or 2048),
                            signature_algorithm=item.get("signature_algorithm") or "sha256WithRSAEncryption",
                            sha256=item.get("cert_sha256"),
                            source_name="crtsh",
                            source_url=crt_url,
                            observed_at=item.get("entry_timestamp") or item.get("not_before"),
                            raw=item,
                        ))

        return entries, raw_blobs

    def fetch_dns(self, hostname: str) -> Optional[DNSRecordSet]:
        """Resolve A/AAAA/CNAME/MX/NS/TXT + _dmarc via public resolvers only (never direct bank NS)."""
        if not self._gate("dnspython", hostname):
            return None

        cache_key = f"dns:{hostname}"
        fixture_dns = (self.fixtures.get("dns") or {}).get(hostname)
        if fixture_dns is not None:
            self.stats["cache_hits"] += 1
            return self._dns_from_dict(hostname, fixture_dns)

        cached = self.replay_index.get(cache_key)
        if cached is not None:
            self.stats["cache_hits"] += 1
            return self._dns_from_dict(hostname, json.loads(cached[0].decode("utf-8")))

        if self.replay_mode:
            self.stats["replay_misses"] += 1
            return None

        records: dict[str, list[str]] = {rt: [] for rt in ("A", "AAAA", "CNAME", "MX", "NS", "TXT")}
        overall_rcode = "NOERROR"
        saw_nxdomain = False
        saw_ok = False
        for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
            status, vals = self._dns_resolve(hostname, rtype)
            if status == "ok":
                records[rtype] = vals
                saw_ok = True
            elif status == "nxdomain":
                saw_nxdomain = True
        if saw_nxdomain and not saw_ok:
            overall_rcode = "NXDOMAIN"

        dmarc_status, dmarc_vals = self._dns_resolve(f"_dmarc.{hostname}", "TXT")
        dmarc = dmarc_vals if dmarc_status == "ok" else []

        cname_rcode: Optional[str] = None
        dangling_provider: Optional[str] = None
        if records["CNAME"]:
            cname_target = records["CNAME"][0]
            c_status, _ = self._dns_resolve(cname_target, "A")
            cname_rcode = "NXDOMAIN" if c_status == "nxdomain" else ("NOERROR" if c_status == "ok" else c_status.upper())
            if cname_rcode == "NXDOMAIN":
                dangling_provider = match_dangling_cname_provider(cname_target)

        rec = DNSRecordSet(
            hostname=hostname,
            rcode=overall_rcode,
            records=records,
            dmarc=dmarc,
            cname_rcode=cname_rcode,
            dangling_provider=dangling_provider,
            observed_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        self.replay_index.put(cache_key, json.dumps(rec.to_phase2_dns_payload()).encode("utf-8"))
        return rec

    @staticmethod
    def _dns_from_dict(hostname: str, doc: dict[str, Any]) -> DNSRecordSet:
        raw_recs = doc.get("records") or {}
        records = {rt: list(raw_recs.get(rt) or []) for rt in ("A", "AAAA", "CNAME", "MX", "NS", "TXT")}
        cname_rcode = doc.get("cname_rcode")
        dangling = doc.get("dangling_provider")
        if not dangling and records["CNAME"] and str(cname_rcode or "").upper() == "NXDOMAIN":
            dangling = match_dangling_cname_provider(records["CNAME"][0])
        return DNSRecordSet(
            hostname=hostname,
            rcode=str(doc.get("rcode") or "NOERROR"),
            records=records,
            dmarc=list(doc.get("dmarc") or []),
            cname_rcode=cname_rcode,
            dangling_provider=dangling,
            observed_at=doc.get("observed_at"),
        )

    def fetch_ip_intel(self, ip: str) -> IPIntel:
        """Query RIPEstat + Shodan InternetDB passively and classify static cloud CIDRs."""
        intel = IPIntel(ip=ip, cloud_provider=classify_ip_cloud(ip))

        # Shodan InternetDB is IPv4-only; skip IPv6 to avoid guaranteed HTTP 404 noise.
        if ":" not in ip:
            idb_url = f"https://internetdb.shodan.io/{urllib.parse.quote(ip)}"
            idb_bytes = self._fetch_bytes(
                source_key="shodan_internetdb", target=ip, cache_key=f"internetdb:{ip}", url=idb_url,
            )
            if idb_bytes:
                try:
                    doc = json.loads(idb_bytes.decode("utf-8", "replace"))
                    if isinstance(doc, dict) and "ip" in doc:
                        intel.internetdb = doc
                except ValueError:
                    pass

        ripe_url = f"https://stat.ripe.net/data/network-info/data.json?resource={urllib.parse.quote(ip)}&sourceapp=mirage-passive"
        ripe_bytes = self._fetch_bytes(
            source_key="ripestat", target=ip, cache_key=f"ripestat:{ip}", url=ripe_url,
        )
        if ripe_bytes:
            try:
                doc = json.loads(ripe_bytes.decode("utf-8", "replace"))
                data = doc.get("data") if isinstance(doc, dict) else None
                if isinstance(data, dict):
                    intel.ripestat = data
                    asns = data.get("asns") or []
                    if asns:
                        intel.asn = f"AS{asns[0]}" if not str(asns[0]).upper().startswith("AS") else str(asns[0])
                    intel.prefix = data.get("prefix")
                    intel.asn_holder = data.get("holder") or data.get("asn_holder")
            except ValueError:
                pass

        intel.observed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return intel

    def fetch_urlscan_archives(self, query_domain: str) -> list[ArchivedURLScan]:
        """Search archived URLScan captures.

        * With URLSCAN_API_KEY (or in replay/fixture mode): fetches full /result/{uuid}/, /dom/{uuid}/,
          and /screenshots/{uuid}.png.
        * Without URLSCAN_API_KEY (anonymous mode): skips the key-gated /result/ and /dom/ endpoints
          (avoiding HTTP 403s), keeps the /search/ metadata (page title, server header, redirects),
          and STILL downloads the free archived /screenshots/{uuid}.png for visual pHash/dHash!
        """
        search_url = f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(query_domain)}&size={self.config.max_urlscan_results}"
        headers = {}
        key = self.config.api_key("urlscan")
        if key:
            headers["API-Key"] = key
        search_bytes = self._fetch_bytes(
            source_key="urlscan", target=query_domain, cache_key=f"urlscan_search:{query_domain}",
            url=search_url, headers=headers,
        )
        if not search_bytes:
            return []
        try:
            search_doc = json.loads(search_bytes.decode("utf-8", "replace"))
        except ValueError:
            return []

        results_meta = search_doc.get("results") or []
        archived: list[ArchivedURLScan] = []
        seen_hosts: set[str] = set()
        http_fixtures = self.fixtures.get("http") or {}

        for item in results_meta[: self.config.max_urlscan_results]:
            task = item.get("task") or {}
            page = item.get("page") or {}
            uuid = str(item.get("_id") or task.get("uuid") or "").strip()
            if not uuid:
                continue
            raw_host = task.get("domain") or page.get("domain") or ""
            try:
                host = normalize_hostname(raw_host)
            except IdentityError:
                continue
            if host in seen_hosts:
                continue
            seen_hosts.add(host)

            result_url = f"https://urlscan.io/api/v1/result/{uuid}/"
            dom_url = f"https://urlscan.io/dom/{uuid}/"
            res_doc: Optional[dict[str, Any]] = None
            dom_html: Optional[str] = None
            is_summary_only = False

            # Only fetch key-gated /result/ and /dom/ when an API key, fixture, or replay cache entry exists
            can_fetch_full = bool(
                key
                or self.replay_mode
                or f"urlscan_result:{uuid}" in http_fixtures
                or self.replay_index.get(f"urlscan_result:{uuid}") is not None
            )
            if can_fetch_full:
                res_bytes = self._fetch_bytes(
                    source_key="urlscan", target=host, cache_key=f"urlscan_result:{uuid}",
                    url=result_url, headers=headers,
                )
                if res_bytes:
                    try:
                        parsed = json.loads(res_bytes.decode("utf-8", "replace"))
                        if isinstance(parsed, dict):
                            res_doc = parsed
                    except ValueError:
                        res_doc = None

                if res_doc is not None:
                    dom_bytes = self._fetch_bytes(
                        source_key="urlscan", target=host, cache_key=f"urlscan_dom:{uuid}",
                        url=dom_url, headers=headers,
                    )
                    dom_html = dom_bytes.decode("utf-8", "replace") if dom_bytes else None

            # Graceful anonymous fallback: never discard the capture when /result/ is gated!
            if res_doc is None:
                res_doc = _synthesize_urlscan_doc_from_search_hit(item, uuid, host)
                is_summary_only = True

            shot_bytes: Optional[bytes] = None
            if self.config.enable_screenshots:
                shot_url = str(item.get("screenshot") or f"https://urlscan.io/screenshots/{uuid}.png")
                shot_bytes = self._fetch_bytes(
                    source_key="urlscan", target=host, cache_key=f"urlscan_shot:{uuid}",
                    url=shot_url, headers=headers,
                )

            fav_bytes = (self.fixtures.get("favicons") or {}).get(uuid)
            page_url = str((res_doc.get("task") or {}).get("url") or task.get("url") or f"https://{host}/")
            observed = (res_doc.get("task") or {}).get("time") or task.get("time")

            archived.append(ArchivedURLScan(
                uuid=uuid,
                page_host=host,
                page_url=page_url,
                result_doc=res_doc,
                dom_html=dom_html,
                screenshot_bytes=shot_bytes,
                favicon_bytes=fav_bytes,
                observed_at=observed,
                result_url=result_url,
                dom_url=dom_url,
                source_name="urlscan",
                is_search_summary_only=is_summary_only,
            ))
        return archived

    def fetch_urlquery_archives(self, query_domain: str) -> list[ArchivedURLScan]:
        """Strictly passive archived lookups via urlquery.net Public API v2 (`URLQUERY_API_KEY`).

        Uses ONLY read-only GET endpoints:
          * GET /public/v2/reports/search?query=url.domain:{domain}&limit={N}
          * GET /public/v2/reports/related?value={domain}&limit={N}   (fallback)
          * GET /public/v2/reports/{report_id}
          * GET /public/v2/reports/{report_id}/screenshot
        NEVER calls POST /public/v2/submissions.
        """
        api_key = self.config.api_key("urlquery")
        http_fixtures = self.fixtures.get("http") or {}
        has_fixture = f"urlquery_search:{query_domain}" in http_fixtures or f"urlquery_related:{query_domain}" in http_fixtures
        has_cached = (
            self.replay_index.get(f"urlquery_search:{query_domain}") is not None
            or self.replay_index.get(f"urlquery_related:{query_domain}") is not None
        )
        if not api_key and not has_fixture and not (self.replay_mode and has_cached):
            return []

        headers = {"x-apikey": api_key} if api_key else {}
        limit = self.config.max_urlquery_reports
        q = urllib.parse.quote(f"url.domain:{query_domain}")
        search_url = f"https://api.urlquery.net/public/v2/reports/search?query={q}&limit={limit}"
        raw_search = self._fetch_bytes(
            source_key="urlquery", target=query_domain, cache_key=f"urlquery_search:{query_domain}",
            url=search_url, headers=headers,
        )

        items: list[dict[str, Any]] = []
        if raw_search:
            items = self._extract_urlquery_items(raw_search)

        # Fallback to /reports/related if /reports/search returned nothing
        if not items:
            rel_url = f"https://api.urlquery.net/public/v2/reports/related?value={urllib.parse.quote(query_domain)}&limit={limit}"
            raw_rel = self._fetch_bytes(
                source_key="urlquery", target=query_domain, cache_key=f"urlquery_related:{query_domain}",
                url=rel_url, headers=headers,
            )
            if raw_rel:
                items = self._extract_urlquery_items(raw_rel)

        archived: list[ArchivedURLScan] = []
        seen_hosts: set[str] = set()

        for item in items[:limit]:
            report_id = str(item.get("report_id") or item.get("id") or item.get("uuid") or "").strip()
            if not report_id:
                continue
            url_val = item.get("url")
            raw_url = url_val.get("addr") if isinstance(url_val, dict) else (url_val or "")
            raw_domain = (
                item.get("domain")
                or (url_val.get("domain") if isinstance(url_val, dict) else None)
                or (urlsplit(str(raw_url)).hostname if "://" in str(raw_url) else None)
                or query_domain
            )
            try:
                host = normalize_hostname(str(raw_domain))
            except IdentityError:
                continue
            if host in seen_hosts:
                continue
            seen_hosts.add(host)

            report_url = f"https://api.urlquery.net/public/v2/reports/{urllib.parse.quote(report_id)}"
            rep_bytes = self._fetch_bytes(
                source_key="urlquery", target=host, cache_key=f"urlquery_report:{report_id}",
                url=report_url, headers=headers,
            )
            rep_doc: dict[str, Any] = dict(item)
            if rep_bytes:
                try:
                    parsed = json.loads(rep_bytes.decode("utf-8", "replace"))
                    if isinstance(parsed, dict):
                        rep_doc = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
                except ValueError:
                    pass

            observed = str(
                rep_doc.get("date")
                or (rep_doc.get("overview") or {}).get("date")
                or item.get("date")
                or item.get("created_at")
                or ""
            ) or None
            result_doc, dom_html = _urlquery_report_to_result_doc(
                rep_doc,
                report_id=report_id,
                fallback_host=host,
                fallback_url=str(raw_url or f"https://{host}/"),
                observed_at=observed,
            )

            shot_bytes: Optional[bytes] = None
            if self.config.enable_screenshots:
                shot_url = f"https://api.urlquery.net/public/v2/reports/{urllib.parse.quote(report_id)}/screenshot"
                shot_bytes = self._fetch_bytes(
                    source_key="urlquery", target=host, cache_key=f"urlquery_shot:{report_id}",
                    url=shot_url, headers=headers,
                )

            archived.append(ArchivedURLScan(
                uuid=report_id,
                page_host=host,
                page_url=str((result_doc.get("task") or {}).get("url") or f"https://{host}/"),
                result_doc=result_doc,
                dom_html=dom_html,
                screenshot_bytes=shot_bytes,
                observed_at=observed,
                result_url=report_url,
                dom_url=f"https://api.urlquery.net/public/v2/reports/dom/{report_id}",
                source_name="urlquery",
                is_search_summary_only=False,
            ))

        return archived

    @staticmethod
    def _extract_urlquery_items(raw: bytes) -> list[dict[str, Any]]:
        try:
            doc = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return []
        if isinstance(doc, list):
            return [x for x in doc if isinstance(x, dict)]
        if not isinstance(doc, dict):
            return []
        for container in (
            (doc.get("data") or {}).get("items") if isinstance(doc.get("data"), dict) else None,
            doc.get("reports"),
            doc.get("items"),
            doc.get("results"),
            doc.get("data") if isinstance(doc.get("data"), list) else None,
        ):
            if isinstance(container, list):
                return [x for x in container if isinstance(x, dict)]
        return []

    def fetch_wayback_cdx(self, domain: str) -> tuple[list[dict[str, str]], Optional[bytes], str]:
        """Query Wayback CDX API passively for historical subdomains and archived endpoints."""
        wb_url = (
            f"https://web.archive.org/cdx/search/cdx?url=*.{urllib.parse.quote(domain)}/*"
            f"&output=json&fl=original,timestamp,statuscode,mimetype&collapse=urlkey&limit={self.config.max_wayback_rows}"
        )
        wb_bytes = self._fetch_bytes(
            source_key="wayback_cdx", target=domain, cache_key=f"wayback:{domain}", url=wb_url,
        )
        if not wb_bytes:
            return [], None, wb_url
        try:
            rows = json.loads(wb_bytes.decode("utf-8", "replace"))
        except ValueError:
            return [], wb_bytes, wb_url
        if not isinstance(rows, list) or len(rows) < 2:
            return [], wb_bytes, wb_url
        header = [str(c) for c in rows[0]]
        parsed: list[dict[str, str]] = []
        for r in rows[1:]:
            if isinstance(r, list) and len(r) == len(header):
                parsed.append({k: str(v) for k, v in zip(header, r)})
        return parsed, wb_bytes, wb_url
