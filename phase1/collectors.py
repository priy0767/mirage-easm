"""Phase 1 strictly passive collectors.

HARD GUARDRAILS:
1. Every outbound passive lookup passes through ``core.policy_guard.check_and_log(..., action_type="passive_query")``.
2. ZERO direct HTTP/TLS/TCP connections to bank hosts (`au.bank.in`, `aubank.in`, or subdomains).
3. URLScan.io uses ONLY archived GET endpoints (`/api/v1/search/`, `/api/v1/result/{uuid}/`,
   `/dom/{uuid}/`, `/screenshots/{uuid}.png`). `POST /api/v1/scan` is strictly forbidden.
4. When ``replay_mode=True``, collectors read ONLY from supplied fixtures or ``ReplayIndex`` and
   never touch the network (fail-closed).
5. Saved replay payloads match the exact input contracts expected by Phase 2 (`phase2/captures.py`)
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
    """Raised if code attempts to hit a forbidden active endpoint such as URLScan POST /scan."""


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


def extract_apis_from_urlscan(doc: dict[str, Any], host: str) -> list[DiscoveredAPI]:
    """Extract candidate REST/SOAP/GraphQL routes from archived URLScan XHR/Fetch & JS responses."""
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
        if "urlscan.io" in url and "/api/v1/scan" in url:
            raise ForbiddenEndpointError("URLScan POST /api/v1/scan is strictly forbidden in Mirage")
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
        if "urlscan.io" in url and "/api/v1/scan" in url:
            raise ForbiddenEndpointError("URLScan POST /api/v1/scan is strictly forbidden in Mirage")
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
        """Search archived URLScan captures and download archived Result JSON, DOM, and Screenshot."""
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
            res_bytes = self._fetch_bytes(
                source_key="urlscan", target=host, cache_key=f"urlscan_result:{uuid}",
                url=result_url, headers=headers,
            )
            if not res_bytes:
                continue
            try:
                res_doc = json.loads(res_bytes.decode("utf-8", "replace"))
            except ValueError:
                continue
            if not isinstance(res_doc, dict):
                continue

            dom_url = f"https://urlscan.io/dom/{uuid}/"
            dom_bytes = self._fetch_bytes(
                source_key="urlscan", target=host, cache_key=f"urlscan_dom:{uuid}",
                url=dom_url, headers=headers,
            )
            dom_html = dom_bytes.decode("utf-8", "replace") if dom_bytes else None

            shot_bytes: Optional[bytes] = None
            if self.config.enable_screenshots:
                shot_url = f"https://urlscan.io/screenshots/{uuid}.png"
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
            ))
        return archived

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
