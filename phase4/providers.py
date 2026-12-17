"""Pluggable CTIProvider interface and lawful/passive CommunityCTIProvider (Phase 4).

HARD GUARDRAILS:
1. Every external query calls ``core.policy_guard.check_and_log(..., phase=4, action_type="passive_query")``.
2. NEVER connects to ``.onion`` URLs directly (``ForbiddenOnionError``).
3. Dark-web / leak-site selectors MUST pass ``guard.is_selector_allowed(...)`` (bare "AU"/"au"/"AUB" rejected).
4. Hudson Rock Cavalier responses are stripped to AGGREGATE COUNTS ONLY before touching SQLite or excerpts
   (zero raw passwords, zero usernames, zero emails, zero PII).
5. Community feeds sit behind ``CTIProvider`` so AU Bank can swap in licensed commercial / CERT-In / ISAC
   STIX-TAXII feeds via ``MIRAGE_CTI_PROVIDER`` without touching correlation or graph logic.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlsplit

from core.policy_guard import PolicyGuard, check_and_log
from phase4.config import DailyQuotaGuard, Phase4Config, Phase4ReplayIndex, TokenBucket

log = logging.getLogger("mirage.phase4.providers")

# Sensitive field names that must NEVER be retained in Hudson Rock excerpts or DB rows
_FORBIDDEN_PII_KEYS = frozenset({
    "password", "passwords", "pass", "pwd", "credentials", "creds", "email", "emails",
    "username", "usernames", "login", "logins", "stealers", "data", "employees_urls",
    "users_urls", "cookies", "tokens", "pii",
})


class ForbiddenOnionError(PermissionError):
    """Raised if anything attempts a direct network request to a .onion hidden service."""


class DisallowedSelectorError(ValueError):
    """Raised if a banned bare selector ('AU', 'au', 'AUB') or non-allowlisted selector is queried."""


@dataclass(frozen=True)
class RawIOCRecord:
    feed_source: str                # urlhaus | threatfox | otx | abuseipdb | greynoise
    ioc_value: str
    threat_category: str            # phishing | c2 | malware_host | scanner_noise | benign_riot
    malware_family: Optional[str] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    confidence: float = 0.5
    source_url: str = ""
    raw_payload: Any = field(default_factory=dict)
    excerpt: dict[str, Any] = field(default_factory=dict)
    # Optional extra OTX pulse snippets discovered on this indicator
    pulse_mentions: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class RawDarkwebMention:
    source: str                     # ransomware_live | ahmia_clearnet | otx_pulse
    selector_matched: str
    title: str
    snippet: str
    threat_actor: Optional[str] = None
    discovered_at: Optional[str] = None
    source_url: str = ""
    raw_payload: Any = field(default_factory=dict)


@dataclass(frozen=True)
class RawInfostealerRecord:
    domain: str
    source: str                     # hudson_rock_cavalier
    compromised_employees: int
    compromised_users: int
    third_party_domains_count: int
    last_stealer_seen: Optional[str]
    source_url: str
    sanitized_payload: dict[str, Any]


def _assert_clearnet_url(url: str) -> None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if host.endswith(".onion") or ".onion" in host.split("."):
        raise ForbiddenOnionError(f"direct .onion connections are strictly forbidden: {url!r}")
    if parts.scheme not in ("http", "https"):
        raise ForbiddenOnionError(f"unsupported URL scheme {parts.scheme!r} for passive CTI fetch")


def sanitize_hudson_rock_payload(domain: str, raw_doc: Any) -> dict[str, Any]:
    """Strip any non-aggregate fields/PII from Hudson Rock Cavalier JSON (counts & metadata only)."""
    doc = raw_doc if isinstance(raw_doc, dict) else {}

    def _int_from(*keys: str) -> int:
        for k in keys:
            v = doc.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return max(0, int(v))
            if isinstance(v, str) and v.isdigit():
                return int(v)
        return 0

    employees = _int_from("employees", "compromised_employees", "employees_count")
    users = _int_from("users", "compromised_users", "users_count")
    third_parties = _int_from("third_parties", "third_party_domains_count", "third_party_domains")

    # Also check nested `total_corporate_services` / `total_user_services` if present
    if employees == 0 and isinstance(doc.get("total_corporate_services"), int):
        employees = max(0, doc["total_corporate_services"])
    if users == 0 and isinstance(doc.get("total_user_services"), int):
        users = max(0, doc["total_user_services"])

    last_seen = doc.get("last_employee_compromised") or doc.get("last_user_compromised") or doc.get("last_stealer_seen")
    if last_seen is not None:
        last_seen = str(last_seen)[:64]

    return {
        "domain": domain,
        "source": "hudson_rock_cavalier",
        "compromised_employees": employees,
        "compromised_users": users,
        "third_party_domains_count": third_parties,
        "last_stealer_seen": last_seen,
        "pii_stripped": True,
    }


class _AhmiaHTMLParser(HTMLParser):
    """Extract only clearnet titles/snippets from Ahmia.fi search results (never visits .onion links)."""

    def __init__(self) -> None:
        super().__init__()
        self.results: list[dict[str, str]] = []
        self._in_result = False
        self._in_h4 = False
        self._in_p = False
        self._in_cite = False
        self._cur: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs):
        t = tag.lower()
        a = {k.lower(): (v or "") for k, v in attrs}
        cls = a.get("class", "")
        if t == "li" and "result" in cls:
            self._in_result = True
            self._cur = {"title": "", "snippet": "", "onion_ref": ""}
        elif self._in_result:
            if t == "h4":
                self._in_h4 = True
            elif t == "p":
                self._in_p = True
            elif t == "cite":
                self._in_cite = True

    def handle_endtag(self, tag: str):
        t = tag.lower()
        if t == "h4":
            self._in_h4 = False
        elif t == "p":
            self._in_p = False
        elif t == "cite":
            self._in_cite = False
        elif t == "li" and self._in_result:
            self._in_result = False
            title = " ".join(self._cur.get("title", "").split())
            snippet = " ".join(self._cur.get("snippet", "").split())
            cite = " ".join(self._cur.get("onion_ref", "").split())
            if title or snippet:
                self.results.append({"title": title, "snippet": snippet, "onion_ref": cite})
            self._cur = {}

    def handle_data(self, data: str):
        if not self._in_result:
            return
        if self._in_h4:
            self._cur["title"] += data
        elif self._in_p:
            self._cur["snippet"] += data
        elif self._in_cite:
            self._cur["onion_ref"] += data


def parse_ahmia_results(raw_bytes: bytes, limit: int = 10) -> list[dict[str, str]]:
    """Parse either JSON (fixture/API wrapper) or clearnet Ahmia.fi HTML search results."""
    text = raw_bytes.decode("utf-8", "replace").strip()
    if not text:
        return []
    if text.startswith(("{", "[")):
        try:
            doc = json.loads(text)
            items = doc if isinstance(doc, list) else (doc.get("results") or doc.get("items") or [])
            out = []
            for it in items[:limit]:
                if isinstance(it, dict):
                    out.append({
                        "title": str(it.get("title") or ""),
                        "snippet": str(it.get("snippet") or it.get("description") or ""),
                        "onion_ref": str(it.get("onion_ref") or it.get("url") or ""),
                        "discovered_at": str(it.get("discovered_at") or it.get("date") or ""),
                    })
            return out
        except ValueError:
            pass
    parser = _AhmiaHTMLParser()
    try:
        parser.feed(text[:300_000])
    except Exception:
        pass
    return parser.results[:limit]


class CTIProvider(ABC):
    """Pluggable Threat Intelligence provider interface (swap community for commercial/CERT-In feeds)."""

    name: str = "abstract"

    @abstractmethod
    def query_urlhaus(self, ioc_value: str, ioc_kind: str) -> list[RawIOCRecord]: ...

    @abstractmethod
    def query_threatfox(self, ioc_value: str) -> list[RawIOCRecord]: ...

    @abstractmethod
    def query_otx(self, ioc_value: str, ioc_kind: str) -> list[RawIOCRecord]: ...

    @abstractmethod
    def query_abuseipdb(self, ip: str) -> list[RawIOCRecord]: ...

    @abstractmethod
    def query_greynoise(self, ip: str) -> list[RawIOCRecord]: ...

    @abstractmethod
    def query_ransomware_live(self, selector: str) -> list[RawDarkwebMention]: ...

    @abstractmethod
    def query_hudson_rock(self, domain: str) -> Optional[RawInfostealerRecord]: ...

    @abstractmethod
    def query_ahmia(self, selector: str) -> list[RawDarkwebMention]: ...


HttpCall = Callable[[str, str, dict[str, str], Optional[bytes], float], bytes]


class CommunityCTIProvider(CTIProvider):
    """Default passive, policy-gated community CTI provider backed by sources.yaml + replay_cache."""

    name = "community"

    def __init__(
        self,
        conn: sqlite3.Connection,
        scan_id: str,
        config: Phase4Config,
        *,
        replay_mode: bool = False,
        guard: Optional[PolicyGuard] = None,
        extra_allowed_selectors: Iterable[str] = (),
        fixtures: Optional[dict[str, Any]] = None,
        http_call: Optional[HttpCall] = None,
    ) -> None:
        self.conn = conn
        self.scan_id = scan_id
        self.config = config
        self.replay_mode = replay_mode
        self.guard = guard
        self.extra_allowed_selectors = tuple(extra_allowed_selectors)
        self.fixtures = fixtures or {}
        self.replay_index = Phase4ReplayIndex(config.cache_dir)
        self._http_call = http_call or self._live_http_call
        self._buckets: dict[str, TokenBucket] = {}
        self._quotas = DailyQuotaGuard()
        self.stats = {
            "passive_queries": 0,
            "blocked": 0,
            "cache_hits": 0,
            "errors": 0,
            "replay_misses": 0,
            "skipped_missing_key": 0,
            "quota_exceeded": 0,
        }
        self.not_run: list[str] = []
        self._not_run_seen: set[str] = set()
        self.warnings: list[str] = []

    def _record_not_run(self, msg: str) -> None:
        if msg not in self._not_run_seen:
            self._not_run_seen.add(msg)
            self.not_run.append(msg)

    def _bucket(self, source_key: str) -> TokenBucket:
        if source_key not in self._buckets:
            self._buckets[source_key] = self.config.bucket_for(source_key)
        return self._buckets[source_key]

    def _gate(self, source_key: str, target: str) -> bool:
        dec = check_and_log(
            self.conn, self.scan_id, 4, source_key, target, "passive_query",
            guard=self.guard, raise_on_block=False,
        )
        if not dec:
            self.stats["blocked"] += 1
            return False
        self.stats["passive_queries"] += 1
        return True

    def _assert_selector_allowed(self, selector: str) -> None:
        if self.guard and not self.guard.is_selector_allowed(selector, extra_allowed=self.extra_allowed_selectors):
            raise DisallowedSelectorError(
                f"selector {selector!r} rejected by negative-selector policy (bare 'AU'/'au'/'AUB' or unapproved term)"
            )

    def _live_http_call(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: Optional[bytes],
        timeout_s: float,
    ) -> bytes:
        _assert_clearnet_url(url)
        req_headers = {"User-Agent": self.config.user_agent, "Accept": "application/json", **headers}
        req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return resp.read()

    def _fetch(
        self,
        *,
        source_key: str,
        target: str,
        cache_key: str,
        url: str,
        method: str = "GET",
        body: Optional[bytes] = None,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> Optional[bytes]:
        _assert_clearnet_url(url)

        # Fixture / Replay cache check BEFORE auth-key requirement so offline replay works keyless!
        http_fixtures = self.fixtures.get("http") or {}
        if cache_key in http_fixtures:
            if not self._gate(source_key, target):
                return None
            self.stats["cache_hits"] += 1
            val = http_fixtures[cache_key]
            if isinstance(val, bytes):
                return val
            if isinstance(val, str):
                return val.encode("utf-8")
            return json.dumps(val).encode("utf-8")

        cached = self.replay_index.get(cache_key)
        if cached is not None:
            if not self._gate(source_key, target):
                return None
            self.stats["cache_hits"] += 1
            return cached[0]

        if self.replay_mode:
            if not self._gate(source_key, target):
                return None
            self.stats["replay_misses"] += 1
            return None

        # Live mode: check auth requirement & daily quota
        env_name, required, header_name = self.config.auth_spec(source_key)
        key_val = self.config.api_key(source_key)
        if required and not key_val:
            self.stats["skipped_missing_key"] += 1
            self._record_not_run(f"{source_key}: skipped (set {env_name} for live feed queries)")
            return None

        if not self._quotas.allow(source_key, self.config.daily_quota(source_key)):
            self.stats["quota_exceeded"] += 1
            self._record_not_run(f"{source_key}: daily quota reached")
            return None

        if not self._gate(source_key, target):
            return None

        headers = dict(extra_headers or {})
        if key_val and header_name:
            headers[header_name] = key_val

        if not self.config.disable_rate_limit_sleep:
            self._bucket(source_key).acquire()
        try:
            raw = self._http_call(method, url, headers, body, self.config.http_timeout_s)
        except ForbiddenOnionError:
            raise
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                # 404 on GreyNoise / OTX / Ransomware.live simply means "not observed in feed"
                return None
            self.stats["errors"] += 1
            self.warnings.append(f"{source_key}({target}): HTTP {exc.code}")
            log.warning("CTI fetch HTTP %s for %s (%s)", exc.code, source_key, target)
            return None
        except Exception as exc:
            self.stats["errors"] += 1
            self.warnings.append(f"{source_key}({target}): {exc}")
            log.warning("CTI fetch failed for %s (%s): %s", source_key, target, exc)
            return None

        self.replay_index.put(cache_key, raw, meta={"url": url, "source": source_key})
        return raw

    # ---- 1. abuse.ch URLhaus ----------------------------------------------

    def query_urlhaus(self, ioc_value: str, ioc_kind: str) -> list[RawIOCRecord]:
        if ioc_kind == "sha256":
            url = "https://urlhaus-api.abuse.ch/v1/payload/"
            body = urllib.parse.urlencode({"sha256_hash": ioc_value}).encode("utf-8")
        else:
            url = "https://urlhaus-api.abuse.ch/v1/host/"
            body = urllib.parse.urlencode({"host": ioc_value}).encode("utf-8")

        raw = self._fetch(
            source_key="urlhaus", target=ioc_value, cache_key=f"urlhaus:{ioc_kind}:{ioc_value}",
            url=url, method="POST", body=body,
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if not raw:
            return []
        try:
            doc = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return []
        if not isinstance(doc, dict) or doc.get("query_status") not in ("ok", "is_host", "is_payload"):
            return []

        urls = doc.get("urls") or []
        tags = []
        for u in urls:
            if isinstance(u, dict):
                tags.extend(str(t).lower() for t in (u.get("tags") or []))
        signature = doc.get("signature") or next((t for t in tags if t not in ("phishing", "malware", "elf", "exe")), None)
        cat = "phishing" if any("phish" in t or "bank" in t for t in tags) else "malware_host"
        first_seen = doc.get("firstseen") or (urls[0].get("date_added") if urls and isinstance(urls[0], dict) else None)
        last_seen = doc.get("lastseen") or first_seen
        return [RawIOCRecord(
            feed_source="urlhaus",
            ioc_value=ioc_value,
            threat_category=cat,
            malware_family=str(signature) if signature else None,
            first_seen=first_seen,
            last_seen=last_seen,
            confidence=0.88 if urls or doc.get("signature") else 0.72,
            source_url=url,
            raw_payload=doc,
            excerpt={
                "feed": "urlhaus",
                "ioc": ioc_value,
                "url_count": len(urls),
                "signature": signature,
                "tags": sorted(set(tags))[:10],
                "first_seen": first_seen,
            },
        )]

    # ---- 2. abuse.ch ThreatFox --------------------------------------------

    def query_threatfox(self, ioc_value: str) -> list[RawIOCRecord]:
        url = "https://threatfox-api.abuse.ch/api/v1/"
        body = json.dumps({"query": "search_ioc", "search_term": ioc_value}).encode("utf-8")
        raw = self._fetch(
            source_key="threatfox", target=ioc_value, cache_key=f"threatfox:{ioc_value}",
            url=url, method="POST", body=body,
            extra_headers={"Content-Type": "application/json"},
        )
        if not raw:
            return []
        try:
            doc = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return []
        if not isinstance(doc, dict) or doc.get("query_status") != "ok":
            return []
        items = doc.get("data") or []
        if not isinstance(items, list) or not items:
            return []

        records: list[RawIOCRecord] = []
        for item in items[:5]:
            if not isinstance(item, dict):
                continue
            ttype = str(item.get("threat_type") or "").lower()
            if "botnet_cc" in ttype or "c2" in ttype or "cc" in ttype:
                cat = "c2"
            elif "phish" in ttype:
                cat = "phishing"
            else:
                cat = "malware_host"
            conf_raw = item.get("confidence_level", 75)
            conf = max(0.1, min(1.0, float(conf_raw) / 100.0)) if isinstance(conf_raw, (int, float)) else 0.75
            records.append(RawIOCRecord(
                feed_source="threatfox",
                ioc_value=str(item.get("ioc") or ioc_value),
                threat_category=cat,
                malware_family=str(item.get("malware_printable") or item.get("malware") or "") or None,
                first_seen=item.get("first_seen"),
                last_seen=item.get("last_seen") or item.get("first_seen"),
                confidence=round(conf, 3),
                source_url=url,
                raw_payload=item,
                excerpt={
                    "feed": "threatfox",
                    "ioc": item.get("ioc") or ioc_value,
                    "threat_type": item.get("threat_type"),
                    "malware": item.get("malware_printable") or item.get("malware"),
                    "confidence_level": conf_raw,
                    "first_seen": item.get("first_seen"),
                },
            ))
        return records

    # ---- 3. AlienVault OTX ------------------------------------------------

    def query_otx(self, ioc_value: str, ioc_kind: str) -> list[RawIOCRecord]:
        section = {"ip": "IPv4", "domain": "domain", "sha256": "file"}.get(ioc_kind, "domain")
        url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{urllib.parse.quote(ioc_value)}/general"
        raw = self._fetch(
            source_key="otx", target=ioc_value, cache_key=f"otx:{section}:{ioc_value}", url=url,
        )
        if not raw:
            return []
        try:
            doc = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return []
        if not isinstance(doc, dict):
            return []
        pulse_info = doc.get("pulse_info") or {}
        pulses = pulse_info.get("pulses") or []
        count = int(pulse_info.get("count") or len(pulses))
        if count <= 0:
            return []

        tags: list[str] = []
        families: list[str] = []
        pulse_mentions: list[dict[str, Any]] = []
        for p in pulses[:5]:
            if not isinstance(p, dict):
                continue
            tags.extend(str(t).lower() for t in (p.get("tags") or []))
            families.extend(str(m) for m in (p.get("malware_families") or []))
            pulse_mentions.append({
                "title": str(p.get("name") or ""),
                "snippet": str(p.get("description") or p.get("name") or "")[:600],
                "threat_actor": str(p.get("adversary") or "") or None,
                "discovered_at": p.get("modified") or p.get("created"),
                "source_url": f"https://otx.alienvault.com/pulse/{p.get('id')}" if p.get("id") else url,
            })
        if any("phish" in t or "credential" in t for t in tags):
            cat = "phishing"
        elif any("c2" in t or "botnet" in t or "rat" in t for t in tags):
            cat = "c2"
        else:
            cat = "malware_host"
        conf = min(0.92, 0.55 + 0.08 * min(count, 5))
        return [RawIOCRecord(
            feed_source="otx",
            ioc_value=ioc_value,
            threat_category=cat,
            malware_family=families[0] if families else None,
            first_seen=pulses[0].get("created") if pulses and isinstance(pulses[0], dict) else None,
            last_seen=pulses[0].get("modified") if pulses and isinstance(pulses[0], dict) else None,
            confidence=round(conf, 3),
            source_url=url,
            raw_payload=doc,
            excerpt={
                "feed": "otx",
                "ioc": ioc_value,
                "pulse_count": count,
                "pulse_names": [p["title"] for p in pulse_mentions[:3]],
                "tags": sorted(set(tags))[:10],
            },
            pulse_mentions=tuple(pulse_mentions),
        )]

    # ---- 4. AbuseIPDB -----------------------------------------------------

    def query_abuseipdb(self, ip: str) -> list[RawIOCRecord]:
        if ":" in ip:
            return []
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
        raw = self._fetch(
            source_key="abuseipdb", target=ip, cache_key=f"abuseipdb:{ip}", url=url,
        )
        if not raw:
            return []
        try:
            doc = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return []
        data = doc.get("data") if isinstance(doc, dict) else None
        if not isinstance(data, dict):
            return []
        score = int(data.get("abuseConfidenceScore") or 0)
        reports = int(data.get("totalReports") or 0)
        if score < 25 and reports == 0:
            return []
        cat = "malware_host" if score >= 75 else "scanner_noise"
        return [RawIOCRecord(
            feed_source="abuseipdb",
            ioc_value=ip,
            threat_category=cat,
            malware_family=None,
            first_seen=data.get("lastReportedAt"),
            last_seen=data.get("lastReportedAt"),
            confidence=round(max(0.1, min(1.0, score / 100.0)), 3),
            source_url=url,
            raw_payload=data,
            excerpt={
                "feed": "abuseipdb",
                "ip": ip,
                "abuseConfidenceScore": score,
                "totalReports": reports,
                "isp": data.get("isp"),
                "usageType": data.get("usageType"),
            },
        )]

    # ---- 5. GreyNoise Community API ---------------------------------------

    def query_greynoise(self, ip: str) -> list[RawIOCRecord]:
        if ":" in ip:
            return []
        url = f"https://api.greynoise.io/v3/community/{urllib.parse.quote(ip)}"
        raw = self._fetch(
            source_key="greynoise", target=ip, cache_key=f"greynoise:{ip}", url=url,
        )
        if not raw:
            return []
        try:
            doc = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return []
        if not isinstance(doc, dict):
            return []
        is_riot = bool(doc.get("riot"))
        is_noise = bool(doc.get("noise"))
        if not is_riot and not is_noise:
            return []
        if is_riot:
            cat = "benign_riot"
            conf = 0.95
        elif str(doc.get("classification") or "").lower() == "malicious":
            cat = "scanner_noise"
            conf = 0.85
        else:
            cat = "scanner_noise"
            conf = 0.80
        return [RawIOCRecord(
            feed_source="greynoise",
            ioc_value=ip,
            threat_category=cat,
            malware_family=None,
            first_seen=doc.get("last_seen"),
            last_seen=doc.get("last_seen"),
            confidence=conf,
            source_url=url,
            raw_payload=doc,
            excerpt={
                "feed": "greynoise",
                "ip": ip,
                "riot": is_riot,
                "noise": is_noise,
                "classification": doc.get("classification"),
                "name": doc.get("name"),
                "last_seen": doc.get("last_seen"),
            },
        )]

    # ---- 6. Ransomware.live API v2 ----------------------------------------

    def query_ransomware_live(self, selector: str) -> list[RawDarkwebMention]:
        self._assert_selector_allowed(selector)
        url = f"https://api.ransomware.live/v2/searchvictims/{urllib.parse.quote(selector)}"
        raw = self._fetch(
            source_key="ransomware_live", target=selector, cache_key=f"ransomware_live:{selector.lower()}", url=url,
        )
        if not raw:
            return []
        try:
            doc = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return []
        items = doc if isinstance(doc, list) else (doc.get("victims") or doc.get("data") or [])
        if not isinstance(items, list):
            return []
        mentions: list[RawDarkwebMention] = []
        for item in items[:15]:
            if not isinstance(item, dict):
                continue
            victim = str(item.get("victim") or item.get("post_title") or "")
            group = str(item.get("group") or item.get("group_name") or "") or None
            desc = str(item.get("description") or item.get("activity") or victim)
            website = str(item.get("website") or item.get("domain") or "")
            snippet = f"Victim: {victim}. Website: {website}. Group: {group or 'unknown'}. {desc}".strip()
            mentions.append(RawDarkwebMention(
                source="ransomware_live",
                selector_matched=selector,
                title=victim or selector,
                snippet=snippet[:1200],
                threat_actor=group,
                discovered_at=item.get("discovered") or item.get("published") or item.get("attackdate"),
                source_url=url,
                raw_payload=item,
            ))
        return mentions

    # ---- 7. Hudson Rock Cavalier OSINT API (Aggregate Counts Only) --------

    def query_hudson_rock(self, domain: str) -> Optional[RawInfostealerRecord]:
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={urllib.parse.quote(domain)}"
        raw = self._fetch(
            source_key="hudson_rock_cavalier", target=domain, cache_key=f"hudson_rock:{domain.lower()}", url=url,
        )
        if not raw:
            return None
        try:
            doc = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return None
        sanitized = sanitize_hudson_rock_payload(domain, doc)
        return RawInfostealerRecord(
            domain=domain,
            source="hudson_rock_cavalier",
            compromised_employees=sanitized["compromised_employees"],
            compromised_users=sanitized["compromised_users"],
            third_party_domains_count=sanitized["third_party_domains_count"],
            last_stealer_seen=sanitized["last_stealer_seen"],
            source_url=url,
            sanitized_payload=sanitized,
        )

    # ---- 8. Ahmia.fi Clearnet Tor Index (NEVER visits .onion) -------------

    def query_ahmia(self, selector: str) -> list[RawDarkwebMention]:
        self._assert_selector_allowed(selector)
        url = f"https://ahmia.fi/search/?q={urllib.parse.quote(selector)}"
        raw = self._fetch(
            source_key="ahmia", target=selector, cache_key=f"ahmia:{selector.lower()}", url=url,
            extra_headers={"Accept": "text/html,application/json"},
        )
        if not raw:
            return []
        parsed = parse_ahmia_results(raw, limit=self.config.max_ahmia_results)
        mentions: list[RawDarkwebMention] = []
        for item in parsed:
            mentions.append(RawDarkwebMention(
                source="ahmia_clearnet",
                selector_matched=selector,
                title=item.get("title") or selector,
                snippet=f"{item.get('title', '')} — {item.get('snippet', '')}".strip(" —")[:1200],
                threat_actor=None,
                discovered_at=item.get("discovered_at") or None,
                source_url=url,
                raw_payload={
                    "title": item.get("title", ""),
                    "snippet": item.get("snippet", "")[:600],
                    "onion_ref_metadata_only": item.get("onion_ref", "")[:200],
                },
            ))
        return mentions


_PROVIDER_REGISTRY: dict[str, type[CTIProvider]] = {
    "community": CommunityCTIProvider,
}


def register_cti_provider(name: str, cls: type[CTIProvider]) -> None:
    """Register a licensed commercial / CERT-In / ISAC STIX-TAXII CTIProvider implementation."""
    _PROVIDER_REGISTRY[name.strip().lower()] = cls


def build_cti_provider(
    conn: sqlite3.Connection,
    scan_id: str,
    config: Phase4Config,
    *,
    replay_mode: bool = False,
    guard: Optional[PolicyGuard] = None,
    extra_allowed_selectors: Iterable[str] = (),
    fixtures: Optional[dict[str, Any]] = None,
    http_call: Optional[HttpCall] = None,
) -> CTIProvider:
    cls = _PROVIDER_REGISTRY.get(config.provider_name, CommunityCTIProvider)
    return cls(
        conn, scan_id, config,
        replay_mode=replay_mode,
        guard=guard,
        extra_allowed_selectors=extra_allowed_selectors,
        fixtures=fixtures,
        http_call=http_call,
    )
