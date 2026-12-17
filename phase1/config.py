"""Phase 1 configuration, sources.yaml loader, token-bucket rate limiter, and cloud CIDR tables."""
from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from core.evidence_store import cache_payload, load_cached_payload, sha256_hex

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCES_PATH = PROJECT_ROOT / "config" / "sources.yaml"
DEFAULT_CACHE_DIR = PROJECT_ROOT / "data" / "replay_cache"

CLOUD_CIDR_CATALOG: dict[str, tuple[str, ...]] = {
    "Cloudflare": (
        "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
        "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
        "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
        "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
    ),
    "Akamai": (
        "23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14",
        "23.192.0.0/11", "104.64.0.0/10", "184.24.0.0/13",
        "184.50.0.0/15", "184.84.0.0/14",
    ),
    "AWS": (
        "3.0.0.0/9", "13.32.0.0/15", "13.126.0.0/15", "13.232.0.0/14",
        "15.206.0.0/15", "18.60.0.0/14", "35.154.0.0/16",
        "52.66.0.0/16", "52.84.0.0/15", "54.182.0.0/16",
        "65.0.0.0/14", "99.84.0.0/16", "143.204.0.0/16",
    ),
    "Azure": (
        "13.64.0.0/11", "20.0.0.0/11", "20.36.0.0/14", "20.40.0.0/13",
        "20.192.0.0/10", "40.64.0.0/10", "52.132.0.0/14",
        "52.160.0.0/11", "104.40.0.0/13", "104.208.0.0/13",
    ),
    "GCP": (
        "34.64.0.0/10", "34.128.0.0/10", "35.184.0.0/13",
        "35.192.0.0/12", "35.208.0.0/12", "35.224.0.0/12",
        "35.240.0.0/13",
    ),
    "Fastly": (
        "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24",
        "151.101.0.0/16", "199.232.0.0/16",
    ),
}

_COMPILED_CIDRS: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = [
    (provider, ipaddress.ip_network(cidr))
    for provider, cidrs in CLOUD_CIDR_CATALOG.items()
    for cidr in cidrs
]

DANGLING_CNAME_PROVIDERS: dict[str, tuple[str, ...]] = {
    "AWS S3 / ElasticBeanstalk": (".s3.amazonaws.com", ".s3-website", ".elasticbeanstalk.com"),
    "Azure App Service / TrafficManager": (".azurewebsites.net", ".cloudapp.net", ".trafficmanager.net", ".blob.core.windows.net"),
    "GitHub Pages": (".github.io",),
    "Heroku": (".herokuapp.com", ".herokudns.com"),
    "Fastly": (".fastly.net",),
    "Pantheon": (".pantheonsite.io",),
    "Shopify": (".myshopify.com",),
    "Zendesk": (".zendesk.com",),
    "Netlify / Vercel": (".netlify.app", ".vercel.app", ".cname.vercel-dns.com"),
}

ENTERPRISE_CDN_ASN_KEYWORDS = (
    "cloudflare", "akamai", "fastly", "imperva", "incapsula",
    "amazon", "aws", "microsoft", "azure", "google", "tata communications", "bharti airtel",
)


def classify_ip_cloud(ip: str) -> Optional[str]:
    """Return cloud/CDN provider name for an IP via static CIDR matching, or None."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for provider, net in _COMPILED_CIDRS:
        if addr.version == net.version and addr in net:
            return provider
    return None


def match_dangling_cname_provider(cname_target: str) -> Optional[str]:
    """Return provider label if a CNAME target matches a takeover-prone SaaS/cloud suffix."""
    low = cname_target.rstrip(".").lower()
    for provider, suffixes in DANGLING_CNAME_PROVIDERS.items():
        if any(low.endswith(s) or s in low for s in suffixes):
            return provider
    return None


def load_sources_yaml(path: Path = DEFAULT_SOURCES_PATH) -> dict[str, Any]:
    """Load config/sources.yaml cleanly (falls back to minimal defaults if PyYAML is absent)."""
    if not path.is_file():
        return {"defaults": {}, "sources": {}}
    try:
        import yaml  # type: ignore
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {"defaults": {}, "sources": {}}
    except ImportError:
        return {"defaults": {}, "sources": {}}


class TokenBucket:
    """Thread-safe token bucket honoring sources.yaml rate_limit entries."""

    def __init__(self, capacity: float, refill_per_second: float) -> None:
        self.capacity = max(1.0, float(capacity))
        self.refill = max(0.001, float(refill_per_second))
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, *, sleep_fn=time.sleep) -> None:
        with self._lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.refill)
            self.updated = now
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return
            wait_s = (1.0 - self.tokens) / self.refill
            self.tokens = 0.0
            self.updated = now + wait_s
        if wait_s > 0:
            sleep_fn(wait_s)


class ReplayIndex:
    """Maps deterministic passive request keys -> content-addressed replay_cache SHA-256 hashes."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = Path(cache_dir)
        self.index_path = self.cache_dir / "phase1_replay_index.json"
        self._entries: dict[str, dict[str, Any]] = {}
        if self.index_path.is_file():
            try:
                raw = json.loads(self.index_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self._entries = raw
            except (OSError, ValueError):
                self._entries = {}

    def put(self, key: str, payload: bytes, *, meta: Optional[dict[str, Any]] = None) -> str:
        cache_payload(self.cache_dir, payload)
        sha = sha256_hex(payload)
        self._entries[key] = {"sha256": sha, "meta": meta or {}}
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.index_path.write_text(json.dumps(self._entries, indent=2, sort_keys=True), encoding="utf-8")
        return sha

    def get(self, key: str) -> Optional[tuple[bytes, dict[str, Any]]]:
        entry = self._entries.get(key)
        if not entry:
            return None
        try:
            data = load_cached_payload(self.cache_dir, entry["sha256"])
        except Exception:
            return None
        return data, dict(entry.get("meta") or {})


@dataclass
class Phase1Config:
    """Runtime settings for Phase 1 passive discovery."""

    cache_dir: Path = DEFAULT_CACHE_DIR
    sources_path: Path = DEFAULT_SOURCES_PATH
    max_subdomains: int = 80
    max_urlscan_results: int = 25
    max_urlquery_reports: int = 15
    max_wayback_rows: int = 200
    max_dns_hosts: int = 80
    max_ip_lookups: int = 40
    http_timeout_s: float = 15.0
    dns_timeout_s: float = 4.0
    dns_resolvers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
    enable_tier3_slm: bool = True
    enable_screenshots: bool = True
    bbot_jsonl_path: Optional[Path] = None
    user_agent: str = "Mirage-EASM/1.0 (passive-only; authorized AU Bank assessment)"
    extra_seed_domains: tuple[str, ...] = ()
    disable_rate_limit_sleep: bool = False
    sources_doc: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.cache_dir = Path(self.cache_dir)
        self.sources_path = Path(self.sources_path)
        if not self.sources_doc:
            self.sources_doc = load_sources_yaml(self.sources_path)
        defaults = self.sources_doc.get("defaults") or {}
        if defaults.get("user_agent"):
            self.user_agent = str(defaults["user_agent"])
        dns_cfg = (self.sources_doc.get("sources") or {}).get("dnspython") or {}
        if dns_cfg.get("resolvers"):
            self.dns_resolvers = tuple(str(r) for r in dns_cfg["resolvers"])

    def api_key(self, source_key: str) -> Optional[str]:
        src = (self.sources_doc.get("sources") or {}).get(source_key) or {}
        env_name = (src.get("auth") or {}).get("env")
        if not env_name:
            fallback_envs = {
                "urlquery": "URLQUERY_API_KEY",
                "urlscan": "URLSCAN_API_KEY",
                "certspotter": "CERTSPOTTER_API_KEY",
            }
            env_name = fallback_envs.get(source_key)
        val = os.environ.get(env_name) if env_name else None
        return val.strip() if isinstance(val, str) and val.strip() else None

    def bucket_for(self, source_key: str) -> TokenBucket:
        src = (self.sources_doc.get("sources") or {}).get(source_key) or {}
        default_rl = {"capacity": 2, "refill_per_second": 0.5} if source_key == "urlquery" else {"capacity": 5, "refill_per_second": 2.0}
        rl = src.get("rate_limit") or default_rl
        return TokenBucket(rl.get("capacity", 5), rl.get("refill_per_second", 2.0))


def bbot_passive_preset_yaml(seeds: list[str]) -> str:
    """Return the reviewed strictly passive BBOT preset YAML required by Phase1.md."""
    targets = "\n".join(f"  - {s}" for s in seeds)
    return (
        "# Mirage Phase 1 — Reviewed Strictly Passive BBOT Preset\n"
        "# Enforces passive-only subdomain discovery; excludes active/loud/invasive/download.\n"
        "description: Mirage strictly passive bank subdomain enumeration\n"
        "targets:\n"
        f"{targets}\n"
        "flags:\n"
        "  - subdomain-enum\n"
        "require_flags:\n"
        "  - passive\n"
        "exclude_flags:\n"
        "  - active\n"
        "  - loud\n"
        "  - invasive\n"
        "  - download\n"
        "config:\n"
        "  dns:\n"
        "    minimal: true\n"
        "  web:\n"
        "    http_timeout: 0\n"
    )
