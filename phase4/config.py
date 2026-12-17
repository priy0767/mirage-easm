"""Phase 4 configuration, sources.yaml loader, token-bucket rate limiter, daily quotas & replay cache."""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from core.evidence_store import cache_payload, load_cached_payload, sha256_hex

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCES_PATH = PROJECT_ROOT / "config" / "sources.yaml"
DEFAULT_CACHE_DIR = PROJECT_ROOT / "data" / "replay_cache"

_FALLBACK_AUTH_ENV: dict[str, tuple[Optional[str], bool, Optional[str]]] = {
    # source_key: (env_var, required, header_name)
    "urlhaus": ("ABUSECH_AUTH_KEY", True, "Auth-Key"),
    "threatfox": ("ABUSECH_AUTH_KEY", True, "Auth-Key"),
    "otx": ("OTX_API_KEY", True, "X-OTX-API-KEY"),
    "abuseipdb": ("ABUSEIPDB_API_KEY", True, "Key"),
    "greynoise": ("GREYNOISE_API_KEY", False, "key"),
    "ransomware_live": ("RANSOMWARE_LIVE_API_KEY", False, "X-API-KEY"),
    "hudson_rock_cavalier": (None, False, None),
    "ahmia": (None, False, None),
}

_FALLBACK_QUOTAS: dict[str, Optional[int]] = {
    "urlhaus": 2000,
    "threatfox": 2000,
    "otx": 5000,
    "abuseipdb": 1000,
    "greynoise": 100,
    "ransomware_live": 500,
    "hudson_rock_cavalier": 1000,
    "ahmia": 200,
}

_FALLBACK_RATE_LIMITS: dict[str, tuple[float, float]] = {
    "urlhaus": (5.0, 1.0),
    "threatfox": (5.0, 1.0),
    "otx": (5.0, 1.0),
    "abuseipdb": (5.0, 0.5),
    "greynoise": (2.0, 0.1),
    "ransomware_live": (2.0, 0.2),
    "hudson_rock_cavalier": (10.0, 2.0),
    "ahmia": (1.0, 0.1),
}


def load_sources_yaml(path: Path = DEFAULT_SOURCES_PATH) -> dict[str, Any]:
    if not path.is_file():
        return {"defaults": {}, "sources": {}}
    try:
        import yaml  # type: ignore
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {"defaults": {}, "sources": {}}
    except ImportError:
        return {"defaults": {}, "sources": {}}


class TokenBucket:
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


class DailyQuotaGuard:
    """UTC per-day client-side quota counter honoring config/sources.yaml daily_quota limits."""

    def __init__(self) -> None:
        self._counts: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def allow(self, source_key: str, limit: Optional[int]) -> bool:
        if limit is None:
            return True
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        key = (day, source_key)
        with self._lock:
            used = self._counts.get(key, 0)
            if used >= limit:
                return False
            self._counts[key] = used + 1
            return True


class Phase4ReplayIndex:
    """Deterministic key -> SHA-256 index under replay_cache for 100% offline reproducible Phase 4 replay."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = Path(cache_dir)
        self.index_path = self.cache_dir / "phase4_replay_index.json"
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
class Phase4Config:
    cache_dir: Path = DEFAULT_CACHE_DIR
    sources_path: Path = DEFAULT_SOURCES_PATH
    provider_name: str = ""
    http_timeout_s: float = 15.0
    max_domains_ioc: int = 30
    max_ips_ioc: int = 25
    max_script_hashes: int = 30
    max_vendor_selectors: int = 12
    max_ahmia_results: int = 10
    infostealer_spike_threshold: int = 5
    enable_ai_triage: bool = True
    disable_rate_limit_sleep: bool = False
    user_agent: str = "Mirage-EASM/1.0 (passive-only; authorized AU Bank assessment)"
    sources_doc: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.cache_dir = Path(self.cache_dir)
        self.sources_path = Path(self.sources_path)
        if not self.provider_name:
            self.provider_name = os.environ.get("MIRAGE_CTI_PROVIDER", "community").strip().lower() or "community"
        if not self.sources_doc:
            self.sources_doc = load_sources_yaml(self.sources_path)
        defaults = self.sources_doc.get("defaults") or {}
        if defaults.get("user_agent"):
            self.user_agent = str(defaults["user_agent"])

    def auth_spec(self, source_key: str) -> tuple[Optional[str], bool, Optional[str]]:
        src = (self.sources_doc.get("sources") or {}).get(source_key) or {}
        auth = src.get("auth") or {}
        if auth:
            return auth.get("env"), bool(auth.get("required", False)), auth.get("header")
        return _FALLBACK_AUTH_ENV.get(source_key, (None, False, None))

    def api_key(self, source_key: str) -> Optional[str]:
        env_name, _, _ = self.auth_spec(source_key)
        if not env_name:
            return None
        val = os.environ.get(env_name)
        return val.strip() if isinstance(val, str) and val.strip() else None

    def daily_quota(self, source_key: str) -> Optional[int]:
        src = (self.sources_doc.get("sources") or {}).get(source_key) or {}
        if "daily_quota" in src:
            return src["daily_quota"]
        return _FALLBACK_QUOTAS.get(source_key)

    def bucket_for(self, source_key: str) -> TokenBucket:
        src = (self.sources_doc.get("sources") or {}).get(source_key) or {}
        rl = src.get("rate_limit")
        if isinstance(rl, dict):
            return TokenBucket(rl.get("capacity", 2.0), rl.get("refill_per_second", 0.5))
        cap, ref = _FALLBACK_RATE_LIMITS.get(source_key, (2.0, 0.5))
        return TokenBucket(cap, ref)
