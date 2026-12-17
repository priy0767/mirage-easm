"""core/identity.py — canonical asset identity (Phase 0 §3).

    asset_id = SHA256(scope_id + ":" + entity_type + ":" + canonical_key)[:16]

Everything that can become a primary key is normalized *first*, so the same
host spelled ``AU.Bank.In.``, ``au.bank.in:443`` or ``https://au.bank.in/`` always
yields one ``asset_id`` and cross-apex duplicates (``au.bank.in`` vs ``aubank.in``)
never collapse into one row.

Normalization rules
-------------------
* Hostnames: lowercase, Punycode (IDNA), trailing dots stripped, default ports
  (``:80`` / ``:443``) stripped, userinfo / path / query ignored. IP literals are
  returned in their compressed canonical form.
* URLs (``url_endpoint``): scheme + normalized host + non-default port + path.
  Credentials, query-less fragments and default ports are dropped.
* ``cert``: SHA-256 fingerprint, lowercase hex, separators removed.
* ``script``: SHA-256 content hash if given one, otherwise the normalized URL.
* ``vendor``: normalized hostname — pass the vendor *apex* (Phase 3 decides it).

Pure standard library; no network access.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Iterable, NamedTuple, Optional
from urllib.parse import urlsplit

ENTITY_TYPES: tuple[str, ...] = ("fqdn", "ip", "url_endpoint", "cert", "vendor", "script")

# Seed apexes from target_policy.json (primary first, legacy second). Callers that
# have a loaded policy should pass its apexes explicitly via ``known_apexes``.
BANK_APEXES: tuple[str, ...] = ("au.bank.in", "aubank.in")

DEFAULT_PORTS = frozenset({80, 443})
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SCOPE_ID = re.compile(r"^[a-z0-9][a-z0-9_\-]*$")
_MAX_HOST_LEN = 253

# Registry-style suffixes made of two labels. ``bank.in`` matters here: it is the
# IDRBT-managed zone, so ``au.bank.in`` is a registrable apex, not a subdomain of ``bank.in``.
# This is a deliberately small heuristic; Phase 3 can swap in ``tldextract`` for vendor apexes.
_TWO_LABEL_SUFFIXES = frozenset(
    {
        "bank.in", "co.in", "net.in", "org.in", "gov.in", "nic.in", "ac.in", "edu.in",
        "res.in", "firm.in", "gen.in", "ind.in",
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "net.au", "org.au", "gov.au", "edu.au",
        "co.jp", "co.nz", "co.za", "com.br", "com.cn", "com.sg", "com.hk", "com.tr",
    }
)


class IdentityError(ValueError):
    """Base class for all normalization failures."""


class InvalidHostnameError(IdentityError):
    """The value cannot be interpreted as a hostname / IP / host:port / URL."""


class InvalidEntityError(IdentityError):
    """The value is not a valid canonical key for the requested entity type."""


class AssetIdentity(NamedTuple):
    asset_id: str
    scope_id: str
    entity_type: str
    canonical_key: str
    apex_domain: Optional[str]


# --------------------------------------------------------------------------- hosts


def _normalize_host_label(host: str) -> str:
    """Normalize an already-extracted host (no port, no brackets)."""
    host = host.strip().rstrip(".").lower()
    if not host:
        raise InvalidHostnameError("empty hostname")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:  # empty label, label > 63 chars, bad codepoints...
        raise InvalidHostnameError(f"invalid hostname {host!r}: {exc}") from exc
    ascii_host = ascii_host.rstrip(".").lower()
    if not ascii_host or len(ascii_host) > _MAX_HOST_LEN:
        raise InvalidHostnameError(f"invalid hostname length: {host!r}")
    return ascii_host


def _reject_unsafe(raw: str) -> str:
    if not isinstance(raw, str):
        raise InvalidHostnameError(f"expected str, got {type(raw).__name__}")
    s = raw.strip()
    if not s:
        raise InvalidHostnameError("empty value")
    if "\\" in s or any(ch.isspace() or ord(ch) < 32 for ch in s):
        raise InvalidHostnameError(f"whitespace, control or backslash characters are not allowed: {raw!r}")
    return s


def split_host_port(raw: str) -> tuple[str, Optional[int]]:
    """Return ``(normalized_host, port)`` for a host, ``host:port``, or URL.

    ``port`` is ``None`` when absent or equal to a default (80 / 443).
    Raises :class:`InvalidHostnameError` for anything that is not host-shaped
    (including free text such as ``"AU Small Finance Bank"``).
    """
    s = _reject_unsafe(raw)
    probe = s if ("://" in s or s.startswith("//")) else "//" + s
    try:
        parts = urlsplit(probe)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise InvalidHostnameError(f"cannot parse host from {raw!r}: {exc}") from exc
    if not host:
        raise InvalidHostnameError(f"no host found in {raw!r}")
    norm = _normalize_host_label(host)
    if port in DEFAULT_PORTS:
        port = None
    return norm, port


def _format_host_port(host: str, port: Optional[int]) -> str:
    shown = f"[{host}]" if ":" in host else host
    return f"{shown}:{port}" if port else shown


def normalize_hostname(raw: str, *, keep_nondefault_port: bool = False) -> str:
    """Lowercase Punycode hostname without trailing dot or default port.

    >>> normalize_hostname("AU.Bank.In.:443")
    'au.bank.in'
    >>> normalize_hostname("https://BÜCHER.example/x", keep_nondefault_port=True)
    'xn--bcher-kva.example'
    """
    host, port = split_host_port(raw)
    return _format_host_port(host, port) if keep_nondefault_port else host


def normalize_ip(raw: str) -> str:
    try:
        return str(ipaddress.ip_address(_reject_unsafe(raw).strip("[]")))
    except (ValueError, IdentityError) as exc:
        raise InvalidEntityError(f"not an IP address: {raw!r}") from exc


def is_wildcard(host: str) -> bool:
    return host.startswith("*.")


def strip_wildcard(host: str) -> str:
    """``*.au.bank.in`` -> ``au.bank.in`` (CT SANs); leaves other hosts untouched."""
    return host[2:] if is_wildcard(host) else host


def is_under(host: str, apex: str) -> bool:
    """True if ``host`` is ``apex`` or a subdomain of it (both already normalized)."""
    return host == apex or host.endswith("." + apex)


def registered_domain(host: str) -> str:
    """Heuristic registrable domain (eTLD+1) for a normalized hostname."""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def apex_for_host(host: str, known_apexes: Iterable[str] = BANK_APEXES) -> Optional[str]:
    """Return the apex a normalized host belongs to, or ``None`` for IP literals.

    Seed apexes win (longest match); everything else falls back to
    :func:`registered_domain`.
    """
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    host = strip_wildcard(host)
    matches = [a for a in (normalize_hostname(x) for x in known_apexes) if is_under(host, a)]
    if matches:
        return max(matches, key=len)
    return registered_domain(host)


# --------------------------------------------------------------------------- URLs


def normalize_url(raw: str) -> str:
    """Canonical ``scheme://host[:port]/path[?query]`` — credentials & fragment removed."""
    s = _reject_unsafe(raw)
    if "://" not in s:
        s = "https://" + s.lstrip("/")
    try:
        parts = urlsplit(s)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise InvalidEntityError(f"invalid URL {raw!r}: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidEntityError(f"unsupported URL scheme {scheme!r} in {raw!r}")
    if not host:
        raise InvalidEntityError(f"URL has no host: {raw!r}")
    norm_host = _normalize_host_label(host)
    if port == (80 if scheme == "http" else 443):
        port = None
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{_format_host_port(norm_host, port)}{path}{query}"


# --------------------------------------------------------------------------- keys


def _normalize_sha256(raw: str) -> str:
    cleaned = raw.strip().lower().replace(":", "").replace(" ", "")
    if not _HEX64.match(cleaned):
        raise InvalidEntityError("expected a SHA-256 value (64 hex characters)")
    return cleaned


def canonical_key_for(entity_type: str, raw_key: str) -> str:
    """Normalize ``raw_key`` for ``entity_type``. Idempotent: f(f(x)) == f(x)."""
    if entity_type not in ENTITY_TYPES:
        raise InvalidEntityError(f"unknown entity_type {entity_type!r}; expected one of {ENTITY_TYPES}")
    if entity_type in ("fqdn", "vendor"):
        return normalize_hostname(raw_key)
    if entity_type == "ip":
        return normalize_ip(raw_key)
    if entity_type == "url_endpoint":
        return normalize_url(raw_key)
    if entity_type == "cert":
        return _normalize_sha256(raw_key)
    # script: content hash when known, otherwise the URL it was loaded from
    candidate = raw_key.strip().lower().replace(":", "")
    if _HEX64.match(candidate):
        return candidate
    return normalize_url(raw_key)


def make_asset_id(scope_id: str, entity_type: str, canonical_key: str, *, normalize: bool = True) -> str:
    """Deterministic 16-hex-char primary key per Phase 0 §3.

    ``normalize=True`` (default) runs :func:`canonical_key_for` first so callers
    cannot accidentally mint two ids for one entity. Pass ``normalize=False`` only
    for keys that were already canonicalized.
    """
    if not isinstance(scope_id, str) or not _SCOPE_ID.match(scope_id):
        raise IdentityError(f"invalid scope_id {scope_id!r} (lowercase letters, digits, '_' and '-' only)")
    if entity_type not in ENTITY_TYPES:
        raise InvalidEntityError(f"unknown entity_type {entity_type!r}; expected one of {ENTITY_TYPES}")
    if normalize:
        key = canonical_key_for(entity_type, canonical_key)
    else:
        key = canonical_key.strip()
        if not key:
            raise InvalidEntityError("canonical_key must not be empty")
    digest = hashlib.sha256(f"{scope_id}:{entity_type}:{key}".encode("utf-8")).hexdigest()
    return digest[:16]


def apex_domain_for(entity_type: str, canonical_key: str, known_apexes: Iterable[str] = BANK_APEXES) -> Optional[str]:
    """Apex to store in ``assets.apex_domain`` for an already-canonical key."""
    if entity_type in ("fqdn", "vendor"):
        return apex_for_host(canonical_key, known_apexes)
    if entity_type in ("url_endpoint", "script") and "://" in canonical_key:
        return apex_for_host(split_host_port(canonical_key)[0], known_apexes)
    return None


def identify_asset(
    scope_id: str,
    entity_type: str,
    raw_key: str,
    *,
    known_apexes: Iterable[str] = BANK_APEXES,
) -> AssetIdentity:
    """One-call helper for collectors: normalize, hash and tag the apex."""
    key = canonical_key_for(entity_type, raw_key)
    return AssetIdentity(
        asset_id=make_asset_id(scope_id, entity_type, key, normalize=False),
        scope_id=scope_id,
        entity_type=entity_type,
        canonical_key=key,
        apex_domain=apex_domain_for(entity_type, key, known_apexes),
    )
