"""Stage 1a — runtime dependencies from ARCHIVED URLScan artifacts in the replay cache (no network).

Input contract: Phase 1 evidence rows with source_group='urlscan_render' whose cached raw payload is
either a URLScan result-API JSON document or a saved DOM (source_url containing /dom/<uuid>).
"""
from __future__ import annotations

import base64
import json
import re
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import urljoin, urlsplit

from core.evidence_store import EvidenceError, load_cached_payload
from core.identity import IdentityError, normalize_hostname, normalize_url
from phase3.model import Observation, ScriptSighting, under_any, vendor_domain

_AUTH_HINT = re.compile(r"(^|[./_-])(login|auth|sso|oauth|saml|idp|signin)([./_-]|$)", re.I)
_URL_IN_JS = re.compile(r"""["'`](https://[a-z0-9.-]+\.[a-z]{2,}(?:/[^"'`\s\\]*)?)["'`]""", re.I)
_SENSITIVE = re.compile(r"""type\s*=\s*["']?password|cardnumber|card[-_]number|\bcvv\b|\botp\b|input\[type=""", re.I)
_SENDS = re.compile(r"sendBeacon|XMLHttpRequest|\bfetch\s*\(|new\s+Image\b|WebSocket")


def host_of(url: Optional[str]) -> Optional[str]:
    try:
        host = urlsplit(url or "").hostname
        return normalize_hostname(host) if host else None
    except (ValueError, IdentityError):
        return None


def clean_url(url: str) -> Optional[str]:
    """Canonical URL without query (cache busters would hide hash drift)."""
    try:
        return normalize_url(url.split("?", 1)[0]) if url.startswith(("http://", "https://")) else None
    except IdentityError:
        return None


def js_urls(body: str) -> set[str]:
    return set(_URL_IN_JS.findall(body))


def form_access_suspected(body: str) -> bool:
    return bool(_SENSITIVE.search(body) and _SENDS.search(body))


class _Dom(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: dict[str, str] = {}
        self.forms: list[str] = []
        self.iframes: list[str] = []
        self._base = ""

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self._base = a["href"]
        elif tag == "script" and a.get("src"):
            self.scripts[urljoin(self._base, a["src"])] = a.get("integrity", "")
        elif tag == "form" and a.get("action"):
            self.forms.append(urljoin(self._base, a["action"]))
        elif tag == "iframe" and a.get("src"):
            self.iframes.append(urljoin(self._base, a["src"]))


def csp_covers(headers: Optional[dict], script_url: str, page_host: str, sha256: Optional[str]) -> Optional[int]:
    """1 = allowlisted by an enforced, restrictive CSP; 0 = no such allowlisting; None = cannot be determined."""
    if not headers:
        return None
    value = next((v for k, v in headers.items() if k.lower() == "content-security-policy"), None)
    if value is None:
        return 0
    verdicts = []
    for policy in re.split(r"[\n,]", str(value)):
        directives = {}
        for part in policy.split(";"):
            words = part.split()
            if words:
                directives.setdefault(words[0].lower(), words[1:])
        sources = next((directives[d] for d in ("script-src-elem", "script-src", "default-src") if d in directives), None)
        if sources is None:
            continue
        lowered = [s.lower() for s in sources]
        if sha256 and f"'sha256-{base64.b64encode(bytes.fromhex(sha256)).decode()}'".lower() in lowered:
            verdicts.append(1)
        elif "'strict-dynamic'" in lowered:
            verdicts.append(None)       # trust propagates by nonce/hash; not decidable from headers
        elif any(s in ("*", "https:", "http:") for s in lowered):
            verdicts.append(0)
        else:
            host = host_of(script_url) or ""
            ok = False
            for s in lowered:
                if s == "'self'":
                    ok |= host == page_host
                elif not s.startswith("'"):
                    pat = s.split("://")[-1].split("/")[0].split(":")[0]
                    ok |= host.endswith(pat[1:]) if pat.startswith("*.") else host == pat
            verdicts.append(1 if ok else 0)
    if 1 in verdicts:
        return 1                        # any one enforced policy that blocks other origins restricts loading
    return None if None in verdicts else 0


def _requests(result: dict):
    """Flatten data.requests[] in order, expanding redirect chains."""
    for entry in (result.get("data") or {}).get("requests") or []:
        for hop in entry.get("requests") or [entry.get("request") or {}]:
            yield hop, entry.get("response") or {}


def _initiator_url(req: dict) -> Optional[str]:
    init = req.get("initiator") or {}
    if init.get("url"):
        return init["url"]
    stack = init.get("stack")
    while stack:
        for frame in stack.get("callFrames") or []:
            if frame.get("url"):
                return frame["url"]
        stack = stack.get("parent")
    return None


class Extraction:
    def __init__(self) -> None:
        self.observations: list[Observation] = []
        self.scripts: list[ScriptSighting] = []
        self.doms: dict[str, list[tuple[str, str]]] = {}      # bank host -> [(evidence_id, html)]
        self.skipped = {"cache_miss": 0, "not_bank_origin": 0, "origin_not_in_inventory": 0, "unparsed": 0}


def extract(conn, scan_ids, cache_dir, apexes, assets_by_host: dict) -> Extraction:
    out = Extraction()
    marks = ",".join("?" * len(scan_ids))
    rows = conn.execute(
        f"SELECT * FROM evidence WHERE scan_id IN ({marks}) AND source_group='urlscan_render' "
        f"ORDER BY COALESCE(source_observed_at, collected_at), evidence_id", list(scan_ids)).fetchall()
    results, doms = [], {}
    for row in rows:
        try:
            raw = load_cached_payload(cache_dir, row["raw_payload_sha256"]).decode("utf-8", "replace")
        except EvidenceError:
            out.skipped["cache_miss"] += 1
            continue
        dom_match = re.search(r"/dom/([0-9a-f-]+)", row["source_url"] or "", re.I)
        if dom_match:
            doms[dom_match.group(1)] = (row, raw)
            continue
        try:
            doc = json.loads(raw)
            assert isinstance(doc.get("data", {}).get("requests"), list)
        except (ValueError, AssertionError, AttributeError):
            out.skipped["unparsed"] += 1
            continue
        results.append((row, doc))
    for row, doc in results:
        _one_result(out, row, doc, doms.get((doc.get("task") or {}).get("uuid")), apexes, assets_by_host)
    return out


def _one_result(out, row, doc, dom_pair, apexes, assets_by_host) -> None:
    task = doc.get("task") or {}
    reqs = list(_requests(doc))
    if not reqs:
        return
    entry_url = task.get("url") or (reqs[0][0].get("request") or {}).get("url")
    entry = host_of(entry_url if "://" in str(entry_url) else f"https://{entry_url}")
    if not entry or not under_any(entry, apexes):
        out.skipped["not_bank_origin"] += 1
        return
    asset = assets_by_host.get(entry)
    if asset is None:
        out.skipped["origin_not_in_inventory"] += 1
        return
    seen_at = task.get("time") or row["source_observed_at"] or row["collected_at"]
    eid = row["evidence_id"]
    dom = _Dom()
    if dom_pair:
        dom._base = entry_url if "://" in entry_url else f"https://{entry_url}/"
        dom.feed(dom_pair[1])
        out.doms.setdefault(entry, []).append((dom_pair[0]["evidence_id"], dom_pair[1]))
    sri = {clean_url(u): v for u, v in dom.scripts.items()}

    def obs(host, anchor, chain, kind, **kw):
        if under_any(host, apexes):
            return
        kw.setdefault("observed_at", seen_at)
        out.observations.append(Observation(host, anchor, asset["asset_id"], tuple(chain), kw.pop("evidence_id", eid),
                                            "urlscan_render", kind=kind, **kw))

    main_frame = reqs[0][0].get("frameId")
    frames: dict[str, str] = {}                # child frame -> document host
    headers = None                             # response headers of the bank document
    sightings: dict[str, ScriptSighting] = {}
    for req, resp in reqs:
        url = (req.get("request") or {}).get("url") or ""
        host = host_of(url)
        if not host or not url.startswith(("http://", "https://")):
            continue
        rtype = req.get("type") or resp.get("type") or ""
        method = (req.get("request") or {}).get("method", "GET")
        frame = req.get("frameId")
        document = host_of(req.get("documentURL")) or entry
        inner = resp.get("response") or {}
        if rtype == "Document" and frame == main_frame:
            prev = host_of((req.get("redirectResponse") or {}).get("url"))
            if under_any(host, apexes):
                if (inner.get("status") or 200) < 300 and inner.get("headers"):
                    headers = inner["headers"]
            elif prev and under_any(prev, apexes):
                kind = "authentication" if _AUTH_HINT.search(url.split("?")[0]) else "api_call"
                obs(host, "http_redirect", [prev, host], kind)
            elif method == "POST" and under_any(host_of(_initiator_url(req)) or "", apexes):
                obs(host, "form_action", [entry, host], "data_flow")
            continue
        if frame and main_frame and frame != main_frame:
            if rtype == "Document":
                frames[frame] = host
                obs(host, "iframe_src", [entry, host], "data_flow")
            elif frame in frames and vendor_domain(host) != vendor_domain(frames[frame]) and rtype in ("Script", "XHR", "Fetch"):
                parent = frames[frame]
                obs(host, "iframe_src", [entry, parent, host], "script_execution" if rtype == "Script" else "data_flow",
                    tier=4, src_host=parent)
            continue
        if not under_any(document, apexes):
            # the main page left the bank (hosted login/checkout): these are that vendor's own dependencies
            if rtype in ("Script", "XHR", "Fetch") and vendor_domain(host) != vendor_domain(document):
                obs(host, "http_redirect", [entry, document, host],
                    "script_execution" if rtype == "Script" else "api_call", tier=4, src_host=document)
            continue
        if rtype not in ("Script", "XHR", "Fetch"):
            continue                           # images, fonts, styles are not dependencies we track
        parent = sightings.get(clean_url(_initiator_url(req) or "") or "")
        parent_host = host_of(parent.url) if parent else None
        nested = bool(parent and parent.third_party and vendor_domain(parent_host) != vendor_domain(host))
        if parent and not under_any(host, apexes):
            parent.contacted.add(vendor_domain(host))
        chain = [entry] + ([parent.url] if parent else []) + [host]
        extra = {"tier": 4, "src_host": parent_host} if nested else {}
        if rtype == "Script":
            surl = clean_url(url)
            if not surl:
                continue
            sha = str(resp.get("hash") or "").lower()
            sha = sha if re.fullmatch(r"[0-9a-f]{64}", sha) else None
            sightings[surl] = ScriptSighting(
                asset["asset_id"], surl, eid, seen_at, sha,
                (1 if sri[surl] else 0) if surl in sri else None,
                csp_covers(headers, surl, entry, sha), not under_any(host, apexes),
                parent.url if parent else None)
            obs(host, "script_src", chain, "script_execution", script_url=surl, **extra)
        else:
            obs(host, "xhr_endpoint", chain, "api_call", **extra)
            if method in ("POST", "PUT", "PATCH"):
                obs(host, "xhr_endpoint", chain, "data_flow", **extra)
    out.scripts.extend(sightings.values())
    if dom_pair:
        for kind, urls, anchor in (("data_flow", dom.forms, "form_action"), ("data_flow", dom.iframes, "iframe_src")):
            for url in urls:
                host = host_of(url)
                if host:
                    obs(host, anchor, [entry, host], kind, evidence_id=dom_pair[0]["evidence_id"])
