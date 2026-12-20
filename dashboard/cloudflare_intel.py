"""Secure Cloudflare URL Scanner v2 & Cloudflare Radar API Integration for Mirage EASM.

Token & Environment Variable Mapping (loaded from `.env`, NEVER logged or stored in SQLite):
  * `MIRAGE_URL_SCANNER` (or `CLOUDFLARE_URL_SCANNER_TOKEN`) — Account > URL Scanner Read + Edit
  * `CLOUDFLARE_ACCOUNT_ID` — 32-char Cloudflare Account ID from dash.cloudflare.com/<ACCOUNT_ID>/...
  * `MIRAGE_RADAR` (or `CLOUDFLARE_RADAR_TOKEN`) — Account > Radar Read (no Account ID needed)

Strict Passive-First Compliance (AU Bank Hackathon Guardrails #1 & #2):
  * By default, `fetch_cloudflare_urlscanner_bundle` uses ONLY passive read endpoints:
      - `GET /client/v4/accounts/{account_id}/urlscanner/v2/search`
      - `GET /client/v4/accounts/{account_id}/urlscanner/v2/result/{scan_id}`
      - `GET /client/v4/accounts/{account_id}/urlscanner/v2/dom/{scan_id}`
      - `GET /client/v4/accounts/{account_id}/urlscanner/v2/screenshots/{scan_id}.png`
  * Active submission (`POST /urlscanner/v2/scan`) is isolated in `submit_cloudflare_url_scan()`
    and is NEVER called automatically during `passive_readonly` scans unless explicitly authorized.
  * `fetch_cloudflare_radar_bundle` calls ONLY 100% passive global Internet telemetry endpoints:
      - `GET /client/v4/radar/entities/ip`
      - `GET /client/v4/radar/ranking/domain/{domain}`
      - `GET /client/v4/radar/bgp/hijacks/events`
      - `GET /client/v4/radar/bgp/leaks/events`
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from dashboard.passive_web_intel import DOMAIN_RE, parse_archived_html_passive

CF_API_BASE = "https://api.cloudflare.com/client/v4"
API_PATH_RE = re.compile(
    r"(/api(?:/v\d+(?:\.\d+)?)?/[a-zA-Z0-9_./-]+|/v\d+(?:\.\d+)?/[a-zA-Z0-9_./-]+|"
    r"/graphql|/swagger(?:\.json|/ui)?|/openapi\.json|/api-docs|"
    r"/[a-zA-Z0-9_./-]+\.(?:asmx|svc)(?:\?wsdl)?|/soap/[a-zA-Z0-9_./-]+|/oauth\d?/[a-zA-Z0-9_./-]+)",
    re.IGNORECASE,
)


def get_cf_url_scanner_token() -> str:
    return (os.environ.get("MIRAGE_URL_SCANNER") or os.environ.get("CLOUDFLARE_URL_SCANNER_TOKEN") or "").strip()


def get_cf_radar_token() -> str:
    return (os.environ.get("MIRAGE_RADAR") or os.environ.get("CLOUDFLARE_RADAR_TOKEN") or "").strip()


def get_cf_account_id() -> str:
    return (os.environ.get("CLOUDFLARE_ACCOUNT_ID") or os.environ.get("CF_ACCOUNT_ID") or "").strip()


def _cf_request(
    path: str,
    *,
    token: str,
    method: str = "GET",
    json_body: Optional[dict[str, Any]] = None,
    timeout: float = 10.0,
) -> tuple[Optional[bytes], Optional[str], int, int]:
    """Perform an authenticated Cloudflare API request; never leaks the bearer token in error strings."""
    url = path if path.startswith("http") else (CF_API_BASE + path)
    headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": "Mirage-EASM-Passive/5.3",
    }
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(), None, resp.status, int((time.perf_counter() - t0) * 1000)
    except urllib.error.HTTPError as exc:
        ms = int((time.perf_counter() - t0) * 1000)
        retry_after = exc.headers.get("retry-after") if exc.headers else None
        msg = f"HTTP {exc.code}" + (f" (retry-after {retry_after}s)" if retry_after else "")
        return None, msg, exc.code, ms
    except Exception as exc:
        return None, str(exc)[:120], 0, int((time.perf_counter() - t0) * 1000)


def _cf_get_json(path: str, *, token: str, timeout: float = 10.0) -> tuple[Optional[Any], Optional[str], int]:
    raw, err, _status, ms = _cf_request(path, token=token, method="GET", timeout=timeout)
    if err or raw is None:
        return None, err, ms
    try:
        return json.loads(raw.decode("utf-8", errors="replace")), None, ms
    except Exception as exc:
        return None, f"JSON decode: {exc}", ms


def parse_cloudflare_scan_result(
    doc: dict[str, Any],
    *,
    apex: str,
    own_apexes: set[str],
    dom_html: Optional[str] = None,
) -> dict[str, Any]:
    """Normalize a Cloudflare URL Scanner v2 `/result/{scan_id}` JSON (+ optional DOM) into Mirage artifacts."""
    def _is_own(host: str) -> bool:
        hl = (host or "").lower().rstrip(".")
        return any(hl == ap or hl.endswith("." + ap) for ap in own_apexes)

    # Cloudflare wraps some endpoints in `{"result": ...}`; URL Scanner v2 returns top-level `{data, lists, meta, page, task, verdicts}`
    root = doc.get("result") if (isinstance(doc.get("result"), dict) and "data" not in doc and "lists" not in doc) else doc
    page = root.get("page") or {}
    task = root.get("task") or {}
    meta = root.get("meta") or {}
    lists = root.get("lists") or {}
    data = root.get("data") or {}
    verdicts = root.get("verdicts") or {}

    technologies: list[tuple[str, Optional[str]]] = []
    seen_tech: set[str] = set()
    wappa = ((meta.get("processors") or {}).get("wappa") or {}).get("data") or meta.get("technologies") or []
    for w in wappa[:20]:
        if isinstance(w, dict):
            name = str(w.get("app") or w.get("name") or "").strip()
            ver = str(w.get("version")).strip() if w.get("version") else None
        else:
            name, ver = str(w).strip(), None
        if name and name.lower() not in seen_tech:
            seen_tech.add(name.lower())
            technologies.append((name[:60], ver[:32] if ver else None))
    if page.get("server") and str(page["server"]).lower() not in seen_tech:
        technologies.append((str(page["server"])[:60], None))

    third_parties: list[tuple[str, str]] = []
    seen_tp: set[str] = set()
    for d in (lists.get("domains") or [])[:35]:
        dl = str(d).lower().strip(".")
        if DOMAIN_RE.match(dl) and not _is_own(dl) and dl not in seen_tp:
            seen_tp.add(dl)
            third_parties.append((dl, "xhr_endpoint"))

    headers_map: dict[str, str] = {}
    scripts: list[dict[str, Any]] = []
    seen_sc: set[str] = set()
    apis: list[dict[str, Any]] = []
    seen_api: set[str] = set()

    reqs = data.get("requests") or []
    main_csp = ""
    if reqs and isinstance(reqs[0], dict):
        first_resp = (reqs[0].get("response") or {}).get("response") or reqs[0].get("response") or {}
        first_hdrs = first_resp.get("headers") or {}
        if isinstance(first_hdrs, dict):
            headers_map = {str(k).lower(): str(v) for k, v in first_hdrs.items()}
            main_csp = headers_map.get("content-security-policy", "")

    for ritem in reqs[:160]:
        if not isinstance(ritem, dict):
            continue
        req_obj = (ritem.get("request") or {}).get("request") or ritem.get("request") or {}
        resp_obj = (ritem.get("response") or {}).get("response") or ritem.get("response") or {}
        rurl = str(req_obj.get("url") or "")
        mime = str(resp_obj.get("mimeType") or resp_obj.get("mime_type") or "").lower()
        req_hdrs = {str(k).lower(): str(v) for k, v in (req_obj.get("headers") or {}).items()} if isinstance(req_obj.get("headers"), dict) else {}
        resp_hdrs = {str(k).lower(): str(v) for k, v in (resp_obj.get("headers") or {}).items()} if isinstance(resp_obj.get("headers"), dict) else {}

        if not rurl.startswith("http"):
            continue
        pu = urllib.parse.urlparse(rurl)
        shost = (pu.hostname or "").lower()
        path = pu.path[:120]

        if shost and _is_own(shost) and path and path != "/":
            if API_PATH_RE.search(rurl) or "application/json" in mime:
                if path not in seen_api and len(apis) < 14:
                    seen_api.add(path)
                    auth_ind = "Unauthenticated / Public"
                    if "authorization" in req_hdrs or "www-authenticate" in resp_hdrs:
                        auth_ind = "Bearer / JWT"
                    elif "x-api-key" in req_hdrs or "apikey" in rurl.lower():
                        auth_ind = "API-Key Header"
                    elif "cookie" in req_hdrs or "set-cookie" in resp_hdrs:
                        auth_ind = "Session / Cookie"
                    pl = path.lower()
                    style = "graphql" if "graphql" in pl else ("soap" if (".asmx" in pl or ".svc" in pl or "/soap" in pl) else "rest")
                    apis.append({"route": path, "style": style, "auth_indicator": auth_ind})

        if ("javascript" in mime or path.lower().endswith(".js")) and shost and not _is_own(shost):
            if rurl not in seen_sc and len(scripts) < 18:
                seen_sc.add(rurl)
                sha_h = (ritem.get("response") or {}).get("hash") if isinstance(ritem.get("response"), dict) else None
                csp_ok = bool(main_csp and (shost in main_csp or "strict-dynamic" in main_csp))
                scripts.append({"url": rurl[:240], "host": shost, "sha256": str(sha_h) if sha_h else None, "has_sri": False, "csp_covered": csp_ok})

    # If rendered DOM HTML was fetched, parse genuine `<script integrity="...">` SRI, iframes, forms & inline APIs!
    if dom_html and len(dom_html) > 100:
        base_u = str(page.get("url") or task.get("url") or f"https://{apex}/")
        dom_parsed = parse_archived_html_passive(dom_html, base_url=base_u, own_apexes=own_apexes, header_csp=main_csp)
        sri_by_url = {s["url"]: s["has_sri"] for s in dom_parsed["scripts"]}
        for sc in scripts:
            if sc["url"] in sri_by_url:
                sc["has_sri"] = bool(sri_by_url[sc["url"]])
        for sc in dom_parsed["scripts"]:
            if sc["url"] not in seen_sc and len(scripts) < 20:
                seen_sc.add(sc["url"])
                scripts.append(sc)
        for vdom, anch in dom_parsed["vendors"]:
            if vdom not in seen_tp:
                seen_tp.add(vdom)
                third_parties.append((vdom, anch))
        for ep in dom_parsed["apis"]:
            if ep["route"] not in seen_api and len(apis) < 16:
                seen_api.add(ep["route"])
                apis.append(ep)
        for tname, tver in dom_parsed["technologies"]:
            if tname.lower() not in seen_tech:
                seen_tech.add(tname.lower())
                technologies.append((tname, tver))

    overall_v = verdicts.get("overall") if isinstance(verdicts.get("overall"), dict) else verdicts
    is_malicious = bool(overall_v.get("malicious")) if isinstance(overall_v, dict) else False

    return {
        "page_title": str(page.get("title") or apex)[:120],
        "page_domain": str(page.get("domain") or apex).lower(),
        "page_status": page.get("status"),
        "scanned_at": task.get("time"),
        "malicious": is_malicious,
        "technologies": technologies,
        "headers_map": headers_map,
        "third_parties": third_parties,
        "scripts": scripts,
        "apis": apis,
    }


def fetch_cloudflare_urlscanner_bundle(
    apex: str,
    *,
    token: str,
    account_id: str,
    own_apexes: set[str],
) -> dict[str, Any]:
    """100% passive Cloudflare URL Scanner v2 lookup: Search -> Full Result -> Rendered DOM -> PNG Screenshot."""
    t0 = time.perf_counter()
    out: dict[str, Any] = {
        "ok": False, "scan_uuid": None, "result_url": None, "parsed": None,
        "screenshot_bytes": None, "search_count": 0, "error": None, "latency_ms": 0,
    }
    if not token:
        out["error"] = "MIRAGE_URL_SCANNER token not configured"
        return out
    if not account_id:
        out["error"] = "CLOUDFLARE_ACCOUNT_ID not set in .env"
        return out

    # 1. Passive ElasticSearch lookup (`GET /accounts/{account_id}/urlscanner/v2/search`)
    results: list[dict[str, Any]] = []
    last_err: Optional[str] = None
    for q_expr in (f'page.domain:"{apex}"', f"domain:{apex}"):
        s_path = f"/accounts/{urllib.parse.quote(account_id)}/urlscanner/v2/search?q={urllib.parse.quote(q_expr)}&size=8"
        doc, err, _ms = _cf_get_json(s_path, token=token, timeout=10.0)
        if err:
            last_err = err
            continue
        if isinstance(doc, dict):
            cand = doc.get("results") or (doc.get("result") or {}).get("tasks") or []
            if isinstance(cand, list) and cand:
                results = cand
                break

    if not results:
        out["error"] = last_err or f"no cached Cloudflare URL scans for {apex}"
        out["latency_ms"] = int((time.perf_counter() - t0) * 1000)
        return out

    out["search_count"] = len(results)
    # Pick the richest HTTP 200 capture if status is present
    results.sort(
        key=lambda r: (
            1 if str((r.get("page") or {}).get("status", "")) == "200" else 0,
            int(((r.get("stats") or {}).get("requests") or 0)),
        ),
        reverse=True,
    )
    chosen = results[0]
    scan_uuid = str(chosen.get("_id") or chosen.get("uuid") or (chosen.get("task") or {}).get("uuid") or "")
    if not scan_uuid:
        out["error"] = "scan UUID missing in search response"
        out["latency_ms"] = int((time.perf_counter() - t0) * 1000)
        return out

    out["scan_uuid"] = scan_uuid
    res_path = f"/accounts/{urllib.parse.quote(account_id)}/urlscanner/v2/result/{urllib.parse.quote(scan_uuid)}"
    out["result_url"] = CF_API_BASE + res_path

    # 2. Fetch Full Result JSON
    full_doc, r_err, _ = _cf_get_json(res_path, token=token, timeout=12.0)
    if r_err or not isinstance(full_doc, dict):
        out["error"] = r_err or "empty scan result"
        out["latency_ms"] = int((time.perf_counter() - t0) * 1000)
        return out

    # 3. Fetch Rendered DOM HTML (real <script integrity="..."> SRI verification!)
    dom_path = f"/accounts/{urllib.parse.quote(account_id)}/urlscanner/v2/dom/{urllib.parse.quote(scan_uuid)}"
    dom_bytes, dom_err, _st, _ = _cf_request(dom_path, token=token, method="GET", timeout=10.0)
    dom_html = dom_bytes[:500_000].decode("utf-8", errors="replace") if (dom_bytes and not dom_err) else None

    # 4. Fetch Binary PNG Screenshot (for real Pillow DCT pHash/dHash!)
    shot_path = f"/accounts/{urllib.parse.quote(account_id)}/urlscanner/v2/screenshots/{urllib.parse.quote(scan_uuid)}.png"
    shot_bytes, shot_err, _st2, _ = _cf_request(shot_path, token=token, method="GET", timeout=10.0)
    if shot_bytes and not shot_err and len(shot_bytes) > 500:
        out["screenshot_bytes"] = shot_bytes

    out["ok"] = True
    out["parsed"] = parse_cloudflare_scan_result(full_doc, apex=apex, own_apexes=own_apexes, dom_html=dom_html)
    out["latency_ms"] = int((time.perf_counter() - t0) * 1000)
    return out


def submit_cloudflare_url_scan(
    url: str,
    *,
    token: str,
    account_id: str,
    visibility: str = "Public",
) -> dict[str, Any]:
    """Guarded active scan submission (`POST /accounts/{account_id}/urlscanner/v2/scan`).

    NOTE: This triggers Cloudflare's headless browser to visit `url`, so Mirage NEVER calls it
    automatically in `passive_readonly` scans. Free plan supports `visibility='Public'` (1/10s,
    5,000/month); `Unlisted` requires Self-serve or Enterprise.
    """
    if not token or not account_id:
        return {"ok": False, "error": "MIRAGE_URL_SCANNER and CLOUDFLARE_ACCOUNT_ID required"}
    path = f"/accounts/{urllib.parse.quote(account_id)}/urlscanner/v2/scan"
    raw, err, status, ms = _cf_request(path, token=token, method="POST", json_body={"url": url, "visibility": visibility}, timeout=12.0)
    if err or raw is None:
        return {"ok": False, "status": status, "error": err, "latency_ms": ms}
    doc = json.loads(raw.decode("utf-8", errors="replace"))
    return {"ok": True, "status": status, "uuid": doc.get("uuid"), "visibility": doc.get("visibility"), "result_api": doc.get("api"), "latency_ms": ms}


# -----------------------------------------------------------------------------
# Cloudflare Radar API (100% Passive Global ASN, Domain Rank & BGP Anomaly Intel)
# -----------------------------------------------------------------------------

def fetch_cloudflare_radar_bundle(
    *,
    apexes: list[str],
    ips: list[str],
    token: str,
) -> dict[str, Any]:
    """Query 100% passive Cloudflare Radar telemetry: IP->ASN, Domain Ranking, BGP Hijacks & Leaks."""
    t0 = time.perf_counter()
    out: dict[str, Any] = {
        "ok": False,
        "ip_entities": [],      # [{ip, asn, asn_name, asn_org, location, country}]
        "domain_ranks": [],     # [{domain, bucket, rank, top_locations}]
        "bgp_hijacks": [],      # [{asn, event_id, confidence, hijacker_asn, prefixes}]
        "bgp_leaks": [],        # [{asn, event_id, leak_asn, leak_count, prefix_count}]
        "unique_asns": [],
        "error": None,
        "latency_ms": 0,
    }
    if not token:
        out["error"] = "MIRAGE_RADAR token not configured"
        return out

    seen_asns: set[int] = set()

    # 1. IP -> Authoritative ASN & Geolocation (`GET /radar/entities/ip?ip=...`)
    for ip in ips[:6]:
        doc, err, _ = _cf_get_json(f"/radar/entities/ip?ip={urllib.parse.quote(ip)}", token=token, timeout=7.0)
        if isinstance(doc, dict) and doc.get("success") is not False:
            ip_obj = ((doc.get("result") or {}).get("ip")) if isinstance(doc.get("result"), dict) else None
            if isinstance(ip_obj, dict) and ip_obj.get("asn"):
                out["ok"] = True
                asn_str = str(ip_obj["asn"]).lstrip("ASas")
                out["ip_entities"].append({
                    "ip": ip,
                    "asn": f"AS{asn_str}",
                    "asn_num": int(asn_str) if asn_str.isdigit() else None,
                    "asn_name": ip_obj.get("asnName"),
                    "asn_org": ip_obj.get("asnOrgName"),
                    "location": ip_obj.get("locationName"),
                    "country": ip_obj.get("location"),
                })
                if asn_str.isdigit():
                    seen_asns.add(int(asn_str))
        elif err and not out["error"]:
            out["error"] = err

    # 2. Domain Global Popularity Bucket (`GET /radar/ranking/domain/{domain}`)
    for ap in apexes[:2]:
        doc, _err, _ = _cf_get_json(f"/radar/ranking/domain/{urllib.parse.quote(ap)}", token=token, timeout=7.0)
        if isinstance(doc, dict) and isinstance(doc.get("result"), dict):
            details = doc["result"].get("details_0") or {}
            if details:
                out["ok"] = True
                out["domain_ranks"].append({
                    "domain": ap,
                    "bucket": details.get("bucket"),
                    "rank": details.get("rank"),
                    "top_locations": [loc.get("locationCode") for loc in (details.get("top_locations") or [])[:5] if isinstance(loc, dict)],
                })

    # 3. BGP Hijack & Route Leak Anomaly Detection on Observed ASNs (last 30 days)
    out["unique_asns"] = sorted(seen_asns)
    for asn_num in sorted(seen_asns)[:3]:
        h_doc, _herr, _ = _cf_get_json(f"/radar/bgp/hijacks/events?involvedAsn={asn_num}&dateRange=30d&minConfidence=4&per_page=5", token=token, timeout=8.0)
        if isinstance(h_doc, dict) and isinstance(h_doc.get("result"), dict):
            for ev in (h_doc["result"].get("events") or [])[:4]:
                out["ok"] = True
                out["bgp_hijacks"].append({
                    "asn": f"AS{asn_num}",
                    "event_id": ev.get("id"),
                    "confidence": ev.get("confidence_score"),
                    "hijacker_asn": ev.get("hijacker_asn"),
                    "victim_asns": ev.get("victim_asns") or [],
                    "prefixes": (ev.get("prefixes") or [])[:5],
                    "min_ts": ev.get("min_ts"),
                })

        l_doc, _lerr, _ = _cf_get_json(f"/radar/bgp/leaks/events?involvedAsn={asn_num}&dateRange=30d&per_page=5", token=token, timeout=8.0)
        if isinstance(l_doc, dict) and isinstance(l_doc.get("result"), dict):
            for ev in (l_doc["result"].get("events") or [])[:4]:
                out["ok"] = True
                out["bgp_leaks"].append({
                    "asn": f"AS{asn_num}",
                    "event_id": ev.get("id"),
                    "leak_asn": ev.get("leak_asn"),
                    "leak_count": ev.get("leak_count"),
                    "prefix_count": ev.get("prefix_count"),
                    "detected_ts": ev.get("detected_ts"),
                })

    out["latency_ms"] = int((time.perf_counter() - t0) * 1000)
    return out
