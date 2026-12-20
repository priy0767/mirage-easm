"""Passive Web Intelligence Helpers — urlquery.net v2, OTX url_list & Wayback Raw Archived HTML.

Zero active packets sent to target infrastructure:
  * Layer A: urlquery.net Public API v2 (`URLQUERY_API_KEY`, header `x-apikey`)
  * Layer B: AlienVault OTX (`OTX_API_KEY`, header `X-OTX-API-KEY`) — `url_list` & `http_scans`
  * Layer C: Wayback Machine Raw Archived HTML (`id_` modifier, 0 API keys) — parses genuine
             `<script src="..." integrity="...">` SRI, CSP meta, iframes, forms, API paths & JS libs.
  * Helper:  `resolve_osv_cve_aliases` promotes real OSV.dev JS library advisories to CVE-YYYY-NNNN.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*?)>", re.IGNORECASE | re.DOTALL)
ATTR_RE = re.compile(r'([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))')
IFRAME_TAG_RE = re.compile(r"<iframe\b([^>]*?)>", re.IGNORECASE | re.DOTALL)
FORM_TAG_RE = re.compile(r"<form\b([^>]*?)>", re.IGNORECASE | re.DOTALL)
LINK_TAG_RE = re.compile(r"<link\b([^>]*?)>", re.IGNORECASE | re.DOTALL)
META_CSP_RE = re.compile(
    r'<meta[^>]+http-equiv\s*=\s*["\']?content-security-policy["\']?[^>]+content\s*=\s*(?:"([^"]+)"|\'([^\']+)\')',
    re.IGNORECASE,
)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
INLINE_API_RE = re.compile(
    r'["\']((?:https?://[a-zA-Z0-9._-]+)?(?:/api(?:/v\d+(?:\.\d+)?)?/[a-zA-Z0-9_./-]+|'
    r'/v\d+(?:\.\d+)?/[a-zA-Z0-9_./-]+|/graphql|/swagger(?:\.json)?|/openapi\.json|'
    r'/[a-zA-Z0-9_./-]+\.(?:asmx|svc)(?:\?wsdl)?|/oauth\d?/[a-zA-Z0-9_./-]+))["\']',
    re.IGNORECASE,
)
HTML_TECH_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"wp-content/|wp-includes/", re.I), "WordPress"),
    (re.compile(r"/etc\.clientlibs/|/content/dam/", re.I), "Adobe Experience Manager"),
    (re.compile(r"drupal\.js|sites/default/files", re.I), "Drupal"),
    (re.compile(r"__NEXT_DATA__|/_next/static/", re.I), "Next.js"),
    (re.compile(r"ng-version=|angular(\.min)?\.js", re.I), "Angular"),
    (re.compile(r"react-dom|data-reactroot", re.I), "React"),
    (re.compile(r"jquery[-.](\d+\.\d+(?:\.\d+)?)", re.I), "jQuery"),
    (re.compile(r"bootstrap[-.](\d+\.\d+(?:\.\d+)?)", re.I), "Bootstrap"),
    (re.compile(r"googletagmanager\.com/gtm\.js", re.I), "Google Tag Manager"),
    (re.compile(r"cloudflareinsights\.com|__cf_bm", re.I), "Cloudflare"),
    (re.compile(r"akamaihd\.net|akstat\.io", re.I), "Akamai"),
    (re.compile(r"salesforce\.com|force\.com", re.I), "Salesforce"),
]


def _req_bytes(url: str, *, timeout: float = 10.0, headers: Optional[dict[str, str]] = None) -> tuple[Optional[bytes], Optional[str], int]:
    hdrs = {"User-Agent": "Mirage-EASM-Passive/5.3 (Authorized Passive Security Research)"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(), None, int((time.perf_counter() - t0) * 1000)
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}", int((time.perf_counter() - t0) * 1000)
    except Exception as exc:
        return None, str(exc)[:120], int((time.perf_counter() - t0) * 1000)


def _req_json(url: str, *, timeout: float = 10.0, headers: Optional[dict[str, str]] = None) -> tuple[Optional[Any], Optional[str], int]:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    raw, err, ms = _req_bytes(url, timeout=timeout, headers=hdrs)
    if err or raw is None:
        return None, err, ms
    try:
        return json.loads(raw.decode("utf-8", errors="replace")), None, ms
    except Exception as exc:
        return None, f"JSON decode: {exc}", ms


def _attrs_dict(raw_attrs: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in ATTR_RE.finditer(raw_attrs or ""):
        k = m.group(1).lower()
        v = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
        out[k] = v.strip()
    return out


def _resolve_url(base_url: str, href: str) -> Optional[str]:
    h = (href or "").strip()
    if not h or h.startswith(("javascript:", "data:", "mailto:", "#")):
        return None
    if h.startswith("//"):
        return "https:" + h
    try:
        return urllib.parse.urljoin(base_url, h)
    except Exception:
        return None


def parse_archived_html_passive(
    html_text: str,
    *,
    base_url: str,
    own_apexes: set[str],
    header_csp: str = "",
) -> dict[str, Any]:
    """Deterministically parse raw archived HTML or Cloudflare rendered DOM into Mirage artifacts."""
    def _is_own(host: str) -> bool:
        hl = (host or "").lower().rstrip(".")
        return any(hl == ap or hl.endswith("." + ap) for ap in own_apexes)

    m_title = TITLE_RE.search(html_text)
    page_title = re.sub(r"\s+", " ", m_title.group(1)).strip()[:120] if m_title else None

    m_csp = META_CSP_RE.search(html_text)
    meta_csp = (m_csp.group(1) or m_csp.group(2) or "").strip() if m_csp else ""
    effective_csp = (header_csp + " " + meta_csp).strip()

    scripts: list[dict[str, Any]] = []
    seen_scripts: set[str] = set()
    vendors: list[tuple[str, str]] = []
    seen_vendors: set[tuple[str, str]] = set()
    apis: list[dict[str, Any]] = []
    seen_apis: set[str] = set()
    techs: list[tuple[str, Optional[str]]] = []
    seen_techs: set[str] = set()

    for m in SCRIPT_TAG_RE.finditer(html_text):
        attrs = _attrs_dict(m.group(1))
        src = attrs.get("src")
        if not src:
            continue
        full_u = _resolve_url(base_url, src)
        if not full_u or not full_u.startswith("http"):
            continue
        shost = (urllib.parse.urlparse(full_u).hostname or "").lower()
        has_sri = bool(attrs.get("integrity", "").strip().startswith(("sha256-", "sha384-", "sha512-")))
        csp_ok = bool(effective_csp and (shost in effective_csp or "strict-dynamic" in effective_csp))
        if shost and DOMAIN_RE.match(shost) and not _is_own(shost):
            if full_u not in seen_scripts:
                seen_scripts.add(full_u)
                scripts.append({"url": full_u[:240], "host": shost, "has_sri": has_sri, "csp_covered": csp_ok})
            if (shost, "script_src") not in seen_vendors:
                seen_vendors.add((shost, "script_src"))
                vendors.append((shost, "script_src"))
        elif full_u not in seen_scripts and any(k in full_u.lower() for k in ("jquery", "bootstrap", "angular", "react", "lodash", "moment", "axios", "vue")):
            seen_scripts.add(full_u)
            scripts.append({"url": full_u[:240], "host": shost, "has_sri": has_sri, "csp_covered": True, "first_party_lib": True})

    for regex, attr_name, anchor in [
        (IFRAME_TAG_RE, "src", "iframe_src"),
        (FORM_TAG_RE, "action", "form_action"),
        (LINK_TAG_RE, "href", "xhr_endpoint"),
    ]:
        for m in regex.finditer(html_text):
            attrs = _attrs_dict(m.group(1))
            val = attrs.get(attr_name)
            if not val:
                continue
            full_u = _resolve_url(base_url, val)
            if not full_u or not full_u.startswith("http"):
                continue
            host = (urllib.parse.urlparse(full_u).hostname or "").lower()
            if host and DOMAIN_RE.match(host) and not _is_own(host):
                if (host, anchor) not in seen_vendors:
                    seen_vendors.add((host, anchor))
                    vendors.append((host, anchor))

    for m in INLINE_API_RE.finditer(html_text):
        raw_p = m.group(1).strip()
        if raw_p.startswith("http"):
            pu = urllib.parse.urlparse(raw_p)
            if pu.hostname and not _is_own(pu.hostname):
                if DOMAIN_RE.match(pu.hostname.lower()) and (pu.hostname.lower(), "xhr_endpoint") not in seen_vendors:
                    seen_vendors.add((pu.hostname.lower(), "xhr_endpoint"))
                    vendors.append((pu.hostname.lower(), "xhr_endpoint"))
                continue
            path = pu.path[:120]
        else:
            path = raw_p.split("?")[0][:120]
        if path and len(path) > 4 and path not in seen_apis and not path.endswith((".png", ".jpg", ".svg", ".css", ".ico", ".woff2")):
            seen_apis.add(path)
            pl = path.lower()
            style = "graphql" if "graphql" in pl else ("soap" if (".asmx" in pl or ".svc" in pl or "wsdl" in pl) else "rest")
            auth = "OAuth / OIDC" if "oauth" in pl else ("Public Documentation" if ("swagger" in pl or "openapi" in pl) else "Passive / Unverified")
            apis.append({"route": path, "style": style, "auth_indicator": auth})
            if len(apis) >= 12:
                break

    for pat, tname in HTML_TECH_HINTS:
        mt = pat.search(html_text)
        if mt and tname.lower() not in seen_techs:
            seen_techs.add(tname.lower())
            ver = mt.group(1) if mt.lastindex and mt.group(1) and mt.group(1)[0].isdigit() else None
            techs.append((tname, ver))

    return {
        "page_title": page_title,
        "meta_csp": meta_csp,
        "scripts": scripts[:18],
        "vendors": vendors[:20],
        "apis": apis[:12],
        "technologies": techs[:15],
    }


def fetch_wayback_raw_html(apex: str, *, own_apexes: set[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "archive_url": None, "timestamp": None, "parsed": None, "error": None, "latency_ms": 0}
    t0 = time.perf_counter()
    for candidate in (f"https://www.{apex}/", f"https://{apex}/"):
        cdx_url = (
            f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(candidate)}"
            f"&output=json&fl=timestamp,original,statuscode,mimetype&filter=statuscode:200&filter=mimetype:text/html&limit=-3"
        )
        cdx_doc, cdx_err, _ = _req_json(cdx_url, timeout=9.0)
        if isinstance(cdx_doc, list) and len(cdx_doc) > 1:
            row = cdx_doc[-1]
            ts, orig = str(row[0]), str(row[1])
            arch_url = f"https://web.archive.org/web/{ts}id_/{orig}"
            raw_html, h_err, _ = _req_bytes(arch_url, timeout=12.0)
            if raw_html and not h_err and len(raw_html) > 300:
                html_txt = raw_html[:500_000].decode("utf-8", errors="replace")
                out["ok"] = True
                out["archive_url"] = arch_url
                out["timestamp"] = ts
                out["parsed"] = parse_archived_html_passive(html_txt, base_url=orig, own_apexes=own_apexes)
                out["latency_ms"] = int((time.perf_counter() - t0) * 1000)
                return out
            out["error"] = h_err or "empty archive body"
        else:
            out["error"] = cdx_err or "no HTML snapshot in Wayback"
    out["latency_ms"] = int((time.perf_counter() - t0) * 1000)
    return out


def fetch_urlquery_v2_passive_bundle(apex: str, *, api_key: str, own_apexes: set[str]) -> dict[str, Any]:
    hdrs = {"x-apikey": api_key}
    t0 = time.perf_counter()
    res: dict[str, Any] = {
        "ok": False, "technologies": [], "header_names": [], "headers_map": {},
        "third_parties": [], "scripts": [], "apis": [], "alerts": [],
        "screenshot_bytes": None, "report_id": None, "report_url": None,
        "page_title": None, "error": None, "latency_ms": 0,
    }
    def _is_own(host: str) -> bool:
        hl = (host or "").lower().rstrip(".")
        return any(hl == ap or hl.endswith("." + ap) for ap in own_apexes)

    for h_cand in (apex, f"www.{apex}"):
        hp_url = f"https://api.urlquery.net/public/v2/hosts/{urllib.parse.quote(h_cand)}"
        hp_doc, hp_err, _ = _req_json(hp_url, timeout=8.0, headers=hdrs)
        if isinstance(hp_doc, dict):
            data = hp_doc.get("data") if isinstance(hp_doc.get("data"), dict) else hp_doc
            if isinstance(data, dict) and data:
                res["ok"] = True
                for t in (data.get("technologies") or data.get("tech") or [])[:15]:
                    if isinstance(t, str) and t.strip():
                        res["technologies"].append((t.strip(), None))
                    elif isinstance(t, dict) and (t.get("name") or t.get("technology")):
                        res["technologies"].append((str(t.get("name") or t.get("technology")), t.get("version")))
                for hn in (data.get("response_headers") or data.get("headers") or [])[:40]:
                    if isinstance(hn, str):
                        res["header_names"].append(hn.lower())
                    elif isinstance(hn, dict) and hn.get("name"):
                        res["header_names"].append(str(hn["name"]).lower())
                break
        elif hp_err and not res["error"]:
            res["error"] = hp_err

    rel_url = f"https://api.urlquery.net/public/v2/hosts/{urllib.parse.quote(apex)}/relations?limit=25"
    rel_doc, _rel_err, _ = _req_json(rel_url, timeout=8.0, headers=hdrs)
    if isinstance(rel_doc, dict):
        rdata = rel_doc.get("data") if isinstance(rel_doc.get("data"), dict) else rel_doc
        items = rdata.get("items") or rdata.get("relations") or (rdata if isinstance(rdata, list) else [])
        for it in (items or [])[:25]:
            if not isinstance(it, dict):
                continue
            target_h = str(it.get("target") or it.get("to") or it.get("host") or it.get("domain") or "").lower().strip(".")
            rtype = str(it.get("type") or it.get("relation") or "").lower()
            if target_h and DOMAIN_RE.match(target_h) and not _is_own(target_h):
                anchor = "script_src" if "script" in rtype else ("http_redirect" if "redirect" in rtype else ("iframe_src" if "iframe" in rtype else "xhr_endpoint"))
                res["third_parties"].append((target_h, anchor))

    srch_url = f"https://api.urlquery.net/public/v2/reports/search?query={urllib.parse.quote(f'url.domain:{apex}')}&limit=6"
    srch_doc, srch_err, _ = _req_json(srch_url, timeout=9.0, headers=hdrs)
    if isinstance(srch_doc, dict):
        sdata = srch_doc.get("data") if isinstance(srch_doc.get("data"), dict) else {}
        reports = sdata.get("items") or srch_doc.get("reports") or srch_doc.get("results") or []
        if reports:
            res["ok"] = True
            for rep in reports[:5]:
                verdict = str(rep.get("verdict") or (rep.get("detection") or {}).get("verdict") or "").lower()
                if any(k in verdict for k in ("malicious", "phishing", "suspicious", "alert")):
                    res["alerts"].append({"url": str(rep.get("url") or apex)[:140], "verdict": verdict, "report_id": rep.get("report_id") or rep.get("id")})
            first = reports[0]
            rid = str(first.get("report_id") or first.get("id") or "")
            if rid:
                res["report_id"] = rid
                rep_url = f"https://api.urlquery.net/public/v2/reports/{urllib.parse.quote(rid)}"
                res["report_url"] = rep_url
                full_doc, _ferr, _ = _req_json(rep_url, timeout=10.0, headers=hdrs)
                if isinstance(full_doc, dict):
                    fdata = full_doc.get("data") if isinstance(full_doc.get("data"), dict) else full_doc
                    res["page_title"] = str(fdata.get("title") or (fdata.get("page") or {}).get("title") or "")[:120] or None
                    for hobj in (fdata.get("hosts") or [])[:25]:
                        if isinstance(hobj, dict):
                            hdom = str(hobj.get("host") or hobj.get("fqdn") or hobj.get("domain") or "").lower().strip(".")
                            if hdom and DOMAIN_RE.match(hdom) and not _is_own(hdom):
                                res["third_parties"].append((hdom, "xhr_endpoint"))
                            for t in (hobj.get("technologies") or [])[:10]:
                                if isinstance(t, str):
                                    res["technologies"].append((t, None))
                                elif isinstance(t, dict) and t.get("name"):
                                    res["technologies"].append((str(t["name"]), t.get("version")))
                    txns = fdata.get("http") or fdata.get("transactions") or fdata.get("requests") or []
                    if isinstance(txns, list):
                        for idx, tx in enumerate(txns[:120]):
                            if not isinstance(tx, dict):
                                continue
                            req_u = str(tx.get("url") or (tx.get("request") or {}).get("url") or "")
                            resp_obj = tx.get("response") if isinstance(tx.get("response"), dict) else tx
                            mime = str(resp_obj.get("mime_type") or resp_obj.get("mimeType") or resp_obj.get("content_type") or "").lower()
                            rhdrs = resp_obj.get("headers") or {}
                            if idx == 0 and isinstance(rhdrs, dict):
                                res["headers_map"] = {str(k).lower(): str(v) for k, v in rhdrs.items()}
                            if req_u.startswith("http"):
                                host = (urllib.parse.urlparse(req_u).hostname or "").lower()
                                path = urllib.parse.urlparse(req_u).path[:120]
                                if ("javascript" in mime or path.lower().endswith(".js")) and host and not _is_own(host):
                                    res["scripts"].append({"url": req_u[:240], "host": host, "has_sri": False, "csp_covered": bool(res["headers_map"].get("content-security-policy"))})
                                if host and _is_own(host) and path and (("/api" in path.lower()) or ("application/json" in mime) or (".asmx" in path.lower()) or ("/graphql" in path.lower())):
                                    st = "graphql" if "graphql" in path.lower() else ("soap" if ".asmx" in path.lower() else "rest")
                                    res["apis"].append({"route": path, "style": st, "auth_indicator": "Passive / Unverified"})
                shot_bytes, s_err, _ = _req_bytes(f"https://api.urlquery.net/public/v2/reports/{urllib.parse.quote(rid)}/screenshot", timeout=8.0, headers=hdrs)
                if shot_bytes and not s_err and len(shot_bytes) > 500:
                    res["screenshot_bytes"] = shot_bytes
    elif srch_err and not res["error"]:
        res["error"] = srch_err
    res["latency_ms"] = int((time.perf_counter() - t0) * 1000)
    return res


def fetch_otx_passive_urls_and_http(apex: str, *, api_key: str, own_apexes: set[str]) -> dict[str, Any]:
    hdrs = {"X-OTX-API-KEY": api_key} if api_key else {}
    t0 = time.perf_counter()
    res: dict[str, Any] = {"ok": False, "apis": [], "scripts": [], "technologies": [], "subdomains": [], "source_url": "", "latency_ms": 0}
    seen_routes: set[str] = set()
    seen_js: set[str] = set()

    u_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(apex)}/url_list?limit=80&page=1"
    res["source_url"] = u_url
    doc, err, _ = _req_json(u_url, timeout=9.0, headers=hdrs)
    if isinstance(doc, dict) and isinstance(doc.get("url_list"), list):
        res["ok"] = True
        for item in doc["url_list"][:80]:
            u = str(item.get("url") or "")
            if not u.startswith("http"):
                continue
            pu = urllib.parse.urlparse(u)
            host = (pu.hostname or "").lower()
            path = pu.path[:120]
            if host and host.endswith(apex) and DOMAIN_RE.match(host) and host not in res["subdomains"]:
                res["subdomains"].append(host)
            pl = path.lower()
            is_api_host = host.startswith(("api.", "apigw.", "apis.", "gateway.", "graphql.", "openbanking.", "oauth.", "sso."))
            if (is_api_host and path and not pl.endswith((".png", ".jpg", ".css", ".ico", ".svg"))) or any(k in pl for k in ("/api", "/v1/", "/v2/", "/v3/", "/graphql", "/swagger", "/openapi", ".asmx", ".svc", "/soap", "/rest/", "/oauth", "/services/", "/webapi", ".json")):
                if path not in seen_routes and len(res["apis"]) < 14:
                    seen_routes.add(path)
                    st = "graphql" if "graphql" in pl else ("soap" if (".asmx" in pl or ".svc" in pl or "/soap" in pl) else "rest")
                    auth = "OAuth / OIDC" if "oauth" in pl else ("Public Documentation" if ("swagger" in pl or "openapi" in pl) else "Passive / Unverified")
                    res["apis"].append({"host": host or apex, "route": path, "style": st, "auth_indicator": auth})
            if pl.endswith(".js") and u not in seen_js and len(res["scripts"]) < 12:
                seen_js.add(u)
                res["scripts"].append({"host": host or apex, "url": u[:240], "has_sri": False, "csp_covered": False})

    hs_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(apex)}/http_scans"
    hdoc, _herr, _ = _req_json(hs_url, timeout=7.0, headers=hdrs)
    if isinstance(hdoc, dict) and isinstance(hdoc.get("data"), list):
        res["ok"] = True
        for row in hdoc["data"][:20]:
            k = str(row.get("key") or "").lower()
            v = str(row.get("value") or "").strip()
            if v and ("server" in k or "powered" in k or "generator" in k):
                res["technologies"].append((v[:60], None))

    res["latency_ms"] = int((time.perf_counter() - t0) * 1000)
    return res


def resolve_osv_cve_aliases(vuln_ids: list[str], *, max_lookups: int = 6) -> list[str]:
    cves: list[str] = []
    for vid in vuln_ids:
        v = str(vid).upper().strip()
        if v.startswith("CVE-") and v not in cves:
            cves.append(v)
    non_cve = [str(v).strip() for v in vuln_ids if not str(v).upper().startswith(("CVE-", "MAL-"))]
    for vid in non_cve[:max_lookups]:
        doc, _err, _ = _req_json(f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vid)}", timeout=6.0)
        if isinstance(doc, dict):
            for alias in (doc.get("aliases") or []):
                al = str(alias).upper().strip()
                if al.startswith("CVE-") and al not in cves:
                    cves.append(al)
    return cves[:10]
