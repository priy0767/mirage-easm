"""Workstream D: Real Open-Source Supply Chain, Malicious Packages (MAL-*) & License Risk Intel.

Queries two free, authoritative, passive APIs (zero active packets to target):
  1. OSV.dev Batch API (`POST https://api.osv.dev/v1/querybatch`) — returns real CVEs,
     GHSAs, and OpenSSF `MAL-*` malicious package advisories.
  2. Google deps.dev API v3 (`GET https://api.deps.dev/v3/systems/{sys}/packages/{pkg}...`) —
     returns real SPDX licenses, latest/default version, deprecation status, and resolved
     transitive dependency trees (`:dependencies`).
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

# Common client-side & server-side OSS package patterns observed passively in URLScan scripts / Wappalyzer
CDN_LIB_RE = re.compile(
    r"(?:cdnjs\.cloudflare\.com/ajax/libs/|cdn\.jsdelivr\.net/npm/|unpkg\.com/|ajax\.googleapis\.com/ajax/libs/)"
    r"(@?[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)?)[/@](\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9.]+)?)",
    re.IGNORECASE,
)
SCRIPT_VER_RE = re.compile(
    r"/(jquery|bootstrap|lodash|moment|axios|react|react-dom|vue|angular|angularjs|chart\.js|d3|gsap|swiper|slick|dompurify|handlebars|underscore|highlight\.js|crypto-js|datatables)"
    r"[-.@](\d+\.\d+(?:\.\d+)?)",
    re.IGNORECASE,
)

WAPPA_TO_NPM: dict[str, tuple[str, str]] = {
    "jquery": ("npm", "jquery"),
    "jquery ui": ("npm", "jquery-ui"),
    "jquery migrate": ("npm", "jquery-migrate"),
    "bootstrap": ("npm", "bootstrap"),
    "react": ("npm", "react"),
    "next.js": ("npm", "next"),
    "vue.js": ("npm", "vue"),
    "angular": ("npm", "@angular/core"),
    "angularjs": ("npm", "angular"),
    "lodash": ("npm", "lodash"),
    "moment.js": ("npm", "moment"),
    "axios": ("npm", "axios"),
    "core-js": ("npm", "core-js"),
    "swiper": ("npm", "swiper"),
    "gsap": ("npm", "gsap"),
    "chart.js": ("npm", "chart.js"),
    "d3": ("npm", "d3"),
    "handlebars": ("npm", "handlebars"),
    "dompurify": ("npm", "dompurify"),
    "express": ("npm", "express"),
    "webpack": ("npm", "webpack"),
    "tailwind css": ("npm", "tailwindcss"),
    "slick": ("npm", "slick-carousel"),
    "select2": ("npm", "select2"),
    "owl carousel": ("npm", "owl.carousel"),
}

HIGH_RISK_LICENSES = ("AGPL", "GPL", "SSPL", "BSL", "BUSL", "CPAL", "EUPL")
MEDIUM_RISK_LICENSES = ("LGPL", "MPL", "EPL", "CDDL", "CC-BY-SA")
LOW_RISK_LICENSES = ("MIT", "APACHE-2.0", "BSD", "ISC", "0BSD", "UNLICENSE", "CC0", "ZLIB", "WTFPL")


def classify_spdx_license_risk(licenses: list[str]) -> tuple[str, str]:
    """Return (primary_spdx, risk_tier) where risk_tier in LOW | MEDIUM | HIGH_COPYLEFT | UNKNOWN."""
    cleaned = [str(x).strip() for x in (licenses or []) if str(x).strip() and str(x).strip().lower() != "non-standard"]
    if not cleaned:
        return "UNKNOWN", "UNKNOWN"
    joined = ", ".join(cleaned[:3])
    upper = joined.upper()
    if any(tok in upper for tok in HIGH_RISK_LICENSES):
        return joined, "HIGH_COPYLEFT"
    if any(tok in upper for tok in MEDIUM_RISK_LICENSES):
        return joined, "MEDIUM"
    if any(tok in upper for tok in LOW_RISK_LICENSES):
        return joined, "LOW"
    return joined, "MEDIUM"


def extract_oss_candidates(
    *,
    wappalyzer_rows: list[tuple[str, str, Optional[str], str]],
    script_rows: list[tuple[str, str, Optional[str], bool, bool, str]],
    tech_rows: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    """Extract unique (ecosystem, package_name, version, source, evidence_id) OSS candidates passively."""
    seen: dict[tuple[str, str], dict[str, Any]] = {}

    def _add(eco: str, pkg: str, ver: Optional[str], src: str, ev_id: str, origin: str = "") -> None:
        key = (eco.lower(), pkg.lower())
        existing = seen.get(key)
        if existing is None or (not existing.get("version") and ver):
            seen[key] = {
                "ecosystem": eco,
                "package_name": pkg,
                "version": ver,
                "detection_source": src,
                "evidence_id": ev_id,
                "origin": origin,
            }

    for origin, app_name, ver, ev_id in wappalyzer_rows:
        mapped = WAPPA_TO_NPM.get(app_name.strip().lower())
        if mapped:
            _add(mapped[0], mapped[1], str(ver).strip() if ver else None, "wappalyzer_urlscan", ev_id, origin)

    for origin, surl, _sha, _sri, _csp, ev_id in script_rows:
        m_cdn = CDN_LIB_RE.search(surl)
        if m_cdn:
            pkg = m_cdn.group(1).strip("/").lower()
            ver = m_cdn.group(2).strip()
            _add("npm", pkg, ver, "urlscan_script_cdn", ev_id, origin)
            continue
        m_sc = SCRIPT_VER_RE.search(surl)
        if m_sc:
            pkg = m_sc.group(1).lower()
            if pkg == "angularjs":
                pkg = "angular"
            _add("npm", pkg, m_sc.group(2).strip(), "urlscan_script_path", ev_id, origin)

    for t in tech_rows or []:
        prod = str(t.get("product") or "").strip().lower()
        ver = t.get("version")
        ev_ids = t.get("evidence_ids") or []
        mapped = WAPPA_TO_NPM.get(prod)
        if mapped:
            _add(mapped[0], mapped[1], str(ver).strip() if ver else None, str(t.get("detection_source") or "tech_stack"), ev_ids[0] if ev_ids else "", str(t.get("asset_key") or ""))

    return list(seen.values())[:10]


def _http_json(url: str, *, method: str = "GET", payload: Optional[dict[str, Any]] = None, timeout: float = 8.0) -> tuple[Optional[Any], Optional[str], int]:
    hdrs = {"User-Agent": "Mirage-EASM-Passive/5.0", "Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace")), None, int((time.perf_counter() - t0) * 1000)
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}", int((time.perf_counter() - t0) * 1000)
    except Exception as exc:
        return None, str(exc)[:100], int((time.perf_counter() - t0) * 1000)


def query_osv_batch(candidates: list[dict[str, Any]]) -> tuple[dict[tuple[str, str], dict[str, Any]], int, Optional[str]]:
    """Query OSV.dev `POST /v1/querybatch` for CVEs, GHSAs, and OpenSSF `MAL-*` malicious packages."""
    if not candidates:
        return {}, 0, None

    eco_map = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "go": "Go", "cargo": "crates.io"}
    queries = []
    keys = []
    for c in candidates:
        eco = eco_map.get(c["ecosystem"].lower(), c["ecosystem"])
        q: dict[str, Any] = {"package": {"name": c["package_name"], "ecosystem": eco}}
        if c.get("version"):
            q["version"] = str(c["version"])
        queries.append(q)
        keys.append((c["ecosystem"].lower(), c["package_name"].lower()))

    doc, err, ms = _http_json("https://api.osv.dev/v1/querybatch", method="POST", payload={"queries": queries}, timeout=10.0)
    out: dict[tuple[str, str], dict[str, Any]] = {}
    if isinstance(doc, dict) and isinstance(doc.get("results"), list):
        for key, res in zip(keys, doc["results"]):
            vulns = res.get("vulns") or []
            vuln_ids = [str(v.get("id")) for v in vulns if v.get("id")]
            mal_ids = [vid for vid in vuln_ids if vid.upper().startswith("MAL-")]
            non_mal = [vid for vid in vuln_ids if not vid.upper().startswith("MAL-")]
            out[key] = {"vuln_ids": non_mal[:15], "malicious_ids": mal_ids[:10]}
    return out, ms, err


def query_deps_dev_package(ecosystem: str, package_name: str, version: Optional[str]) -> dict[str, Any]:
    """Query Google deps.dev API v3 for latest version, deprecation, SPDX license & transitive deps."""
    sys_enc = urllib.parse.quote(ecosystem.lower(), safe="")
    pkg_enc = urllib.parse.quote(package_name, safe="")

    result: dict[str, Any] = {
        "latest_version": None,
        "is_outdated": False,
        "is_deprecated": False,
        "spdx_license": "UNKNOWN",
        "license_risk": "UNKNOWN",
        "transitive_count": 0,
        "transitive_sample": [],
        "source_url": f"https://api.deps.dev/v3/systems/{sys_enc}/packages/{pkg_enc}",
    }

    # 1. Package metadata -> find latest/default version
    pkg_doc, _err, _ms = _http_json(result["source_url"], timeout=7.0)
    target_ver = version
    if isinstance(pkg_doc, dict) and isinstance(pkg_doc.get("versions"), list):
        versions = pkg_doc["versions"]
        default_v = next((v for v in versions if v.get("isDefault")), None) or (versions[-1] if versions else None)
        if default_v:
            latest = str((default_v.get("versionKey") or {}).get("version") or "")
            result["latest_version"] = latest or None
            if version and latest and version != latest:
                result["is_outdated"] = True
            if not target_ver:
                target_ver = latest

    # 2. Specific version metadata -> SPDX licenses & deprecation flag
    if target_ver:
        ver_enc = urllib.parse.quote(str(target_ver), safe="")
        v_url = f"https://api.deps.dev/v3/systems/{sys_enc}/packages/{pkg_enc}/versions/{ver_enc}"
        v_doc, _verr, _vms = _http_json(v_url, timeout=7.0)
        if isinstance(v_doc, dict):
            result["source_url"] = v_url
            result["is_deprecated"] = bool(v_doc.get("isDeprecated"))
            lic_str, lic_risk = classify_spdx_license_risk(v_doc.get("licenses") or [])
            result["spdx_license"] = lic_str
            result["license_risk"] = lic_risk

        # 3. Resolved transitive dependency graph (`:dependencies`)
        d_url = f"{v_url}:dependencies"
        d_doc, _derr, _dms = _http_json(d_url, timeout=7.0)
        if isinstance(d_doc, dict) and isinstance(d_doc.get("nodes"), list):
            nodes = d_doc["nodes"]
            # Node 0 is the root package itself; remaining nodes are direct + transitive dependencies
            trans = []
            for n in nodes[1:]:
                vk = n.get("versionKey") or {}
                nm = vk.get("name")
                vr = vk.get("version")
                if nm:
                    trans.append(f"{nm}@{vr}" if vr else str(nm))
            result["transitive_count"] = len(trans)
            result["transitive_sample"] = trans[:12]

    return result
