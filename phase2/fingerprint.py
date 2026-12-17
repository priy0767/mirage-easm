"""Passive technology/version detection. Versions are only ever copied from observed text."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlsplit

from .captures import Capture

# alias -> (display, cpe vendor, cpe product, deb package, rpm package)
_APACHE = ("Apache HTTP Server", "apache", "http_server", "apache2", "httpd")
_TOMCAT = ("Apache Tomcat", "apache", "tomcat", "tomcat", "tomcat")
_IIS = ("IIS", "microsoft", "internet_information_services", None, None)
PRODUCTS = {
    "apache": _APACHE, "apache http server": _APACHE, "httpd": _APACHE,
    "http server": _APACHE,
    "nginx": ("Nginx", "f5", "nginx", "nginx", "nginx"),
    "openssl": ("OpenSSL", "openssl", "openssl", "openssl", "openssl"),
    "php": ("PHP", "php", "php", "php", "php"),
    "tomcat": _TOMCAT, "apache tomcat": _TOMCAT,
    "microsoft-iis": _IIS, "iis": _IIS,
    "openssh": ("OpenSSH", "openbsd", "openssh", "openssh", "openssh"),
    "jquery": ("jQuery", "jquery", "jquery", None, None),
}
_VERSION = r"\d+(?:\.\d+)+[a-z]?"
_BANNER = re.compile(r"([A-Za-z][A-Za-z\-]*)/(" + _VERSION + r"(?:[-+~][A-Za-z0-9.+~\-]+)?)")
_SCRIPT_SRC = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*[\"']([^\"']+)", re.I)
_META = re.compile(r"<meta\b[^>]*?\bname\s*=\s*[\"']([^\"']+)[\"'][^>]*?\bcontent\s*=\s*[\"']([^\"']*)", re.I)
_DISTROS = (("ubuntu", "Ubuntu"), ("debian", "Debian"), ("red hat", "RHEL"), ("rhel", "RHEL"),
            ("centos", "CentOS"), ("alpine", "Alpine"))


@dataclass
class Hit:
    product: str
    version: Optional[str]
    source: str                      # webappanalyzer | retirejs | internetdb | header
    confidence: float
    capture: Capture
    cpe_vendor: Optional[str] = None
    cpe_product: Optional[str] = None
    distro: Optional[str] = None


@dataclass
class Technology:
    asset_id: str
    product: str
    version: Optional[str]           # upstream version, e.g. 2.4.52
    build: Optional[str] = None      # full distro build, e.g. 2.4.52-1ubuntu4.3
    release: Optional[str] = None    # distro release, only when the build string proves it
    distro: Optional[str] = None
    cpe_vendor: Optional[str] = None
    cpe_product: Optional[str] = None
    is_js: bool = False
    hits: list = field(default_factory=list)

    @property
    def source(self) -> str:
        return max(self.hits, key=lambda h: h.confidence).source

    @property
    def confidence(self) -> float:
        return max(h.confidence for h in self.hits)

    @property
    def evidence_ids(self) -> list[str]:
        return sorted({h.capture.evidence_id for h in self.hits})

    @property
    def cpe(self) -> Optional[str]:
        if not (self.cpe_vendor and self.cpe_product):
            return None
        return f"cpe:2.3:a:{self.cpe_vendor}:{self.cpe_product}:{self.version or '*'}:*:*:*:*:*:*:*"

    @property
    def packages(self) -> tuple[Optional[str], Optional[str]]:
        info = PRODUCTS.get(self.product.lower())
        return (info[3], info[4]) if info else (None, None)

    @property
    def purl(self) -> Optional[str]:
        if not self.version:
            return None
        slug = re.sub(r"[^a-z0-9._-]+", "-", self.product.lower()).strip("-")
        deb, rpm = self.packages
        if self.build and self.release and self.distro in ("Debian", "Ubuntu") and deb:
            return f"pkg:deb/{self.distro.lower()}/{deb}@{self.build}?distro={self.distro.lower()}-{self.release}"
        if self.build and self.release and self.distro in ("RHEL", "CentOS") and rpm:
            return f"pkg:rpm/redhat/{rpm}@{self.build}?distro=redhat-{self.release}"
        return f"pkg:{'npm' if self.is_js else 'generic'}/{slug}@{self.version}"

    @property
    def build_exact(self) -> bool:
        return bool(self.purl) and self.purl.startswith(("pkg:deb/", "pkg:rpm/"))


def split_build(version: str) -> tuple[str, Optional[str], Optional[str], Optional[str]]:
    """'2.4.52-1ubuntu4.3' -> (upstream, build, distro, release)."""
    upstream = re.match(_VERSION, version)
    if not upstream:
        return version, None, None, None
    for pattern, distro, release in ((r"ubuntu", "Ubuntu", None), (r"\+deb(\d+)u", "Debian", 1), (r"\.el(\d+)", "RHEL", 1)):
        m = re.search(pattern, version)
        if m:
            return upstream.group(0), version, distro, m.group(release) if release else None
    return upstream.group(0), None, None, None


def distro_of(text: str) -> Optional[str]:
    low = text.lower()
    tagged = next((name for needle, name in _DISTROS if needle in low), None)
    if tagged:
        return tagged
    return "RHEL" if re.search(r"\bel[789]\b", low) else None


# --------------------------------------------------------------------------- rulesets


class Rules:
    """webappanalyzer (technologies.json or the src/technologies directory) + Retire.js jsrepository.json."""

    def __init__(self, wappalyzer: Optional[Path] = None, retire: Optional[Path] = None) -> None:
        self.tech: dict[str, dict] = {}
        self.retire: dict[str, list[tuple[str, re.Pattern]]] = {}
        self.uncompilable = 0
        if wappalyzer:
            path = Path(wappalyzer)
            for f in (sorted(path.glob("*.json")) if path.is_dir() else [path]):
                doc = json.loads(f.read_text(encoding="utf-8"))
                self.tech.update(doc.get("technologies", doc))
        if retire:
            placeholder, version = "\u00a7\u00a7version\u00a7\u00a7", r"[0-9][0-9.a-z_\-]*"
            for name, body in json.loads(Path(retire).read_text(encoding="utf-8")).items():
                for kind in ("uri", "filename", "filecontent"):
                    for raw in body.get("extractors", {}).get(kind, []):
                        pattern = raw.replace(placeholder, version)
                        compiled = self._compile(f"^{pattern}$" if kind == "filename" else pattern, 0)
                        if compiled and compiled.groups:
                            self.retire.setdefault(name, []).append((kind, compiled))

    def _compile(self, pattern: str, flags: int = re.I) -> Optional[re.Pattern]:
        try:
            return re.compile(pattern, flags)
        except re.error:
            self.uncompilable += 1
            return None

    def apply(self, pattern: str, value: str, whole_word: bool = False) -> Optional[tuple[Optional[str], float]]:
        """Evaluate one Wappalyzer pattern -> (version, confidence) or None."""
        regex, *tags = pattern.split("\\;")
        compiled = self._compile(regex)
        match = compiled.search(value) if compiled else None
        if not match:
            return None
        at = match.start()
        if whole_word and 0 < at < len(value) and value[at - 1].isalnum() and value[at].isalnum():
            return None                  # e.g. the upstream "Bun" rule matching inside "Ubuntu"
        opts = dict(t.split(":", 1) for t in tags if ":" in t)
        template = opts.get("version", "")
        groups = lambda s: re.sub(r"\\(\d)", lambda g: (match.group(int(g[1])) or "") if int(g[1]) <= compiled.groups else "", s)
        if "?" in template:
            cond, rest = template.split("?", 1)
            yes, _, no = rest.partition(":")
            template = yes if groups(cond) else no
        version = groups(template).strip()
        return (version if re.fullmatch(_VERSION, version) else None), int(opts.get("confidence", 100)) / 100


def _hit(name: str, version: Optional[str], source: str, conf: float, cap: Capture,
         cpe: Optional[str] = None, distro: Optional[str] = None) -> Hit:
    info = PRODUCTS.get(name.lower())
    parts = cpe.split(":") if cpe else []
    vendor, product = (info[1], info[2]) if info else (parts[3], parts[4]) if len(parts) > 4 else (None, None)
    return Hit(info[0] if info else name, version, source, conf, cap, vendor, product, distro)


def _header_hits(cap: Capture, rules: Rules, ai) -> list[Hit]:
    out: list[Hit] = []
    headers = cap.data.get("headers", {})
    banner_text = " ".join(headers.get(k, "") for k in ("server", "x-powered-by"))
    distro = distro_of(banner_text)
    for key in ("server", "x-powered-by"):
        value = headers.get(key, "")
        found = [m for m in _BANNER.finditer(value) if m.group(1).lower() in PRODUCTS]
        for m in found:
            out.append(_hit(m.group(1), m.group(2), "header", 0.9, cap, distro=distro))
        if value and not found:          # messy banner: let SecureBERT find the product token
            for ent in (ai.extract_entities(value) if ai else []):
                if ent.label == "SYSTEM" and ent.text.lower() in PRODUCTS:
                    adjacent = re.match(r"[\s/_-]*v?(" + _VERSION + ")", value[ent.end:])
                    out.append(_hit(ent.text, adjacent.group(1) if adjacent else None, "header", 0.6, cap, distro=distro))
    cookies = {c.split("=", 1)[0].strip().lower(): c for c in headers.get("set-cookie", "").split("\n") if c}
    for name, spec in rules.tech.items():
        for table, values in ((spec.get("headers", {}), headers), (spec.get("cookies", {}), cookies)):
            for key, pattern in table.items():
                value = values.get(key.lower())
                result = rules.apply(pattern, value, whole_word=True) if value is not None else None
                if result:
                    out.append(_hit(name, result[0], "webappanalyzer", result[1], cap, spec.get("cpe"), distro))
    return out


def _content_hits(cap: Capture, rules: Rules) -> list[Hit]:
    out: list[Hit] = []
    body = str(cap.data.get("body") or "")[:2_000_000]
    path = urlsplit(cap.url).path
    ctype = cap.data.get("headers", {}).get("content-type", "") + cap.data.get("type", "")
    is_js = cap.kind == "js" or path.lower().endswith(".js") or "javascript" in ctype.lower() or ctype.endswith("Script")
    scripts = [cap.url] if is_js else _SCRIPT_SRC.findall(body)
    metas = {n.lower(): v for n, v in _META.findall(body)} if not is_js and cap.first_party else {}
    for name, spec in rules.tech.items():
        checks = [(p, s) for p in _as_list(spec.get("scriptSrc")) for s in scripts]
        checks += [(p, body) for p in _as_list(spec.get("scripts" if is_js else "html")) if body and (is_js or cap.first_party)]
        for key, patterns in spec.get("meta", {}).items():
            checks += [(p, metas[key.lower()]) for p in _as_list(patterns) if key.lower() in metas]
        for pattern, value in checks:
            result = rules.apply(pattern, value)
            if result:
                out.append(_hit(name, result[0], "webappanalyzer", result[1], cap, spec.get("cpe")))
    for library, extractors in rules.retire.items():
        for kind, regex in extractors:
            targets = [body] if kind == "filecontent" and is_js else [] if kind == "filecontent" else \
                [urlsplit(s).path.rsplit("/", 1)[-1] if kind == "filename" else urlsplit(s).path for s in scripts]
            for target in targets:
                m = regex.search(target)
                if m:
                    version = re.sub(r"[.\-_](min|slim)$|\.$", "", m.group(1))
                    out.append(_hit(library, version, "retirejs", 0.9, cap))
    return out


def _as_list(value) -> list:
    return [] if value is None else value if isinstance(value, list) else [value]


def _internetdb_hits(cap: Capture) -> list[Hit]:
    out = []
    for cpe in cap.data.get("cpes", []):
        parts = re.sub(r"^cpe:(/|2\.3:)", "", cpe).split(":")
        if len(parts) < 3 or parts[0] != "a":
            continue
        version = parts[3] if len(parts) > 3 and re.fullmatch(_VERSION, parts[3]) else None
        name = parts[2].replace("_", " ")
        hit = _hit(name, version, "internetdb", 0.5, cap)
        if not hit.cpe_vendor:
            hit.cpe_vendor, hit.cpe_product = parts[1], parts[2]
        out.append(hit)
    return out


def fingerprint(captures: Iterable[Capture], rules: Rules, ai=None) -> list[Technology]:
    hits: list[Hit] = []
    for cap in captures:
        if not cap.asset_id:
            continue
        if cap.kind == "internetdb":
            hits += _internetdb_hits(cap)
        elif cap.kind in ("http", "js", "html"):
            # Server headers describe the responding host only. A third party's banner is never ours.
            if cap.kind == "http" and cap.first_party:
                hits += _header_hits(cap, rules, ai)
            hits += _content_hits(cap, rules)

    js_names = {n.lower() for n in rules.retire}
    techs: dict[tuple, Technology] = {}
    distros: dict[tuple, str] = {}
    for h in hits:
        upstream, build, build_distro, release = split_build(h.version) if h.version else (None, None, None, None)
        asset_product = (h.capture.asset_id, h.product.lower())
        if h.distro or build_distro:
            distros[asset_product] = build_distro or h.distro
        t = techs.setdefault((*asset_product, upstream), Technology(
            h.capture.asset_id, h.product, upstream, is_js=h.product.lower() in js_names or h.source == "retirejs"))
        t.hits.append(h)
        t.build, t.release = t.build or build, t.release or release
        t.cpe_vendor, t.cpe_product = t.cpe_vendor or h.cpe_vendor, t.cpe_product or h.cpe_product
    for (asset, product, version), t in list(techs.items()):
        # a distro tag seen on any observation guards every version row of that product on that asset
        t.distro = distros.get((asset, product))
        if version is None:
            versioned = [o for (a, p, v), o in techs.items() if (a, p) == (asset, product) and v]
            if versioned:
                versioned[0].hits += t.hits
                del techs[(asset, product, version)]
    return [techs[k] for k in sorted(techs, key=str)]
