"""Passive hygiene: DNS/TLS rules, TruffleHog (never verifying), Nuclei -passive, cached CTI feeds."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from core.identity import registered_domain
from core.local_ai import LocalAIError, StrictModel, wrap_untrusted

from .captures import Capture, parse_time
from .grype import ScannerError

TEMPLATES = Path(__file__).resolve().with_name("nuclei_templates")


@dataclass
class Finding:
    asset_id: str
    category: str
    scanner: str
    rule_id: str
    severity: str
    verdict: str            # verified_risk | likely_fp | needs_review
    summary: str
    evidence_ids: list
    observed_at: datetime
    key: str = ""


def _f(cap: Capture, category, scanner, rule, severity, summary, verdict="verified_risk", key=""):
    return Finding(cap.asset_id, category, scanner, rule, severity, verdict, summary, [cap.evidence_id], cap.observed_at, key)


# --------------------------------------------------------------------------- DNS / TLS


def dns_tls_rules(captures: list[Capture], apexes, now: datetime) -> list[Finding]:
    out = []
    for cap in captures:
        if not cap.asset_id:
            continue
        d = cap.data
        if cap.kind == "dns":
            name = str(d.get("name", "")).rstrip(".").lower()
            records = d.get("records", {})
            apex = name in apexes or (bool(name) and registered_domain(name) == name)
            add = lambda rule, sev, text, **kw: out.append(_f(cap, "dns_email", "dns_tls_rules", rule, sev, f"{name}: {text}", key=name, **kw))
            # A record type that is absent from the capture was never looked up, so it proves nothing.
            if apex and d.get("rcode", "NOERROR") == "NOERROR" and "TXT" in records:
                spf = [t.strip('"') for t in records["TXT"] if t.strip('"').lower().startswith("v=spf1")]
                if not spf:
                    add("spf-missing", "medium", "no SPF record")
                elif any(re.search(r"(^|\s)[+?]?all(\s|$)", s) and not re.search(r"(^|\s)[-~]all(\s|$)", s) for s in spf):
                    add("spf-permissive", "medium", "SPF does not restrict senders (+all / ?all)")
            if apex and "dmarc" in d:
                dmarc = [t.strip('"') for t in d["dmarc"] if t.strip('"').lower().startswith("v=dmarc1")]
                if not dmarc:
                    add("dmarc-missing", "medium", "no DMARC record")
                elif re.search(r"(^|;)\s*p\s*=\s*none\b", dmarc[0], re.I):
                    add("dmarc-none", "low", "DMARC policy is p=none (monitor only)")
            if records.get("CNAME") and d.get("cname_rcode") == "NXDOMAIN":
                add("cname-dangling", "high", f"CNAME target {records['CNAME'][0]} returned NXDOMAIN",
                    verdict="needs_review")
        elif cap.kind == "tls":
            add = lambda rule, sev, text: out.append(_f(cap, "tls_cert", "dns_tls_rules", rule, sev, f"{cap.host or cap.url}: {text}"))
            if d.get("not_after"):
                expiry = parse_time(d["not_after"])
                if expiry < now:
                    add("cert-expired", "high", f"certificate seen here expired {expiry:%Y-%m-%d}")
                elif expiry < now + timedelta(days=30):
                    add("cert-expiring", "medium", f"certificate expires {expiry:%Y-%m-%d}")
            if str(d.get("key_type", "")).upper() == "RSA" and 0 < int(d.get("key_bits") or 0) < 2048:
                add("cert-weak-key", "high", f"RSA {d['key_bits']}-bit key")
            if re.search(r"sha-?1|md5", str(d.get("signature_algorithm", "")), re.I):
                add("cert-weak-signature", "medium", f"signed with {d['signature_algorithm']}")
    return out


# --------------------------------------------------------------------------- AI triage


class SecretTriage(StrictModel):
    assessment: Literal["unsure", "placeholder", "real_looking"]     # safe value first
    evidence_ids: list[str]


class MentionTriage(StrictModel):
    relevance: Literal["unsure", "false_positive", "relevant"]
    evidence_ids: list[str]


def _triage(ai, model, system: str, text: str, evidence_id: str):
    if not ai:
        return None
    try:
        return ai.generate_json(model, system=system, user=wrap_untrusted(f"evidence_id={evidence_id}\n{text[:2000]}"),
                                allowed_evidence_ids={evidence_id}, max_tokens=200)
    except LocalAIError:
        return None


# --------------------------------------------------------------------------- TruffleHog

_DUMMY = re.compile(r"example|sample|dummy|changeme|placeholder|your[_-]?(api[_-]?)?(key|token|secret)|x{5,}|1234567", re.I)


def _entropy(s: str) -> float:
    return -sum((n := s.count(c) / len(s)) * math.log2(n) for c in set(s)) if s else 0.0


def trufflehog(captures: list[Capture], ai, binary: str = "trufflehog") -> list[Finding]:
    bodies = [c for c in captures if c.asset_id and c.kind in ("js", "html", "http") and c.data.get("body")]
    out: dict[tuple, Finding] = {}
    with tempfile.TemporaryDirectory() as tmp:
        files = {}
        for i, cap in enumerate(bodies):
            files[f"{i}.txt"] = cap
            (Path(tmp) / f"{i}.txt").write_text(str(cap.data["body"]), encoding="utf-8")
        try:
            proc = subprocess.run([binary, "filesystem", tmp, "--no-verification", "--json", "--no-update"],
                                  capture_output=True, text=True, timeout=280)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ScannerError(f"trufflehog could not run: {exc}") from exc
        if proc.returncode != 0:
            raise ScannerError(f"trufflehog exit {proc.returncode}")     # stderr may echo content: not logged
        for line in proc.stdout.splitlines():
            if not line.startswith("{"):
                continue
            hit = json.loads(line)
            path = hit.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("file", "")
            cap, raw = files.get(Path(path).name), hit.get("Raw") or ""
            if not cap or not raw:
                continue
            detector = hit.get("DetectorName", "unknown")
            digest = hashlib.sha256(raw.encode()).hexdigest()
            where = urlsplit(cap.url)._replace(query="", fragment="").geturl()
            private_key = detector == "PrivateKey" and "PRIVATE KEY" in raw
            if not private_key and (_DUMMY.search(raw) or _entropy(raw) < 3.0):
                verdict = "likely_fp"
            elif private_key:
                verdict = "verified_risk"       # the key material itself is public
            else:
                body = str(cap.data["body"])
                at = body.find(raw)
                context = body[max(0, at - 200): at + len(raw) + 200].replace(raw, f"<{detector} len={len(raw)}>") if at >= 0 else detector
                t = _triage(ai, SecretTriage, "Judge from the surrounding code whether this redacted credential is a "
                            "placeholder or real-looking.", context, cap.evidence_id)
                verdict = "likely_fp" if t and t.assessment == "placeholder" else "needs_review"
            # the secret itself is never written to the database
            out[(cap.asset_id, digest)] = _f(
                cap, "secret_leak", "trufflehog_offline", f"trufflehog:{detector}",
                "info" if verdict == "likely_fp" else "high",
                f"{detector} candidate in {where} (sha256 {digest[:12]}, length {len(raw)}); not verified by design",
                verdict=verdict, key=digest)
    return list(out.values())


# --------------------------------------------------------------------------- Nuclei -passive


def nuclei(captures: list[Capture], binary: str = "nuclei", templates: Path = TEMPLATES) -> list[Finding]:
    """Header rules only run where the capture really carries response headers."""
    pages = [c for c in captures if c.asset_id and c.first_party and c.kind == "http"
             and c.data.get("headers") and c.data.get("status")]
    if not pages:
        return []
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        responses, home = Path(tmp) / "responses", Path(tmp) / "home"
        responses.mkdir()
        (home / ".config" / "nuclei").mkdir(parents=True)
        (home / ".config" / "nuclei" / ".nuclei-ignore").write_text("")
        files = {}
        for i, cap in enumerate(pages):
            head = [f"HTTP/1.1 {int(cap.data['status'])} OK"]
            for k, v in cap.data["headers"].items():
                if not k.startswith(":") and k not in ("content-length", "content-encoding", "transfer-encoding"):
                    head += [f"{k}: {line}" for line in v.replace("\r", "").split("\n")]
            files[f"{i}.txt"] = cap
            (responses / f"{i}.txt").write_bytes(("\r\n".join(head) + "\r\n\r\n" + str(cap.data.get("body") or "")).encode())
        env = {**os.environ, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"), "DISABLE_STDOUT": ""}
        try:
            proc = subprocess.run([binary, "-passive", "-target", str(responses), "-t", str(templates), "-jsonl",
                                   "-duc", "-ni", "-nc", "-ot"], capture_output=True, text=True, timeout=280, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ScannerError(f"nuclei could not run: {exc}") from exc
        # nuclei 3.4 can panic and still exit 0, so require its completion line
        if proc.returncode != 0 or "Scan completed" not in proc.stderr:
            raise ScannerError(f"nuclei did not complete: {proc.stderr.strip()[-300:]}")
        for line in proc.stdout.splitlines():
            if not line.startswith("{"):
                continue
            hit = json.loads(line)
            cap = files.get(Path(hit.get("matched-at", "")).name)
            if not cap:
                continue
            info, rule = hit.get("info", {}), hit.get("template-id", "")
            where = urlsplit(cap.url)._replace(query="", fragment="").geturl()
            category = (info.get("metadata") or {}).get("category", "http_header")
            out[(cap.asset_id, rule)] = _f(cap, category, "nuclei_passive", rule, info.get("severity", "info"),
                                           f"{info.get('name', rule)}: {where}")
    return list(out.values())


# --------------------------------------------------------------------------- CTI


def cti_mentions(captures: list[Capture], guard, asset_id: str, ai) -> list[Finding]:
    """Whole-phrase matches on policy-approved selectors only; bare 'AU' can never match."""
    scope = guard.scope("au_bank_real")
    selectors = [s for s in (*scope.org_selectors, *scope.apexes) if guard.is_selector_allowed(s)]
    patterns = [(s, re.compile(rf"(?<![A-Za-z0-9]){re.escape(s)}(?![A-Za-z0-9])", re.I)) for s in selectors]
    out = {}
    for cap in captures:
        if cap.kind != "cti":
            continue
        for item in cap.data:
            text = " | ".join(str(v) for v in item.values() if isinstance(v, str))
            selector = next((s for s, p in patterns if p.search(text)), None)
            if not selector:
                continue
            t = _triage(ai, MentionTriage, "Is this feed entry about AU Small Finance Bank (India)?", text, cap.evidence_id)
            fp = bool(t) and t.relevance == "false_positive"
            digest = hashlib.sha256(text.encode()).hexdigest()
            source = urlsplit(cap.url).hostname or "cached feed"
            out[digest] = Finding(
                asset_id, "darkweb_cti", "cti_passive", "cti:selector-mention", "info" if fp else "medium",
                "likely_fp" if fp else "needs_review",
                f"UNVERIFIED mention of '{selector}' in {source} entry", [cap.evidence_id], cap.observed_at, digest)
    return list(out.values())
