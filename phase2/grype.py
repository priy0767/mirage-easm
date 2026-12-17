"""Synthetic CycloneDX SBOM -> local Grype. All version-range math happens inside Grype."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .fingerprint import Technology


class ScannerError(RuntimeError):
    """A scanner is missing or failed. Never treated as 'no findings'."""


@dataclass
class Candidate:
    tech_id: str
    cve_id: str
    match_type: str
    cvss: Optional[float]
    epss: Optional[float]
    kev: int
    description: str


def build_sbom(techs: dict[str, Technology]) -> dict:
    components, distros = [], set()
    for tech_id, t in sorted(techs.items()):
        if not t.version:                # Gate 1: unversioned products are never range-matched
            continue
        c = {"type": "library" if t.is_js else "application", "bom-ref": tech_id, "name": t.product.lower().replace(" ", "-"),
             "version": t.build if t.build_exact else t.version, "purl": t.purl}
        if t.cpe and not t.is_js and not t.build_exact:
            c["cpe"] = t.cpe
        if t.build_exact:
            distros.add((t.distro, t.release))
        components.append(c)
    # an OS component lets Grype pick the distro namespace; skip when a host shows two different ones
    if len(distros) == 1:
        distro, release = distros.pop()
        name = {"RHEL": "redhat", "CentOS": "centos"}.get(distro, distro.lower())
        components.append({"type": "operating-system", "name": name, "version": release})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}


def run_grype(sbom: dict, binary: str = "grype", timeout: int = 280) -> dict:
    env = {**os.environ, "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "host.cdx.json"
        path.write_text(json.dumps(sbom), encoding="utf-8")
        try:
            proc = subprocess.run([binary, f"sbom:{path}", "-o", "json"], capture_output=True, text=True,
                                  timeout=timeout, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ScannerError(f"grype could not run: {exc}") from exc
    if proc.returncode != 0:
        raise ScannerError(f"grype exit {proc.returncode}: {proc.stderr.strip()[-400:]}")
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise ScannerError("grype returned non-JSON output") from exc


def parse_grype(doc: dict, techs: dict[str, Technology]) -> list[Candidate]:
    by_purl = {t.purl: i for i, t in techs.items() if t.purl}
    by_name = {(t.product.lower().replace(" ", "-"), t.build if t.build_exact else t.version): i for i, t in techs.items()}
    found: dict[tuple[str, str], Candidate] = {}
    for match in doc.get("matches", []):
        art, vuln = match.get("artifact", {}), match.get("vulnerability", {})
        tech_id = art.get("id") if art.get("id") in techs else \
            by_purl.get(art.get("purl")) or by_name.get((art.get("name"), art.get("version")))
        if not tech_id or not vuln.get("id"):
            continue
        records = [vuln, *match.get("relatedVulnerabilities", [])]
        cve = next((r["id"] for r in records if str(r.get("id", "")).startswith("CVE-")), vuln["id"])
        scores = [c.get("metrics", {}).get("baseScore") for r in records for c in r.get("cvss") or []]
        epss = [e.get("epss") for r in records for e in r.get("epss") or []]
        kind = (match.get("matchDetails") or [{}])[0].get("type", "")
        found.setdefault((tech_id, cve), Candidate(
            tech_id, cve, kind, next((s for s in scores if s is not None), None),
            next((e for e in epss if e is not None), None), int(any(r.get("knownExploited") for r in records)),
            max((r.get("description") or "" for r in records), key=len)))
    return [found[k] for k in sorted(found)]


GrypeRunner = Callable[[dict], dict]
