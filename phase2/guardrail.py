"""Distro backport guardrail over locally mirrored OSV records and Red Hat CSAF-VEX files.

No version comparison: without the package build revision we cannot know what the host runs,
only whether the distro has published a fix, declared it not affected, or left it unfixed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

_ECOSYSTEM = {"Ubuntu": "ubuntu", "Debian": "debian", "RHEL": "red hat", "CentOS": "red hat", "Alpine": "alpine"}


class DistroFeeds:
    def __init__(self, directory: Optional[Path] = None) -> None:
        self.osv: dict[str, list[dict]] = {}
        self.vex: dict[str, list[dict]] = {}
        for path in sorted(Path(directory).rglob("*.json")) if directory else []:
            doc = json.loads(path.read_text(encoding="utf-8"))
            for record in doc if isinstance(doc, list) else [doc]:
                if "document" in record:
                    for v in record.get("vulnerabilities", []):
                        self.vex.setdefault(v.get("cve", ""), []).append(v)
                    continue
                ids = [record.get("id", ""), *record.get("aliases", []), *record.get("upstream", [])]
                for cve in {m.group(0) for i in ids if (m := re.search(r"CVE-\d{4}-\d+", i))}:
                    self.osv.setdefault(cve, []).append(record)

    def status(self, cve: str, distro: str, release: Optional[str], package: Optional[str]) -> tuple[str, list]:
        """-> (unfixed | fixed_later_build | not_affected | unknown, supporting records)."""
        if not package:
            return "unknown", []
        states, records = set(), []
        family = _ECOSYSTEM.get(distro, distro.lower())
        name = re.compile(re.escape(package) + (r"[\d.]*" if package == "php" else r"\d*"))
        for record in self.osv.get(cve, []):
            for affected in record.get("affected", []):
                pkg = affected.get("package", {})
                eco = pkg.get("ecosystem", "").lower()
                if not eco.startswith(family) or not name.fullmatch(pkg.get("name", "")):
                    continue
                if release and not re.search(rf":{re.escape(release)}(\.|:|$)", eco):
                    continue
                events = [e for r in affected.get("ranges", []) for e in r.get("events", [])]
                states.add("fixed_later_build" if any("fixed" in e for e in events) else "unfixed")
                records.append({"id": record.get("id"), "ecosystem": pkg.get("ecosystem"), "events": events[:6]})
        if family == "red hat":
            keys = {"fixed": "fixed_later_build", "known_affected": "unfixed", "known_not_affected": "not_affected"}
            pid_pkg = re.compile(rf":{re.escape(package)}(-\d|$)")
            for vuln in self.vex.get(cve, []):
                for key, state in keys.items():
                    pids = [p for p in vuln.get("product_status", {}).get(key, []) if pid_pkg.search(p)
                            and (not release or re.search(rf"[-_]{release}(\.|:|$)", p.split(":")[0]))]
                    if pids:
                        states.add(state)
                        records.append({"cve": cve, "status": key, "product_ids": pids[:5]})
        if not states:
            return "unknown", []
        if "fixed_later_build" in states:           # a fix exists somewhere: cannot claim the host is unpatched
            return "fixed_later_build", records
        if len(states) == 1:
            return states.pop(), records
        return "unknown", records
