"""Stage 1b/2a — policy-gated, evidence-recording DNS and RIPEstat lookups.

Every outbound lookup goes through check_and_log first and is stored as evidence, so a
replay-mode scan answers from the evidence table and never touches the network.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional

from core.evidence_store import add_evidence
from core.policy_guard import check_and_log


@dataclass(frozen=True)
class Answer:
    status: str                      # ok | nxdomain | nodata | error | unavailable
    values: tuple[str, ...] = ()
    evidence_id: Optional[str] = None


def live_resolver(name: str, rtype: str) -> tuple[str, list[str]]:
    import dns.exception
    import dns.resolver
    try:
        ans = dns.resolver.resolve(name, rtype, lifetime=5.0)
    except dns.resolver.NXDOMAIN:
        return "nxdomain", []
    except dns.resolver.NoAnswer:
        return "nodata", []
    except dns.exception.DNSException:
        return "error", []
    if rtype == "TXT":
        return "ok", [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
    if rtype == "MX":
        return "ok", [r.exchange.to_text().rstrip(".") for r in ans]
    return "ok", [r.to_text().rstrip(".") for r in ans]


def live_ripestat(endpoint: str, resource: str) -> dict:
    url = f"https://stat.ripe.net/data/{endpoint}/data.json?" + urllib.parse.urlencode(
        {"resource": resource, "sourceapp": "mirage-passive"})
    with urllib.request.urlopen(url, timeout=15) as resp:   # fixed https host
        return json.load(resp).get("data") or {}


class Collector:
    def __init__(self, conn, scan_id, input_scan_ids, *, replay: bool, cache_dir, guard,
                 resolver: Optional[Callable] = None, ripestat: Optional[Callable] = None) -> None:
        self.conn, self.scan_id, self.inputs = conn, scan_id, list(dict.fromkeys([scan_id, *input_scan_ids]))
        self.replay, self.cache_dir, self.guard = replay, cache_dir, guard
        self._resolver = resolver or live_resolver
        self._ripestat = ripestat or live_ripestat
        self._memo: dict[str, Answer] = {}
        self.errors = self.blocked = self.replay_misses = 0

    def _stored(self, url: str) -> Optional[Answer]:
        marks = ",".join("?" * len(self.inputs))
        row = self.conn.execute(
            f"SELECT evidence_id, excerpt_json FROM evidence WHERE source_url=? AND scan_id IN ({marks}) "
            f"ORDER BY collected_at DESC LIMIT 1", [url, *self.inputs]).fetchone()
        if not row:
            return None
        data = json.loads(row["excerpt_json"])
        return Answer(data.get("status", "ok"), tuple(data.get("values", [])), row["evidence_id"])

    def _lookup(self, url, target, source, group, fetch, asset_id) -> Answer:
        if url in self._memo:
            return self._memo[url]
        if self.replay:
            answer = self._stored(url)
            if answer is None:
                self.replay_misses += 1
                answer = Answer("unavailable")
        elif not check_and_log(self.conn, self.scan_id, 3, source, target, "passive_query", guard=self.guard):
            self.blocked += 1
            answer = Answer("unavailable")
        else:
            try:
                status, values = fetch()
            except (OSError, ValueError) as exc:
                status, values = "error", []
            if status == "error":
                self.errors += 1
            values = [v[:1000] for v in values[:12]]
            excerpt = {"query": url, "status": status, "values": values}
            eid = add_evidence(self.conn, scan_id=self.scan_id, source_name=source, source_group=group,
                               raw_payload=excerpt, excerpt=excerpt, asset_id=asset_id, source_url=url,
                               cache_dir=self.cache_dir)
            answer = Answer(status, tuple(values), eid)
        self._memo[url] = answer
        return answer

    def dns(self, name: str, rtype: str, asset_id: Optional[str] = None) -> Answer:
        return self._lookup(f"dns://{name}/{rtype}", name, "dnspython", "dns_records",
                            lambda: self._resolver(name, rtype), asset_id)

    def asn(self, ip: str) -> tuple[Optional[str], Optional[str], list[str]]:
        """(asn, holder, evidence_ids) for an IP via RIPEstat."""
        net = self._lookup(f"ripestat://network-info/{ip}", "stat.ripe.net", "ripestat", "ip_asn",
                           lambda: ("ok", [str(a) for a in self._ripestat("network-info", ip).get("asns", [])]), None)
        if net.status != "ok" or not net.values:
            return None, None, []
        asn = net.values[0]

        def holder():
            name = self._ripestat("as-overview", f"AS{asn}").get("holder")
            return ("ok", [str(name)]) if name else ("nodata", [])

        info = self._lookup(f"ripestat://as-overview/AS{asn}", "stat.ripe.net", "ripestat", "ip_asn", holder, None)
        return asn, (info.values[0] if info.values else None), [e for e in (net.evidence_id, info.evidence_id) if e]
