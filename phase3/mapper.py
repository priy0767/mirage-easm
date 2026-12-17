"""Stage 1b/2a — recursive SPF/MX/NS/CNAME mapping, dangling-CNAME rules and fourth-party expansion."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import replace
from typing import Optional

from core.identity import IdentityError, normalize_hostname
from phase3.model import CATALOG, DATA_DIR, Observation, under_any, vendor_domain

MAX_DNS_DEPTH = 3
TAKEOVER_RULES = json.loads((DATA_DIR / "takeover_fingerprints.json").read_text(encoding="utf-8"))["rules"]
_VERIFY_TOKENS = {"google-site-verification": "google.com", "ms=": "microsoft.com", "atlassian-domain-verification": "atlassian.com",
                  "facebook-domain-verification": "facebook.com", "docusign": "docusign.com", "adobe-idp": "adobe.com",
                  "zoho-verification": "zoho.com", "apple-domain-verification": "apple.com"}


def _norm(name: str) -> Optional[str]:
    try:
        return normalize_hostname(name)
    except IdentityError:
        return None


def cname_chain(col, host, asset_id=None):
    """[(target, evidence_id)] up to MAX_DNS_DEPTH, loop-safe."""
    chain, seen, current = [], {host}, host
    for _ in range(MAX_DNS_DEPTH):
        ans = col.dns(current, "CNAME", asset_id)
        target = _norm(ans.values[0]) if ans.status == "ok" and ans.values else None
        if not target or target in seen:
            break
        chain.append((target, ans.evidence_id))
        seen.add(target)
        current = target
    return chain


def takeover_rule(target: str):
    for rule in TAKEOVER_RULES:
        if any(c and (target == c.lower() or target.endswith("." + c.lower().lstrip("."))) for c in rule["cname"]):
            return rule
    return None


def map_bank_dns(col, assets_by_host, apexes, doms):
    observations, findings, hints = [], [], set()
    for host, asset in sorted(assets_by_host.items()):
        aid = asset["asset_id"]
        chain = cname_chain(col, host, aid)
        path = [host]
        for target, eid in chain:
            path.append(target)
            if not under_any(target, apexes):
                cat = CATALOG["vendors"].get(vendor_domain(target), ["", ""])[1]
                observations.append(Observation(target, "dns_cname", aid, tuple(path), eid, "dns_records",
                                                kind="cdn" if cat == "cdn_waf" else "hosting"))
        if chain and not under_any(chain[-1][0], apexes):
            target, eid = chain[-1]
            rule = takeover_rule(target)
            address = col.dns(target, "A", aid)
            if address.status == "nxdomain":
                ids = [e for _, e in chain] + [address.evidence_id]
                findings.append({"asset_id": aid, "evidence_ids": ids,
                                 "rule_id": "dangling_cname_takeover" if rule and rule["nxdomain"] else "dangling_cname",
                                 "severity": "high" if rule and rule["nxdomain"] else "medium",
                                 "summary": f"{host} -> {target} does not resolve (NXDOMAIN)"
                                            + (f"; matches takeover rule '{rule['service']}'" if rule else "")})
            elif rule and rule["fingerprint"] and rule["fingerprint"] != "NXDOMAIN":
                for dom_eid, html in doms.get(host, []):
                    if rule["fingerprint"].lower() in html.lower():     # literal match on a SAVED page only
                        findings.append({"asset_id": aid, "evidence_ids": [eid, dom_eid], "severity": "medium",
                                         "rule_id": "takeover_fingerprint_match",
                                         "summary": f"{host} -> {target}: archived page shows the '{rule['service']}' unclaimed text"})
                        break

    for apex in apexes:
        asset = assets_by_host.get(apex)
        if asset is None:
            continue
        aid = asset["asset_id"]
        txt = col.dns(apex, "TXT", aid)
        for value in txt.values:
            for token, provider in _VERIFY_TOKENS.items():
                if value.lower().startswith(token):
                    hints.add(provider)         # proves an account was registered, not a dependency
        _spf(col, apex, txt, aid, [apex], {apex}, 0, apexes, observations)
        mx = col.dns(apex, "MX", aid)
        for value in mx.values:
            target = _norm(value)
            if target and not under_any(target, apexes):
                observations.append(Observation(target, "mx_record", aid, (apex, target), mx.evidence_id, "dns_records"))
        ns = col.dns(apex, "NS", aid)
        targets = [t for t in map(_norm, ns.values) if t and not under_any(t, apexes)]
        key = f"dns:{apex}" if len({vendor_domain(t) for t in targets}) > 1 else None
        for other_host, other in assets_by_host.items():
            if other["apex_domain"] == apex:    # every host in the zone depends on the zone's DNS
                for target in targets:
                    # the schema has no 'ns_record' anchor, so NS rows use dns_cname; the chain says NS
                    observations.append(Observation(target, "dns_cname", other["asset_id"], (other_host, f"NS:{apex}", target),
                                                    ns.evidence_id, "dns_records", kind="dns", redundancy=key))
    return observations, findings, sorted(hints)


def _spf(col, name, answer, asset_id, path, seen, depth, apexes, out):
    for record in answer.values:
        if not record.lower().startswith("v=spf1"):
            continue
        for match in re.finditer(r"(?:\binclude:|\bredirect=)([^\s]+)", record, re.I):
            target = _norm(match.group(1)) if "%" not in match.group(1) else None
            if not target or target in seen or depth >= MAX_DNS_DEPTH:
                continue
            seen.add(target)
            if not under_any(target, apexes):
                out.append(Observation(target, "spf_include", asset_id, tuple(path + [target]), answer.evidence_id, "dns_records"))
            _spf(col, target, col.dns(target, "TXT"), asset_id, path + [target], seen, depth + 1, apexes, out)


def expand_fourth_party(col, observations, apexes):
    """One passive hop beyond each direct vendor host: CNAME target, NS provider, hosting ASN."""
    parents: dict[str, list[Observation]] = {}
    for o in observations:
        if o.tier == 3 and o.kind:              # only vendors something actually depends on
            parents.setdefault(o.host, []).append(o)
    out = []
    for host, seen in sorted(parents.items()):
        own = vendor_domain(host)
        found = []                              # (provider_host, edge kind, evidence_id, label, redundancy, holder)
        chain = cname_chain(col, host)
        for target, eid in chain:
            found.append((target, "hosting", eid, f"CNAME:{target}", None, None))
        ns = col.dns(own, "NS")
        ns_targets = [t for t in map(_norm, ns.values) if t]
        key = f"dns:{own}" if len({vendor_domain(t) for t in ns_targets}) > 1 else None
        for target in ns_targets:
            found.append((target, "dns", ns.evidence_id, f"NS:{own}", key, None))
        address = col.dns(chain[-1][0] if chain else host, "A")
        asns = {}
        for ip in address.values[:2]:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            asn, holder, ids = col.asn(ip)
            if asn and ids:
                alias = next((d for needle, d in CATALOG["asn_holders"] if needle in (holder or "").upper()), f"as{asn}")
                asns[alias] = (holder, ids[0], ip)
        key = f"asn:{own}" if len(asns) > 1 else None
        for alias, (holder, eid, ip) in asns.items():
            found.append((alias, "hosting", eid, f"ASN:{ip}", key, holder))
        for provider, kind, eid, label, redundancy, holder in found:
            if under_any(provider, apexes) or vendor_domain(provider) == own:
                continue
            cat = CATALOG["vendors"].get(vendor_domain(provider), ["", ""])[1]
            if kind == "hosting" and cat == "cdn_waf":
                kind = "cdn"
            parent = min(seen, key=lambda o: (len(o.hop_chain), o.origin_asset_id, o.anchor_type))
            out.append(replace(parent, host=provider, tier=4, src_host=host, kind=kind, evidence_id=eid, script_url=None,
                               group="ip_asn" if label.startswith("ASN") else "dns_records", observed_at=None,
                               hop_chain=parent.hop_chain + (label, provider), redundancy=redundancy, holder=holder))
    return out
