# Mirage Phase 3 — Correlate Ecosystem

Adds `phase3/`, `tests/test_phase3.py` and `requirements-phase3.txt`. No Phase 0 file is changed;
the Phase 3 tables already exist in `db/schema.sql`.

    pip install -r requirements.txt -r requirements-phase3.txt
    python -m phase3 --scan-id SCAN --db data/mirage.db --cache-dir data/replay_cache --brief brief.md

A scan started with `replay_mode=True` answers DNS/RIPEstat from stored evidence only.
A scan that is not in replay mode sends DNS and RIPEstat queries (each audited first). DNS lookups
go through your resolver and can reach the authoritative servers of the queried zone.

## What Phase 3 needs from Phase 1/2
- `assets`: fqdn rows, CONFIRMED_OWNED or SHADOW_CANDIDATE.
- `evidence` with `source_group='urlscan_render'`, raw payload in the replay cache:
  URLScan result-API JSON, and optionally the saved DOM with `source_url` containing `/dom/<uuid>`.
  Script bodies are picked up from the cache by their SHA-256. Without a DOM, SRI is NULL (unknown).
  **If Phase 1 caches a different shape, adapt `phase3/extract.py`.**
- `technologies`, `vulnerabilities`, `misconfigurations`, `apis` if present.
- If Phase 1/2 used other scan ids, pass `--input-scan-id` for each.

## Assumptions to set (`phase3/model.py: Assumptions`)
The spec gives no failure or compromise base rates, so these are placeholders: provider outage and
breach rates, script seed per verdict, journey weights, mitigation effectiveness (0.9), ownership
probability. Loss figures are for ranking, not forecasting.

## Choices and limits
- The schema has no `ns_record` anchor: NS-derived vendors are stored as `dns_cname`, hop chain says `NS:`.
- TXT verification tokens are reported in the run output, not stored as vendors (no dependency proven).
- Outage/compromise split follows the spec strictly, so a payment SDK being *down* is not counted
  (`script_execution` is compromise only).
- `csp_sri_lock` is suggested mechanically. SRI on a vendor script that changes in place will block it
  after the vendor's next release.
- Two DNS providers (or two ASNs) are treated as redundant: both must fail.
- Vendor hops follow the policy (`max_passive_vendor_hops` = 2); SPF/CNAME recursion stops at 3.
- Passive snapshots can support PCI DSS 6.4.3 / 11.6.1 evidence; they do not by themselves meet them.
- Not built: the optional `Nuclei -passive` pass.
- Tested with mock AI backends and synthetic archives only. SecureBERT ONNX, llama-server and real
  URLScan captures have not been exercised.
