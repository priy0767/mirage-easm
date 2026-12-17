# Mirage Phase 2: Fingerprint & Assess

Overlay on the Phase 0 project root. Adds `phase2/` and `tests/test_phase2.py`; changes no Phase 0 file.

```bash
python -m phase2.pipeline --scan-id SCAN \
  --webappanalyzer /opt/webappanalyzer/src/technologies \
  --retire /opt/retire.js/repository/jsrepository.json \
  --distro-feeds /opt/mirage-feeds          # OSV records and Red Hat CSAF-VEX JSON
```
Exit code 1 means something did not run (see `not_run`): do not read that run as clean.
`grype`, `trufflehog` and `nuclei` must be installed; import the Grype DB offline (`grype db import`).
The rulesets and feeds are not bundled. Nothing here downloads them.

## Phase 0 names imported
- `db`: `open_db`, `DEFAULT_DB_PATH`, `PROJECT_ROOT`
- `core.evidence_store`: `add_evidence`, `require_evidence`, `load_cached_payload`, `to_iso_utc`, `utc_now_iso`, `EvidenceError`
- `core.identity`: `identify_asset`, `is_under`, `registered_domain`, `split_host_port`, `IdentityError`
- `core.belief_engine`: `assess`, `Signal`, `BeliefResult`, `VULN_CONFLICT`
- `core.policy_guard`: `check_and_log`, `get_guard`, `PolicyGuard` (tests: `start_scan`)
- `core.local_ai`: `load_local_ai`, `LocalAI`, `StrictModel`, `LocalAIError`, `wrap_untrusted` (tests: `MockLLM`)

## Choices to review
- **Phase 1 payload shapes are assumed** (top of `captures.py`). Phase 1 code was not supplied.
- **Belief weights** (`verdict.py`) are not from the spec and are uncalibrated. One direct banner
  confirms only while under about 8 weeks old.
- **NOT_APPLICABLE needs explicit negative evidence** (or an endpoint that only answered 404/410).
  "Module not observed" and "behind a CDN/WAF" do not count. `auth_required` is recorded, not acted on.
- **Ubuntu build strings do not name the release**, so they go through the distro guardrail instead of
  an exact Grype package match. Debian `+debNuM` and RHEL `.elN` builds are matched exactly.
- **Secrets** are `verified_risk` only for an exposed private key; otherwise `needs_review` or `likely_fp`.
  Raw secrets are never written to the database.

## Limits
- SecureBERT is used only as a fallback on banners the rules cannot parse; CTI and secret triage use Qwen3.
- Wappalyzer `js` and `dom` rules need a live browser and are skipped.
- The missing-SRI template fires only when no script on the page has `integrity`.
- Owner answers are preserved but not yet fed back into verdicts.
- CTI feeds must already be in evidence (`source_group` `cti_feed` / `darkweb_cti`); there are no fetchers.
