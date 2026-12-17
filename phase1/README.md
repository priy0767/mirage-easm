# Mirage Phase 1 — Seed-to-Inventory Passive Discovery

Strictly passive discovery turning authorized bank seeds (`au.bank.in` + legacy `aubank.in`) into a
snapshot-versioned SQLite inventory ready for **Phase 2** (`phase2/captures.py`) and **Phase 3** (`phase3/extract.py`).

## Phase 0 Imports (Unchanged)
* `db`: `open_db`, `DEFAULT_DB_PATH`
* `core.identity`: `identify_asset`, `normalize_hostname`, `is_under`, `strip_wildcard`, `IdentityError`
* `core.evidence_store`: `add_evidence`, `cache_payload`, `load_cached_payload`, `require_evidence`, `canonical_json`, `sha256_hex`, `to_iso_utc`, `utc_now_iso`
* `core.policy_guard`: `PolicyGuard`, `check_and_log`, `get_guard`, `start_scan`, `complete_scan`
* `core.belief_engine`: `Signal`, `assess`, `BeliefResult`, `DISCOVERY_PRIORS`, `OWNERSHIP_*`
* `core.local_ai`: `LocalAI`, `load_local_ai`, `StrictModel`, `cosine`, `wrap_untrusted`, `LocalAIError`

## Quick Run Commands

```powershell
# 1. Install Phase 1 dependencies (Pillow is used for archived screenshot pHash/dHash)
pip install -r requirements-phase1.txt

# 2. Run full test suite (Phase 0 + Phase 1 + Phase 2 + Phase 3)
pytest -v

# 3. Offline demo replay (zero network calls, full AU Bank dual-apex fixture)
python -m phase1 --scan-id au-demo-01 --scope au_bank_real --replay --bundled-fixtures

# 4. Live 100% passive discovery against real AU Small Finance Bank
python -m phase1 --scan-id au-live-01 --scope au_bank_real --ai-mode auto
```
