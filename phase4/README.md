# Mirage Phase 4 — Threat Intelligence (100% Passive & Lawful)

Overlay on the Phase 0–3 repository root. Adds `phase4/` and `tests/test_phase4.py`; changes no Phase 0–3 file.

## Phase 0 Imports (Unchanged)
* `db`: `open_db`, `DEFAULT_DB_PATH`
* `core.evidence_store`: `add_evidence`, `cache_payload`, `load_cached_payload`, `require_evidence`, `canonical_json`, `sha256_hex`, `to_iso_utc`, `utc_now_iso`
* `core.policy_guard`: `PolicyGuard`, `check_and_log`, `get_guard`, `start_scan`
* `core.belief_engine`: `Signal`, `assess`, `BeliefResult`, `CLAIM_UNVERIFIED`, `CLAIM_CORROBORATED`, `CLAIM_FALSE_POSITIVE`
* `core.local_ai`: `LocalAI`, `load_local_ai`, `StrictModel`, `cosine`, `wrap_untrusted`, `LocalAIError`

## Optional Live Feed API Keys (All Feeds Work Offline in `--replay` Mode)
| Env Variable | Feed | Free Tier / Notes |
| :--- | :--- | :--- |
| *(none needed)* | **Hudson Rock Cavalier** | Free keyless aggregate infostealer counts (zero PII stored) |
| *(none needed)* | **Ahmia.fi** | Free clearnet Tor index metadata (never visits `.onion`) |
| `RANSOMWARE_LIVE_API_KEY` *(optional)* | **Ransomware.live v2** | Works keyless or with free PRO `X-API-KEY` |
| `GREYNOISE_API_KEY` *(optional)* | **GreyNoise Community** | Labels `RIOT` (Cloudflare/Akamai) & `NOISE` scanners |
| `ABUSECH_AUTH_KEY` | **URLhaus & ThreatFox** | Free key from `auth.abuse.ch` (`Auth-Key` header) |
| `OTX_API_KEY` | **AlienVault OTX** | Free key from `otx.alienvault.com` |
| `ABUSEIPDB_API_KEY` | **AbuseIPDB** | Free tier: 1,000 IP checks/day |

## Quick Run Commands

```powershell
# Run full test suite (Phases 0, 1, 2, 3, and 4)
pytest -v

# Run live passive Phase 4 against your real AU Bank scan (au-live-02)
python -m phase4 --scan-id au-live-02 --ai auto --brief data\au_phase4_brief.md
```
