# Mirage Phase 6 Validation & Demonstration Report (`au-live-04`)

- **Generated (UTC):** 2026-12-18T07:01:12Z
- **AI Engine:** mode=`live`, llm=`llama-server`, is_mock=`False`

## Track A — Ground-Truth Sandbox Benchmarks (Zero Active Real-Bank Probing)
- **Eval Run ID:** `eval_d51eee9d5c7a5e` (dataset `mirage-gt-v1.0.0`)
- **Phase 1 Ownership & Env:** Precision=1.0, Recall=0.9, Env Accuracy=1.0
- **Phase 2 CVE (Mirage vs. Naive Baseline):** Precision=1.0 (naive 0.4444), Recall=0.8889, FPR=0.0 (naive 0.7143, **100.0% FP reduction**), FNR=0.1111
- **Phase 3 Vendor & Script Recovery:** Role Precision=1.0, Recall=0.8889, FNR=0.1111
- **Phase 4 'AU' Noise Filtering:** Precision=1.0 (naive 0.375), FPR=0.0 (naive 1.0, **100.0% noise reduction**)
- **Phase 5 SSVC `Act`:** Precision=1.0, Recall=1.0, Conflicts leaked to `Act`=0
- **Probability Calibration:** Brier Score=**0.015613** (target <= 0.12, backend=`scikit-learn`, ECE=0.0633)
- **All Track A Targets Met:** `True`

## Track B — Real AU Bank Passive Telemetry Audit (`au-live-04`)
- **Eval Run ID:** `eval_22be87ebbce56e` (`au_bank_real` / `passive_readonly`)
- **Zero Active Packets Proof:** `zero_active_packets_proven=True` (`386` audit rows, `0` blocked attempts)
- **Surface Coverage:** `22/22` bank FQDNs corroborated by >=2 independent source groups (`coverage_ratio=1.0`); dual-apex={'au.bank.in': 20, 'aubank.in': 2}; vendors={'total': 26, 'tier3': 22, 'tier4': 4}
- **Freshness SLA:** Capture p50=0.005h / p95=8274.862h (SLA <= 168.0h); Feed p50=4275.602h / p95=9051.019h (SLA <= 24.0h); stale=94
- **100% Evidence Grounding Audit:** `232/232` valid SQLite citations (`rate=1.0`, violations=0, passed=`True`)
- **Performance Profile:** wall_clock=0.8122s, peak_ram=1325.41 MB (`psutil`), sqlite_size=1.703 MB, live_llm={'endpoint': 'http://127.0.0.1:8080', 'error': 'HTTP Error 502: Bad Gateway'}

## Analyst Usability Trial
- **Eval Run ID:** `eval_4b1db384b023b3` (`structured_rubric_simulation`)
- **Median Time-to-Triage (MTTT):** `405.0s -> 115.0s` (**71.6% faster**, target >= 50%)
- **SUS Score:** **84.17/100** (target >= 80)

## Offline-Resilient Judge Demo Harness
- **Replay Bundle:** `data\phase6_exports\au-live-04_replay_bundle.json` (SHA-256 `65d79bc14480387e...`)
- **5-Minute Judge Runbook:** `data\phase6_exports\au-live-04_judge_demo_runbook.md`
