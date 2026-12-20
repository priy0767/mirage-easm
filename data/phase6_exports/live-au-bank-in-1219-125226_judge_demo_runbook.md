# Mirage — 5-Minute Live Judge Demonstration Runbook (`live-au-bank-in-1219-125226`)

- **Target Scope A (Real Bank):** `au_bank_real` (`passive_readonly`) — **Zero active probes proven:** `True` (`16` policy audit entries, `0` blocked attempts logged)
- **Offline Replay Ready:** `bundle_sha256=cfbb26aea0db9384...` (works 100% offline during judging)

## Minute 0:00–1:45 — Real AU Bank Passive Discovery & Supply-Chain Map (Phases 1–4)
- Show `50` discovered bank FQDNs across dual-apex `{'au.bank.in': 32, 'aubank.in': 2, 'razorpay.com': 16}` with `0` migration aliases and `3` archived URLScan `pHash` visual fingerprints.
- Open the Phase 3 Supply-Chain React Flow Graph (`11` nodes, `10` edges, `8` origin-anchored Tier-3/Tier-4 vendors).
- Highlight Phase 4 `AU` noise filtering: benchmark noise reduction = **N/A%** (vs. naive keyword baseline) and zero PII stored in infostealer aggregates.
- Open the **Target Policy Audit Log** confirming zero active packets were sent to `au.bank.in` / `aubank.in`.

## Minute 1:45–3:15 — False-Positive Suppression, Conflict Audit & Calibration (Phases 2 & 6)
- Show Phase 2 Benchmark (Naive CPE Matcher vs. Mirage Conflict-Aware Belief Engine): FP reduction = **N/A%**, Mirage FPR = **N/A** vs. Naive FPR = **N/A**, Brier score = **N/A** (target <= 0.12).
- Walk through the `3` emitted dual-sided **Owner Verification Questions** proving uncertain/unverified claims route to `owner_review` instead of emergency `Act`.
- Show the automated **100% Evidence Grounding Audit**: `47/47` valid SQLite `evidence_ids` (`passed=True`).

## Minute 3:15–5:00 — Closed-Loop Operationalization on Mock Bank Sandbox (Phases 5 & 6)
- Switch to **Scope B (`mock_bank_sandbox`, `127.0.0.1:8080`)**: Before scan detects `2` SSVC `Act` findings (unpatched jQuery CVE-2020-11022, missing SRI/CSP on payment checkout script, exposed `/api/legacy/debug`) and auto-dispatches deduplicated Jira/ServiceNow/Slack/SARIF/CEF artifacts.
- Apply the remediation patch on the sandbox twin and trigger the rescan: `Act` findings drop `2 -> 0`, blast radius drops by **100.0%**, and `0` tickets automatically transition to `verified_closed`.
- Close with Analyst Usability metrics: MTTT reduced by **N/A%** (`N/As -> N/As`), SUS score = **N/A/100**.
