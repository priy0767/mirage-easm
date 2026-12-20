# Mirage — Unified Banking External Attack Surface & Supply-Chain Intelligence Platform

**AUreka Hackathon (AU Small Finance Bank — Problem Statement 4) · Team Altai**

Mirage is a passive-first External Attack Surface Management (EASM) and third-/fourth-party supply-chain intelligence platform built for banking infrastructure. Findings are linked to SHA-256 evidence records (`[ev_...]`), access is controlled through server-side role-based permissions, and the platform uses a signed scope policy to help prevent actions outside the approved assessment scope.

- **Live Cloud Console (Render — Deterministic SQLite Mode):** https://mirage-easm.onrender.com/phase1
- **Demo Video:** [Watch Demo Video](https://drive.google.com/file/d/1ye8MFUHh_hjwzgk9PtrKoANPsCgxm500)
- **Author:** Priyanshu Soni · Team Altai

---

## Core Design Principles & Dual-Scope Guardrail

Mirage enforces scope boundaries in the FastAPI backend. Actions outside the allowed scope are blocked with HTTP 403 and recorded in the SQLite audit log.

| Scope | Target | Execution Mode |
| :--- | :--- | :--- |
| **Scope A (`au_bank_real`)** | `au.bank.in`, `aubank.in` | **Passive-only.** No active packets are sent to the bank infrastructure. Active probes and live ticket pushes are blocked with HTTP 403. |
| **Scope B (Mock Bank Sandbox)** | Local AltoroJ test environment | An isolated, ADMIN-gated test environment for accuracy benchmarks and patch verification. It does not touch real bank infrastructure. |

---

## End-to-End Architecture (Phases 0–6)

| Phase | Module | What It Does |
| :--- | :--- | :--- |
| **Phase 0** | **Scope & Governance** | Enforces three server-side roles (`CISO_READONLY`, `SOC_ANALYST`, `ADMIN`), the competition allowlist, a signed target policy, and SHA-256 evidence records plus a policy audit log in SQLite. |
| **Phase 1** | **Passive Discovery & API Intelligence** | Pairs `au.bank.in` with legacy `aubank.in` using passive sources such as certificate-transparency logs, Google DoH, Shodan InternetDB, Cloudflare Radar, Cloudflare URL Scanner, urlquery, OTX, and Wayback CDX. It separates confirmed and possible assets, builds a REST/SOAP/GraphQL API register, and calculates visual fingerprints. |
| **Phase 2** | **Technology & CVE Belief Engine** | Passively identifies technologies and enriches CVE information with CISA KEV, CVE.org CVSS, and FIRST EPSS v4. A conflict-aware Log-Likelihood Ratio (LLR) engine helps reduce false positives and sends unresolved cases for owner verification. |
| **Phase 3** | **Supply Chain, OSS & Vendors** | Maps Tier-3 and Tier-4 vendors, uses NetworkX to simulate supply-chain impact, checks JavaScript security controls such as SRI/CSP, checks open-source packages with OSV.dev and Google deps.dev, and tracks vendors in a security scorecard. |
| **Phase 4** | **Threat Intelligence & Triage** | Correlates passive threat-intelligence feeds, reduces benign-noise signals, and reviews lawful public sources such as Ransomware.live and public GitHub repositories. It separates unverified claims from corroborated signals and supports CERT-In six-hour incident-response readiness. |
| **Phase 5** | **SSVC Prioritisation & Response** | Combines exposure, criticality, exploitability, and supply-chain impact to prioritise issues using SSVC decisions (`Act`, `Attend`, `Track*`, `Track`). It generates response guidance and supports RBI, PCI DSS, CERT-In, SARIF 2.1, and SIEM CEF exports. |
| **Phase 6** | **Validation & Auditability** | Checks evidence links in SQLite, validates that no active packets were sent to real bank servers, supports offline judge replay, and labels usability benchmarks (`MTTT` / `SUS`) as rubric simulations. |

---

## Local AI vs. Cloud Deployment

| Runtime | AI / Query Mode | Purpose |
| :--- | :--- | :--- |
| **Local laptop (`127.0.0.1:8000`)** | SecureBERT 2.0 (ONNX) and optional Qwen3-4B (GGUF via `llama-server` on port `8080`) | SecureBERT extracts security-related information. Qwen3-4B can summarise verified SQLite records and provide clickable evidence references. Local processing keeps the data on the laptop. |
| **Render (`mirage-easm.onrender.com`)** | Deterministic SQLite Mode | Lightweight cloud deployment. It does not load the local AI models; dashboards and answers use saved, verified database records and predefined logic. |

---

## How to Run on Your Own Laptop

### Prerequisites

- Python 3.11 or newer and Git.
- 8 GB RAM recommended; 16 GB recommended if running the optional Qwen3-4B model.
- Optional: `llama.cpp` (`llama-server`) and a Qwen3-4B-Instruct GGUF model file for local generative AI.

### Step 1: Clone the repository

```bash
git clone https://github.com/priy0767/mirage-easm.git
cd mirage-easm
```

### Step 2: Create and activate a virtual environment

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**

```bash
python -m venv .venv
source .venv/bin/activate
```

### Step 3: Install dependencies

For the full local setup:

```bash
pip install -r requirements.txt
```

For the lightweight setup (without the heavier local ML packages):

```bash
pip install -r requirements-cloud.txt
```

### Step 4: (Optional) Start the local Qwen3-4B AI server

Mirage can run in deterministic SQLite mode without an LLM. To enable local Qwen3-4B responses, open a separate terminal and run:

```bash
llama-server -m /path/to/Qwen3-4B-Instruct-Q4_K_M.gguf --host 127.0.0.1 --port 8080
```

Replace the model path with the actual location of your GGUF file. The port is set explicitly to `8080` so it matches the Mirage configuration.

### Step 5: Launch Mirage

**Option A — Command line:**

```bash
python -m dashboard --port 8000
```

**Option B — Windows launcher:**

Double-click `start_mirage_live.bat`, or run it from PowerShell:

```powershell
.\start_mirage_live.bat
```

### Step 6: Open the console

1. Open `http://127.0.0.1:8000/operations` for the Operations Console, or `http://127.0.0.1:8000/phase1` for the Attack Surface Dashboard.
2. Use the Dataset selector to explore the preloaded datasets `au-live-02` and `au-bank-in-1220-073537`.
3. Use the RBAC selector (`CISO_READONLY`, `SOC_ANALYST`, `ADMIN`) to review role permissions and HTTP 403 guardrails.
4. Check the AI Inference Engine status. It should show `LIVE` when the local AI service is running, or indicate deterministic fallback mode when it is not.

### Step 7: Run automated tests

```bash
pytest
```

---

## Tech Stack

- **Backend & Storage:** Python 3.11+, FastAPI, Uvicorn, Pydantic v2, SQLite, NetworkX.
- **Frontend:** React, TypeScript, Vite.
- **Local AI:** SecureBERT 2.0 (ONNX Runtime), optional Qwen3-4B-Instruct (`llama-server` on port `8080`).
- **Passive feeds and enrichment:** CertSpotter/crt.sh, Google DoH, Shodan InternetDB, Cloudflare Radar, Cloudflare URL Scanner, urlquery, AbuseIPDB, abuse.ch, AlienVault OTX, Wayback CDX, CISA KEV, CVE.org, FIRST EPSS v4, OSV.dev, Google deps.dev, GreyNoise RIOT, Ransomware.live, and public GitHub search.

## Repository Structure

- `dashboard/` — FastAPI server, SQLite query layer, and React/TypeScript console.
- `phase1/`–`phase6/` — Passive discovery, vulnerability belief scoring, supply-chain analysis, threat intelligence, SSVC/response, and validation modules.
- `requirements.txt` / `requirements-cloud.txt` — Full local and lightweight cloud dependencies.
- `start_mirage_live.bat` — Windows launcher script.
- `pytest.ini` — Automated test configuration.

---

## Important Notes

- Scope A is passive-only; do not run active probes against real bank infrastructure.
- The Render deployment uses deterministic SQLite mode and does not run SecureBERT or Qwen3-4B.
- Local Qwen3-4B is optional and requires a compatible GGUF model file and sufficient system resources.
- Update the Demo Video link after uploading the final recording.
