# PhishGuard AI — Project Status

**Final review:** 2026-12-06
**Disposition:** Development concluded for the college mini-project; no additional feature phase is planned.
**Branch:** `codex-development`
**HEAD:** `9a7d08aa914422991433d4b2ce0e79e0d2ff9342`
**Stable checkpoint:** `phase-2.5-complete` → `40403a4fa50dedd916dfe8bcfe91c0bc4a099bda`

## Overview

PhishGuard AI is a local React/Vite website and FastAPI URL-assessment API. It performs static URL validation and feature extraction, optional DNS/RDAP/TLS checks, local brand-pattern analysis, runtime ML inference, hybrid risk scoring, and SQLite-backed history and reports. It does not fetch or render the submitted page.

The current checkout is not clean. Numerous tracked changes and untracked Phase 3–5 reports, tests, research documents, and other files were present before this review. They were preserved. This review changed documentation and `.gitignore` only: it removed a machine-specific `robocopy` command accidentally embedded in the ignore file, added an ignore rule for the unexplained local scratch file, and updated the requested project documents. No application source, model, dataset, or production database was changed. The frontend build regenerated ignored `dist/` output.

## Technology and architecture

| Layer | Technology and responsibility |
|---|---|
| Frontend | React 19, TypeScript 7, Vite 8, React Router, Tailwind, Recharts and Framer Motion. `src/App.tsx` provides routes/shared report and history context. |
| API | FastAPI and Uvicorn. `backend/main.py` creates the app with lazy services; `backend/api/routes.py` implements scanning, readiness/health, history, dashboard and JSON/PDF reports. |
| Detection | `backend/security/url_validator.py` enforces URL/address rules. `backend/services/feature_extractor.py` emits the URL features. `intelligence.py` provides optional network intelligence; `risk_engine.py` fuses evidence into a score and verdict. |
| Persistence | SQLite via `backend/database/database.py`. The demonstration session uses a fresh database under `%TEMP%`, separate from the configured production database. |
| Runtime ML | `backend/ml/model.py` verifies pinned artifact SHA-256 values before trusted joblib loading, validates feature schema/class semantics and predicts class-1 phishing probability. |
| Research | Research and historical evaluation material lives in root reports and `research/`. It does not approve model promotion or external-data acquisition. |

## Completed phases and reports

- **Detection audit / Phase 1:** Removed score suppression by known domains, corrected probability/confidence presentation, added evidence/coverage and low-risk gating, improved URL validation and reporting. Historical details: [DETECTION_AUDIT.md](./DETECTION_AUDIT.md), [DETECTION_FIX_REPORT.md](./DETECTION_FIX_REPORT.md).
- **Phases 2.1–2.5:** Historical dataset/model diagnostics, grouped experiments and calibration, and a one-time internal final-test evaluation. The Phase 2.5 partition is retired and must not be reopened or reused. Its results are historical research evidence, not independent validation. See [MODEL_RESEARCH_REPORT.md](./MODEL_RESEARCH_REPORT.md), [CALIBRATION_REPORT.md](./CALIBRATION_REPORT.md), and [FINAL_VALIDATION_REPORT.md](./FINAL_VALIDATION_REPORT.md).
- **Phase 2.6.1:** External-source/protocol research only. Dataset acquisition received a no-go; no external evaluation was performed. See [PHASE_2_6_1_REPORT.md](./PHASE_2_6_1_REPORT.md).
- **Phase 3.1:** Backend test database/model isolation and lazy initialization.
- **Phase 3.2:** Provider adapters and UI transparency implemented and mocked; no live provider call.
- **Phase 3.3:** Inference and evidence-fusion defects corrected and regression-tested; model bias/generalization remain unresolved.
- **Phase 3.4:** Provider legal/privacy gates and offline diagnostics implemented; providers remain disabled and live integration is unverified.
- **Phase 3.5:** **Blocked.** No independent dataset was acquired or scored. See [PHASE_3_5_REPORT.md](./PHASE_3_5_REPORT.md) and [INDEPENDENT_DATASET_VALIDATION_PLAN.md](./research/phase3_4/INDEPENDENT_DATASET_VALIDATION_PLAN.md).
- **Phase 4.0:** Security hardening and regression coverage completed; public deployment remains unsuitable. See [PHASE_4_0_REPORT.md](./PHASE_4_0_REPORT.md) and [SECURITY.md](./SECURITY.md).
- **Phase 5.0:** Recorded complete for local demo constraints, with 116 backend tests passing, build and Python compilation passing, and UI/API checks. See [PHASE_5_0_REPORT.md](./PHASE_5_0_REPORT.md), [END_TO_END_TEST_REPORT.md](./END_TO_END_TEST_REPORT.md), and [PERFORMANCE_REPORT.md](./PERFORMANCE_REPORT.md).
- **Phases 6.0/6.1:** No phase completion report was found. The requested final review and demo-state verification are documented here; the project is concluded as a college mini-project without claiming the formal completion of those phases.

## Model and provenance

- Runtime version observed: `phiusiil-random_forest-phishing-1.0`.
- Source recorded in metadata: UCI PhiUSIIL Phishing URL Dataset, CC BY 4.0 as recorded by the project.
- Model target: class `1 = phishing`, class `0 = legitimate`.
- Runtime schema: 12 ordered URL-derived features.
- The installed calibrator is applied, but its calibration has **not** been independently validated for the deployed model.
- Before loading, the live files matched both the runtime loader pins and the previously recorded Phase 3.3 fingerprints:

| Artifact | Verified SHA-256 |
|---|---|
| `models/phishing_model.joblib` | `a0992dcb99b5b093655767034f131ddfdf2d48e6ee1511e3a142a3a8472bfc86` |
| `models/phishing_preprocessing.joblib` | `2c7ecf1ff8144cc7385a638e2d94cd771cffe33404a4432e2dc6198f94296910` |
| `models/model_metadata.json` | `db7fa4bc6b876687777791ed40fdfde10009cb1f95bb8d4e8456d62863195f79` |

The runtime loader then successfully deserialized the trusted model and performed inference. No artifact was changed. Saved evaluation numbers are historical and do not establish independent performance; no new accuracy metric was generated.

## Final runtime verification (2026-12-06)

### Running services

- Website: **http://127.0.0.1:5173/**
- Backend: **http://127.0.0.1:8000/**
- API health: http://127.0.0.1:8000/api/health
- API readiness: http://127.0.0.1:8000/api/ready
- API documentation: http://127.0.0.1:8000/docs
- Backend database: isolated SQLite file under `%TEMP%\phishguard-final-demo-<unique-id>\demo.sqlite3` (not the production database)
- Threat providers were explicitly disabled in the backend process. The service is bound to loopback.

Final restart verification returned health `healthy`, readiness `ready`, database `ready`, machine learning `available`, and frontend HTTP 200. CORS preflight from `http://127.0.0.1:5173` succeeded. The shared browser rendered the Overview and reported **Backend reachable**; Overview, Scanner, History and Threat Intelligence pages were also visited during the review. The running demo database is intentionally empty because no browser scan was submitted to the network-enabled Uvicorn process.

The browser console recorded a CSP violation when a blob-backed worker was attempted. The page continued to render; the affected browser feature and practical impact were not determined. No CSP change was made during this finalization.

### Offline model/API workflow

A separate FastAPI `TestClient` workflow used a temporary SQLite database, the same trusted model directory, a static local resolver fixture, and mocked DNS/RDAP/TLS/threat providers. No external URL/provider request was made.

| Safe inert input | ML estimate | Risk score / verdict |
|---|---:|---|
| Reserved `https://example.com/` | 99.95% phishing | 20 / inconclusive |
| Synthetic `https://paypal-account-verify.example.net/login` | 100.00% phishing (API-rounded) | 47 / suspicious |

The synthetic suspicious URL is not a confirmed phishing URL. The `example.com` result demonstrates an important model false-positive behavior on a reserved benign example domain; the result is inconclusive rather than a low-risk verdict, but the phishing estimate is still wrong for this fixture. This is consistent with the previously documented `www`/apex collection shortcut. It remains a blocker for claiming dependable legitimate-URL predictions.

The two fixture scores differed, so constant risk scoring was **not reproduced in this limited offline comparison**. This does not establish that all score-constancy reports are resolved for every input.

The offline API workflow also verified:

- 12-feature inference path and available ML probability output.
- Mocked DNS, RDAP and TLS fields and explicit unavailable threat-provider status.
- Two persisted reports, history and dashboard counts.
- JSON and PDF report retrieval and scan deletion.
- Loopback/private-IP rejection (HTTP 400) and empty input validation (HTTP 422).
- No live threat provider call, live phishing URL visit, production DB access, dataset access, or model modification.

The browser scan action itself was deliberately not submitted: the ordinary running backend may perform DNS/RDAP/TLS operations for a submitted hostname even though external threat providers are disabled. The API lifecycle was instead exercised in-process with mocked network functions.

## Final status and limitations

The mini-project is considered concluded. The table records verified functionality and accepted limitations; remaining items are not planned development tasks. Independent ML validation and live threat intelligence remain limitations, and public deployment is not approved.

| Feature / phase | Implementation status | Verification status | Existing problem | Remaining work / limitation | Priority | Disposition |
|---|---|---|---|---|---|---|
| Loopback frontend/backend startup | Completed and verified | Both servers running; health, readiness, CORS and browser backend status passed | Services stop with their owning processes/laptop session | Keep terminals/processes alive during manual inspection | College demo — essential | Open the website URL above |
| Overview, Scanner, History, Threat Intelligence routes | Completed and verified | Browser rendered these routes; Overview showed backend data and History empty-state; Intelligence showed 0/4 active | Browser scan submission not exercised | Finish approved interactive browser walkthrough without sending live targets | College demo — essential | Inspect route navigation and empty/error states |
| URL scan API and feature extraction | Completed and verified | Offline TestClient scan with mocks; feature output and stored report returned | No browser-submitted scan was performed; ordinary backend checks may resolve/connect to validated targets | If browser scan demo is required, approve a safe local mock/stub approach or explicitly approve a reserved test target's metadata lookups | College demo — essential | Do not submit a live phishing URL |
| Trusted model loading and inference | Completed and verified | All three hashes matched; `/api/ready` reported ML available; offline inference returned probabilities | Verified loadability does not imply prediction correctness | Keep artifact hashes/provenance fixed; do not retrain/promote | College demo — essential | Display probability as estimate, not certainty |
| Heuristics and hybrid scores | Completed and verified | Offline fixtures returned scores 20 and 47 | Two samples cannot prove the absence of every constant-score case | Expand only with safe mocked fixtures if approved | College demo — high | Preserve separate score/probability/verdict semantics |
| Legitimate-domain predictions | Partially completed | Reserved `example.com` inference reproduced a 99.95% phishing estimate and inconclusive verdict | Known severe false-positive behavior remains; dataset has a documented `www` shortcut | Independent, adjudicated benign apex/non-`www` evaluation is needed before corrective model/threshold decisions | Model reliability — high; external evaluation blocked | Keep current model research-only; do not tune on retired test |
| DNS, RDAP and TLS | Implemented but not verified | API fields/statuses verified using mocks only | Live operation, network timeouts and external accuracy not verified in this run | Separate explicit approval and safety review before live checks | Demo — medium; production — high | Continue mocked verification |
| Threat intelligence | Implemented but not verified | UI and config report disabled / 0 of 4 active; no requests made | Credentials, terms, entitlements, quotas and live availability unverified | Keep disabled unless provider-specific terms/privacy approval is supplied | Optional for college demo; production review required | Do not enable providers now |
| History/dashboard/report JSON/PDF/delete | Completed and verified | Offline API lifecycle verified with isolated DB | Browser report-view/download/delete controls were not exercised in this session | Optional final browser check using reports produced only by an approved mock workflow | College demo — high | Keep the demo DB isolated |
| Backend regression tests | Completed and verified | `116 passed` in 4.27 s; existing pytest-asyncio fixture-loop-scope and Starlette/AnyIO deprecation warnings appeared | Warning cleanup remains optional | Consider warning cleanup separately after approval | College demo — essential | Rerun before any backend edits |
| Python compilation and frontend production build | Completed and verified | Both passed in this review | Build regenerated ignored `dist/` output | No further build needed unless code changes | College demo — essential | Preserve current worktree |
| Frontend lint | Blocked | `npm run lint` attempted; Windows Application Control blocked Oxlint native binding and WASI fallback is unavailable | Security control blocks lint execution | Resolve only through an approved compatible environment/tool; do not bypass policy | Quality — medium | Keep limitation documented |
| Independent dataset validation / Phase 3.5 | Blocked | No dataset acquired/evaluated; historical report records blockers | Rights, field-projection, overlap attestation and independent labels are unresolved | Meet the acquisition and protocol gates in the existing plan; retired Phase 2.5 test must remain closed | Research — high; not needed to run demo | No acquisition/evaluation without explicit approval |
| Phase 6.0 | Not formally completed | No completion report or completion evidence found | Phase purpose/completion criteria are not recorded in the reviewed reports | Not planned; development concluded | Out of scope | Do not start a new phase |
| Phase 6.1 | Not formally completed | Local startup, page loading, backend connectivity and mocked API workflow verified | Browser scan submission and UI report download were not performed; API lifecycle was tested offline | Not planned; documentation and final review complete | Out of scope | Do not start a new phase |
| Public deployment/security readiness | Blocked | Phase 4/5 reports document unresolved deployment risks | No per-user authorization, encryption/retention, distributed rate limiting, hard DNS timeout, production CSP verification, or Python advisory scan | Resolve deployment requirements separately; external validation is also absent | Production — not ready | Do not deploy publicly |

### Demonstration instructions

1. Keep the two loopback services running and inspect the website at `http://127.0.0.1:5173/`.
2. Show the overview, scanner page, history empty-state, provider-disabled state, and backend status.
3. If demonstrating a scan interactively, first decide how to keep DNS/RDAP/TLS offline. The verified model/API examples above ran only under mocked network dependencies; do not use active phishing URLs.
4. Describe the `example.com` false-positive result honestly and make no independent accuracy claim.

### Accepted limitations (not planned work)

- Browser-level report/view/download/delete walkthrough was not performed; isolated API lifecycle tests verified history, dashboard, JSON/PDF, deletion, and input errors.
- No interactive scan is required for the demonstration; normal scans can perform DNS/RDAP/TLS lookups.
- Frontend lint remains blocked by Windows Application Control.
- Independent model validation remains blocked and is not being pursued for this mini-project.

### Public deployment is out of scope and not ready

- Rights-cleared independent dataset with independent labels, overlap safeguards, and supported legitimate apex/no-`www` coverage.
- Independent model and calibration validation; current model must not be presented as externally validated.
- User authentication/authorization, database protection and retention, distributed rate limiting, resolver timeouts, deployment CSP/security headers, and Python dependency advisory review.
- Separate provider terms/privacy approval and explicit activation before any provider integration is used live.

## Exact local startup commands

Run each service in its own PowerShell window with the current directory set to the repository root. These commands intentionally do not load `backend\.env`; they set a fresh demo database and keep providers disabled.

**Backend**

```powershell
# Run from the repository root.
$demoRoot = Join-Path $env:TEMP ('phishguard-demo-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $demoRoot | Out-Null
$env:DATABASE_PATH = Join-Path $demoRoot 'demo.sqlite3'
$env:PHISHGUARD_MODEL_DIR = (Resolve-Path .\models).Path
$env:CORS_ORIGINS = 'http://127.0.0.1:5173,http://localhost:5173'
$env:PHISHGUARD_API_KEY = ''
$env:PHISHGUARD_THREAT_INTEL_ENABLED = 'false'
$env:PHISHGUARD_ENABLE_LIVE_PROVIDER_DIAGNOSTICS = 'false'
$env:PHISHGUARD_ENABLE_LIVE_THREAT_TESTS = 'false'
$env:PHISHGUARD_LIVE_TEST_APPROVED = 'false'
$env:THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS = ''
$env:VIRUSTOTAL_API_KEY = ''
$env:VIRUSTOTAL_PRIVATE_API_AUTHORIZED = 'false'
$env:GOOGLE_WEBRISK_API_KEY = ''
$env:PHISHTANK_API_KEY = ''
$env:PHISHTANK_USAGE_APPROVED = 'false'
$env:URLHAUS_API_KEY = ''
$env:URLHAUS_COMMERCIAL_USE_APPROVED = 'false'
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

**Frontend**

```powershell
# Run from the repository root.
npm run dev -- --host 127.0.0.1 --strictPort
```

The currently running services use those ports. Stop services with Ctrl+C in their hosting terminals when finished.

## Commands run during this review

| Command/check | Result |
|---|---|
| `git --no-optional-locks status --short --branch` | Branch `codex-development`; existing modifications/untracked files present and preserved |
| `git rev-parse HEAD` | `9a7d08aa914422991433d4b2ce0e79e0d2ff9342` |
| `git rev-parse --verify 'phase-2.5-complete^{commit}'` | `40403a4fa50dedd916dfe8bcfe91c0bc4a099bda` |
| `.\.venv\Scripts\python.exe -m pytest backend\tests -q` | **116 passed** in 4.27 s |
| `.\.venv\Scripts\python.exe -m compileall -q backend` | Passed |
| `npm run build` | Passed; TypeScript and Vite build |
| `npm run lint` | Blocked by Windows Application Control; no bypass attempted |
| SHA-256 checks on all three model artifacts | Matched trusted loader pins and recorded provenance |
| Offline TestClient API lifecycle with mocked network dependencies | Passed: model inference, risk variation, history/dashboard, JSON/PDF reports, delete, SSRF rejection and input validation |
| Browser checks | Overview, Scanner, History and Threat Intelligence loaded; backend reachable |
| Health / readiness / CORS | Passed; ML available; demo DB ready; CORS preflight 200 |
| Provider/network activity | No external provider requests or live phishing URL requests made |

No commit, push, deployment, dependency install, model change, dataset access, or production database access was performed.
