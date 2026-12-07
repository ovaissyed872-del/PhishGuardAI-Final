# PhishGuard AI — Final Project Report

**Review date:** 2026-12-06
**Project disposition:** Concluded as a college mini-project
**Branch:** `codex-development`
**No commit, push, or deployment was performed.**

## Project overview

PhishGuard AI is a local web application for assessing submitted URLs. It combines URL validation and lexical features, optional domain/TLS intelligence, heuristic evidence, hybrid risk scoring, and optional locally loaded ML inference. Results can be stored in scan history and retrieved as JSON or PDF. The application does not fetch or render the submitted page.

The project is considered sufficient for the college mini-project. No additional feature work, redesign, model retraining, research phase, or public deployment is planned.

## Technology and dependencies

- **Frontend:** React 19, TypeScript 7, Vite 8, React Router, Tailwind, Recharts, Framer Motion.
- **Backend:** Python 3.11/3.12, FastAPI, Uvicorn, Pydantic, SQLite.
- **Detection/runtime:** URL feature extraction, heuristic/hybrid risk engine, scikit-learn/XGBoost-based model loading, NumPy/pandas, tldextract, ReportLab, SHAP.
- **Tests/build:** pytest and frontend packages pinned in `package-lock.json`.
- **Install sources:** `backend/requirements.txt` and `package-lock.json`. The reviewed environment used Python 3.12.5, Node 26.13.0 and npm 11.20.0.

Install on Windows from the repository root if setting up a new environment:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
npm ci
```

## Architecture

| Component | Responsibility |
|---|---|
| `src/` | React/Vite user interface, routes, shared state and API client |
| `backend/main.py` | FastAPI app, CORS and lazy service initialization |
| `backend/api/routes.py` | Scan, health/readiness, history, dashboard, JSON/PDF report routes |
| `backend/security/url_validator.py` | HTTP(S) validation and SSRF/private-address safeguards |
| `backend/services/` | URL features, optional intelligence, brand analysis and risk fusion |
| `backend/ml/model.py` | Trusted artifact integrity/schema checks and local inference |
| `backend/database/` | SQLite scan/report persistence |
| `backend/tests/` | Backend regression and isolated end-to-end tests |
| `models/`, `datasets/` | Local-only protected artifacts; not required in GitHub source distribution |

## Implemented functionality

- Overview dashboard and backend status.
- URL scanner with URL validation, feature extraction and risk assessment.
- Optional ML probability estimate, shown separately from heuristic risk score and verdict.
- Evidence/coverage reporting and contextual domain/TLS fields.
- Scan history and dashboard statistics.
- JSON and PDF report endpoints and scan deletion.
- Threat-intelligence configuration/status interface; provider requests remain disabled by default.
- Loopback development setup using a fresh temporary demonstration database.

## Verification results

### Latest closeout checks

- Targeted test: `.\.venv\Scripts\python.exe -m pytest backend\tests\test_phase5_e2e.py -q` — **2 passed**. Covers isolated scan/report history, dashboard counts, JSON/PDF report responses, deletion and malformed input handling.
- Runtime health: `http://127.0.0.1:8000/api/health` returned healthy; readiness at `/api/ready` returned ready with database ready and ML available.
- Frontend: `http://127.0.0.1:5173/` returned HTTP 200.
- CORS preflight from the frontend origin passed. Threat-provider calls and live phishing URL requests were not made.
- Model artifacts' SHA-256 values matched the pinned loader values and recorded provenance before the trusted model was loaded.

### Earlier recorded verification (not rerun during the final focused check)

- Full backend test suite: **116 passed**; existing pytest-asyncio fixture-loop-scope and Starlette/AnyIO deprecation warnings were recorded.
- `.\.venv\Scripts\python.exe -m compileall -q backend` — passed.
- `npm run build` — passed.
- `npm run lint` — blocked because Windows Application Control prevented Oxlint's native binding from loading and its WASI fallback was unavailable. No security control was bypassed.

API lifecycle verification used a `TestClient`, isolated temporary database and mocked DNS/RDAP/TLS/provider functions. It verified offline feature extraction/model inference, distinct risk scores for two safe fixtures, history/dashboard, JSON/PDF reports, deletion, address rejection and input validation. The browser scan submit action and browser-level report download buttons were not exercised.

## Runtime observation and limitations

- The trusted runtime model reports version `phiusiil-random_forest-phishing-1.0`, uses 12 ordered features and class 1 for phishing.
- In the earlier isolated mocked run, reserved `https://example.com/` produced a 99.95% phishing estimate with risk score 20 and an inconclusive verdict. This is a reproduced false positive. A synthetic reserved-domain fixture produced a different score, but that does not establish model accuracy or generalization.
- Independent ML/dataset validation remains blocked and is not being attempted. The retired Phase 2.5 final-test partition must not be reused.
- Live DNS/RDAP/TLS behavior was not verified in the final runtime review. A normal scan can perform network-backed metadata checks.
- Threat intelligence remains disabled. No provider terms, credentials, entitlements or live operation were validated.
- A browser console CSP violation was observed when a blob-backed worker was attempted. The page still rendered; the affected feature and impact were not determined.
- Public deployment is not ready: independent validation, user authorization, database protection/retention, distributed rate limiting, resolver timeouts, production CSP review and dependency advisory review remain unresolved.

## Demonstration instructions

Run the backend and frontend in separate PowerShell windows. These commands bind to loopback, use an isolated database under `%TEMP%`, and keep provider requests disabled.

**Backend terminal:**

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

**Frontend terminal:**

```powershell
# Run from the repository root.
npm run dev -- --host 127.0.0.1 --strictPort
```

Open **http://127.0.0.1:5173/**. Health is at `http://127.0.0.1:8000/api/health`, readiness at `http://127.0.0.1:8000/api/ready`, and API docs at `http://127.0.0.1:8000/docs`. Keep both terminals open and stop each service with Ctrl+C. Do not submit active phishing URLs. For a safe walkthrough, show the overview, scanner page, history state, provider-disabled state and backend status. Explain that scan/history and JSON/PDF lifecycle behavior was verified through isolated automated API tests; do not imply that browser downloads or live intelligence were manually verified.

## GitHub publication preparation

- `.gitignore` excludes environment files, local SQLite stores, datasets, model artifacts, dependencies and build outputs; `.env.example` remains the placeholder template.
- A machine-specific `robocopy` command/path was removed from `.gitignore`; a narrow ignore rule was added for an unexplained local scratch filename. That file itself was preserved.
- The worktree contains pre-existing modifications and untracked reports, tests and research material. Do not stage everything blindly. Review each candidate file for secrets, private data, local databases, model/dataset artifacts, and unnecessary research outputs before publication.
- No files were staged for this closeout. No commit, push, or deployment occurred.

## Final status

The local application is runnable and key backend features have isolated test coverage. Known false-positive behavior and independent validation gaps should be stated honestly in a college presentation. Independent ML validation and live threat intelligence remain limitations; public production deployment is out of scope.

For exact current project context and the complete categorized status, see [PROJECT_STATUS.md](./PROJECT_STATUS.md) and [SESSION_HANDOVER.md](./SESSION_HANDOVER.md).
