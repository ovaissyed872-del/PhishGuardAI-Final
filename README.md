# PhishGuard AI

PhishGuard AI is a local React and FastAPI phishing URL assessment platform. It performs HTTP(S) URL validation and SSRF checks, URL-only feature extraction, optional DNS/RDAP/TLS checks, local brand-pattern analysis, hybrid risk scoring, SQLite scan history, JSON/PDF reports, and optional runtime ML inference. It does not fetch or render submitted web pages.

## Requirements and dependencies

- Windows 10/11
- Node.js 20.19+ or 22.12+ (the reviewed environment used Node 26.13.0 and npm 11.20.0)
- Python 3.11 or 3.12 (the reviewed environment used Python 3.12.5)
- Python packages pinned in `backend/requirements.txt` (including FastAPI, Uvicorn, Pydantic, scikit-learn, XGBoost, NumPy, pandas, tldextract, ReportLab, SHAP, and test dependencies)
- Frontend packages pinned by `package-lock.json` (React, TypeScript, Vite, Tailwind, React Router, Recharts, and Framer Motion)

Install dependencies once from the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
npm ci
```

No PowerShell activation policy change is required. Invoke the virtual-environment interpreter directly as shown.

## Run locally (Windows PowerShell)

Run the backend and frontend in **separate PowerShell terminals**. These demo commands bind to loopback, use a fresh database under `%TEMP%`, keep external threat intelligence disabled, and do not load `backend\.env`. Do not submit active phishing URLs. Normal scans may perform DNS/RDAP/TLS checks against submitted public hosts.

### Terminal 1 — backend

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

### Terminal 2 — frontend

```powershell
# Run from the repository root.
npm run dev -- --host 127.0.0.1 --strictPort
```

Open **http://127.0.0.1:5173/**. The backend health endpoint is http://127.0.0.1:8000/api/health, readiness is http://127.0.0.1:8000/api/ready, and interactive API documentation is http://127.0.0.1:8000/docs. Keep both terminals open. Press Ctrl+C in each to stop the services. If either port is occupied, stop the other local service or update the backend CORS origin and frontend API endpoint consistently before restarting.

The backend uses environment variables read by the process; `backend/config.py` does not automatically load `.env` files. The commands above explicitly set an isolated demo database and provider-off flags.

### First-run model note

The dataset and trained model bundles are intentionally excluded from Git. If the trusted runtime artifacts are absent from `models/`, the application still starts but reports ML as unavailable. Only use the project-approved model files after verifying the SHA-256 values pinned in `backend/ml/model.py`. Do not retrain or change protected artifacts as part of this demo setup.

## Verification commands

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests -q
.\.venv\Scripts\python.exe -m compileall -q backend
npm run build
npm run lint
```

The reviewed backend suite passed 116 tests and the build/compile checks passed. In the reviewed Windows environment `npm run lint` was blocked because Windows Application Control prevented Oxlint's native binding from loading and the WASI fallback was unavailable. Do not bypass Windows security controls.

## Architecture and implemented features

```text
src/                         React/Vite frontend and pages
  services/api.ts             Frontend-to-FastAPI adapter
backend/
  main.py                     Lazy FastAPI app, CORS, API safeguards
  api/routes.py               Scan, readiness, history, dashboard, reports
  security/url_validator.py   HTTP(S), address and SSRF validation
  services/                   Feature extraction, intelligence, risk fusion
  ml/model.py                 Trusted artifact validation and inference
  database/database.py        SQLite history and report persistence
  tests/                      Isolated backend regression tests
models/                       Local trusted model artifacts (gitignored)
datasets/                     Local datasets (gitignored; not needed to run)
```

Implemented user-facing features include Overview dashboard, URL Scanner, scan History, Threat Intelligence configuration/status page, Settings, backend health status, heuristic and optional ML assessments, evidence/coverage and verdict presentation, persistent scan reports, filtering/deletion, and JSON/PDF report endpoints. Threat intelligence remains disabled unless separately configured and explicitly approved.

## Environment variables

`backend/.env.example` is a placeholder template, not an automatically loaded configuration. `backend/config.py` reads process environment variables; Uvicorn can load an explicitly selected file with `--env-file backend\.env`. Keep any real `backend\.env` local and untracked. The loopback demo commands above do not need provider credentials:

- `VIRUSTOTAL_API_KEY`
- `VIRUSTOTAL_PRIVATE_API_AUTHORIZED` (must be `true` only when the organization has confirmed a commercially permitted private API entitlement)
- `GOOGLE_WEBRISK_API_KEY` (Web Risk is used instead of the non-commercial Safe Browsing API)
- `PHISHTANK_API_KEY`
- `PHISHTANK_USAGE_APPROVED` (operator attestation after reviewing current API terms)
- `URLHAUS_API_KEY`
- `URLHAUS_COMMERCIAL_USE_APPROVED` (operator attestation after confirming community fair-use or commercial subscription eligibility)
- `PHISHGUARD_THREAT_INTEL_ENABLED` (defaults to `false`; explicitly enable only after provider terms and privacy review)
- `THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS` (comma-separated exact registered domains explicitly approved for external lookups; empty means all scan-time provider requests are blocked)
- `THREAT_INTEL_MAX_REQUESTS_PER_MINUTE`
- `THREAT_INTEL_<PROVIDER>_CACHE_TTL_SECONDS`
- `CORS_ORIGINS`
- `DATABASE_PATH`
- `PHISHGUARD_MODEL_DIR`

Provider credentials are backend-only; do not put them in `VITE_` variables or frontend code. Credentials are optional, and each unconfigured provider is reported as `NOT_CONFIGURED`. Provider lookups are disabled by default even if keys are present. VirusTotal's Public API is explicitly barred from commercial products/services and is limited to 4 requests/minute and 500/day; this application only enables it after the operator attests a private/commercial entitlement. URLhaus community API is governed by fair-use terms and commercial/for-profit usage may require a paid subscription. PhishTank's API key is optional under its docs, but this application conservatively requires a configured key and operator terms approval. Google Web Risk Lookup API currently documents 100,000 free `uris.search` calls per month and $0.50 per 1,000 calls above that; billing and quotas can change. Provider request limits and cache TTLs are configurable in `backend/.env.example`; the local default cap does not replace vendor quotas or terms.

When enabled, providers receive only the URL scheme and registered domain (not the original path, query, or subdomain), and only when that exact registered domain appears in `THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS`. URLs containing any non-root path or query, IP literals, credentials, identifying subdomains, or token-like/personal-data-like domain labels are blocked. The exact-domain allowlist is an operator privacy attestation; do not add domains that may contain personal information or data you are not authorized to share. Provider checks therefore assess the allowed root URL only, not the originally submitted path. Provider results are cached in process memory, and a no-match result does not establish that a site is safe. URLhaus evidence means a URL/domain is listed as malware-related and is not, on its own, a phishing label. Google Web Risk production lookups check its `SOCIAL_ENGINEERING` list.

### Provider setup

- **Google Web Risk:** Create a Google Cloud project, enable Web Risk, configure an API key restricted to the Web Risk API, and review billing and Cloud terms. Set `GOOGLE_WEBRISK_API_KEY`.
- **VirusTotal:** Do not use a Public API key in this product: VirusTotal documents that Public API use is non-commercial only. Obtain an appropriate private/commercial API contract and verify permitted use for this product. Set `VIRUSTOTAL_API_KEY` and `VIRUSTOTAL_PRIVATE_API_AUTHORIZED=true` only after that review.
- **PhishTank:** Register an application and obtain its API key. The API docs state a key is optional but increases rate limits; this app requires a key and `PHISHTANK_USAGE_APPROVED=true` as a conservative deployment gate. Confirm current usage rights and product terms before approval.
- **URLhaus:** Obtain an Auth-Key through the abuse.ch Authentication Portal. Its Community API is subject to fair-use principles and commercial/for-profit needs may require the enhanced paid API. Verify the correct tier and terms, then set `URLHAUS_COMMERCIAL_USE_APPROVED=true`.

Provider keys are not connectivity-tested by configuration display. Run offline diagnostics:

```powershell
& .\.venv\Scripts\python.exe -m backend.scripts.threat_provider_diagnostics --env-file backend\.env
```

The diagnostics command is offline by default. Its only prepared live probe uses Google's officially documented test URI and is disabled unless `PHISHGUARD_ENABLE_LIVE_PROVIDER_DIAGNOSTICS=true`, `PHISHGUARD_THREAT_INTEL_ENABLED=true`, a Google Web Risk key, `--live`, and `--confirm-live-requests` are all present:

```powershell
$env:PHISHGUARD_ENABLE_LIVE_PROVIDER_DIAGNOSTICS = "true"
& .\.venv\Scripts\python.exe -m backend.scripts.threat_provider_diagnostics --env-file backend\.env --provider "Google Web Risk" --live --confirm-live-requests
```

VirusTotal, PhishTank, and URLhaus live diagnostic probes are intentionally not implemented until a documented non-sensitive health check or officially designated safe test input and current use terms are verified. No live request is made by default.

When configured, `PHISHGUARD_API_KEY` protects non-health backend API routes. The frontend does not contain or inject this key; for browser-based deployments, configure a trusted reverse proxy to authenticate users and add the backend header server-side. Do not copy this secret into frontend build variables. Without a configured key, the backend accepts non-health API requests only from loopback clients.

## Security deployment notes

- Keep the API bound to loopback during local development. For any network deployment, set a strong `PHISHGUARD_API_KEY`, terminate TLS at a trusted reverse proxy, restrict the proxy and backend network paths, and have the proxy authenticate users and inject the API key. The backend's no-key exception is loopback-only and is not a substitute for deployment authentication.
- The API accepts only configured exact CORS origins, limits API request bodies to 16 KiB, and applies an in-process limit of 30 API requests per client address per minute. These limits are not distributed across workers or instances.
- Scan history is stored in the configured SQLite file. The stored URL omits path, query, and fragment, but hostname and report evidence remain sensitive. Apply restrictive filesystem permissions, backups and retention controls; the application does not encrypt the database or impose automatic retention.
- The model loader checks the configured model and preprocessing artifact SHA-256 values before deserialization and deserializes from those same open file handles. Approved model changes require review and corresponding trusted-hash updates. Never load untrusted joblib files.
- `index.html` includes a Content Security Policy meta policy, and the Vite development/preview server adds response security headers and denies selected sensitive paths. A production web server or reverse proxy must independently configure equivalent HTTP security headers, including `frame-ancestors`, and update the CSP `connect-src` for the deployed API origin.
- URL validation blocks non-public addresses and pins resolved public addresses for the TLS check. DNS lookups use the operating system resolver and do not have an application-level hard timeout; external resolution also discloses the hostname to the configured resolver. Do not expose this service as an unrestricted URL-fetching proxy.

## Model files and evaluation limitations

The runtime expects these local artifacts under `models/`:

- `phishing_model.joblib`
- `phishing_preprocessing.joblib`
- `model_metadata.json`

They are excluded from Git. The loader verifies pinned SHA-256 digests, feature schema and class semantics before loading. Without the verified artifacts, ML is explicitly unavailable; do not substitute untrusted files. Model training is not part of the finished mini-project setup.

The installed model is a URL-feature Random Forest. Its reported phishing probability is an estimate, not certainty. Independent external ML validation and calibration are unavailable. The project reports a reproduced high phishing estimate for the reserved `example.com` fixture; do not represent the model as generally accurate or externally validated. Historical internal metrics in reports are not independent performance evidence. The retired Phase 2.5 final-test partition must not be reopened or reused.

No dataset is needed to run the application. Dataset files, trained artifacts and databases are excluded from Git; do not publish them without an explicit rights, privacy and provenance review.

## Testing

```powershell
& .\.venv\Scripts\python.exe -m pytest backend/tests -q
```

Use the reserved test domains and mocked network responses instead of contacting live phishing sites.

Offline provider integration tests are part of `backend/tests` and never use network access. The separate `backend/live_tests` suite is not included in the normal backend test command. Its Google-only test requires `PHISHGUARD_ENABLE_LIVE_THREAT_TESTS=1`, `PHISHGUARD_LIVE_TEST_APPROVED=1`, `PHISHGUARD_THREAT_INTEL_ENABLED=true`, and an authorized Google Web Risk key. It sends only the official Web Risk malware test URI to Google's API; it does not visit that URI. Do not run it before provider configuration and testing are explicitly approved.

After explicit approval, configure the authorized Google key in the current PowerShell process through your approved secret-management workflow, then opt in and run:

```powershell
$env:PHISHGUARD_ENABLE_LIVE_THREAT_TESTS = "1"
$env:PHISHGUARD_LIVE_TEST_APPROVED = "1"
$env:PHISHGUARD_THREAT_INTEL_ENABLED = "true"
& .\.venv\Scripts\python.exe -m pytest backend\live_tests -q
```

## Security and limitations

- Only HTTP/HTTPS URLs are accepted.
- The backend blocks localhost, private, loopback, link-local, reserved, and cloud-metadata address targets.
- DNS results are checked for non-public addresses and the validated public addresses are pinned for the TLS connection; the submitted page is not fetched or rendered.
- Submitted URL query/path/fragment details are redacted before storage; third-party lookups are disabled by default and require provider-specific terms approval plus an exact registered-domain allowlist.
- Page content and JavaScript are not downloaded or executed.
- SSL validity, a provider no-match, or a low-risk/inconclusive verdict does not prove legitimacy or safety.
- Model false positives and collection bias remain known limitations. External ML validation is blocked and calibration is not independently validated.
- Operating-system DNS checks do not have an application-level hard timeout. A hostname may be disclosed to the configured resolver; TLS may connect to a validated public address.
- Scan history is stored in local SQLite. The app does not provide database encryption or automatic retention. Protect the file and backups.
- Shared API-key access is not per-user authentication. Rate limiting is process-local. Do not expose this development server publicly.
- Threat providers remain disabled and have not been verified live. Live threat-intelligence integration is a limitation, not part of this mini-project demonstration.
- The reviewed Windows environment blocks the configured Oxlint native binary under Application Control. Do not disable or bypass that control.

## College-project demonstration

1. Start the backend and frontend using the two terminal commands above; confirm the backend status reads **Backend reachable**.
2. Show Overview, URL Scanner, Scan History, Threat Intelligence (expected `0/4 active`), and Settings.
3. Do not submit a URL during the demonstration unless you explicitly accept that normal scans may perform DNS/RDAP/TLS lookups. The submitted page is not fetched, but the hostname may be sent to a resolver and TLS inspection may connect to a target. Never submit active phishing URLs. Scan and report lifecycle behavior was verified with mocked network dependencies in isolated backend tests.
4. Explain risk score, verdict, and estimated ML probability as separate values. Point out that the reserved `example.com` fixture previously received a very high phishing estimate and that independent validation is blocked.
5. To demonstrate persisted reports without relying on live targets, run the isolated automated backend tests below. They mock DNS, RDAP, TLS and provider calls and verify history, dashboard counts, JSON/PDF report retrieval and deletion.

## GitHub publication checklist

- `.gitignore` excludes `.env` files (except `.env.example`), SQLite files, datasets, model binaries, virtual environments, `node_modules`, build outputs and common temporary files. These exclusions were checked against Git's ignore rules.
- `backend/.env` is not tracked; `backend/.env.example` contains placeholders and is the configuration template.
- Model and dataset paths are ignored. A public clone without authorized model artifacts will run with ML unavailable.
- Before publication, review every modified and untracked file shown by `git status`, including research outputs and the untracked file named `h origin codex-development`. Do not stage everything blindly. Confirm no secrets, private data, sensitive URLs, local DBs, model/dataset artifacts, or temporary files are included.
- Do not force-add ignored files. Keep the existing worktree changes. No commit or push has been made; obtain approval before staging, committing, or publishing.

Development is concluded for the college mini-project. See [PROJECT_STATUS.md](./PROJECT_STATUS.md), [SESSION_HANDOVER.md](./SESSION_HANDOVER.md), and [FINAL_PROJECT_REPORT.md](./FINAL_PROJECT_REPORT.md) for the final verification record, known limitations, and handover context.
