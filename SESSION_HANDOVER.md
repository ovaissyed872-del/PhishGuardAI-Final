# PhishGuard AI — Session Handover

**Updated:** 2026-12-06
**Workspace:** repository root (host-specific path omitted)
**Active branch:** `codex-development`
**HEAD:** `9a7d08aa914422991433d4b2ce0e79e0d2ff9342`
**Checkpoint tag:** `phase-2.5-complete` → `40403a4fa50dedd916dfe8bcfe91c0bc4a099bda`

**Project decision:** Development is concluded for the college mini-project. Do not start another phase, add features, retrain models, redesign the UI, or deploy unless the user later requests and approves a new scope.

## What this session did

- Recovered the current repository state and reviewed the handover, README, architecture, key API/frontend/ML/risk paths, security guidance, and the available detection, model research, calibration, final validation, Phase 3–5, end-to-end, performance, and independent-validation reports.
- Confirmed `codex-development` is at the expected `9a7d08a` checkpoint. The worktree was already substantially modified with untracked reports/tests/research. No existing changes were reset, cleaned, or overwritten.
- Confirmed the project virtualenv exists (`Python 3.12.5`) and the checked Python and Node packages are installed. Node is `v26.13.0`, npm `11.20.0`.
- Checked all three model artifact hashes against the loader pins and recorded Phase 3.3 fingerprints before loading. All matched.
- Started Uvicorn using a fresh isolated demo SQLite database, trusted `models/` directory, loopback binding, and explicitly disabled threat-provider flags.
- Started Vite on port 5173. Both servers are currently running.
- Verified health/readiness, CORS preflight, browser-to-backend reachability, and page loads for Overview, Scanner, History and Threat Intelligence.
- The recorded full backend suite passed (`116 passed`); the final focused end-to-end run passed (`2 passed`). Python compilation and frontend production build passed. Frontend lint was blocked by Windows Application Control.
- Ran an offline FastAPI `TestClient` lifecycle with mocked DNS, RDAP, TLS and provider functions and a separate temporary database. It loaded the trusted model, made predictions, returned distinct scores for two safe fixtures, and verified history/dashboard, JSON/PDF reports, deletion, private-address rejection and invalid-input handling.
- Finalized README, project status, handover, and final report; adjusted `.gitignore` to remove a machine-specific command/path and ignore the unexplained local scratch filename. No application source changes, commits, pushes, deployments, dependency installations, model modifications, dataset access, production database access, live phishing URL requests or provider requests were made.

## Current running URLs and isolation

- Website: **http://127.0.0.1:5173/**
- Backend: **http://127.0.0.1:8000/**
- Health: http://127.0.0.1:8000/api/health
- Readiness: http://127.0.0.1:8000/api/ready
- API docs: http://127.0.0.1:8000/docs

The backend uses this isolated database:

```text
%TEMP%\phishguard-final-demo-<unique-id>\demo.sqlite3
```

It does not use or modify the configured production database. Providers were explicitly disabled. Backend scans may still invoke DNS/RDAP/TLS for submitted URLs; do not use live phishing URLs. The browser scan submit action was not used. All scan API fixtures were processed through an in-process test client with network-backed functions mocked.

The backend and frontend were confirmed responsive on ports 8000 and 5173 during final verification. Keep the services running for inspection; stop each with Ctrl+C in its hosting terminal. If they stop, use the isolated startup commands in [README.md](./README.md) or [PROJECT_STATUS.md](./PROJECT_STATUS.md).

## Runtime finding that must not be lost

The live artifacts passed trusted SHA-256 verification and loaded successfully. Runtime version was `phiusiil-random_forest-phishing-1.0`, with 12 ordered URL features and class 1 as phishing. In the mocked offline API workflow:

- Reserved `https://example.com/` got a `99.95%` phishing estimate, risk score `20`, verdict `inconclusive`.
- Synthetic `https://paypal-account-verify.example.net/login` got a rounded `100.00%` estimate, risk score `47`, verdict `suspicious`.

The synthetic second input is not confirmed malicious. The first is a reserved benign example domain; its high phishing estimate is a reproduced false-positive behavior. Hybrid scores differed in these cases, so constant scoring was not reproduced in this limited comparison. Do not claim general performance or infer that the overall model bias has been solved. Calibration remains not independently validated.

## Verified commands and outcomes

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests -q
# Recorded full-suite result: 116 passed; existing pytest-asyncio fixture-loop-scope
# and Starlette/AnyIO deprecation warnings appeared.

.\.venv\Scripts\python.exe -m pytest backend\tests\test_phase5_e2e.py -q
# Final focused result: 2 passed; verifies isolated history, dashboard,
# JSON/PDF report retrieval, deletion, and malformed input handling.

.\.venv\Scripts\python.exe -m compileall -q backend
# passed

npm run build
# passed (TypeScript + Vite)

npm run lint
# blocked: Windows Application Control blocked Oxlint's native binding;
# WASI fallback unavailable. Do not bypass policy.
```

## Repository and phase state

- The previous Phase 5.0 report records completion and 116 passing tests.
- No Phase 6.0 or Phase 6.1 completion report was found. The user has concluded mini-project development; do not initiate another phase.
- Phase 3.5 independent dataset validation remains **blocked**. No dataset was acquired or scored. The Phase 2.5 final-test partition is retired and must never be reopened for new model development.
- Threat providers remain disabled. No external provider use is authorized by this handover.
- The production model remains research-only; do not retrain, replace, tune, or modify protected artifacts without explicit approval.
- Public deployment remains out of scope and not ready: independent validation, user authorization, database protection/retention, distributed limiting, resolver timeout, deployment headers/CSP, Python dependency advisory review and provider approval are unresolved.

## Immediate known problems and unverified items

1. The runtime false-positive on reserved `example.com` persists. Do not hide it with a domain allowlist or tune against the retired benchmark.
2. No live DNS/RDAP/TLS or threat-provider connectivity was verified. The UI presents provider status as disabled/unconfigured.
3. Browser-level scan submission, report view/download/delete, mobile behavior and backend-unavailable state were not repeated as a full current-session UI walkthrough. API lifecycle behavior was verified separately with mocks.
4. The current worktree has pre-existing modifications and untracked files. Preserve them. `dist/` was regenerated by the build and remains ignored.
5. Frontend lint remains blocked by Windows Application Control; do not alter Windows security settings or install an unapproved workaround.

## Handover instructions

1. Read [README.md](./README.md), [PROJECT_STATUS.md](./PROJECT_STATUS.md), [FINAL_PROJECT_REPORT.md](./FINAL_PROJECT_REPORT.md), and this file for setup, final state and limitations.
2. The current task is complete. Do not make additional feature/code changes or begin another phase; the user's stated decision is to conclude development.
3. If the user asks only to relaunch the demo, preserve the current worktree, use the documented fresh `%TEMP%` database, bind to loopback, and leave all provider flags off.
4. Do not stage or commit the pre-existing worktree. No commit/push/deployment was authorized.
5. Continue to treat independent ML validation and live threat intelligence as limitations. Do not reopen Phase 2.5 test data, acquire datasets, or modify protected artifacts.
