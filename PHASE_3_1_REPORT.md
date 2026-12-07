# Phase 3.1 — Backend Test Isolation

**Status:** Complete
**Scope:** Prevent backend tests from accessing the configured application database or production model artifacts.

## Root cause

`backend.main` initialized `Database(DATABASE_PATH)` and constructed `MLService` at module import. Importing the application therefore created/opened the configured SQLite database and attempted to load model artifacts before pytest fixtures ran.

The old autouse fixture imported `backend.main` and only then redirected `main.database.path` to `tmp_path`. That protected later database operations but could not undo import-time access. The model directory was also derived from `DATABASE_PATH`, coupling two independent resources.

## Implementation changes

- Added independent `PHISHGUARD_MODEL_DIR` configuration. Production defaults remain `backend/phishguard.db` and `models/`; relative paths resolve from the project root and absolute paths are preserved.
- Added `create_app(database_path, model_dir)` and lazy, lock-protected service initialization. Importing `backend.main` now creates the FastAPI app and routes without initializing SQLite or loading a model. Services are created on first API use.
- Updated routes to obtain database and model services from the app's service provider.
- Reworked the test bootstrap so `conftest.py` creates a disposable temporary root and sets `DATABASE_PATH` and `PHISHGUARD_MODEL_DIR` before application test modules import. Each test clears only that temporary database.
- Isolated tests remove configured API-key environment variables by name, mock DNS/RDAP/TLS/threat-intelligence and suffix parsing, disable HTTPX requests, and block unexpected `socket.create_connection` calls. The fixture fails if an HTTP or connection attempt is made.
- Updated API expectations to assert model and SHAP results are unavailable when the isolated model directory is empty. Added tests for import-time laziness, temporary paths, no model-loader calls, and no outbound network use.
- Updated [AGENTS.md](AGENTS.md) to document the new test-safety contract.

## Modified files

- [backend/config.py](backend/config.py)
- [backend/main.py](backend/main.py)
- [backend/api/routes.py](backend/api/routes.py)
- [backend/tests/conftest.py](backend/tests/conftest.py)
- [backend/tests/test_api.py](backend/tests/test_api.py)
- [AGENTS.md](AGENTS.md)
- [PHASE_3_1_REPORT.md](PHASE_3_1_REPORT.md)

## Isolation verification

- A smoke check launched Python with database and model paths under a unique temporary directory. It imported `backend.main`, verified the database file did not exist after import, then initialized services and verified they used only the temporary paths. With no model artifacts in the temporary model directory, the model remained unavailable.
- A regression test constructs an app with separate temporary database/model paths and spies on `joblib.load`; service initialization creates the temporary SQLite DB but does not call the model loader or create/access model artifacts.
- The test bootstrap installs those temporary paths before test modules import the application. No test points at the production database or model directory.
- Network-facing intelligence functions and DNS are mocked; HTTPX and the connection helper are guarded. The scan regression confirms no guarded outbound HTTP/connection attempt occurred.
- The real application database was not read, opened, hashed, or modified. Production model artifacts and historical research artifacts were not accessed or modified.

## Test results

The initial isolation smoke check could not import the app because this environment lacked `reportlab`. Installed only the missing packages needed by the tests (`reportlab`, `tldextract`, `joblib`, and `pytest-asyncio`); no dependency manifest was changed:

```text
python -m pip install reportlab==4.4.1 tldextract==5.3.0 joblib pytest-asyncio==0.26.0
```

The smoke check passed after installation.

The smoke check used a unique temporary root for both environment variables, imported `backend.main`, asserted the configured database file did not yet exist, and then initialized services to verify their paths and unavailable-model state. The temporary root was removed afterward.

The first pytest attempt exposed an over-broad test guard: globally patching `socket.socket.connect` also intercepted a test-harness connection. The guard was narrowed to the app's current HTTPX and `socket.create_connection` paths, while the app's network-backed intelligence functions remain mocked. The final rerun passed:

```text
python -m pytest backend/tests -q
48 passed in 1.56s
```

Frontend checks:

```text
npm run lint
Passed

npm run build
Passed (TypeScript and Vite production build)
```

The build reports Vite's existing advisory that the minified JavaScript chunk is approximately 863 kB, above its 500 kB warning threshold.

`git diff --check` passed; Git emitted only its line-ending notice for `AGENTS.md`.

## Remaining issues

- Isolated API tests intentionally run without trained model artifacts. They verify the unavailable-model behavior, not production-model predictions or SHAP output. Model-specific API regression coverage would require a separately created, trusted test artifact that remains entirely under temporary test storage.
- The network guards cover the network surfaces and integrations currently used by the backend. Any new transport library or raw-socket integration must be added to the test guards before its use in backend tests.
- Running the backend outside pytest continues to use production defaults unless the operator explicitly overrides `DATABASE_PATH` and `PHISHGUARD_MODEL_DIR`. Do not run backend tests by starting the production application manually.
