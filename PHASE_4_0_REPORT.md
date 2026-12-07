# Phase 4.0 — Comprehensive Security Hardening Report

## Executive summary

Implemented targeted hardening across the FastAPI boundary, URL validation and TLS inspection, persistence queries, ML artifact loading, and frontend serving policy. Added security regression coverage and deployment documentation. Verification completed with 113 backend tests passing, Python compilation passing, and the frontend production build passing.

The frontend lint command remains blocked because Windows Application Control denied Oxlint's native binding and the WASI fallback is unavailable. No security controls were bypassed. The npm audit result reported zero known advisories; Python dependency advisories remain unverified. These results do not establish production readiness.

## Findings and severity

Severity reflects practical deployment impact; confidence expresses confidence that the condition exists.

| Severity | Confidence | Finding | Status |
|---|---:|---|---|
| HIGH (conditional) | 9/10 | A shared API key does not provide user identity, ownership checks, or per-record authorization. Any key holder can access or delete all scans. | Remaining product/deployment risk; user authentication was out of scope. |
| HIGH (conditional) | 9/10 | If the API is placed behind a same-host proxy without setting `PHISHGUARD_API_KEY` and authenticating users at the proxy, backend requests appear loopback and are accepted. | Mitigated by the new deployment guidance; requires operator configuration. |
| MEDIUM | 9/10 | SQLite scan history is plaintext at rest and has no automatic retention policy. Hostname and report evidence may be sensitive. | Filesystem ACLs, encryption-at-rest, backup protection, and retention remain operational requirements. |
| MEDIUM | 9/10 | API rate limiting is process-local and resets on restart; it does not coordinate across workers or instances. | Local abuse mitigation only; use a trusted edge limiter for deployment. |
| MEDIUM | 8/10 | Operating-system DNS resolution has no application-level hard timeout. | DNS is run off the event loop, and downstream TLS uses pinned public results, but a slow resolver can occupy a worker thread. |
| MEDIUM | 8/10 | Production CSP/security headers depend on the serving proxy; Vite settings do not secure a separate production host. | Documented; configure and verify headers in the deployment stack. |
| LOW | 9/10 | Python dependency advisory status could not be established because Python audit tooling was unavailable. | No Python CVE findings are claimed; a future approved scan is required. |

No evidence of SQL or shell-command injection was identified in the inspected paths. Database statements use parameter binding; no shell execution path was found in the backend. This is not a guarantee that the entire application is vulnerability-free.

## Root cause and changes

The main security gaps were insufficient boundary controls for direct API access, no enforced request body ceiling, overly broad CORS configuration acceptance, URL-derived data exposure in persisted reports, and deserializing model artifacts without a pinned integrity check.

### Backend API and configuration

- Added a 16 KiB request body limit, standard API response security headers, a 30-requests-per-minute per-client in-process limiter, and bounded limiter state.
- Non-health API routes require a configured API key; if no key exists, only loopback clients are accepted. Key comparison is constant-time. Health output is minimal and does not initialize the database or model.
- CORS values must be exact HTTP(S) origins without wildcard or path.
- Scan schemas reject extra fields and non-string URLs; report route IDs use UUID validation.

### SSRF, privacy, and external requests

- URL validation rejects malformed authorities, embedded credentials, non-HTTP(S) protocols, local/reserved names and non-public IP destinations.
- Resolved public addresses are retained and used for TLS inspection rather than resolving the submitted hostname again. TLS inspection only connects to standard HTTPS port 443.
- RDAP redirects are not followed. No page content or JavaScript is fetched or rendered.
- Persisted URL values contain only the normalized origin; path, query, and fragment are omitted. Existing provider controls remain disabled by default and require provider configuration, terms approval, and an exact registered-domain allowlist.

### Persistence, ML, and frontend

- SQL remains parameterized; search wildcard characters are escaped and list queries are bounded.
- The ML loader checks pinned SHA-256 digests before deserialization and deserializes from those same open file handles to avoid reopening a replaced path after verification. A model failure yields unavailable/failed output, not a legitimate verdict.
- Added frontend CSP/security headers and Vite filesystem denials for selected secrets, databases, model, dataset, and research paths. React-rendered URL values remain text; the report window uses `noopener,noreferrer`.
- Updated [README.md](./README.md) and [backend/.env.example](./backend/.env.example) with server-side key handling and operational limitations.

## Files changed for Phase 4.0

- `backend/main.py`
- `backend/config.py`
- `backend/security/url_validator.py`
- `backend/services/intelligence.py`
- `backend/api/routes.py`
- `backend/api/schemas.py`
- `backend/database/database.py`
- `backend/ml/model.py`
- `backend/tests/conftest.py`
- `backend/tests/test_api.py`
- `backend/tests/test_ml_reliability.py`
- `backend/tests/test_threat_intelligence.py`
- `backend/tests/test_security_hardening.py`
- `index.html`
- `vite.config.ts`
- `backend/.env.example`
- `README.md`
- `SECURITY.md`
- `DEPENDENCY_VULNERABILITY_REPORT.md`

The working tree also contains pre-existing changes and phase deliverables. Those were preserved. `PHASE_3_5_REPORT.md` remains blocked and was not changed in this phase.

## Verification

| Command/check | Result |
|---|---|
| `python -m pytest backend/tests -q` | **Passed: 113 tests**. Test bootstrap points to a disposable temporary SQLite database and empty model directory; network calls are mocked/blocked. |
| `python -m compileall -q backend` | **Passed**. |
| `npm run build` | **Passed**. Vite emitted a non-fatal warning that the main minified JS chunk is over 500 kB. |
| `npm run lint` | **Blocked**. Oxlint's Windows native binding was denied by Application Control; its WASI fallback is missing. `package.json` has no alternate lint engine configured. The TypeScript check within `npm run build` passed, but is not a lint substitute. No policy was disabled and no fallback dependency was installed. |
| `npm audit --json` | **Passed; 0 known advisories reported** across 171 dependency entries. See [DEPENDENCY_VULNERABILITY_REPORT.md](./DEPENDENCY_VULNERABILITY_REPORT.md). |
| Python dependency audit | **Unverified**; `pip-audit`/`safety` were unavailable. |
| `git diff --check` | **Passed**; Git printed only line-ending normalization warnings for existing working-copy files. |
| Protected model artifact hash check | All three files matched their existing trusted SHA-256 values. Checked by hashing bytes only; artifacts were not deserialized or modified. |
| Production database | Not opened, read, hashed, or modified. Tests used the disposable database configured by `backend/tests/conftest.py`. |
| Live threat-provider tests | Not run; no external provider requests were made. |

## Remaining issues and next steps

- Add a real user-authentication and authorization model before offering multi-user scan history.
- Add database encryption-at-rest and configurable retention/deletion policy; enforce host ACLs and protected backups.
- Put distributed request limiting and authentication at a trusted deployment edge.
- Add resolver-level timeout controls and test deployment networking without visiting submitted sites.
- Configure and verify production HTTP security headers and deployment-specific CSP.
- Run an approved Python advisory scan and resolve findings after compatibility testing.
- Resolve the Windows Oxlint execution policy through an administrator-approved compatible lint tool or approved policy decision; do not bypass Application Control.
- Keep independent model evaluation marked blocked until its data-provenance and overlap requirements are met.

No commit or push was created. No production database, active phishing URL, live provider, or production model deserialization was used during this work.
