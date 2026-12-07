# PhishGuard AI — Phase 3.2: Real Threat Intelligence Integration

**Status:** Implemented; live provider connectivity not verified
**Date:** 2026-12-02
**Scope:** Backend threat-intelligence adapters and fusion, frontend provider transparency, and mocked regression tests.

## Executive summary

Implemented backend adapters for VirusTotal, Google Web Risk, PhishTank, and URLhaus, using independent concurrent lookups, a normalized result contract, process-local caching, bounded retries/timeouts, local rate limiting, and URL privacy checks. Provider configuration is read only from backend environment variables. Provider errors and no-match responses are explicit; no-match never decreases risk or establishes legitimacy.

The risk engine now consumes provider evidence without modifying the deployed model or its artifacts. Positive reports add disclosed risk points, provider disagreement is surfaced, and unavailable evidence does not make a URL appear safer. The Intelligence page now reports backend configuration and the most recent scan's actual provider results instead of fictional threat-feed data.

The implementation was verified using mocked responses only. No live provider request was made, so credentials, account entitlements, live quotas, current service availability, and production suitability remain unverified. In particular, official VirusTotal and URLhaus documentation could not be retrieved in this environment. This phase does **not** declare PhishGuard AI production-ready.

## Existing implementation audit

- Phase 3.1's lazy application initialization and temporary database/model paths remain in place. The test bootstrap configures isolation before application imports, mocks network-backed services, and blocks unexpected HTTP requests.
- The backend already provided independent model/database configuration, URL validation, DNS/RDAP/TLS/brand analysis, a risk-fusion layer, and API routes. Threat-intelligence behavior was a placeholder and the production-facing Intelligence page contained fictional feed examples.
- Existing model artifacts and the application database were not opened, hashed, changed, or replaced. Tests use the Phase 3.1 temporary SQLite database and empty temporary model directory.
- The existing `.gitignore` excludes `.env` and `.env.*` while allowing `.env.example`.

### Root cause

The application had a threat-intelligence response shape, but it did not provide verified provider adapters, backend provider-configuration visibility, or per-provider operational status. The frontend consequently relied on static threat-feed examples, which could be mistaken for live intelligence. Phase 3.2 replaces those examples with provider configuration and actual scan-response data while keeping unconfigured, failed, and no-match states distinct.

## Provider integration status

All adapters emit `provider`, `lookup_status`, `verdict`, `evidence_details`, `lookup_timestamp`, `response_latency_ms`, `cache_status`, and sanitized `error_information`. Supported lookup statuses are `MALICIOUS`, `SUSPICIOUS`, `NO_MATCH`, `NOT_CONFIGURED`, `RATE_LIMITED`, `TIMEOUT`, `UNAVAILABLE`, and `ERROR`.

| Provider | Implemented request and interpretation | Documentation / live verification |
|---|---|---|
| VirusTotal | `GET /api/v3/urls/{url_id}`, with URL-safe Base64 URL ID and backend `x-apikey`; analysis statistics map to malicious/suspicious/no-match. A not-found response is no-match, not proof of legitimacy. | The official reference could not be retrieved by the documentation fetch tool. Current quotas, terms, endpoint status, and account eligibility remain unverified. No live request. |
| Google Web Risk | `GET /v1/uris:search` with the URL, API key, and `SOCIAL_ENGINEERING` threat type. A match is malicious; an empty response is no-match. | Official Lookup API documentation was retrievable and confirms one URL per request, the `uris.search` method, encoded query parameters, returned threat types/cache expiry, and an empty response when no requested list matches. Project quotas, billing, key restrictions, and account entitlement were not verified. No live request. |
| PhishTank | `POST /checkurl/` using the URL, JSON format, optional application key, and descriptive User-Agent. Only an in-database record reported both verified and valid is malicious; other responses are no-match. | Official API information was retrievable and confirms POST parameters, endpoint, optional key, descriptive User-Agent, and HTTP 509 rate-limit response. Account-specific limits and access were not verified. No live request. |
| URLhaus | `POST /v1/url/` with the URL and backend `Auth-Key`. `online`/`offline` malware URL records are suspicious malware-distribution indicators, not phishing labels; `no_results` is no-match. | Official documentation could not be retrieved by the documentation fetch tool. Current endpoint/authentication requirements, quotas, terms, and account eligibility remain unverified. No live request. |

Documentation sources reviewed:

- [Google Web Risk Lookup API](https://cloud.google.com/web-risk/docs/lookup-api)
- [PhishTank API information](https://phishtank.org/api_info.php)
- [VirusTotal URL information reference](https://docs.virustotal.com/reference/url-info) — fetch blocked in this environment.
- [URLhaus API documentation](https://urlhaus.abuse.ch/api/) — fetch blocked in this environment.

The two blocked sources are an outstanding verification requirement, not evidence that the services or configured account are unavailable. The adapter code's endpoint conventions must be checked against current provider documentation and account terms before enabling those providers in a product environment. The local request cap is not a substitute for provider quotas or usage restrictions.

## Configuration and request handling

1. Copy `backend/.env.example` to `backend/.env`.
2. Set only provider keys for accounts and use cases authorized by their providers:
   - `VIRUSTOTAL_API_KEY`
   - `GOOGLE_WEBRISK_API_KEY`
   - `PHISHTANK_API_KEY`
   - `URLHAUS_API_KEY`
3. Configure `THREAT_INTEL_MAX_REQUESTS_PER_MINUTE` and the provider-specific cache TTLs shown in the example file as needed. Empty credential placeholders leave providers explicitly `NOT_CONFIGURED`.
4. Keep `.env` backend-only; never use `VITE_` variables for provider credentials. The frontend no longer reads or sends a browser-side API key. If `PHISHGUARD_API_KEY` is enabled for browser access, a trusted reverse proxy must authenticate the user and inject the backend header. Do not embed that key in a frontend build.

Adapter behavior:

- Requests use the fixed provider endpoints in the backend code, with a five-second timeout and at most one bounded retry for transport/timeouts and server errors.
- Default local throttling is four lookup attempts per provider per minute, configurable up to the application limit. It is process-local and does not coordinate multiple backend workers.
- Cache TTLs are provider-specific and configurable; only successful malicious, suspicious, or no-match results are cached. Cache keys are HMACs of the URL with a process-random key. Cached results retain the original lookup timestamp and are marked `CACHED`.
- Independent providers run concurrently. A failed provider returns a sanitized status and does not discard another provider's result. Error output/logging excludes submitted URLs and credentials.
- URLs containing query parameters, embedded URL credentials (rejected by URL validation), known credential-like path terms, or sufficiently token-like host/path segments are withheld from provider lookups. The token checks are heuristic and cannot recognize every sensitive value. Other eligible URLs are sent to each configured provider as required for lookup.
- Google Web Risk requires its API key in a query parameter; the application does not return provider request URLs or keys in scan responses. Operators should apply provider key restrictions and prevent request-URL logging in their infrastructure.

## Risk-engine integration methodology

- A malicious result from one provider contributes 45 hybrid risk points; malicious matches from two or more distinct providers contribute 65. Suspicious-only evidence contributes 20. These are transparent hybrid risk-score contributions, **not** probability estimates, confidence percentages, or ML classification thresholds.
- A URLhaus-only hit is described as malware-related suspicious evidence and is not represented as a phishing label. A positive provider result and a no-match from another provider add a visible disagreement finding.
- No-match and unavailable responses contribute no negative points. Provider absence cannot lower risk. A no-match means only that the queried provider returned no listing for that lookup.
- Existing low-risk minimum-evidence requirements remain in place. Missing evidence can produce an inconclusive verdict rather than an unjustified low-risk verdict. The deployed ML model and its calibration status are unchanged.
- Provider agreement is not necessarily statistically independent: providers may share upstream sources or collection biases. The simple corroboration point policy does not prove source independence and requires future operational review.

## Frontend changes

- The Threat Intelligence page reads configuration from `/api/threat-intelligence/status` and displays provider setup, the most recent stored scan's individual statuses/verdicts, evidence coverage, timestamp, cache/fresh lookup state, errors, and disagreement.
- Unconfigured providers are shown as not configured; configuration is not presented as connectivity. No-match is displayed neutrally, with explanatory text that it does not prove safety.
- Removed fictional threat-feed examples. Scan-result provider details include timestamps and cache state. Settings and overview copy was corrected where it still described real backend scans as simulated/local-only.
- Settings remain frontend preferences; the notification digest does not schedule provider queries or claim to send notifications.

## Files created and modified

- Created: `backend/tests/test_threat_intelligence.py`, `PHASE_3_2_REPORT.md`.
- Modified backend: `backend/services/intelligence.py`, `backend/services/risk_engine.py`, `backend/api/routes.py`, `backend/.env.example`, `backend/tests/conftest.py`, `backend/tests/test_api.py`.
- Modified frontend: `src/services/api.ts`, `src/types.ts`, `src/pages/IntelligencePage.tsx`, `src/pages/ScannerPage.tsx`, `src/pages/SettingsPage.tsx`, `src/pages/OverviewPage.tsx`, `src/data/mockData.ts`, `src/index.css`.
- Modified documentation: `README.md`.

No dependency manifests were changed. No provider credential was added to source code. No models, training datasets, historical evaluation partitions, production database records, or application deployment settings were changed.

## Security, privacy, and remaining limitations

- Automated provider tests use fake HTTP responses; Phase 3.1's autouse network guard remains active for the backend suite. The optional live smoke test is skipped unless `PHISHGUARD_ENABLE_LIVE_THREAT_TESTS=1` and a provider key are explicitly present.
- No live API smoke test was enabled or run. Adapter implementation and mocked tests do not establish valid credentials, entitlements, current provider quotas, or successful provider connectivity.
- The URL privacy filter is deliberately conservative for query strings and known/token-like patterns, but heuristic filtering is not a guarantee that every sensitive URL is recognized. Deployments should consider a stricter URL-sharing policy and provider-specific privacy review.
- Process-local cache/rate limits reset on restart and do not coordinate across workers. Current provider terms, quotas, retention, privacy requirements, and account permissions must be reviewed before production activation.
- Provider labels may be stale, incomplete, or wrong. URLhaus evidence is malware-related and not necessarily phishing. No-match is not a safety verdict, and no provider set is complete.
- The fusion points are policy choices, not empirically calibrated probability changes. Existing model calibration/generalization limitations remain unresolved.
- No external threat intelligence connection has been verified, no production-readiness claim is made, and no future external API integration or deployment was performed.

## Verification results

| Check | Result |
|---|---|
| `python -m compileall -q backend` | Passed |
| `python -m pytest backend/tests/test_threat_intelligence.py -q` | 20 passed, 1 skipped (optional live smoke test) |
| `python -m pytest backend/tests -q` | 69 passed, 1 skipped |
| `npm run lint` | Passed |
| `npm run build` | Passed (TypeScript and Vite production build) |
| Live provider smoke test | Not run; explicit opt-in not enabled |
| Protected production DB/model artifacts | Not accessed or modified; backend tests used Phase 3.1 temporary paths |

The production build retains a Vite advisory that the minified JavaScript chunk is approximately 864 kB, above the 500 kB warning threshold. No build or lint errors occurred.

## Recommended next phase

Before any live provider activation, verify current VirusTotal and URLhaus documentation and terms through accessible official sources, review all provider account quotas and permitted use, decide on URL-transmission consent and logging controls, and run explicitly authorized live smoke tests against non-sensitive test inputs. Then assess operational metrics and error handling without treating provider no-match as legitimacy or claiming production readiness.
