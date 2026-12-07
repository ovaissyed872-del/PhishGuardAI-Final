# PhishGuard AI — Phase 3.4: Live Threat Intelligence Integration and Verification

**Status:** Provider gates, diagnostics, opt-in test scaffolding, offline tests, and setup documentation complete. **Live testing not performed.**
**Review date:** 2026-12-02
**Safety:** No provider API request was made. No active phishing URL was visited or submitted. No production database/model artifact was accessed or changed.

## Executive summary

Reviewed current official provider documentation where accessible and audited the four existing adapters. Corrected URLhaus Auth-Key placement to the documented POST form field, tightened VirusTotal 404 handling so an arbitrary not-found response cannot become a no-match, and bounded Google Web Risk cache lifetime by its returned `expireTime`.

Provider lookups now default off, require per-provider legal/entitlement approval where necessary, and require an operator-maintained exact registered-domain allowlist. If enabled, the application sends only the scheme and approved registered domain; it blocks non-root paths, queries, IP literals, credentials, non-registered subdomains, token-like values, and likely identifier-bearing domains. This substantially reduces disclosure but is not a universal personal-data detector; allowlist entries must be reviewed by the operator. A result applies to the submitted domain's root form, not its original path.

The diagnostics command runs offline by default. Its only live probe is an explicitly authorized Google Web Risk query using Google's documented malware test URI. The test harness is separate from the normal backend suite and requires multiple explicit opt-ins. No keys were available/configured in this task, and the user has not approved provider configuration or live testing; therefore no live request was made. VirusTotal, PhishTank, and URLhaus have no live probe until a documented non-sensitive test input or health-check method is verified.

## Official documentation review

### Google Web Risk

- The Lookup API uses `GET https://webrisk.googleapis.com/v1/uris:search`, takes one URI per request, requires repeated `threatTypes` parameters as needed, and returns matching threat types and optional `expireTime`. Empty `{}` means no matching list entry; it does not mean safe.
- Google's official example includes the malware test URI `http://testsafebrowsing.appspot.com/s/malware.html` and `threatTypes=MALWARE`. This is the only URL used by the prepared live diagnostic and live test; it is sent only to Google's API and is not visited.
- The REST example puts the API key in the `key` query parameter. Keep keys restricted to the Web Risk API, avoid request-URL logging, and keep the credential server-side.
- Pricing page currently states up to 100,000 `uris.search` calls/month free, then USD $0.50 per 1,000 calls above that; actual quotas, billing, project entitlement, and terms must be rechecked in the configured Cloud project before activation.
- Official sources: [Lookup API](https://cloud.google.com/web-risk/docs/lookup-api), [Pricing](https://cloud.google.com/web-risk/pricing).
- No live project key or billing entitlement was available for verification.

### VirusTotal

- Official URL report endpoint is `GET https://www.virustotal.com/api/v3/urls/{id}` with `x-apikey`; the URL ID may be a base64 representation without padding.
- Official docs distinguish Public and Premium/private APIs. The Public API is limited to 4 requests/minute and 500/day, and **must not be used in commercial products or services**. Commercial/government use is identified with the Private API and a premium services agreement.
- This product therefore does not accept a Public API key as sufficient approval. Provider use remains disabled unless the operator sets `VIRUSTOTAL_PRIVATE_API_AUTHORIZED=true` after confirming the applicable private/commercial entitlement.
- The application makes report lookups only; it does not submit URLs for scanning. However, the queried root-domain URL is still disclosed to VirusTotal whenever an authorized request is made.
- Official sources: [Get a URL report](https://virustotal.readme.io/reference/url-info), [Public vs Premium API](https://virustotal.readme.io/reference/public-vs-premium-api), [API use cases and request rates](https://virustotal.readme.io/docs/difference-public-private), [Consumption quotas](https://virustotal.readme.io/docs/quota-consumption).
- The configured account, entitlement, and product use permission are unverified. No live request was made.

### PhishTank

- Official API information specifies POST to `https://checkurl.phishtank.com/checkurl/`, URL-encoded or base64 URL data, JSON/XML/PHP response formats, and an optional `app_key`. Its documentation recommends a descriptive User-Agent. It documents HTTP 509 for rate limiting and rate-limit response headers.
- The API key is optional according to the docs, but this application conservatively requires one and an operator-set `PHISHTANK_USAGE_APPROVED=true` before calling.
- The inspected API pages do not provide a complete license or commercial-product authorization statement. Such permission is unresolved; PhishTank remains disabled until operator/legal review is complete.
- Official sources: [API information](https://phishtank.org/api_info.php), [Developer information](https://phishtank.org/developer_info.php).
- Account-level limits, product-use rights, and credentials were unavailable for verification. No live request was made.

### URLhaus

- The official page identifies a required abuse.ch Auth-Key and states that POST requests include the `Auth-Key` field. The adapter now sends it in the URL-encoded POST body rather than as an HTTP header.
- URLhaus Community API is described as free under fair-use principles. Its official page says commercial/for-profit use may require a paid enhanced API subscription. Integration requires an operator attestation via `URLHAUS_COMMERCIAL_USE_APPROVED=true`.
- The public API page links detailed API material behind authenticated access; the exact account-specific service tier, quota, and complete current schema could not be independently verified. Existing `/v1/url/` response interpretation remains guarded by strict response validation and mocked tests; no live response is claimed.
- Official sources: [URLhaus API](https://urlhaus.abuse.ch/api/), [abuse.ch Terms of Use](https://abuse.ch/terms-of-use/), [abuse.ch Terms and Conditions](https://abuse.ch/terms-and-conditions/).
- Auth-Key, service entitlement, and commercial permissions were unavailable for verification. No live request was made.

### Overall provider decision

All provider-specific keys, quotas, service entitlements, licensing permissions, retention rules, and account eligibility remain unverified. A key being present is not authentication success or authorization. Providers stay disabled by default. Recheck official documentation and terms immediately before any approved operational activation.

## Adapter audit and implementation

| Provider | Adapter status | Authentication / request | Response and limits |
|---|---|---|---|
| Google Web Risk | Existing Lookup API endpoint retained. | API key via server-side `key` request parameter. Scans only `SOCIAL_ENGINEERING`; diagnostic uses documented `MALWARE` test URI. | A populated `threat.threatTypes` is a match; empty response is no known listing. Uses returned `expireTime` to cap cache duration. API errors, authorization, timeout, and quota remain distinct. |
| VirusTotal | Existing v3 URL report endpoint retained. | `x-apikey`; URL-safe base64 URL ID without padding. Enabled only with private/commercial entitlement attestation. | `NotFoundError` 404 is no match; other 404s are errors. No URL submission endpoint is used. Local rate limit defaults to 4/minute, but this does not prove a licensed quota. |
| PhishTank | Existing checkurl endpoint and form retained. | `app_key` and descriptive User-Agent. This app requires the optional key as a conservative policy. | Verified and valid reports are positive; not-in-database is only no match. HTTP 509 is rate-limited. Licensing still requires review. |
| URLhaus | Existing `/v1/url/` lookup retained. | Auth-Key now passed as documented POST form field. | `online`/`offline` are malware-distribution indicators, not phishing labels. `no_results` is no match. Auth/rate-limit response codes are surfaced where recognized; complete live schema remains unverified. |

Common behavior retained or added:

- Fixed provider endpoints only; redirects are disabled.
- Five-second request timeout; at most one bounded retry for transport, timeout, or 5xx responses. Rate-limit and authentication responses are not retried.
- Process-local sliding-window limit defaults to four requests/provider/minute; provider-specific cache TTLs remain configurable. The Google cache does not outlive a provider-returned match expiration.
- Only successful match/no-match states are cached; cache keys are HMACs and contain no raw URL. Errors do not echo URL or credentials. Rate limits and caches are process-local, not coordinated across workers.
- Independent provider failures do not suppress another provider's result. `NO_MATCH` does not lower risk or guarantee safety.
- URLhaus positive results remain explicitly malware-related/suspicious, not a phishing label.

## Secure configuration and privacy controls

New backend defaults are empty/off in [backend/.env.example](./backend/.env.example):

- `PHISHGUARD_THREAT_INTEL_ENABLED=false`
- provider credentials remain server-only
- `VIRUSTOTAL_PRIVATE_API_AUTHORIZED=false`
- `PHISHTANK_USAGE_APPROVED=false`
- `URLHAUS_COMMERCIAL_USE_APPROVED=false`
- `THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS=` (empty means no scan-time provider lookup is permitted)
- separate opt-in flags for diagnostics and live tests

The backend reports key presence separately from enabled state and never returns credential values. A configured key is not described as an operational connection. Exact registered-domain allowlisting is required. Only the scheme and registered domain are transmitted, and only for an allowlisted domain. Paths, queries, IP literals, embedded credentials, non-registered subdomains, token-like segments, and some identifier-like domains are blocked for provider lookups. The allowlist is an operator privacy attestation, not automatic proof that a domain contains no personal data; never allowlist domains that could disclose personal information without authorization.

Requests and responses are not printed by diagnostics. Google API keys necessarily appear in the API query string per its REST convention; infrastructure and reverse-proxy access logs must be configured not to retain that query. Provider results can still disclose the root domain and must be approved under applicable privacy policies.

## Provider diagnostics

Created [threat_provider_diagnostics.py](./backend/scripts/threat_provider_diagnostics.py), invoked offline by default:

```powershell
& .\.venv\Scripts\python.exe -m backend.scripts.threat_provider_diagnostics --env-file backend\.env
```

It reports per provider: credential/configuration state, operator terms gate, allowlist presence/count, authentication state, API connectivity, latency, rate-limit state, sanitized error, and limitations. It never outputs credentials, URLs, response bodies, or allowlisted domain names. No `--env-file` is loaded unless the operator explicitly names one.

Only the documented Google test URI has an optional live probe. It requires `PHISHGUARD_ENABLE_LIVE_PROVIDER_DIAGNOSTICS=true`, `PHISHGUARD_THREAT_INTEL_ENABLED=true`, a Google Web Risk credential, selecting Google, `--live`, and `--confirm-live-requests`. Other provider probes report that no verified safe health-check is available and make no request.

Offline diagnostic command executed during this phase:

```text
python -m backend.scripts.threat_provider_diagnostics
```

Result: exited 0; all four providers reported `NOT_CONFIGURED` / `MISSING_CREDENTIAL`, connectivity `NOT_TESTED`, latency `null`, no rate-limit signal, and no request. No credential value was printed.

## Offline and opt-in live tests

- Expanded offline tests cover each request method/endpoint/auth placement, malicious and no-match parsing, unexpected VirusTotal 404, missing/invalid credentials, PhishTank HTTP 509, URLhaus auth/rate-limit errors, timeouts/retries, malformed responses, caching and expiry, Google match expiry, partial/all-provider failures, disagreement, secret non-disclosure, privacy blocks, allowlist blocks, default-off behavior, and diagnostic redaction.
- Normal backend tests remain network-mocked by Phase 3.1 isolation. The separate [test_live_webrisk.py](./backend/live_tests/test_live_webrisk.py) uses only Google's official malware test URI and checks the API response. It requires `PHISHGUARD_ENABLE_LIVE_THREAT_TESTS=1`, `PHISHGUARD_LIVE_TEST_APPROVED=1`, `PHISHGUARD_THREAT_INTEL_ENABLED=true`, and a configured Google Web Risk key. It is excluded from `backend/tests` and was not run.
- No live provider calls were made; API connectivity, credentials, quotas, entitlements, service responses, and external latency remain unverified.

## Frontend status

Updated scan and Threat Intelligence views distinguish a detected threat, suspicious listing, no known threat found, missing key, blocked-by-privacy request, disabled/terms-gated provider, provider error/unavailability, and rate limit. Configuration indicates whether keys are present and whether provider operations are enabled, not verified connectivity. If the external lookup feature or the domain allowlist is off, the page says so. No-match copy continues to state that it does not prove safety. Existing layout and visual design were preserved.

## Lint compatibility investigation

`npm run lint` fails because Windows Application Control blocks the installed `@oxlint/binding-win32-x64-msvc` native module. No security control was disabled. The installed Oxlint loader falls back to `@oxlint/binding-wasm32-wasi`, but that package is unavailable in the configured npm registry (a registry lookup returned 404).

A pure-JavaScript ESLint fallback was investigated but not installed: the current project uses TypeScript `7.0.2`, while the available `typescript-eslint` release declares TypeScript `<6.1.0`; npm rejected the dependency tree. No forced/legacy peer install was used. Biome's available CLI package also relies on platform CLI binaries, and the WASM package exposes a workspace API rather than a verified CLI in this environment. Therefore there is no verified drop-in lint command in the current dependency set without either a compatible TS7 parser release or an approved runtime exception. The production build's `tsc -b` remains a successful TypeScript compiler check, but is not represented as a lint pass. Recommended resolution: use an approved CI/host where Oxlint's signed binary is permitted, or adopt a published TypeScript-7-compatible JavaScript/WASM linter after validating its rule coverage and runtime policy.

## Independent dataset validation plan

Created [INDEPENDENT_DATASET_VALIDATION_PLAN.md](./research/phase3_4/INDEPENDENT_DATASET_VALIDATION_PLAN.md). It requires licensing and product-use review, two-class independent label provenance, source/time/adjudication records, exact/normalized duplicate and label-conflict checks, authorized domain-overlap exclusions without reopening the retired final-test partition, a frozen manifest before prediction, domain-grouped uncertainty, subgroup coverage, and a new untouched final benchmark for any future training cycle.

No data was acquired, downloaded, opened, labelled, or evaluated. The plan is **NO-GO** until rights, independent legitimate labels, overlap-check inputs, and explicit acquisition/evaluation approval are available. Tranco popularity, absence from a threat feed, and generic malware labels are not treated as benign/phishing ground truth.

## Changed files

- `backend/services/intelligence.py` — provider gates, allowlist and privacy controls, provider response handling, URLhaus auth field, Google expiry-aware cache.
- `backend/.env.example` — default-off provider/diagnostic configuration and explicit policy flags.
- `backend/scripts/__init__.py`, `backend/scripts/threat_provider_diagnostics.py` — offline diagnostic and safe Google-only opt-in probe.
- `backend/tests/test_threat_intelligence.py`, `backend/tests/test_api.py` — offline adapter, privacy, configuration, and diagnostic regression tests.
- `backend/live_tests/test_live_webrisk.py` — separate explicitly opt-in live test; not run.
- `src/pages/IntelligencePage.tsx`, `src/pages/ScannerPage.tsx`, `src/services/api.ts` — precise provider status labels and backend configuration/allowlist state.
- `README.md` — setup, provider usage restrictions, privacy and opt-in instructions.
- `AGENTS.md` — live-provider approval and allowlist requirements.
- `research/phase3_4/INDEPENDENT_DATASET_VALIDATION_PLAN.md` — proposed external benchmark plan.
- `PHASE_3_4_REPORT.md` — this report.

No dependency was installed; no model, database, or research artifact was changed. The `python-dotenv` dependency is declared explicitly because the diagnostics script supports an explicitly selected env file; it was already available in the active environment.

## Verification results

| Command/check | Result |
|---|---|
| `python -m pytest backend/tests -q` | Passed: 97 passed, one existing deprecation warning |
| `python -m compileall -q backend` | Passed |
| `python -m backend.scripts.threat_provider_diagnostics` | Passed offline; all credentials missing and no network call |
| `python -m pytest backend/live_tests -q` with live flags and key cleared | Passed safely: 1 skipped |
| `npm run lint` | Blocked: Windows Application Control rejected Oxlint native binary; WASM fallback package returned registry 404 |
| `npm run build` | Passed: TypeScript check and Vite build; existing ~865 kB chunk-size warning |
| Live integration suite | Not run; no live approval or credentials |
| Provider API requests | None made |
| Production DB/model artifacts | Not accessed or modified |

Backend tests emitted existing pytest-asyncio loop-scope and Starlette/AnyIO deprecation warnings. Neither affected test results.

## Blockers and recommendation

**Stop before live testing.** The user has not approved the provider configuration/testing plan, and keys/entitlements were unavailable. VirusTotal requires verified private/commercial rights for product use; PhishTank licensing needs confirmation; URLhaus commercial tier and detailed authenticated API schema need review; Google billing and project quota need checking. Approve an exact safe configuration and privacy allowlist before any live calls.

Frontend lint remains blocked by Windows policy and the TS7 ecosystem compatibility gap. Do not disable Application Control or bypass dependency peer checks. The frontend build succeeded but does not constitute a lint pass.

**Phase 3.4 disposition:** offline implementation and verification complete; live provider integration is prepared but not verified and remains disabled.
