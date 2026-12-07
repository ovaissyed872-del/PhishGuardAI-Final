# Security Policy and Deployment Guidance

## Supported security posture

PhishGuard AI is a local development and assessment application, not a production-ready security service. Report vulnerabilities privately to the project maintainers. Do not include live phishing URLs, credentials, personal information, database contents, or provider keys in reports.

## Deployment requirements

- Keep the API bound to loopback for local development.
- For network deployments, use TLS at a trusted reverse proxy, authenticate users at that proxy, restrict backend network access, set a strong server-side `PHISHGUARD_API_KEY`, and have the proxy inject the API key. Never place the API key in frontend code or a `VITE_` variable.
- Configure exact trusted `CORS_ORIGINS`. CORS is not authentication.
- The API exposes a minimal public health endpoint. Other API routes require the configured API key; when it is absent, only loopback clients are accepted. A local reverse proxy can itself appear as loopback, so it must authenticate users before forwarding requests.
- Restrict filesystem access to the SQLite database, model files, environment files, backups, and logs. The database is not encrypted by the application, and there is no automatic history-retention policy.
- Configure equivalent HTTP security headers, including `frame-ancestors`, at the production web server or reverse proxy. Vite development/preview headers do not protect another production hosting stack.
- Treat URL submissions as sensitive. The application does not fetch or render submitted page content, but validation can disclose the hostname to the configured DNS resolver, and TLS inspection connects to validated public addresses. External threat-provider lookups are disabled by default and have separate privacy and terms gates.
- Use only model artifacts whose provenance and SHA-256 values have been reviewed. The model loader checks artifact hashes before deserialization; never load untrusted joblib files.

## Implemented safeguards

- HTTP(S)-only URL parsing, rejection of embedded credentials and malformed authorities, public-address validation, and pinned addresses for TLS inspection.
- No automatic redirect following for RDAP requests.
- API body-size enforcement, process-local request throttling, exact-origin CORS validation, server-side API-key checks, and response security headers.
- Strict scan request schemas, UUID validation for report identifiers, parameterized SQL, escaped SQL `LIKE` filters, and bounded history queries.
- Stored report URLs omit path, query, and fragment. Hostnames and derived report evidence remain sensitive.
- External providers are disabled unless configured and approved; privacy gating blocks ineligible URLs. A provider no-match is not a safety guarantee.
- React renders scanned values as text; report windows use `noopener,noreferrer`.

## Known limitations and risks

- API-key authentication is shared-secret access, not user identity or per-record authorization. Anyone holding the key can access and delete any scan in that deployment.
- The request limiter is process-local and resets on restart; it is not an edge, distributed, or abuse-prevention control.
- Operating-system DNS resolution has no application-level hard timeout. A slow resolver can occupy a worker thread.
- SQLite data is plaintext at rest unless protected by host-level storage controls. Retention and access controls must be supplied operationally.
- The frontend CSP includes `unsafe-inline` for styles and permits local API/HMR endpoints. Production hosting must tailor and enforce the policy for its actual origin.
- Dependency advisory coverage is incomplete: npm audit returned no advisories for the checked dependency graph, but no Python advisory scan was completed.
- Provider connectivity has not been live-tested. Experimental model evaluation remains blocked, and no security review establishes that the application is production-ready.

## Verification

Phase 4.0 verification results and remaining findings are recorded in [PHASE_4_0_REPORT.md](./PHASE_4_0_REPORT.md) and [DEPENDENCY_VULNERABILITY_REPORT.md](./DEPENDENCY_VULNERABILITY_REPORT.md).
