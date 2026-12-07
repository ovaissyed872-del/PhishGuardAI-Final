# Phase 5.0 — End-to-End Test Report

## Scope

Browser and API smoke tests used:

- Isolated temporary SQLite database.
- Empty temporary model directory.
- Live threat providers disabled.
- Mocked DNS, RDAP, TLS, and threat-intelligence responses.
- Loopback-only local frontend and backend.
- No active phishing website was visited or submitted to a provider.

The production database and model artifacts were not accessed for test setup or model loading.

## Browser workflow verification

| Check | Result |
|---|---|
| Vite and backend startup | Passed on isolated ports 5174 and 8000. |
| `/api/health` | Healthy. |
| `/api/ready` | Database ready; machine learning unavailable. |
| CSP/React refresh mount | Previously blocked, then verified fixed with a dev-only Vite refresh preamble hash. |
| Empty URL submission | Validation message displayed. |
| Loopback IP submission | Rejected as private-network input. |
| Harmless reserved-domain scan | `https://example.com/` returned score 0 and verdict `Inconclusive`; ML was unavailable. |
| Synthetic suspicious URL | Reserved synthetic hostname `paypal-account-verify.example.net` returned score 45 and verdict `Suspicious`; ML was unavailable. |
| Provider display | All four providers showed API key missing / disabled state; no provider was shown operational. |
| Scan history | Two saved isolated reports appeared; search and verdict filtering controls rendered. |
| View report | Report returned to the Scanner route and displayed the stored score/result. |
| Threat Intelligence | `0/4 active`; provider cards showed missing credentials and disabled smoke testing. |
| Settings | Appearance, scan, notification, and data/privacy controls rendered. |
| Mobile navigation | At 390 px width, navigation opened and closed correctly; no horizontal overflow was detected. |
| Backend unavailable state | The layout was able to display Backend unavailable in the stopped-backend state; frontend-only smoke output was not tested after the final placeholder-text edit. |

The browser screenshot showed placeholder identity labels. These were replaced with `Local workspace`, `Local assessment`, and `Local user / Single-user mode`; a decorative notification button with no notification behavior was removed.

## API integration regression

The new isolated lifecycle test covers:

- Harmless baseline and suspicious synthetic scan.
- Evidence-sensitive score variation.
- ML unavailable with no phishing probability.
- Threat intelligence unavailable.
- Provider status allowlist.
- Dashboard/history/report retrieval.
- JSON and PDF report endpoints.
- Scan deletion and dashboard count refresh.
- Empty and malformed input validation.

## Risk-score findings

The browser/e2e samples confirmed that the original constant-score behavior is not present in the isolated implementation:

- `https://example.com/` — score 0, inconclusive.
- Synthetic suspicious URL — score 45, suspicious.

These are mock-network evidence checks, not real maliciousness measurements. The ML probability was unavailable in both browser/API smoke runs. The UI consistently displayed “Unavailable” and did not claim 100% confidence. Provider NO_MATCH or missing-provider states were not used as proof of safety.

## Gaps

- Full browser deletion/report-download interaction was not automated in the final pass.
- Backend stop/start and backend-unavailable browser verification was not repeated after the final UI text edit.
- A production model prediction was not loaded; no real ML inference sample or independent dataset accuracy was measured.
- Live provider calls were not made.
