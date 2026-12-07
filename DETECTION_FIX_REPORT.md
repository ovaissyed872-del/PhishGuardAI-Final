# PhishGuard AI — Phase 1 Detection Reliability and Reporting Fixes

**Date:** 2026-12-02
**Scope:** Detection logic, reporting correctness, URL validation, and regression tests only. No UI redesign, model retraining, model replacement, external API integration, deployment, or database record changes were made.

## 1. Problems fixed

- Removed the known-domain score override. Configured legitimate-domain matches are now contextual evidence only and never subtract or suppress ML or heuristic evidence.
- Added visible model/domain disagreement and model/heuristic disagreement evidence. A strong phishing estimate on a configured legitimate domain with fewer than 20 points of non-ML evidence now produces an **inconclusive** verdict while preserving the original score and evidence.
- Replaced the capped `confidence = min(0.99, max(p, 1-p))` value. New reports no longer include confidence. They report estimated phishing probability, risk score, detection coverage, and calibration availability separately.
- Calibration is explicitly marked as available or unavailable and **not independently validated** for the deployed model. Probability summaries avoid rendering rounded 100% as certainty; values at or above the display limit are rendered as “≥99.99%” and described as estimates, not guarantees.
- Corrected threat-intelligence status: all-unavailable providers are now `unavailable`; all-failed providers are `failed`; a successful provider lookup with no match is `completed` with result `no_match`; literal IP addresses are `not_applicable`.
- Added per-component statuses for ML, heuristic analysis, brand impersonation, DNS, RDAP, TLS, and threat intelligence. Coverage is based on actual status and includes all seven components.
- Added a minimum-evidence policy for a low-risk verdict. It requires completed ML and heuristic checks, at least one completed DNS/RDAP/TLS check, no heuristic risk points, and estimated phishing probability below 35%. Otherwise, a score in the low band is reported as inconclusive; its score and evidence remain visible.
- Corrected result headings for all six verdicts. Critical and inconclusive results no longer use reassuring “no obvious risk” wording. The scanner shows probability, risk score, calibration state, and component coverage separately.
- Invalid, zero, and out-of-range ports now become URL validation errors (HTTP 400 through the scan endpoint).
- IPv4 and IPv6 literals are recognized with `ipaddress`. Existing non-global-address SSRF blocks remain in place. IP literals bypass DNS-name/RDAP lookups and those checks are marked `not_applicable`.
- Model loading now validates the saved feature names and order against the runtime schema and checks the final estimator’s feature count. Incompatible artifacts make ML unavailable rather than being used with a mismatched schema.
- PDF reports now include probability, calibration, and detection-coverage summaries.

### Minimum low-risk evidence policy

A **low** verdict is allowed only if:

1. ML prediction completed.
2. Heuristic analysis completed.
3. At least one of DNS, RDAP, or TLS completed.
4. No heuristic risk points were recorded.
5. Estimated phishing probability is below 35%.

This conservative rule may yield an inconclusive verdict even when the risk score is 0–20. Inconclusive is not a safe verdict; the underlying risk score, evidence, and component results remain in the report.

## 2. Files modified

- `backend/security/url_validator.py`
- `backend/services/feature_extractor.py`
- `backend/ml/model.py`
- `backend/services/risk_engine.py`
- `backend/services/intelligence.py`
- `backend/api/routes.py`
- `backend/api/schemas.py`
- `backend/tests/conftest.py`
- `backend/tests/test_api.py`
- `backend/tests/test_security.py`
- `src/types.ts`
- `src/services/api.ts`
- `src/pages/ScannerPage.tsx`
- `src/index.css`
- `DETECTION_FIX_REPORT.md` (this report)

The trained model and preprocessing artifacts were not modified or retrained. Existing database records were not changed. The automated test fixture used a per-test temporary SQLite database.

## 3. Previous and updated detection behaviour

### Main regression: `github.com`

| Behaviour | Previous | Updated offline result |
|---|---|---|
| Raw model prediction | Phishing; raw phishing probability 94.4629% | Unchanged |
| Calibrated estimate | 99.95% | 99.95%, explicitly an estimate; calibration is not independently validated |
| Known-domain handling | Suppressed ML contribution; score 0, verdict low | Keeps ML contribution and adds configured-domain plus model/domain and model/heuristic disagreement evidence |
| Final result | Low risk | Risk score 20, **inconclusive** |

The URL is not automatically considered safe because its registered domain is on a configured list. A suspicious path on a configured domain is still extracted, scored, and included in evidence.

### Seven repeat cases, evaluated offline

No submitted URL was resolved, visited, or fetched. The model was loaded locally and the shared runtime feature extractor/risk engine were used. DNS, RDAP, TLS, and threat providers were not queried; unavailable external evidence therefore makes low-band cases inconclusive under the new minimum-evidence policy.

Feature vectors below use this order:

`url_length, hostname_length, subdomain_count, uses_ip, excessive_hyphens, url_encoded, punycode, unicode_impersonation, suspicious_path, suspicious_query, uses_https, url_entropy`

| URL | Feature vector | Raw model prediction (raw phishing probability) | Estimated phishing probability | Heuristic score | Risk / verdict | Main evidence |
|---|---|---|---:|---:|---|---|
| `https://www.google.com` | `[22,14,1,0,0,0,0,0,0,0,1,2.842]` | Legitimate (2.4546%) | 0.28% | 0 | 0 / inconclusive | Configured legitimate domain is contextual only. External checks were not queried; low-risk minimum evidence not met. |
| `https://github.com` | `[18,10,0,0,0,0,0,0,0,0,1,3.322]` | Phishing (94.4629%) | 99.95% | 0 | 20 / inconclusive | Configured legitimate domain; model/domain disagreement; strong model prediction with limited heuristic support. |
| `https://www.microsoft.com` | `[25,17,1,0,0,0,0,0,0,0,1,3.175]` | Legitimate (2.2273%) | 0.22% | 0 | 0 / inconclusive | Configured legitimate domain is contextual only. External checks were not queried; low-risk minimum evidence not met. |
| `https://www.amazon.in` | `[21,13,1,0,0,0,0,0,0,0,1,2.873]` | Legitimate (2.6857%) | 0.33% | 0 | 0 / inconclusive | Configured legitimate domain is contextual only. External checks were not queried; low-risk minimum evidence not met. |
| `https://sbi-kyc-update.example.com/verify` | `[41,26,1,0,0,0,0,0,1,0,1,4.056]` | Phishing (97.1344%) | 99.99% | 24 | 44 / suspicious | Suspicious URL keywords, suspicious path, and SBI brand-impersonation indicator. Synthetic input; not a confirmed phishing URL. |
| `https://paypal-account-verify.example.com/login` | `[47,33,1,0,0,0,0,0,1,0,1,4.006]` | Phishing (98.9085%) | ≥99.99%* | 27 | 47 / suspicious | Suspicious URL keywords, suspicious path, and PayPal brand-impersonation indicator. Synthetic input; not a confirmed phishing URL. |
| `http://192.0.2.10/account/login` | `[31,10,0,1,0,0,0,0,1,0,0,2.246]` | Phishing (99.7049%) | ≥99.99%* | 43 | 63 / high** | IP hostname, HTTP, suspicious keywords, and suspicious path. Synthetic reserved IP; not a confirmed phishing URL. |

`*` The underlying model output is rounded by its API representation and may be `1.0`; UI/PDF display “≥99.99%” and explicitly say this is not certainty.
`**` This is a local offline diagnostic of the extracted IP URL. The actual API rejects the reserved `192.0.2.10` address before analysis with HTTP 400, preserving SSRF protections.

For these offline cases, ML, heuristic analysis, and local brand analysis completed. DNS/RDAP/TLS were unavailable for domain URLs and not applicable to literal IP/domain-only cases as configured in the offline harness. Threat intelligence was not queried. These results are not live service checks.

### Status distinctions

- **completed:** the component ran; for threat intelligence, the result may separately be `match` or `no_match`.
- **unavailable:** no usable model/provider/check was configured or available.
- **failed:** an attempted component failed.
- **skipped:** intentionally not run.
- **not_applicable:** the check does not apply (for example TLS on HTTP or domain registration lookups for IP literals).

## 4. Updated test results

- **Backend:** `46 passed`, `1 warning` (`Starlette`/AnyIO deprecation). All external DNS, RDAP, TLS, threat-provider, and public-suffix lookups were mocked or disabled for tests. Tests used a temporary SQLite database.
- **Frontend lint:** `npm run lint` passed.
- **Frontend production build:** `npm run build` passed, including TypeScript checks.
- **Build advisory:** Vite reports the minified JavaScript chunk is approximately 863 kB, above its 500 kB advisory threshold.
- Regression coverage includes contradictory known-domain/model results, a suspicious path on a known domain, unavailable model and providers, failed DNS/TLS, provider no-match vs unavailable, invalid ports, IPv4/IPv6 parsing, all score verdict thresholds, inconclusive results, component coverage, and model feature-schema mismatch.

No live API scan was performed during this phase. The offline URL cases are explicitly not claims about the websites’ current safety or threat-intelligence status.

## 5. Remaining model limitations

- **Calibration remains unverified for the deployed artifact.** The stored calibrator was fit on validation predictions from a model trained only on the train split, then the base model was refit on train plus validation. The calibrator was retained. Reports now state that it is not independently validated; proper calibration refitting/evaluation remains future work.
- The model is a lexical URL classifier; it does not inspect page content, scripts, redirects, ownership history, or credential forms.
- The saved domain-separated dataset metrics do not establish future campaign performance or performance on an independent external/temporal dataset.
- `github.com` still receives an extreme phishing estimate. It is now disclosed and made inconclusive rather than hidden by an allowlist; the model itself remains a false-positive risk.
- `uses_ip` now recognizes IPv6 as well as IPv4, and public IP literals can pass URL validation. The current training parser requires a registered domain, so literal IP examples were not part of this model’s training set. This feature-value expansion is **not retrained or certified** in this phase; evaluate and retrain in the next model phase.
- Brand and URL heuristics remain fixed lexical rules and may miss new patterns or flag benign URLs.
- Threat providers remain unconfigured in this environment; Google Safe Browsing and URLhaus remain unimplemented.

## 6. Remaining security vulnerabilities and deployment blockers

The changes in this phase do not address the previously audited deployment risks:

1. API-key enforcement is optional and disabled when `PHISHGUARD_API_KEY` is unset.
2. A `VITE_PHISHGUARD_API_KEY` value is exposed in the browser bundle and is not suitable as a secret.
3. `backend/config.py` reads process environment variables but does not load `.env` files; copying `.env.example` alone does not configure credentials.
4. URL query redaction covers only selected parameter names; sensitive values in other query parameters or paths may persist in SQLite reports.
5. The rate limiter is process-local, memory-backed, and not suitable as a multi-worker production abuse control.
6. DNS/RDAP/TLS checks provide metadata only and are not proof that a site is safe. The TLS implementation uses port 443 rather than the submitted non-default HTTPS port; custom-port certificate results need review.
7. Provider integrations were not exercised against provider sandboxes because credentials are unavailable.

**Public deployment remains not ready.**

## 7. Recommended next steps

1. Resolve API authentication and browser-secret exposure using server-side authentication/proxying before public deployment.
2. Establish explicit URL data minimization, retention, access, and deletion policies.
3. Refit and independently validate probability calibration for the exact deployed artifact; add temporal and external-domain evaluation.
4. Collect IPv4/IPv6 training/evaluation examples before claiming the model is validated on literal IP features.
5. Add labelled, real-world evaluation cases for trusted-domain model outliers and suspicious paths; retain disagreement disclosure rather than using an allowlist as a safety guarantee.
6. Configure provider credentials only in a protected backend environment and verify provider responses in a controlled test environment.
7. Address the Vite bundle-size advisory and add frontend component tests for all verdict headings and report panels.
