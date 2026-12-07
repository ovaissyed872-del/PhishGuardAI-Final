# PhishGuard AI Detection Audit

**Audit date:** 2026-12-02
**Scope:** Read-only source/model audit, offline URL-feature inference, and automated checks. No source code, UI, model artifact, or training data was changed. No submitted URL was resolved, visited, or fetched.

## Executive summary

The project has a real, loadable Random Forest model, a working FastAPI/SQLite path, actual DNS/RDAP/TLS inspection code, and VirusTotal/PhishTank adapters. The trained feature vector and the live inference vector currently use the same 12 ordered numeric features. The saved domain-separated test metrics are strong on the PhiUSIIL test split.

Those facts do **not** make every scan reliable. Offline regression testing found a severe model false positive for `github.com`: the calibrated phishing probability is 99.95%, while the hybrid engine returns risk 0/100 only because of a hardcoded known-domain override. The current model confidence field also reports 99% for every supplied test case because it is a capped maximum class probability, not an independently validated confidence measure. The validation calibrator is reused after refitting the base model on the validation examples, so calibration of the deployed model is not independently established.

Threat-intelligence credentials were absent in the audit process. Google Safe Browsing and URLhaus are not implemented. The intelligence page is explicitly fictional demo data. There are also public-deployment blockers: API-key protection is optional, `.env` files are not loaded by the current configuration code, and a Vite `VITE_` API-key variable is shipped to the browser if configured.

**Deployment assessment: not ready for public deployment.** Address the authentication/key exposure, model false-positive/calibration issues, reporting/coverage inaccuracies, and validation gaps first.

## 1. Machine-learning model

### Dataset and label distribution

The saved training report identifies the **UCI PhiUSIIL Phishing URL Dataset**, listed there as CC BY 4.0. The local CSV and its stored evaluation metadata are present.

| Dataset stage | Rows | Label 0 (phishing) | Label 1 (legitimate) |
|---|---:|---:|---:|
| Raw CSV | 235,795 | 100,945 | 134,850 |
| After exact-URL deduplication | 235,370 | 100,520 | 134,850 |
| Final usable rows in saved evaluation | 234,764 | Not recorded separately | Not recorded separately |

There were 425 duplicate URL rows, 606 unparseable URLs skipped, and no conflicting labels among duplicate URL groups in the current CSV. The saved evaluation does not record per-class counts for the final usable set or the individual splits; those figures are **unavailable** in the artifact.

The original dataset labels are **`0 = phishing` and `1 = legitimate`**. Training maps those to model targets **`1 = phishing` and `0 = legitimate`**.

### Split and selection method

The training script uses two sequential `GroupShuffleSplit` operations grouped by extracted registered domain. The stored split sizes are:

| Split | Rows |
|---|---:|
| Train | 138,700 |
| Validation | 46,888 |
| Test | 49,176 |

The report lists 35,071 distinct registered domains in the test split. Domain grouping is a meaningful leakage control, and the `Domain` dataset column is used for grouping rather than as a model feature. Exact URL duplicates are removed before splitting. No direct target-derived feature or obvious train/test domain overlap was found in the implementation. The saved artifact does not provide domain-overlap counts for every split or training metrics, so a quantitative train-vs-test overfit analysis is **unavailable**.

### Compared models and configured hyperparameters

All three candidates are sklearn pipelines, trained on the same extracted features:

- **Logistic Regression:** `StandardScaler`; `max_iter=1500`; `class_weight="balanced"`; `random_state=42`.
- **Random Forest (selected):** passthrough scaling; `n_estimators=300`; `max_depth=18`; `min_samples_leaf=2`; `class_weight="balanced"`; `random_state=42`; `n_jobs=-1`.
- **XGBoost:** passthrough scaling; `n_estimators=400`; `max_depth=5`; `learning_rate=0.05`; `subsample=0.9`; `colsample_bytree=0.9`; `min_child_weight=3`; `reg_lambda=2.0`; `eval_metric="logloss"`; `random_state=42`; `n_jobs=-1`.

The saved report says selection prioritizes validation phishing recall, then F1, then lower false-positive rate. Random Forest won on validation phishing recall by about **0.0005** over XGBoost, although XGBoost had better validation F1, ROC-AUC, false-positive rate, Brier score, and ECE. That tie-break is consistent with the code's stated priority but merits review because the recall difference is small.

### Saved evaluation metrics

Metrics below come from `reports/model_evaluation.json`; they are not newly claimed benchmark results. Precision/recall refer to phishing as the positive class.

**Validation comparison**

| Model | Accuracy | Precision | Phishing recall | F1 | ROC-AUC | FPR | FNR | Brier | ECE |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 96.6857% | 98.2203% | 93.9233% | 96.0237% | 0.98919 | 1.2635% | 6.0767% | 0.02631 | 0.00601 |
| Random Forest | 98.7076% | 98.5416% | 98.4233% | 98.4824% | 0.99630 | 1.0814% | 1.5767% | 0.01285 | 0.00798 |
| XGBoost | 98.9976% | 99.2676% | 98.3732% | 98.8184% | 0.99679 | 0.5388% | 1.6268% | 0.00899 | 0.00299 |

Validation confusion matrices, rows = actual `[legitimate, phishing]`, columns = predicted `[legitimate, phishing]`:

- Logistic Regression: `[[26570, 340], [1214, 18764]]`
- Random Forest: `[[26619, 291], [315, 19663]]`
- XGBoost: `[[26765, 145], [325, 19653]]`

**Selected Random Forest test result**

| Accuracy | Precision | Phishing recall | Legitimate recall | F1 | ROC-AUC | FPR | FNR | Brier | ECE |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 98.7148% | 98.7682% | 98.3762% | 98.9928% | 98.5718% | 0.99712 | 1.0072% | 1.6238% | 0.01054 | 0.00847 |

Test confusion matrix, rows = actual `[legitimate, phishing]`, columns = predicted `[legitimate, phishing]`:

```text
[[26734, 272],
 [  360, 21810]]
```

The model artifact is `models/phishing_model.joblib`; its companion calibration/metadata artifact is `models/phishing_preprocessing.joblib`. Version: `phiusiil-random_forest-phishing-1.0`.

### Overfitting and reliability qualifications

- The domain-separated test result is useful evidence for unseen registered domains **within this dataset/sampling process**, not evidence of performance on future campaigns or different URL populations.
- No train metrics, temporal split, external benchmark, or independently labelled operational dataset is present in the saved evaluation.
- The calibrator is fitted to validation probabilities from the model trained on the training split. The base model is then refitted on train **plus validation** rows, but the original calibrator is retained. The final model's probability distribution therefore differs from the distribution on which the calibrator was fit. The held-out test is still separate, but the deployed calibration is not validated on a separate calibration set for the final refitted model.
- The model is a lexical URL classifier; it does not fetch or inspect page content, scripts, redirects, ownership history, or actual login forms.

## 2. Feature extraction

### Features used by the trained model

The stored metadata and `INFERENCE_FEATURE_NAMES` agree on these 12 ordered features:

1. `url_length`
2. `hostname_length`
3. `subdomain_count`
4. `uses_ip`
5. `excessive_hyphens`
6. `url_encoded`
7. `punycode`
8. `unicode_impersonation`
9. `suspicious_path`
10. `suspicious_query`
11. `uses_https`
12. `url_entropy`

Both training and live inference call the same `extract_features()` and `inference_feature_vector()` functions. The vector function explicitly emits names in that order and casts each value to `float`. The selected Random Forest pipeline uses passthrough scaling. The logistic-regression candidate scales features; XGBoost and Random Forest do not.

### Additional live-derived heuristic fields

The extractor also derives `registered_domain`, `domain_extension`, `suspicious_keywords`, `hyphen_count`, `unusual_character_count`, `embedded_credentials`, `misleading_domain_structure`, `brand_hits`, `brand_impersonation`, `domain_name_similarity`, and `decoded_url_length`. These are used for rules, display, or domain analysis, but are **not** part of the 12-feature model vector. The current URL validator rejects embedded credentials before live prediction; the training parser does not populate that field, so it defaults false there.

### Consistency result and gaps

| Check | Result |
|---|---|
| Feature names | Match in training and inference; metadata also lists the same names. |
| Feature order | Match; `inference_feature_vector()` follows the shared constant. |
| Numeric model input | Match; values are cast to floats before prediction. |
| Missing inference feature handling | No imputation/default strategy exists; a missing dictionary key raises and prediction becomes unavailable. Current extractor supplies all 12 fields for accepted URLs. |
| Preprocessing | Selected model has passthrough scaling; calibration is applied separately. The artifact's feature-name list is not checked at runtime against the extractor constant. |
| IPv6 literal feature handling | `uses_ip` uses an IPv4-only regular expression; a valid IPv6 literal is not marked as an IP by this feature/heuristic. |

The production model and the training extractor currently share the feature implementation, which is positive. Training and live URL validation are separate parsers, so continued parity should be tested whenever either changes.

## 3. Prediction reliability and confidence

`model.classes_` was verified as `[0, 1]`, and inference selects `list(classes).index(1)` for phishing probability. This matches the stored target semantics; the earlier reversed-class bug is **not present in the current model code**. Raw class probabilities are returned in class order, and a Platt-style logistic calibrator is applied to the raw positive-class logit when the preprocessing artifact is available.

The live `confidence` field is calculated as `min(0.99, max(p, 1-p))`. This is a capped maximum-class probability, not a separate confidence/coverage measurement. It reports **99% for all seven offline test cases**, including the severe GitHub model false positive. The cap prevents the current UI from rounding this field to 100%, but does not make the number meaningful. The calibrated phishing probability itself is rounded to four decimal places and can display as `1.0`.

The prior 100% display is consistent with rounding a near-one maximum class probability to an integer percentage. The current code caps that particular field at 99%; this is a display safeguard rather than an independently validated uncertainty estimate. A previously running binary could not be inspected during this source audit, so its exact historical output is unavailable.

**Observed offline inference and hybrid results**

All calculations in this table used the installed model, current extractor, and current risk engine only. No target URL was resolved or visited. “Heuristic score” is the sum of non-ML evidence contributions before ML scoring. The offline risk run marks DNS/RDAP/TLS unavailable and has no threat-intelligence matches; those services were not invoked.

| URL | Raw model prediction (raw phishing probability) | Calibrated phishing probability | Heuristic score | Offline risk / verdict | Evidence |
|---|---|---:|---:|---|---|
| `https://www.google.com` | Legitimate (2.4546%) | 0.28% | 0 | 0 / low | Configured legitimate registered domain; no heuristic indicators. |
| `https://github.com` | **Phishing (94.4629%)** | **99.95%** | 0 | 0 / low | Configured legitimate registered domain suppresses the ML score; the disagreement is recorded. This is a serious raw-model false positive hidden from the final score. |
| `https://www.microsoft.com` | Legitimate (2.2273%) | 0.22% | 0 | 0 / low | Configured legitimate registered domain; no heuristic indicators. |
| `https://www.amazon.in` | Legitimate (2.6857%) | 0.33% | 0 | 0 / low | Configured legitimate registered domain; no heuristic indicators. |
| `https://sbi-kyc-update.example.com/verify` | Phishing (97.1344%) | 99.99% | 24 | 44 / suspicious | `update`/`verify` keyword hits, suspicious path, and SBI brand-impersonation candidate; ML contributes 20. Synthetic case only, not a confirmed phishing URL. |
| `https://paypal-account-verify.example.com/login` | Phishing (98.9085%) | 100.00%* | 27 | 47 / suspicious | `account`/`verify`/`login` keyword hits, suspicious path, PayPal brand-impersonation candidate; ML contributes 20. Synthetic case only, not a confirmed phishing URL. |
| `http://192.0.2.10/account/login` | Phishing (99.7049%) | 100.00%* | 43 | 63 / high | IP hostname, HTTP, suspicious keywords and path; ML contributes 20. Synthetic reserved IP is rejected by the API before scoring. |

`*` The API rounds probability to four decimal places, so `1.0000` here is a rounded model output, not certainty. The public API rejects `192.0.2.10` as a reserved address with HTTP 400; its offline model/risk calculation is not a live API verdict.

These are not visits to phishing pages or confirmations of maliciousness. The two `.example.com` inputs are synthetic heuristic tests.

## 4. Hybrid risk engine

### Scoring formula

The engine adds evidence points and clamps the result to 0–100. There is no single normalized weighted-average formula:

| Evidence | Points |
|---|---:|
| Literal IPv4 hostname | 18 |
| Embedded credentials | 18 |
| Punycode hostname | 12 |
| Unicode characters | 10 |
| Suspicious keywords | 3 each, maximum 14 |
| At least 3 hostname hyphens | 10 |
| Misleading subdomain structure | 8 |
| Suspicious path | 7 |
| Suspicious query | 6 |
| HTTP rather than HTTPS | 12 |
| Brand-impersonation candidate | 11 each, maximum 22 |
| Confirmed threat-intelligence match | 30 each, maximum 30 |
| ML probability ≥0.65 | `round(min(20, p × 20))` |
| ML probability 0.35–<0.65 | `round(min(10, p × 10))` |
| ML probability <0.35 | 0; a separate 5-point disagreement increment can apply when pre-ML heuristics are ≥20 |

DNS, RDAP age, TLS validity, and certificate expiry have **no direct risk-score weight** in the current implementation; they affect only reported coverage/details. Several lexical indicators are correlated and are added independently, so a URL can receive multiple points for related wording in the hostname and path.

### Classification thresholds

| Score | Verdict |
|---:|---|
| 0–20 | Low |
| 21–40 | Moderate |
| 41–60 | Suspicious |
| 61–80 | High |
| 81–100 | Critical |

`Inconclusive` is emitted when no counted check completes, or for one narrow model/heuristic disagreement range. Since a loaded ML model counts as completed, many scans can receive a low verdict even when domain or threat checks are unavailable.

### Misleading-low and coverage conditions

- An exact configured legitimate registered domain suppresses all ML score when the pre-ML heuristic score is below 20. GitHub produced 99.95% calibrated phishing probability but ended at risk 0/100. The report discloses this disagreement in evidence, but the headline verdict remains low.
- A known-domain match does not establish that the specific URL path, user-generated content, or redirect destination is safe.
- Domain age, DNS outcome, TLS failure/validity, and certificate expiry do not alter score. A correctly issued TLS certificate is not evidence that a site is benign.
- Detection coverage says there are six checks, but the counter only increments DNS, TLS, RDAP, and ML. Brand analysis and threat-intelligence checks are never added to `checks_completed`; coverage is therefore under-counted and those checks are listed unavailable even when they ran.
- The risk engine treats ML as one available check even if all external checks fail. It does not impose a minimum evidence-coverage threshold for a low verdict.

## 5. Backend, threat intelligence, database, and UI

### Implemented with real data/operations

- FastAPI scan, history, dashboard, report, and health endpoints are wired to the React service layer.
- The ML artifact is present and was loaded successfully in the isolated backend test suite.
- DNS resolution uses the system resolver. RDAP performs an HTTP lookup against `rdap.org`. TLS inspection opens a TLS connection to the resolved public IP and validates the certificate/hostname; the application does not fetch or execute the submitted page.
- SQLite persistence and history/statistics queries are implemented. The SQL uses bound parameters for filter values.
- URL validation rejects non-HTTP(S), embedded credentials, non-global literal IPs, and hostnames resolving to non-global addresses before the scan continues.
- Local brand matching is implemented, but uses a hardcoded brand/domain list and string similarity, not a live brand-intelligence provider.
- SHAP explanation code is present. The mocked full test suite verified the report contains 12 SHAP contributions for the tested scan.

### Mock, unavailable, or incomplete behavior

- The Threat Intelligence page uses fictional entries and hardcoded counts/trends; it explicitly labels them as illustrative/demo data.
- VirusTotal and PhishTank request code exists, but no credentials were present in the audit process, so live provider functionality/results were **not verified**. Their code submits only scheme plus hostname (not the full path/query), reducing URL-specific detection coverage.
- Google Safe Browsing and URLhaus are not implemented; both are reported unavailable.
- The top-level threat-intelligence response sets `status="completed"` even when all individual providers are unavailable. The UI displays this status, which can falsely imply a successful provider check. Provider-level entries are more accurate.
- The optional API key and provider credentials are read from `os.getenv`; `backend/config.py` does not load a `.env` file. The README instructs users to copy `.env.example`, but that file alone will not populate these variables.
- The README dataset path (`datasets/phiusiil.csv`) does not match the actual training script path (`datasets/PhiUSIIL_Phishing_URL_Dataset.csv`).
- The Settings page describes scans as simulated/local and says URLs are not sent to a server, while the actual scanner calls the FastAPI backend. Several settings toggles (stage detail and notification/digest preferences) are saved but do not implement corresponding scan-stage/notification behavior.
- Scanner stages are not streamed as individual backend stages: the UI sets stage 1 while awaiting the complete request and marks all stages complete after the response.
- The overview “Last 7 days” control has no handler; its chart footnote is static copy. The top-bar notification and user-menu controls are also presentational.
- The scanner result heading handles `high` and `suspicious` specially but sends `critical`, `moderate`, and `inconclusive` through “No obvious risk signals found,” which conflicts with those verdicts.
- No frontend test script/framework is configured in `package.json`.

## 6. Security findings

This section is source-code review, not a penetration test.

### High priority

1. **Authentication is disabled by default.** The API-key guard only enforces a key if `PHISHGUARD_API_KEY` is nonempty. The example value is blank, and `.env` is not loaded by the current configuration. An exposed deployment can therefore have unauthenticated scan/history/delete endpoints unless its process environment is configured independently.
2. **A configured frontend API key is public.** `VITE_PHISHGUARD_API_KEY` is read by the React bundle and sent as `X-API-Key`. Vite exposes `VITE_` variables to browser clients; this cannot serve as a secret for a public frontend. Anyone can inspect/extract it and call protected API routes.
3. **Known-domain ML suppression can hide a strong model signal.** GitHub's 99.95% estimated phishing probability is suppressed to a 0 risk score. Domain allowlisting should not be treated as proof about a URL or its path.

### Medium priority

4. **Invalid URL ports can become server errors.** Accessing `parts.port` can raise `ValueError`; the validator does not convert it to `URLValidationError`, while the endpoint only handles `URLValidationError`. Malformed port inputs may produce HTTP 500 instead of a client error.
5. **IPv6 literals evade the `uses_ip` heuristic.** The validator parses IPs with `ipaddress`, but the feature extractor recognizes only IPv4 dotted-decimal strings. Public IPv6 URLs can therefore bypass IP-specific risk evidence.
6. **Sensitive URL data is stored locally in SQLite.** Query redaction covers only a short list of parameter names; other secret-bearing query keys and sensitive path segments remain in the sanitized URL and persisted full report. There is no retention/expiry policy or encryption-at-rest mechanism in the application.
7. **Rate limiting is per-process and memory-backed.** The dictionary grows by client address, resets on restart, and does not provide shared limits across workers. It is not a production-grade abuse control.
8. **Threat status and coverage can overstate/understate checks.** The top-level threat status can say completed with no provider result, while detection coverage omits brand/threat checks that did run.

### Lower priority / operational concerns

9. The training/evaluation artifacts and README disagree on dataset path and license notes; the UCI license/attribution should be independently verified before redistribution.
10. The full automated API suite must use mocked network services in CI. The ordinary scan tests call the endpoint, which performs DNS, RDAP, and TLS activity; these are not isolated unit tests.
11. Large frontend production bundle advisory remains: Vite emitted an 860.93 kB minified JS chunk, above its 500 kB advisory threshold.

No SQL injection was identified in the inspected database methods. SSRF defenses block private/reserved destinations before scans, and TLS inspection rechecks/pins public resolved IPs. This audit did not attempt bypasses or adversarial network testing.

## 7. Automated checks and safe test method

- **Offline requested-URL inference:** all seven inputs were processed with the installed model and current feature/risk code. No target URL DNS resolution, HTTP request, TLS connection, or page fetch was made.
- **Backend:** 19 passed using mocked DNS/RDAP/TLS/threat-intelligence responses and a temporary SQLite database. Two deprecation/pytest warnings were reported.
- **Frontend lint:** `npm run lint` passed.
- **Frontend production build:** `npm run build` passed TypeScript and Vite production bundling. Vite emitted the large-chunk advisory described above.
- The unmocked full test suite was not run against live URL services; all backend tests were instead run with network providers mocked.

## 8. Prioritized recommendations

### P0 — before any public deployment

1. Make API authentication mandatory for protected endpoints and load configuration through a deliberate, documented mechanism. Keep server secrets out of all `VITE_` variables; use a server-side proxy or proper user/session authentication for browser access.
2. Rework the known-domain override so a domain match cannot silently erase strong contradictory model evidence. Add a visible disagreement/inconclusive policy and tests for benign domains with suspicious paths and model outliers.
3. Correct confidence semantics. Report calibrated phishing probability separately from risk score and coverage; remove the capped `max(p, 1-p)` value unless it is clearly labelled as a simple model class probability.
4. Fix threat-intelligence top-level status and coverage accounting so unavailable, failed, no-match, and completed checks cannot be conflated.

### P1 — improve detection and API reliability

5. Refit/revalidate calibration correctly for the final deployed model, then evaluate calibration on a genuinely untouched calibration/test set and on an external/temporal dataset.
6. Add robust malformed-port validation and IPv6-aware IP feature handling. Add regression tests for URL parser edge cases.
7. Evaluate the model false-positive pattern on trusted domains without relying on an allowlist to mask it. Compare the selected RF and XGBoost based on explicit operational costs, not a tiny validation recall delta alone.
8. Establish query/path data-minimization, URL retention/deletion policy, and a clear statement about what hostname metadata is shared with configured providers.

### P2 — product correctness and operations

9. Replace or visibly isolate fictional threat feed data; do not present it as live intelligence.
10. Align README setup paths, environment loading, feature claims, and settings text with actual runtime behavior.
11. Make stage-progress and settings controls functional or clearly presentational; correct critical/inconclusive result copy and implement advertised filters/actions.
12. Use shared/distributed rate limiting, enforce request-size/time budgets, and add monitoring for model-load/prediction failures.
13. Add frontend component tests, CI-safe mocked API tests, model artifact parity checks, and periodic drift/retraining evaluation.

## 9. Overall status

| Area | Audit status |
|---|---|
| Trained model artifact and inference | Present and loads; meaningful signals on synthetic inputs, but serious false-positive/calibration concerns remain. |
| Feature parity | Current 12-feature names/order/types match; IPv6 and runtime schema validation gaps remain. |
| Hybrid scoring | Functional additive heuristic/ML score; thresholds and evidence exist, but allowlist suppression and coverage/status defects can mislead. |
| DNS/RDAP/TLS | Real checks implemented; not equivalent to page/content inspection. |
| Threat intelligence | VirusTotal/PhishTank adapters present but unconfigured here; Google Safe Browsing/URLhaus unavailable; UI threat feed fictional. |
| Persistence | SQLite-backed and tested with temporary database. |
| Security posture | SSRF checks exist, but API auth/key distribution and URL data retention prevent public deployment readiness. |
| Automated validation | 19 backend tests passed with mocked network; lint/build passed; no frontend test suite. |
| Deployment readiness | **Not ready for public deployment.** |
