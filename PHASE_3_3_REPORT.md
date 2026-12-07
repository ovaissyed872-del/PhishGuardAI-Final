# PhishGuard AI — Phase 3.3: ML Prediction Reliability and Hybrid Risk Engine Validation

**Status:** Implemented with evaluation limitations
**Scope:** Validate the installed model/inference contract and hybrid evidence handling; add isolated regressions.
**Safety:** No live URL was visited or resolved, no live provider call was made, no production database was accessed, no model was retrained or replaced, and the retired Phase 2.5 partition was not reopened or rescored.

## Executive summary

Phase 3.3 confirmed a class-column ordering defect in calibrated inference, non-finite model features reaching the estimator, inconsistent threat-intelligence evidence being accepted despite an unavailable provider status, and a failure to distinguish verified TLS certificate rejection from a TLS inspection outage. These issues are covered by regression tests and corrected in the inference and hybrid risk paths.

The deployed model and its preprocessing artifacts remain unchanged. Their hashes match the previously recorded Phase 2.2 fingerprints. The model still reflects serious source-collection bias: all legitimate records in the historical source dataset used `www`, while all no-`www` records were phishing-labeled. Offline URL-string diagnostics reproduce large apex/`www` probability differences. Calibration does not remove this collection bias or establish real-world reliability.

No new trustworthy labeled held-out evaluation was performed. The available Phase 2.5 final-test partition is retired and was not reopened. The independent external dataset remains unavailable. Previously saved results are included below only as historical results, not as Phase 3.3 measurements or production acceptance evidence.

## Existing implementation audit

### Model artifacts, labels, and inference features

The following installed artifact hashes were checked and match the previously recorded fingerprints:

| Artifact | SHA-256 |
|---|---|
| `models/phishing_model.joblib` | `a0992dcb99b5b093655767034f131ddfdf2d48e6ee1511e3a142a3a8472bfc86` |
| `models/phishing_preprocessing.joblib` | `2c7ecf1ff8144cc7385a638e2d94cd771cffe33404a4432e2dc6198f94296910` |
| `models/model_metadata.json` | `db7fa4bc6b876687777791ed40fdfde10009cb1f95bb8d4e8456d62863195f79` |

Previously verified runtime properties are:

- The model's binary classes are `0 = legitimate` and `1 = phishing`; the dataset's original numeric labels use the opposite convention and are remapped during training.
- The runtime uses the saved ordered 12-feature schema: URL length, hostname length, subdomain count, IP-literal flag, excessive-hyphen flag, percent-encoding flag, punycode flag, Unicode-impersonation flag, suspicious-path flag, suspicious-query flag, HTTPS flag, and hostname entropy.
- Inference uses the shared URL-derived feature extractor and a scale/model pipeline. No fitted missing-value imputer is present. Missing features fail prediction; non-finite values are now rejected before estimator invocation.
- Earlier offline research compared the training and inference feature outputs over 256 parsed URLs and found them matching. This does not resolve parser compatibility differences: production URL validation is stricter, and the legacy artifact does not record an exact Public Suffix List snapshot.

`backend/ml/model.py` now validates class labels and probability-vector shape, selects the phishing probability using class label `1` for both model and calibrator, rejects non-finite/out-of-range probabilities, and returns separate `raw_class_probabilities` and calibrated `class_probabilities`. It also validates the saved target and calibrator probability semantics when loading artifacts. This avoids silently treating column position 1 as the phishing class.

### Calibration and confidence interpretation

The installed calibrator is not independently validated for the deployed model. Inspection of the legacy training code shows the calibrator is fit on validation scores from a base estimator trained on the training partition, after which that base estimator is refit on training plus validation data. Applying the earlier calibrator to the refit estimator creates a calibration/base-model mismatch.

The runtime still exposes an estimated probability, not a confidence guarantee. It explicitly reports that calibration has not been independently validated. The hybrid risk-score thresholds and point contributions are separate from the ML probability threshold; neither should be read as a calibrated probability. No calibrator was refit or changed in this phase.

### Why suspicious-looking strings can receive low or high probabilities

The historical data audit found a particularly strong `www` shortcut:

- All 134,850 usable legitimate examples had a `www` hostname.
- All 58,196 usable no-`www` examples were phishing-labeled.
- `www` is not a direct feature, but hostname length, URL length, subdomain count, and entropy encode related differences.

Previously recorded, offline model outputs show this sensitivity. For example, the saved Phase 2.1 diagnostic reported raw phishing probabilities of 94.46% for `https://github.com` and 2.97% for `https://www.github.com`; these are model diagnostics, not live-site findings. A separate local Phase 3.3 smoke diagnostic reported raw/calibrated outputs of 94.46%/99.95% for the inert `https://example.com/` string and 22.37%/30.33% for its `www` form. Other synthetic suspicious path, subdomain, HTTP, shortener-pattern, and reserved IP strings produced high model outputs. These examples are qualitative, unlabeled, and not a performance evaluation.

These results show that calibration can increase or reshape extreme predictions without correcting the learned collection shortcut. They do not prove that two URL variants share the same security properties, nor that any actual website is safe or malicious. No submitted site was visited.

## Hybrid risk-engine validation and changes

The existing engine combines URL heuristics, model estimates, domain/TLS availability, brand indicators, and provider evidence. The following defects were reproduced and fixed:

1. **Provider status versus verdict:** unavailable or failed provider records could previously contribute positive evidence if their verdict contradicted their lookup status. The engine now treats standardized lookup status as authoritative and suppresses provider signals when aggregate status is unavailable, failed, timed out, or rate-limited. Legacy `status="match"` and verdict-only records remain supported where no explicit unavailable status is present.
2. **No-match semantics:** `NO_MATCH` and unavailable provider results add no negative points and cannot lower the risk score. A no-match is displayed as an absence of a listing, not evidence that the site is legitimate.
3. **TLS certificate failure:** an `ssl.SSLCertVerificationError` is now represented as a completed inspection with `valid=False`, rather than being collapsed into generic unavailability. A positively identified invalid HTTPS certificate adds a transparent risk indicator and prevents a low-risk verdict. Other TLS inspection failures remain unavailable and are not treated as phishing evidence.
4. **Insufficient evidence:** the existing low-risk evidence gate remains. Missing ML or external checks cannot be interpreted as positive safety evidence. The fixes do not alter the ML artifact or claim that a low-risk classification guarantees safety.

Threat provider outputs may be stale, incomplete, correlated, or wrong. A malware-distribution listing is not automatically a phishing label, and multiple providers do not necessarily represent independent evidence. Existing score contributions are policy points, not probability estimates.

## Evaluation evidence and limitations

### New Phase 3.3 evaluation

No labeled benchmark was newly scored. Reopening the reserved Phase 2.5 final-test records is prohibited, and no acquired external dataset with independently adjudicated phishing and legitimate examples is available. Therefore this phase has **no new accuracy, precision, recall, F1, ROC-AUC, confusion matrix, FPR, FNR, calibration, or subgroup performance estimates**. Synthetic strings and unit-test fixtures are not labeled ground truth and were not used to calculate metrics.

### Previously saved internal Phase 2.5 results

The following values are transcribed from the saved Phase 2.5 report. They are historical results from the frozen experimental candidates, evaluated at their frozen thresholds on the once-used internal partition; they were **not recomputed in Phase 3.3** and do not describe the deployed legacy model.

| Frozen candidate | Threshold | Accuracy | Precision | Phishing recall | F1 | ROC-AUC | PR-AUC | FPR | FNR | Brier | ECE | MCE | Log loss | TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| B/XGBoost + Platt | 0.03509030141572731 | 0.992882 | 0.987208 | 0.995946 | 0.991558 | 0.998536 | 0.998803 | 0.009337 | 0.004054 | 0.002457 | 0.000694 | 0.498631 | 0.014167 | 20265 / 191 / 60 / 14740 |
| C/XGBoost + isotonic | 0.10738550126552582 | 0.991264 | 0.987683 | 0.991554 | 0.989615 | 0.996760 | 0.996673 | 0.008946 | 0.008446 | 0.006272 | 0.001198 | 0.841107 | 0.030069 | 20273 / 183 / 125 / 14675 |
| B/Random Forest + Platt | 0.0637938124245071 | 0.992512 | 0.986089 | 0.996216 | 0.991127 | 0.998534 | 0.998839 | 0.010168 | 0.003784 | 0.002548 | 0.001067 | 0.448667 | 0.014376 | 20248 / 208 / 56 / 14744 |

The saved report states 35,262 manifest records, six compatibility exclusions, and 35,256 eligible records. Its domain-separation checks were zero against the other declared partitions. Despite those historic results, the test is retired and has not been reopened here. Calibration improved Brier score, log loss, and ECE for the candidates, while MCE worsened or was unstable in sparse bins. The final-test subgroup report contained no legitimate no-`www` examples, so benign apex-host performance was unavailable.

The earlier deployed-model JSON recorded 49,176 rows, accuracy 0.987148, precision 0.987682, phishing recall 0.983762, F1 0.985718, ROC-AUC 0.997124, confusion matrix `[[26734, 272], [360, 21810]]`, FPR 0.010072, and FNR 0.016238. Those are saved legacy figures only. The original split membership manifest and suffix-list snapshot were not saved, so these metrics cannot be independently established as domain-held-out results and must not be used as evidence of reliable generalization.

### External validation and subgroup coverage

The previous external provenance review found no suitable independently labeled and legally cleared benchmark. PhishTank/OpenPhish sources are phishing-oriented and lack an independently adjudicated benign comparator; Tranco popularity is not a legitimate label; URLhaus malware URLs are not automatically phishing; and the local UCI dataset is not independent of internal development. No external records or labels were fabricated.

Consequently, legitimate apex/non-`www`, HTTP, path/query, URL-length, hosting, and other subgroup performance cannot be freshly measured. Final-test reports also identify zero legitimate no-`www` records. Independent phishing false negatives and legitimate non-`www` false positives remain unassessed. Do not infer subgroup safety from synthetic URL fixtures or the source-biased test distribution.

## Files changed

- `backend/ml/model.py` — class-label probability selection, probability validation, explicit raw/calibrated class maps, and metadata semantics checks.
- `backend/services/feature_extractor.py` — reject NaN and infinite model features.
- `backend/services/risk_engine.py` — status-authoritative provider fusion and invalid-TLS evidence/low-risk gating.
- `backend/services/intelligence.py` — distinguish certificate verification failure from an unavailable TLS inspection.
- `backend/tests/test_ml_reliability.py` — isolated regression tests for schema order, calibrator class orientation, finite features, provider no-match/unavailable handling, TLS gating, and TLS verification exceptions.
- `PHASE_3_3_REPORT.md` — this report.

No frontend design changes, production model changes, dataset changes, database changes, or live provider calls were made.

## Verification results

| Check | Result |
|---|---|
| Focused Phase 3.3 tests | Passed: 9 tests |
| Full isolated backend suite | Passed: 78 passed, 1 skipped |
| Python syntax check (`python -m compileall -q backend`) | Passed |
| Frontend production build (`npm run build`) | Passed, including TypeScript project build |
| Frontend lint (`npm run lint`) | **Blocked by environment:** oxlint could not load its native binding because Windows Application Control blocked the module; the WASI fallback package is not installed. No dependency was installed. |
| Deployed model/preprocessing/metadata hashes | Match the previously recorded fingerprints listed above |
| Production database | Not accessed |
| Live URL/provider/network verification | Not performed |

The production build retains the existing Vite advisory that the minified JavaScript chunk is approximately 864 kB, above the 500 kB warning threshold. Pytest also emitted existing `pytest-asyncio` loop-scope and Starlette/AnyIO deprecation warnings; neither caused test failures.

## Recommendations and disposition

- Keep the deployed model unchanged and do not present its output as validated confidence.
- Do not approve production readiness based on historical internal results. External validation acceptance remains unavailable, and the demonstrated `www` collection shortcut remains unresolved.
- Acquire a legally cleared, independently adjudicated benchmark with legitimate apex/no-`www` and `www` URLs, phishing examples, temporal coverage, varied paths/queries and URL lengths. Freeze its manifest and overlap exclusions before prediction.
- For any future training cycle, create a new untouched final benchmark; the Phase 2.5 test must not be reused.
- Reassess calibration only with a calibrator matched to the exact frozen base estimator and an independent held-out reliability evaluation.
- Resolve the oxlint Windows execution policy/fallback issue before claiming a Phase 3.3 lint pass.

**Phase 3.3 disposition:** the identified inference and evidence-fusion regressions are fixed and backend-tested. Model generalization, calibrated probability reliability, and production acceptance remain unestablished.
