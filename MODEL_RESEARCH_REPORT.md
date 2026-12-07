# PhishGuard AI — Phase 2.1 Dataset Investigation and Model Error Analysis

**Date:** 2026-12-02
**Scope:** Read-only investigation of the local UCI PhiUSIIL dataset, the existing Random Forest model and its current inference features. No production frontend/backend, database, or trained artifact was changed. No submitted URL was visited, resolved, fetched, or sent to an external provider.

## Executive findings

1. The local CSV contains **235,795 rows and 56 columns**. Original labels are `0 = phishing` and `1 = legitimate`. After the training pipeline's exact-URL deduplication and URL parseability filter, **234,764 rows** are usable: **99,914 phishing** and **134,850 legitimate**.
2. There are **425 duplicate URL rows**, no conflicting labels within exact-URL duplicate groups, and no missing values in any of the 56 raw columns.
3. There is a severe dataset collection shortcut: **all 134,850 legitimate examples have a `www.` hostname**; all **58,196** usable URLs without `www.` are phishing-labeled. In contrast, only 23.63% of URLs with `www.` are phishing-labeled. `www` is not an explicit model feature, but `subdomain_count`, hostname length, and total URL length encode much of this distinction.
4. The installed model's offline predictions vary dramatically between paired apex and `www` forms. It assigns phishing probability **94.46%** to `https://github.com` and **2.97%** to `https://www.github.com`; the same pattern occurs for Google, Microsoft, and Amazon. This is consistent with the dataset shortcut and explains the observed GitHub false positive. It is not evidence that any of these live sites is unsafe.
5. In TreeSHAP for `https://github.com`, `subdomain_count=0` is the strongest positive contributor (+0.4881 in the class-1 model output); URL length and HTTPS contribute negatively. SHAP contributions are for the uncalibrated Random Forest output; they do not decompose the separately applied calibration mapping.
6. The saved model evaluation claims a domain-separated test set, but the split membership manifest and Public Suffix List version were not saved. A local no-network replay is also domain-disjoint, but has different train/validation/test row counts from the saved evaluation. Therefore the replay's false-positive/false-negative counts are **exploratory diagnostics only**, not verified held-out error rates for the installed artifact.
7. The source CSV also contains page/crawl-dependent fields unavailable at URL-only inference. The current model uses only the 12 URL-derived features; the presence of those other fields is a dataset provenance/shortcut concern, not proof they leaked into this specific model.

## Evidence and safety boundaries

- **Verified** means directly measured from the local CSV, saved JSON artifacts, installed model, or offline runtime execution.
- **Hypothesis** means a plausible interpretation requiring a future controlled experiment.
- Dataset source recorded in the local training pipeline: [UCI PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset). The training script and metadata record **CC BY 4.0**; this phase did not independently conduct a legal review of redistribution terms.
- Dataset parsing used `tldextract` with an empty network suffix-list URL configuration. The supplied 12 URLs were processed locally. DNS, RDAP, TLS, VirusTotal, PhishTank, URLhaus, Google Safe Browsing, and HTTP/page access were not invoked.
- The analysis script and all generated supporting artifacts are under [research/phase2_1/](./research/phase2_1/). The complete vectors and per-feature SHAP values are in [github_prediction_investigation.csv](./research/phase2_1/github_prediction_investigation.csv) and [github_shap_contributions.csv](./research/phase2_1/github_shap_contributions.csv).

## 1. Dataset investigation

### Size, labels, missingness, and duplicates

| Measure | Verified result |
|---|---:|
| Raw rows / columns | 235,795 / 56 |
| Original label 0 (phishing) | 100,945 |
| Original label 1 (legitimate) | 134,850 |
| Exact duplicate URL rows removed | 425 |
| Exact-URL duplicate groups with conflicting labels | 0 |
| Missing values across the 56 raw columns | 0 |
| Rows after exact URL deduplication | 235,370 |
| URL parse failures or URLs without a registered domain | 606 |
| Model-usable rows | 234,764 |
| Usable model target: phishing | 99,914 |
| Usable model target: legitimate | 134,850 |
| Distinct registered domains under the offline parser | 175,352 |

The training mapping reverses the dataset's numeric convention for modelling: model class 1 is phishing; model class 0 is legitimate. Exact duplicate handling in the existing training script keeps the first row. No conflicting exact-URL duplicate group was observed in this CSV, so this did not discard a conflicting label in the measured data. Normalized-URL conflicts should still be audited in the next data refresh.

See [dataset_summary.json](./research/phase2_1/dataset_summary.json), [dataset_column_audit.csv](./research/phase2_1/dataset_column_audit.csv), and [conflicting_duplicate_labels.csv](./research/phase2_1/conflicting_duplicate_labels.csv) for the full column-by-column audit.

### URL/hostname length, entropy, HTTPS, and subdomains

| Feature | Class | Median | P90 | P99 | Mean / additional observed pattern |
|---|---|---:|---:|---:|---|
| URL length | Legitimate | 27 | 34 | 40 | Mean 27.23; max 58 |
| URL length | Phishing | 34 | 79 | 205 | Mean 44.91; max 6,097 (strong right tail) |
| Hostname length | Legitimate | 19 | 26 | 32 | Mean 19.23; max 50 |
| Hostname length | Phishing | 22 | 39 | 74 | Mean 24.51; max 110 |
| Hostname Shannon entropy | Legitimate | 3.423 | 3.754 | 3.958 | Mean 3.376 |
| Hostname Shannon entropy | Phishing | 3.629 | 4.146 | 4.664 | Mean 3.605 |
| Subdomain count | Legitimate | 1 | 1 | 2 | Mean 1.030; maximum 4 |
| Subdomain count | Phishing | 1 | 2 | 4 | Mean 1.130; maximum 10 |
| HTTPS usage | Legitimate | — | — | — | 100.00% |
| HTTPS usage | Phishing | — | — | — | 48.93% |

The distributions differ, but these marginal patterns are not sufficient to establish robust detection. In particular, the `www` and HTTPS rates are unusually class-aligned and are likely collection artifacts or population-selection effects.

![Dataset distributions by class](./research/phase2_1/charts/dataset_distributions.svg)

### `www` versus non-`www`: verified shortcut

| Host form | Rows | Phishing-labeled | Phishing rate |
|---|---:|---:|---:|
| No `www.` prefix | 58,196 | 58,196 | **100.00%** |
| `www.` prefix | 176,568 | 41,718 | **23.63%** |

Every legitimate row uses `www.` in its hostname. The analysis found 946 registered domains represented with both `www` and non-`www` host forms, while 120 registered domains had mixed labels. Thus the association is not a universal domain rule, but the aggregate pattern is an exceptionally strong shortcut.

The deployed model does not have a dedicated `has_www` input. It does use `subdomain_count`, hostname length, total URL length, and hostname entropy. Adding `www.` changes several values simultaneously. The paired predictions in Section 3 show that the classifier has learned a highly consequential representation of this collection pattern.

The source row order has 115,187 label runs rather than a single class-sorted block, so the file is not simply sorted into two contiguous label partitions. This does not rule out collection-source, time, or sampling artifacts.

### Collection-pattern and leakage assessment

The 56-column CSV includes fields that are not extractable from a submitted URL without making a page request or rendering content: `Title`, `HasTitle`, `HasFavicon`, `Robots`, `IsResponsive`, code-line measurements, redirects, popup/iFrame/form/password/hidden-field flags, and image/CSS/JS/reference counts. They can encode collection or webpage properties. The current feature schema and training code exclude these fields, which is positive; their presence alone is not proof of leakage into the production model.

In the full CSV, `URLSimilarityIndex` has Pearson correlation **-0.8604** with the phishing-positive target, `HasSocialNet` -0.7843, `HasCopyrightInfo` -0.7434, and `HasDescription` -0.6902. These fields are not used by the installed model and some are not URL-only. Their strong associations merit provenance review before any future model uses them.

The 12 model features themselves are URL-derived and do not directly include the label or `Domain` column. However, the verified `www`/HTTPS imbalance demonstrates that URL-derived features can still encode dataset acquisition practices. Domain separation alone does not remove that kind of population shortcut.

## 2. Installed model and feature importance

The locally installed artifact is the existing Random Forest, version `phiusiil-random_forest-phishing-1.0`. It was loaded without writing to or replacing either model file. The runtime probability column is selected using `classes_.index(1)`, and model class 1 is the phishing target.

The model's 12 ordered runtime inputs are:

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

An offline comparison checked 256 deterministic dataset rows against the actual production extractor: feature names/order and values matched. The preprocessing metadata also specifies this feature ordering. No feature or training artifact was modified.

| Feature | RF Gini importance | Mean absolute TreeSHAP (512-row replay sample) |
|---|---:|---:|
| `uses_https` | 0.450086 | 0.206033 |
| `url_length` | 0.248833 | 0.173652 |
| `hostname_length` | 0.100214 | 0.074217 |
| `url_entropy` | 0.097423 | 0.054629 |
| `subdomain_count` | 0.093309 | 0.048180 |
| `excessive_hyphens` | 0.005591 | 0.005615 |
| `suspicious_path` | 0.003718 | 0.003059 |
| Remaining five features | Each <0.001 | Each <0.001 except as listed in CSV |

The top five account for approximately 99% of Gini importance. Mean absolute TreeSHAP is descriptive for the selected replay sample, not a feature-selection result. The installed model uses `uses_https` as its largest split signal even though the source data has HTTPS on every legitimate row and fewer than half of phishing rows.

![Installed-model feature importance](./research/phase2_1/charts/feature_importance.svg)

### Saved evaluation versus reproducibility

The existing evaluation JSON records a three-way registered-domain `GroupShuffleSplit`:

| Split | Saved rows | Offline replay rows |
|---|---:|---:|
| Train | 138,700 | 139,684 |
| Validation | 46,888 | 41,352 |
| Test | 49,176 | 53,728 |

The replay's train, validation, and test registered-domain sets are pairwise disjoint (0 overlaps). It uses the same seed and split calls as the training script, but uses an offline `tldextract` fallback snapshot to avoid network access. The exact historical domain/row membership and suffix-list snapshot were not saved. Although the stored and replayed test domain counts are both 35,071, the split row counts differ. The exact historical overlap therefore cannot be independently checked from the artifacts currently available.

The stored JSON reports a Random Forest test confusion matrix `[[26734, 272], [360, 21810]]`, with accuracy 98.7148%, precision 98.7682%, phishing recall 98.3762%, F1 98.5718%, and ROC-AUC 0.997124. These are **previously saved metrics**, not newly reproduced results.

Applying the installed artifact to the offline replay produced a diagnostic confusion matrix `[[26657, 263], [447, 26361]]`. Accuracy was 98.6785%, precision 99.0122%, phishing recall 98.3326%, F1 98.6712%, and ROC-AUC 0.997493. However, the installed model's training-domain manifest is absent, and the replay partition does not match stored split sizes. These counts and metrics are therefore **not certified held-out estimates** and must not be used to claim generalization or compare candidate features. The replay FP/FN CSV files are labelled with this caveat.

![Replay false-positive patterns](./research/phase2_1/charts/false_positive_analysis.svg)

![Replay false-negative patterns](./research/phase2_1/charts/false_negative_analysis.svg)

## 3. Offline investigation of the 12 requested URLs

All probabilities below are model outputs from the installed artifact. Calibrated probability uses its installed calibrator, which remains **not independently validated** for the deployed model. Probabilities are not certainty or a claim about a live site's status.

All 12-feature vectors use the ordered schema listed above. For each URL the hybrid engine was run locally with external DNS/RDAP/TLS/threat checks marked skipped. Consequently low-band scores become **inconclusive** under the minimum-evidence policy; this is intentional and is not a safety verdict. Known-domain information is contextual only. No submitted URL was accessed.

| URL | All 12 extracted values in feature order | Raw model: class / phishing probability | Calibrated class / phishing probability | Hybrid score / verdict | Top class-1 SHAP contributions |
|---|---|---|---|---|---|
| `https://github.com` | `[18,10,0,0,0,0,0,0,0,0,1,3.322]` | phishing / 94.4629% | phishing / 99.9519% | 20 / inconclusive | `subdomain_count` +0.488078; `hostname_length` +0.116467; `url_length` -0.100778 |
| `https://www.github.com` | `[22,14,1,0,0,0,0,0,0,0,1,3.325]` | legitimate / 2.9679% | legitimate / 0.4128% | 0 / inconclusive | `url_length` -0.227645; `uses_https` -0.199580; `hostname_length` +0.081077 |
| `https://github.com/` | `[19,10,0,0,0,0,0,0,0,0,1,3.322]` | phishing / 94.4572% | phishing / 99.9517% | 20 / inconclusive | `subdomain_count` +0.495229; `hostname_length` +0.125283; `uses_https` -0.092488 |
| `https://github.com/topics` | `[25,10,0,0,0,0,0,0,0,0,1,3.322]` | phishing / 94.6981% | phishing / 99.9562% | 20 / inconclusive | `subdomain_count` +0.363597; `hostname_length` +0.174960; `uses_https` -0.081424 |
| `https://google.com` | `[18,10,0,0,0,0,0,0,0,0,1,2.646]` | legitimate / 16.1645% | legitimate / 15.9093% | 0 / inconclusive | `subdomain_count` +0.376727; `url_length` -0.305479; `url_entropy` -0.214916 |
| `https://www.google.com` | `[22,14,1,0,0,0,0,0,0,0,1,2.842]` | legitimate / 2.4546% | legitimate / 0.2757% | 0 / inconclusive | `url_length` -0.213411; `uses_https` -0.199630; `url_entropy` -0.084322 |
| `https://microsoft.com` | `[21,13,0,0,0,0,0,0,0,0,1,3.027]` | phishing / 83.8113% | phishing / 99.4310% | 20 / inconclusive | `subdomain_count` +0.554884; `url_length` -0.124762; `uses_https` -0.108575 |
| `https://www.microsoft.com` | `[25,17,1,0,0,0,0,0,0,0,1,3.175]` | legitimate / 2.2273% | legitimate / 0.2244% | 0 / inconclusive | `uses_https` -0.199905; `url_length` -0.173721; `url_entropy` -0.055287 |
| `https://amazon.in` | `[17,9,0,0,0,0,0,0,0,0,1,2.725]` | phishing / 94.6560% | phishing / 99.9555% | 20 / inconclusive | `subdomain_count` +0.470469; `hostname_length` +0.175753; `uses_https` -0.098035 |
| `https://www.amazon.in` | `[21,13,1,0,0,0,0,0,0,0,1,2.873]` | legitimate / 2.6857% | legitimate / 0.3337% | 0 / inconclusive | `url_length` -0.225682; `uses_https` -0.197811; `url_entropy` -0.108466 |
| `https://stackoverflow.com` | `[25,17,0,0,0,0,0,0,0,0,1,3.690]` | phishing / 93.2907% | phishing / 99.9264% | 20 / inconclusive | `subdomain_count` +0.580300; `uses_https` -0.099264; `url_length` -0.079942 |
| `https://wikipedia.org` | `[21,13,0,0,0,0,0,0,0,0,1,3.335]` | phishing / 93.7531% | phishing / 99.9372% | 20 / inconclusive | `subdomain_count` +0.503635; `hostname_length` +0.097624; `uses_https` -0.096665 |

The model has no direct brand, registered-domain, or `www` feature in its 12-element vector. The input pair changes length, hostname length, subdomain count, and entropy, not the domain's security state. The repeated SHAP result for apex hosts—large positive contribution from `subdomain_count=0`—is direct evidence that the learnt input representation rewards the no-`www` form. `www` variants receive much lower model scores even though those hostname variants were not visited or checked.

TreeSHAP successfully produced all 12 class-1 contributions for all 12 URLs. For GitHub and `www.github.com`, the sum of SHAP contributions plus the explainer's baseline reproduces raw class-1 probability to within `4e-13`, confirming contribution orientation and additivity for these examples. The complete feature-by-feature values are in [github_shap_contributions.csv](./research/phase2_1/github_shap_contributions.csv); the raw/calibrated outputs and full vectors are in [github_prediction_investigation.csv](./research/phase2_1/github_prediction_investigation.csv).

![Offline raw and calibrated predictions](./research/phase2_1/charts/github_predictions.svg)

## 4. Additional URL feature investigation

Candidate definitions were applied offline to the replay's training partition only for the exploratory correlations below. Correlations are linear association checks and do not establish incremental predictive value.

| Candidate | Pearson r with phishing | Finding |
|---|---:|---|
| Registered-domain length | -0.1537 | Modest association; correlated with hostname length/suffix composition. |
| Path length | +0.1972 | Some association; correlated with URL length (r=0.705). |
| Query length | +0.1066 | Weak standalone association; correlated with parameter count (r=0.693). |
| Digit count | +0.1748 | Correlated with URL length (r=0.824) and special-character count (r=0.832). |
| Digit-to-URL-character ratio | +0.4454 | Stronger candidate, but needs grouped and length-controlled ablation. |
| Special-character count | +0.2475 | Moderately associated; raw count is length-dependent. |
| URL parameter count | +0.1384 | Weak alone; likely overlaps query length. |
| Path segment count | +0.3522 | Candidate, but correlated with path entropy (r=0.874). |
| Hostname entropy | +0.2777 | Redundant: identical to current `url_entropy` (r=1.0). |
| Path entropy | +0.4117 | Candidate for controlled ablation with path length and segments. |
| `www` presence | -0.6579 | Strongest candidate association, but demonstrably shortcut-prone; do not promote without explicit stress tests. |
| Brand token indicator | +0.1262 | Weak global association; finite-list bias likely. |
| Domain-name similarity | -0.0202 | Little global linear signal; could still help specific brand attack slices. |
| Suspicious keyword count | +0.1776 | Overlaps current path/query booleans and fixed keyword vocabulary. |
| URL encoding frequency | +0.0491 | Weak; correlated with existing encoded flag (r=0.696). |

![Candidate and baseline feature correlation heatmap](./research/phase2_1/charts/feature_correlation.svg)

See [RECOMMENDED_FEATURE_SET.md](./research/phase2_1/RECOMMENDED_FEATURE_SET.md) for feature-by-feature dispositions, definition stability, and shortcut cautions. None of the candidate features has been added to production.

## 5. False-positive and false-negative diagnostic

On the offline regrouping described above, the installed model produced 263 false-positive and 447 false-negative labels relative to dataset labels. These rows are recorded in [false_positive_cases.csv](./research/phase2_1/false_positive_cases.csv) and [false_negative_cases.csv](./research/phase2_1/false_negative_cases.csv). Because historical training-domain membership is unavailable and the row counts do not match the saved evaluation split, they are **candidate error slices**, not validated errors on unseen domains.

The replay false negatives cluster heavily on `web.app` (190 rows) and `repl.co` (100 rows). **Hypothesis:** shared hosting infrastructure, path/campaign patterns, or label collection could account for these clusters. The current records do not distinguish these explanations. Domain-level splits in a future evaluation must retain shared hosting domains only within one partition and report hosting-provider slices.

The false-positive chart compares replay errors with replay true negatives; the false-negative chart compares replay errors with replay true positives. Neither chart is a clean unbiased evaluation of unseen-domain performance.

## 6. Four-way evaluation design

The next controlled model experiment should use **approximately 60% train / 15% model-selection-validation / 10% calibration / 15% final test**, with registered domains assigned to only one partition. Freeze and publish the Public Suffix List snapshot and split manifest. Train/select using the first two partitions; refit the frozen model on train+validation; fit calibration only on the separate calibration partition; evaluate the final test once after model, threshold, features, and calibration are frozen.

The proposed seeded approach is twenty stratified group folds with twelve folds assigned to training, three to validation, two to calibration, and three to testing, followed by verification of row/class balance and zero group overlap. The final test must not drive feature engineering, threshold selection, hyperparameter search, calibration, or model selection. A dated external/temporal benchmark should be built from independently labelled post-cutoff samples, with domain overlap removed and source labels/provenance adjudicated; feed absence must not be treated as a benign label.

The full reproducible proposal is in [EVALUATION_METHODOLOGY.md](./research/phase2_1/EVALUATION_METHODOLOGY.md).

## 7. Conclusion and next steps

### Verified

- Dataset counts, labels, missingness, exact duplicates, class-conditioned URL distributions, and `www`/HTTPS rates are measured from all local rows.
- The production model's 12 input values match the production extractor on a deterministic sample of 256 parsed dataset URLs.
- The model artifact was loaded and used for all 12 requested URLs without network access.
- The dataset's perfect no-`www`/phishing association and the model's paired apex/`www` predictions are directly measured.
- The SHAP class-1 contributions are available and additive for the inspected examples.

### Not established

- Historical train/validation/test domain overlap cannot be independently confirmed because per-row/domain split membership and the exact suffix-list snapshot were not saved.
- The replay metrics and FP/FN counts are not verified unseen-domain performance.
- The `www` association's collection cause, time dependence, or behavior on independent data is not proven.
- The calibrator is installed but not independently validated for the deployed estimator.
- No new model was trained, no candidate feature was promoted, and no current live-site safety assessment was made.

### Recommended priorities

1. Fix evaluation provenance first: pin the suffix-list snapshot and save split manifests/checksums; keep domain disjointness auditable.
2. Build the four-way split and a genuinely independent temporal/external benchmark before selecting or changing features.
3. Add explicit paired-form robustness slices (`www`/apex, HTTP/HTTPS, trailing slash/path), preserving domains within a single split.
4. Quantify the source pattern behind `www` and HTTPS before deciding whether to transform, downweight, or otherwise handle these inputs. Do not replace model evidence with hardcoded domain exceptions.
5. Test candidate features only by grouped ablation on train/validation, fit calibration on the dedicated calibration set, and leave the final test sealed.
6. Investigate false negatives on shared hosting platforms and audit the provenance of highly target-associated non-URL dataset columns before future use.

**Phase 2.1 result:** dataset/model investigation and research outputs are complete. **Detection behavior is not fixed in this phase**, as required.
