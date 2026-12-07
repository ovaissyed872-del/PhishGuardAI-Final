# Phase 2.3 — Experimental Model Comparison

## Executive summary

This was a research-only, offline experiment. It trained 12 model/configuration
combinations and 24 controlled feature ablations using the Phase 2.2 training
and validation partitions. No submitted URL was visited or resolved. The
calibration and final-test partitions were not opened, and no model was
calibrated, promoted, or deployed.

Under the selection protocol declared before comparing candidates, **XGBoost
with Configuration B (the 25-feature extended set)** ranked first for a
separate calibration study: validation FPR `0.000490`, phishing recall
`0.994825`, and PR-AUC `0.998644` at the fixed 0.5 threshold. This is not a
production recommendation. Offline qualitative checks reveal very large
apex-versus-`www` probability differences for this candidate and high
phishing probabilities on several apex-domain examples. The bias-aware
Configuration C makes those particular apex/`www` pairs identical, but
remains highly sensitive to trailing slashes and HTTP/HTTPS changes. These
named-domain examples are qualitative diagnostics only, not a labeled
benchmark.

The results do **not** show that collection bias has been eliminated or that
the models generalize to future or external URLs.

## Dataset, splits, labels, and compatibility

- Source: the preserved PhiUSIIL dataset; SHA-256
  `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`.
- Phase 2.2 source labels are `0 = phishing`, `1 = legitimate`. Experimental
  targets are explicitly mapped to `1 = phishing`, `0 = legitimate`.
- Phase 2.2 partitions contain 140,998 training rows (60,436 phishing,
  80,562 legitimate), 35,692 validation rows (15,265 phishing, 20,427
  legitimate), 23,418 calibration rows, and 35,262 final-test rows. The
  calibration and final-test records were not accessed in this phase.
- The Phase 2.2 manifests are checksum-pinned. Their registered-domain
  overlap verification reports zero overlap for all six partition pairs.
  The Phase 2.2 training/validation manifest hashes are
  `8e7e459748183163b0328959dc2292e8e4a364651d61fe6794efc76512ec4b47` and
  `eaaae54190d42811962aa30ff128d70eae8b54d2362829cf1f9b0eca076e2f57`.
- The 606 records added in Phase 2.2 are IPv4-literal URLs (no IPv6 records);
  all 606 carry the source phishing label. Phase 2.2 grouped these by IP
  address, whereas the older preparation required a registered public-suffix
  domain. This is a parser/partition inclusion difference, not evidence that
  the records represent distinct verified attacks.
- To mirror current production's static URL acceptance rules without network
  access, 12 training rows were excluded before fitting: 8 over 2,048
  characters and 4 containing embedded credentials. All 35,692 validation
  rows passed this static compatibility screen. The effective training row
  count was therefore 140,986.
- Production feature parity was checked on 256 training rows: names/order
  matched and the maximum absolute difference was `4.968e-08`, within the
  documented `5e-8` CSV-serialization tolerance. Missing-value handling also
  matched.

## Experimental design

The protocol is recorded in
[selection_protocol.json](research/phase2_3/selection_protocol.json) and was
declared before candidate results. All fitting and hyperparameter search used
training rows only, with two-fold shuffled `StratifiedGroupKFold` by
registered domain, seed `2303`, and average precision as the search metric.
The search evaluated two bounded parameter configurations per algorithm and
feature set. Validation was used once for model comparison and selection, at
a fixed probability threshold of `0.5`; therefore the validation estimates
are selection-conditional.

The three exact feature lists, ordering, definitions, and missing-value policy
are documented in
[feature_configurations.json](research/phase2_3/feature_configurations.json)
and
[feature_schema_experimental.csv](research/phase2_3/output/feature_schema_experimental.csv).
Median imputers were fitted within each training pipeline only.
`www_prefix_present` was diagnostic and was not a model input. Configuration C
uses selected scalar lengths/depths adjusted only for a literal leading
`www.`; it does not rewrite URLs or relabel them.

| Set | Feature count | Summary |
|---|---:|---|
| A — Original | 12 | Production-parity URL feature schema. |
| B — Extended | 25 | Original set plus deduplicated path, query, digit, special-character, keyword, brand-similarity, and encoding features. |
| C — Bias-aware | 20 | Removes raw lengths, subdomain count, HTTPS, and hostname entropy; uses selected `www`-normalized scalar measurements. This is an ablation, not proof of debiasing. |

Models compared: Logistic Regression, Random Forest, XGBoost, and LightGBM.
Logistic Regression used median imputation and standard scaling; tree models
used median imputation without scaling. Class weighting was used for Logistic
Regression and Random Forest. XGBoost and LightGBM GPU fitting were available
and used without fallback in the recorded run; other estimators ran on CPU.
The machine had 16 logical CPU cores, 23.72 GiB RAM, and an NVIDIA GeForce RTX
5050 Laptop GPU with about 8 GiB VRAM.

The bounded two-candidate search grids were:

| Model | Candidates searched |
|---|---|
| Logistic Regression | C in `{0.5, 2.0}`; `max_iter=1500`, `lbfgs`, balanced class weights |
| Random Forest | `(n_estimators=160, max_depth=18, min_samples_leaf=2, max_features=sqrt)` or `(240, None, 4, 0.8)`; balanced-subsample class weights |
| XGBoost | `(n_estimators=180, max_depth=4, learning_rate=0.06, subsample=0.9, colsample_bytree=0.9, min_child_weight=3, reg_lambda=2)` or `(260, 6, 0.05, 0.85, 0.85, 4, 3)` |
| LightGBM | `(n_estimators=180, num_leaves=31, learning_rate=0.06, max_bin=63)` or `(260, 63, 0.05, 63)` |

Exact best parameters per model/configuration, fold scores, accelerator,
warnings, and timing are in
[training_search_details.json](research/phase2_3/output/training_search_details.json).

## Validation results

All probabilities below are **uncalibrated**. ROC-AUC and PR-AUC (average
precision) use raw model
scores; Brier score and 15-bin equal-width ECE are descriptive diagnostics,
not evidence of calibration. Classification counts and rates use the fixed
0.5 threshold. The validation partition contains 35,692 rows.

### Classification and ranking metrics

| Model | Set | Accuracy | Phishing precision | Phishing recall | Legitimate recall | F1 | ROC-AUC | PR-AUC | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic Regression | A | 0.99028 | 0.99893 | 0.97832 | 0.99922 | 0.98852 | 0.99492 | 0.99601 | 0.00078 | 0.02168 |
| Random Forest | A | 0.99482 | 0.99644 | 0.99142 | 0.99736 | 0.99393 | 0.99720 | 0.99783 | 0.00264 | 0.00858 |
| XGBoost | A | 0.99302 | 0.99486 | 0.98880 | 0.99618 | 0.99182 | 0.99676 | 0.99753 | 0.00382 | 0.01120 |
| LightGBM | A | 0.99529 | 0.99763 | 0.99135 | 0.99824 | 0.99448 | 0.99702 | 0.99781 | 0.00176 | 0.00865 |
| Logistic Regression | B | 0.99367 | 0.99768 | 0.98749 | 0.99829 | 0.99256 | 0.99748 | 0.99810 | 0.00171 | 0.01251 |
| Random Forest | B | 0.99723 | 0.99914 | 0.99437 | 0.99936 | 0.99675 | 0.99833 | 0.99872 | 0.00064 | 0.00563 |
| XGBoost | B | 0.99751 | 0.99934 | 0.99482 | 0.99951 | 0.99708 | 0.99809 | 0.99864 | 0.00049 | 0.00518 |
| LightGBM | B | 0.99725 | 0.99901 | 0.99456 | 0.99927 | 0.99678 | 0.99811 | 0.99863 | 0.00073 | 0.00544 |
| Logistic Regression | C | 0.99134 | 0.99055 | 0.98919 | 0.99295 | 0.98987 | 0.99308 | 0.99461 | 0.00705 | 0.01081 |
| Random Forest | C | 0.99459 | 0.99684 | 0.99050 | 0.99765 | 0.99366 | 0.99685 | 0.99761 | 0.00235 | 0.00950 |
| XGBoost | C | 0.99291 | 0.99564 | 0.98775 | 0.99677 | 0.99168 | 0.99653 | 0.99734 | 0.00323 | 0.01225 |
| LightGBM | C | 0.99381 | 0.99775 | 0.98775 | 0.99834 | 0.99272 | 0.99669 | 0.99748 | 0.00166 | 0.01225 |

### Probability diagnostics, runtime, artifact size, and confusion counts

`Search` is measured search/refit time, and inference is median batch inference
time divided by rows (not end-to-end service latency). Sizes are serialized
research model artifact bytes. Confusion counts are shown as `TN / FP / FN /
TP`, with phishing as the positive class.

| Model | Set | Brier | 15-bin ECE | Search (s) | Median inference (ms/URL) | Artifact (bytes) | TN / FP / FN / TP |
|---|---|---:|---:|---:|---:|---:|---|
| Logistic Regression | A | 0.01114 | 0.03293 | 1.30 | 0.00061 | 1,574 | 20,411 / 16 / 331 / 14,934 |
| Random Forest | A | 0.00479 | 0.00414 | 18.65 | 0.13683 | 10,174,705 | 20,373 / 54 / 131 / 15,134 |
| XGBoost | A | 0.00717 | 0.01609 | 10.62 | 0.02242 | 143,413 | 20,349 / 78 / 171 / 15,094 |
| LightGBM | A | 0.00439 | 0.00378 | 42.15 | 0.01220 | 241,418 | 20,391 / 36 / 132 / 15,133 |
| Logistic Regression | B | 0.00570 | 0.00498 | 7.51 | 0.00694 | 2,176 | 20,392 / 35 / 191 / 15,074 |
| Random Forest | B | 0.00261 | 0.00660 | 57.65 | 0.02453 | 3,507,599 | 20,414 / 13 / 86 / 15,179 |
| XGBoost | B | 0.00237 | 0.00088 | 4.22 | 0.00773 | 133,279 | 20,417 / 10 / 79 / 15,186 |
| LightGBM | B | 0.00247 | 0.00037 | 9.84 | 0.00365 | 246,196 | 20,412 / 15 / 83 / 15,182 |
| Logistic Regression | C | 0.02520 | 0.09826 | 4.36 | 0.00085 | 1,962 | 20,283 / 144 / 165 / 15,100 |
| Random Forest | C | 0.00524 | 0.00369 | 18.35 | 0.03536 | 9,733,397 | 20,379 / 48 / 145 / 15,120 |
| XGBoost | C | 0.00831 | 0.02694 | 3.88 | 0.06179 | 148,090 | 20,361 / 66 / 187 / 15,078 |
| LightGBM | C | 0.00580 | 0.00554 | 69.74 | 0.01721 | 241,056 | 20,393 / 34 / 187 / 15,078 |

The full machine-readable results are in
[model_comparison.csv](research/phase2_3/output/model_comparison.csv), including
the p95 latency. The confusion-matrix, ROC, and precision-recall SVGs for all
configurations are in [output/charts](research/phase2_3/output/charts).

Sample-level error listings and feature summaries are in
[validation_error_analysis.csv](research/phase2_3/output/validation_error_analysis.csv)
and
[validation_error_feature_summary.csv](research/phase2_3/output/validation_error_feature_summary.csv).
They contain stable record IDs, predicted uncalibrated phishing probabilities,
and extracted feature values, but intentionally omit raw URL strings. For
Configuration B, XGBoost produced 10 false positives (median predicted
phishing probability `0.616757`) and 79 false negatives (median probability
`0.004147`); Random Forest produced 13/86, LightGBM 15/83, and Logistic
Regression 35/191. These are counts against the source labels, not manually
verified error causes. No analyst ground-truth review was performed, so the
files support investigation but should not be read as validated explanations.

## Controlled ablations and feature analysis

Twenty-four ablations reused each algorithm's best Configuration A
hyperparameters; they were diagnostic and were not separately tuned. Full
results are in
[feature_ablation_results.csv](research/phase2_3/output/feature_ablation_results.csv)
and the per-model ablation charts.

- Removing HTTPS from A materially reduced phishing recall across all four
  models: Logistic Regression `0.57255` (FPR `0.13585`), Random Forest
  `0.97412` (FPR `0.00852`), XGBoost `0.93724` (FPR `0.01684`), and LightGBM
  `0.97046` (FPR `0.00715`). This is strong evidence that the source labels
  and collection process make HTTPS highly predictive in this dataset; it is
  not evidence HTTPS is a reliable standalone signal in the wild.
- Removing raw URL length also materially reduced recall: Logistic Regression
  `0.73443`, Random Forest `0.90154`, XGBoost `0.89080`, and LightGBM
  `0.89329`. The corresponding FPRs rose to `0.06996`, `0.03148`, `0.02423`,
  and `0.02428`.
- Replacing raw URL/hostname lengths with the Phase 2.2 `www`-normalized
  scalar lengths stayed much closer to the original baseline: phishing recall
  ranged `0.98002–0.99194`, with FPR `0.00166–0.00299`. This is a
  controlled validation observation only; the subgroup without legitimate
  non-`www` examples remains unmeasurable.
- Removing subdomain count or hostname length generally had smaller effects
  than removing HTTPS or URL length. Removing HTTPS and both raw lengths
  produced especially large drops (e.g. Logistic Regression recall `0.50632`,
  XGBoost `0.57668`).

Importance rankings are descriptive and not directly comparable in scale:
Logistic Regression uses absolute coefficients, while tree models use their
native feature-importance values. In A, HTTPS was the largest XGBoost
importance (`0.7277`). In B, XGBoost emphasized path length (`0.4802`) and
HTTPS (`0.4228`); Random Forest also ranked HTTPS (`0.4151`) and path length
(`0.2369`) highly. Configuration C's XGBoost importance was concentrated in
path length (`0.3993`), path entropy (`0.3062`), and path-segment count
(`0.1690`). LightGBM's rankings differed substantially from the other
algorithms, especially in B and C. This is a warning against treating one
importance ranking as stable. No multi-seed or bootstrap feature-stability
study was performed.

Feature-importance CSVs and charts are available in `output/`. The exact
feature extractions, schema, and removed candidates are documented in the
feature configuration and schema files linked above.

## Collection-bias and subgroup results

For the provisional B/XGBoost candidate at the fixed threshold:

| Subgroup | Rows | Measured result |
|---|---:|---|
| Legitimate URLs with `www` | 20,427 | Legitimate recall `0.999510` (FPR `0.000490`) |
| Phishing URLs with `www` | 6,596 | Phishing recall `0.989539` |
| Phishing URLs without `www` | 8,669 | Phishing recall `0.998846` |
| Legitimate URLs without `www` | 0 | **Unavailable: no examples in source data** |
| HTTP URLs | 7,782 | Phishing recall `1.000000`; this subgroup contains no legitimate rows in this validation data |
| HTTPS URLs | 27,910 | Phishing recall `0.989443`; legitimate recall `0.999510` |
| Short URLs (at most 27 characters) | 16,214 | Phishing recall `0.991362`; FPR `0.000088` |
| Longer URLs | 19,478 | Phishing recall `0.996443`; FPR `0.000992` |
| IP-literal URLs | 118 | Phishing recall `1.000000`; no legitimate examples |
| URLs containing suspicious keywords | 580 | Phishing recall `1.000000`; legitimate recall `1.000000` |

The `www` performance table must not be interpreted as evidence that
non-`www` legitimate websites are handled correctly: that class/subgroup is
empty. The split is domain-disjoint, but all partitions still inherit the
source collection and labeling patterns. Full subgroup values for every model
are in [subgroup_performance.csv](research/phase2_3/output/subgroup_performance.csv).

## Offline qualitative URL robustness diagnostics

These are raw, uncalibrated experimental-model outputs for the requested
named URL variants plus HTTP variants. No network request was made. The URLs
have no labels in this qualitative check, so the probabilities below are not
counted as false-positive or false-negative metrics.

| URL | B / XGBoost phishing probability | C / XGBoost phishing probability |
|---|---:|---:|
| `https://github.com` | 0.996075 | 0.025799 |
| `https://www.github.com` | 0.005193 | 0.025799 |
| `https://github.com/` | 0.999874 | 0.999263 |
| `https://github.com/topics` | 0.999932 | 0.998919 |
| `http://github.com` | 0.999965 | 0.953584 |
| `http://www.github.com` | 0.999773 | 0.953584 |
| `https://google.com` | 0.971355 | 0.025799 |
| `https://www.google.com` | 0.002326 | 0.025799 |
| `https://microsoft.com` | 0.988811 | 0.017947 |
| `https://www.microsoft.com` | 0.006257 | 0.017947 |
| `https://amazon.in` | 0.976905 | 0.039527 |
| `https://www.amazon.in` | 0.003851 | 0.039527 |
| `https://stackoverflow.com` | 0.993011 | 0.014525 |
| `https://wikipedia.org` | 0.945313 | 0.013568 |

Across all four algorithms, Configuration C produced identical probabilities
for each tested apex/`www` pair because its corresponding normalized scalar
features were identical. However, C remained unstable to other superficial
changes: its XGBoost probability changed by `0.973464` between
`https://github.com` and `https://github.com/`, and by `0.927785` between
`https://github.com` and `http://github.com`. Configuration B's XGBoost
apex/`www` probability deltas reached `0.990882`. These are qualitative
model-behavior diagnostics, not statistically representative performance
estimates. Exact values for all 12 models/configurations and paired deltas
are in [robustness_diagnostics.csv](research/phase2_3/output/robustness_diagnostics.csv)
and [robustness_pair_deltas.csv](research/phase2_3/output/robustness_pair_deltas.csv).

## Candidate selection

All 12 candidates met the protocol's validation operating constraints
(FPR at most `0.02` and phishing recall at least `0.97`). The predeclared
ranking prioritizes lower FPR, then recall, PR-AUC, and F1, with calibration,
robustness, feature stability, latency, fit time, and artifact size as
secondary considerations. It selected B/XGBoost. Random Forest B had a
slightly higher PR-AUC (`0.998723` vs. `0.998644`) but a higher FPR and lower
phishing recall at the fixed threshold.

**Recommendation:** retain B/XGBoost only as the protocol-ranked candidate
for a later, separate calibration experiment. Do not promote it to
production. Its qualitative apex/`www` sensitivity is a serious limitation
that probability calibration alone cannot repair. Compare it with C and
investigate the representation/collection shortcut before any deployment
decision. The named-domain results were not used to tune or select a model.

## Artifacts and reproducibility

Research scripts and pinned dependencies are in
[research/phase2_3](research/phase2_3). Run the experiment and diagnostics
from the repository root with:

```powershell
python -m pip install -r research\phase2_3\requirements.txt
python research\phase2_3\train_experiments.py
python research\phase2_3\refresh_robustness.py
python research\phase2_3\analyze_validation_errors.py
python -m unittest discover -s research\phase2_3 -p "test_*.py" -v
```

The run produced 12 primary artifacts and 24 ablation fits, model comparison
and ablation CSVs, search records, feature importance data, subgroup metrics,
confusion matrices, ROC/PR curves, offline robustness diagnostics, and
validation false-positive/false-negative diagnostics.
Random seeds are fixed at `2303`; LightGBM 4.6.0 is pinned in the research
requirements. LightGBM emitted non-fatal feature-name warnings in recorded
search/prediction logs; the explicit schema order was preserved, but this
warning should be investigated before reusing those artifacts.

All five Phase 2.3 regression tests passed after adding the offline
robustness-variant check, and Python syntax compilation passed. A final
read-only integrity check confirmed that all 13 protected source, model,
dataset, and configuration files still match their pre-experiment hashes.
However, the logical SQLite scan table no longer matches the original
fingerprint: the recorded baseline had 106 rows and hash
`5aa702a986c8d68bf81e846ed1207a868e1d5d48ed13f84bd44b94cc7761f88d`, while
the latest read-only check found 107 rows and hash
`45cfed077ce804c209d40260c2ccff220b48b4287147fca11517a2bc23a85921`.
The current latest scan timestamp is `2026-12-02T11:07:11.006578+00:00`
(16:37:11 local, UTC+05:30), matching the database file's modification time
to the same second. This is consistent with a scan record being added then,
but does not identify who or what initiated it, nor prove that no earlier
records changed. The phase scripts did not issue database writes, and the
latest record's URL, hostname, evidence, and report were not inspected or
altered. Therefore database preservation cannot be confirmed for the final
state. No calibration or final-test partition data was used.

## Limitations and next steps

1. The source contains zero legitimate no-`www` examples; subgroup performance
   for that class is unavailable. The 606 added IP-literal records are all
   source-labeled phishing.
2. The very high validation metrics are conditional on this dataset,
   partitioning, static production-compatibility filter, and model-selection
   process. Validation has been used for selection and is not an unbiased
   final estimate.
3. There is no independent external/temporal evaluation in this phase.
   Acquire an appropriately licensed, provenance-documented dataset with
   verified labels and both hostname patterns before making generalization
   claims.
4. No probability calibration, threshold optimization, or final-test
   evaluation occurred. The final-test partition must remain sealed until the
   evaluation protocol is frozen.
5. Ablation and named-domain behavior indicate residual sensitivity to HTTPS,
   length, path, and superficial URL variations. Configuration C removes
   selected shortcuts but does not establish debiasing.
6. Importance stability across seeds or resampled domain groups was not
   measured. ECE and Brier values are uncalibrated validation diagnostics.
7. LightGBM feature-name warnings should be resolved or explained before
   future artifact reuse. Per-URL inference timings are batch-derived and are
   not end-to-end service latency.
