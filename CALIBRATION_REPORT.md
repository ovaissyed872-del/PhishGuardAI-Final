# Phase 2.4 — Probability Calibration and Reliability Assessment

## Status and scope

This report documents offline research using the frozen Phase 2.3 experimental
models and only the reserved Phase 2.2 calibration partition. No base model was
retrained or refit. No submitted URL was visited or resolved. The final-test
partition and its manifest were not opened. The scan database was not accessed.
No production source, frontend, backend, or deployed model artifact was changed.

The calibration and threshold methodology was frozen in
[selection_protocol.json](research/phase2_4/selection_protocol.json) before
calibration predictions were generated. Its SHA-256 is recorded in
[artifact_checksums.json](research/phase2_4/output/artifact_checksums.json).
The next-phase one-shot final-evaluation methodology is frozen in
[final_evaluation_protocol.json](research/phase2_4/output/final_evaluation_protocol.json);
no final-test results are included here.

## Candidate models and verified artifacts

| Candidate | Phase 2.3 selection role | Frozen artifact |
|---|---|---|
| B/XGBoost | Primary validation-ranked candidate | `B_extended_deduplicated__xgboost.joblib` |
| C/XGBoost | Bias-aware feature comparison | `C_bias_aware_normalized__xgboost.joblib` |
| B/Random Forest | Reference algorithm comparison | `B_extended_deduplicated__random_forest.joblib` |

The run validated artifact SHA-256, class labels and ordering (`0 = legitimate`,
`1 = phishing`), feature names/order/count, median-imputer compatibility, and
the feature schema against the Phase 2.3 schema. Exact facts and hashes are in
[calibration_selection.json](research/phase2_4/output/calibration_selection.json)
and [artifact_checksums.json](research/phase2_4/output/artifact_checksums.json).
No base model was updated.

## Calibration partition and eligibility

The calibration manifest is checksum-pinned at
`506d91e5dac3aa135e02b953788fc948cba0aa884f6e9a6c3e839031a94b267b` and
contains 23,418 records before compatibility screening (10,013 phishing and
13,405 legitimate according to its saved metadata). Its 19,927 registered
domain groups were generated using the pinned Phase 2.2 grouping procedure.
Saved metadata reports zero overlap with training, validation, and final-test
groups. Calibration groups were additionally checked against the loaded
training and validation groups. The final-test manifest and records were not
read; its disjointness is verified only through the saved overlap metadata.

Static URL validation was performed locally using the Phase 2.3 documented
rules and offline parser. No DNS, RDAP, TLS, HTTP, or external provider calls
occurred. Effective counts and exclusion reasons are listed in
[calibration_selection.json](research/phase2_4/output/calibration_selection.json)
and [calibration_exclusions.csv](research/phase2_4/output/calibration_exclusions.csv).
Stable calibration record IDs were recomputed from the pinned source checksum,
row number, URL and source label. Raw calibration URLs and per-record
probabilities were not written to Phase 2.4 outputs.

## Methods

For each frozen estimator, class-1 phishing probabilities were computed once
for compatible calibration rows. Five-fold shuffled
`StratifiedGroupKFold` (seed `2404`) kept registered domains disjoint between
calibrator-fitting folds and held-out folds. In each fold:

1. Platt scaling was fit on the raw probabilities and labels in the other four
   folds, using logistic regression on clipped probability log-odds
   (`C=1`, `lbfgs`, no class weighting).
2. Isotonic regression was fit on the same four-fold training subset.
3. Each method transformed only the held-out fold; pooled out-of-fold (OOF)
   predictions were used for method comparison and threshold analysis.

The raw, untransformed base-model probabilities are reported as a comparator.
The selected method for each model is the lower pooled OOF Brier score; if the
two calibration methods are within 0.5% relative Brier score, the protocol
selects Platt as the lower-complexity method. The method is described as
improving calibration only if its OOF Brier improves over raw, log loss is not
more than 1% worse, and ECE is no more than 0.005 above raw. These are
calibration-partition cross-validation estimates, not final-test estimates.

After selection, a final calibrator of the selected type was fit once on the
complete eligible calibration partition using the unchanged frozen base
model's scores. These experimental calibrators are saved under
[research/phase2_4/output/calibrators](research/phase2_4/output/calibrators).
Their in-sample fit predictions are not used as calibration performance
estimates.

Reliability metrics use 15 equal-width probability bins over `[0,1]`, left
closed/right open except the final bin includes `1.0`. ECE is the
sample-count-weighted mean absolute difference between each occupied bin's
mean prediction and observed phishing rate; MCE is the largest such occupied
bin difference. Log loss clips probabilities to `[1e-15, 1-1e-15]`. ROC-AUC
and PR-AUC are ROC-AUC and average precision, respectively. Classification
metrics at `0.5` use phishing as the positive class.

## Calibration comparison

The table reports the raw frozen model on the calibration partition and
calibration methods using pooled domain-grouped OOF predictions. Classification
metrics use the fixed `0.5` probability threshold; confusion counts are
`TN / FP / FN / TP`. Probabilities are not final-test results.

| Model | Method | Accuracy | Legit. recall | Brier | ECE | MCE | Log loss | ROC-AUC | PR-AUC | Precision | Phishing recall | FPR | FNR | F1 | TN / FP / FN / TP |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| B/XGBoost | Raw | 0.997011 | 0.999254 | 0.002730 | 0.000872 | 0.656718 | 0.015554 | 0.998287 | 0.998628 | 0.998996 | 0.994008 | 0.000746 | 0.005992 | 0.996496 | 13395 / 10 / 60 / 9953 |
| B/XGBoost | Platt OOF | 0.996968 | 0.999179 | 0.002745 | 0.000636 | 0.637813 | 0.015630 | 0.998218 | 0.998594 | 0.998896 | 0.994008 | 0.000821 | 0.005992 | 0.996446 | 13394 / 11 / 60 / 9953 |
| B/XGBoost | Isotonic OOF | 0.997139 | 0.999776 | 0.002755 | 0.000780 | 0.750000 | 0.019548 | 0.997983 | 0.998242 | 0.999699 | 0.993608 | 0.000224 | 0.006392 | 0.996644 | 13402 / 3 / 64 / 9949 |
| C/XGBoost | Raw | 0.992057 | 0.995897 | 0.009016 | 0.027684 | 0.390945 | 0.053127 | 0.996194 | 0.997098 | 0.994465 | 0.986917 | 0.004103 | 0.013083 | 0.990677 | 13350 / 55 / 131 / 9882 |
| C/XGBoost | Platt OOF | 0.992143 | 0.994554 | 0.007037 | 0.002994 | 0.327056 | 0.035017 | 0.996167 | 0.997092 | 0.992682 | 0.988914 | 0.005446 | 0.011086 | 0.990794 | 13332 / 73 / 111 / 9902 |
| C/XGBoost | Isotonic OOF | 0.992314 | 0.994778 | 0.006840 | 0.001913 | 0.875585 | 0.038067 | 0.995555 | 0.996440 | 0.992981 | 0.989014 | 0.005222 | 0.010986 | 0.990994 | 13335 / 70 / 110 / 9903 |
| B/Random Forest | Raw | 0.996883 | 0.999403 | 0.002871 | 0.007044 | 0.296582 | 0.019203 | 0.998331 | 0.998738 | 0.999196 | 0.993508 | 0.000597 | 0.006492 | 0.996344 | 13397 / 8 / 65 / 9948 |
| B/Random Forest | Platt OOF | 0.996627 | 0.998583 | 0.002810 | 0.001343 | 0.380319 | 0.015473 | 0.998283 | 0.998718 | 0.998095 | 0.994008 | 0.001417 | 0.005992 | 0.996047 | 13386 / 19 / 60 / 9953 |
| B/Random Forest | Isotonic OOF | 0.996712 | 0.999254 | 0.002799 | 0.000800 | 0.700000 | 0.017613 | 0.998163 | 0.998502 | 0.998996 | 0.993309 | 0.000746 | 0.006691 | 0.996144 | 13395 / 10 / 67 / 9946 |

Method selection, consistent with the predeclared rule:

| Model | Selected method | Brier vs raw | ECE vs raw | Log loss vs raw | Meets reliability acceptance gates? |
|---|---|---|---|---|---|
| B/XGBoost | Platt | Worse: 0.002745 vs 0.002730 | Improves: 0.000636 vs 0.000872 | Slightly worse: 0.015630 vs 0.015554 | **No** — Brier did not improve |
| C/XGBoost | Isotonic | Improves: 0.006840 vs 0.009016 | Improves: 0.001913 vs 0.027684 | Improves: 0.038067 vs 0.053127 | **Yes on the predeclared gates**, with a sparse-bin MCE warning |
| B/Random Forest | Platt | Improves: 0.002810 vs 0.002871 | Improves: 0.001343 vs 0.007044 | Improves: 0.015473 vs 0.019203 | **Yes on the predeclared gates**, with a sparse-bin MCE warning |

B/XGBoost's Platt transformation was selected over isotonic because their
OOF Brier scores were within the protocol's 0.5% tie band and Platt is simpler.
That choice does **not** make its calibrated probability acceptable under the
predeclared reliability gates: Brier worsened. C/XGBoost's isotonic transform
substantially improved Brier, ECE, and log loss, while its MCE increased from
`0.390945` to `0.875585`. The largest MCE came from a bin with only two
records. B/Random Forest Platt improved Brier, ECE, and log loss but MCE rose
from `0.296582` to `0.380319`; the highest-error bin had only eight records.

MCE is sensitive to small-bin noise here. Among the 15 reliability bins,
13 bins had fewer than 100 examples for B/XGBoost raw and Platt, and 13 bins
had fewer than 100 for C/XGBoost isotonic. C/XGBoost isotonic's maximum-error
bin held two examples; B/Random Forest Platt's maximum-error bin held eight.
Therefore ECE and MCE must be read with their per-bin counts rather than as
standalone evidence of reliable individual probabilities.

The calibration methods preserve ordering approximately but can change ties
and class decisions at a fixed threshold. OOF ROC-AUC/PR-AUC changes are small
for Platt; isotonic ties reduce ranking metrics slightly. Calibration
reliability improvement, where observed, does not remove collection bias or
repair the base classifier's qualitative false positives.

The complete machine-readable metrics are in
[calibration_comparison.csv](research/phase2_4/output/calibration_comparison.csv).
Reliability-bin counts are in
[reliability_bin_counts.csv](research/phase2_4/output/reliability_bin_counts.csv).
Per-model reliability diagrams, probability histograms, threshold curves, and
metric comparison are under
[research/phase2_4/output/charts](research/phase2_4/output/charts).

## Threshold analysis

The threshold is an ML phishing-probability decision threshold; it is not the
application's hybrid risk-score threshold. The frozen criterion searches all
unique OOF calibrated probabilities and selects the threshold that maximizes
phishing recall subject to OOF FPR at most 1%, breaking ties by lower FPR and
then higher threshold. Threshold output is in
[threshold_analysis.csv](research/phase2_4/output/threshold_analysis.csv), and
per-model recall/FPR charts are in the charts directory. The threshold is
only a calibration-stage candidate; it is not an independently validated
operating point.

| Model | Selected calibrator | ML phishing-probability threshold | OOF precision | OOF phishing recall | OOF FPR | OOF FNR | OOF F1 | TN / FP / FN / TP |
|---|---|---:|---:|---:|---:|---:|---:|---|
| B/XGBoost | Platt | 0.035090 | 0.987519 | 0.995606 | 0.009399 | 0.004394 | 0.991546 | 13279 / 126 / 44 / 9969 |
| C/XGBoost | Isotonic | 0.107386 | 0.987657 | 0.990912 | 0.009250 | 0.009088 | 0.989282 | 13281 / 124 / 91 / 9922 |
| B/Random Forest | Platt | 0.063794 | 0.987524 | 0.996005 | 0.009399 | 0.003995 | 0.991746 | 13279 / 126 / 40 / 9973 |

All three operating points meet the **calibration-stage** `FPR <= 1%`
constraint. These thresholds differ from `0.5` because the objective was
maximum recall under a fixed false-positive bound. They are probability
thresholds on the ML model only; they do not change or replace the separate
hybrid risk-score classification bands. They are not approved thresholds for
deployment and must be applied unchanged in the next frozen evaluation.

## Offline URL robustness diagnostics

The same types of apex/`www`, HTTP/HTTPS, trailing slash, root/path, and
legitimate-looking/suspicious-keyword path variations were processed offline
using each frozen model and its full-calibration selected calibrator. The
examples are unlabeled qualitative checks; they were not used for fitting or
selection and do not establish the live safety or equivalence of any URL.
Raw and calibrated values and paired absolute differences are in
[url_robustness_diagnostics.csv](research/phase2_4/output/url_robustness_diagnostics.csv)
and
[url_robustness_pair_deltas.csv](research/phase2_4/output/url_robustness_pair_deltas.csv).

Representative B/XGBoost values (raw → selected Platt) illustrate the
remaining false-positive concern:

| Offline URL variant | Raw phishing probability | Calibrated probability |
|---|---:|---:|
| `https://github.com` | 0.996075 | 0.996873 |
| `https://www.github.com` | 0.005193 | 0.004938 |
| `https://github.com/` | 0.999874 | 0.999908 |
| `https://github.com/topics` | 0.999932 | 0.999951 |
| `https://github.com/verify-account` | 0.999973 | 0.999981 |
| `https://www.github.com/verify-account` | 0.999955 | 0.999968 |

The B/XGBoost apex-versus-`www` absolute probability difference is `0.990882`
raw and `0.991935` after Platt: calibration does not lessen that shortcut.
B/Random Forest's corresponding gap grows from `0.923191` to `0.976971`.
C/XGBoost gives identical apex/`www` probabilities for these normalized
feature pairs, but its GitHub root-to-trailing-slash gap grows from `0.973464`
to `0.995005` after isotonic calibration. The tested methods can leave
variant differences unchanged or amplify them; none resolves the model's
qualitative misclassification behavior.

These are unlabeled inputs and not confirmed errors or live assessments.
Different paths, schemes, and hostnames can have different ownership/content
and must not be assumed equivalent. Full values and pairwise changes are in
[url_robustness_diagnostics.csv](research/phase2_4/output/url_robustness_diagnostics.csv)
and [url_robustness_pair_deltas.csv](research/phase2_4/output/url_robustness_pair_deltas.csv).

Calibration is only a probability mapping. Where reliability improved on this
sampled distribution, it did not repair the raw ranking errors, apex/`www`
feature shortcut, suspicious path behavior, missing legitimate no-`www`
coverage, or absence of page/domain evidence.

## Frozen protocol for final-test and external evaluation

The frozen next-phase protocol specifies a one-time evaluation of the same
three frozen base models with the full-calibration fitted calibrators and
thresholds selected here. The final-test labels must not alter model,
features, calibration, threshold, or acceptance rules.

The protocol requires:

- Research operating gate at the frozen threshold: final-test phishing recall
  at least `0.97` and FPR at most `0.02`; otherwise reject for that operating
  target.
- Report final-test calibration metrics and reject calibrated probability
  presentation if the selected calibrator fails to improve Brier, worsens log
  loss, or yields unacceptable reliability diagnostics against raw outputs.
- Required subgroup reporting for hostname form and label, HTTP/HTTPS,
  short/long URL, IP/domain, suspicious-keyword presence, and interpretable
  domain/hosting slices. Empty slices must be marked unavailable.
- Domain-cluster bootstrap uncertainty intervals with 2,000 replicates and
  fixed published seed, sampling registered-domain groups with all their rows
  together; row-wise bootstrap is not the primary interval method.
- Independent, legally sourced external or temporal data with adjudicated
  labels and no domain overlap with any prepared partition. Popularity ranks
  and absence from threat feeds are not benign labels.

Passing these research gates does not authorize production promotion. The
PhiUSIIL source contains no legitimate no-`www` records and has strong `www`
and HTTPS collection-pattern shortcuts. Calibration cannot establish
debiasing or real-world reliability.

Subgroup calibration outputs are in
[subgroup_calibration.csv](research/phase2_4/output/subgroup_calibration.csv).
The calibration sample contains 4,807 no-`www` URLs and **all 4,807 are
phishing-labeled**; there are zero legitimate no-`www` examples. The `www`
subset contains 18,611 URLs (5,206 phishing, 13,405 legitimate). HTTP contains
6,054 rows, all phishing-labeled; HTTPS contains 17,364 rows (3,959 phishing,
13,405 legitimate). These source patterns prevent claims of class-conditional
calibration for missing subgroups and constrain real-world interpretation.

## Verification, integrity, and limitations

The Phase 2.4 calibration regression suite and Python syntax checks passed.
All protected source, frontend, dataset, production model, and production
preprocessing artifact hashes match the Phase 2.3 baseline. Exact checksums
are recorded in [artifact_checksums.json](research/phase2_4/output/artifact_checksums.json).
The database was excluded from inspection and hashing. The previous Phase 2.3
report records a read-only database discrepancy (107 scan rows versus an older
106-row baseline); this phase did not recheck or modify database contents.

The final-test protocol is frozen at SHA-256
`62439c31ae4cefefcbe2a23ed169cc0f4539fc88869240a71fa09ec6629c78c0`.
The selection protocol hash is
`15a8caa86afa2ca7bad870cdc754ebfbf0fcc6cb6f6e4c4ca4a539f326b8518c`.
The final-test manifest/records were not accessed and no final-test metrics
were computed.

No final-test evaluation, external-data validation, production-model
replacement, deployment, or live URL access is in scope. All findings are
conditional on the local PhiUSIIL sampling and label process.
