# Phase 2.5 — Final-Test Evaluation and Model Acceptance

## Status and scope

This report covers the one-time Phase 2.5 evaluation using the frozen Phase
2.3 estimators and Phase 2.4 full-calibration fitted calibrators. The final
test is from the domain-disjoint Phase 2.2 partition. No candidate was
retrained, refit, recalibrated, or retuned. The scan database was not read or
modified, and no submitted URL was visited or resolved.

The frozen evaluation protocol SHA-256 is
`62439c31ae4cefefcbe2a23ed169cc0f4539fc88869240a71fa09ec6629c78c0`.
Because that protocol specifies 2,000 cluster-bootstrap replicates but omits
the numeric seed, the pre-prediction supplement
[execution_manifest.json](research/phase2_5/execution_manifest.json) fixes the
seed at `20261202`, preserves the protocol's thresholds at full precision,
and freezes subgroup reporting rules.

## Frozen inputs and methodology

The evaluator verifies the three base-model hashes, feature schema/order,
fitted median imputers, calibrator hashes and linkage metadata, calibration
manifest linkage, final-test manifest checksum, label mapping, static URL
compatibility, and zero registered-domain overlap before final inference.
URL features are extracted offline from only the source rows named by the
verified manifests. Exclusions are listed by stable record ID and reason;
submitted URLs are not written to reports.

Candidates and full-precision frozen calibrated probability thresholds:

| Model | Calibrator | ML probability threshold |
|---|---|---:|
| B/XGBoost | Platt | 0.03509030141572731 |
| C/XGBoost | Isotonic | 0.10738550126552582 |
| B/Random Forest | Platt | 0.0637938124245071 |

No threshold in this report is a hybrid risk-score threshold. Raw comparison
metrics include the conventional `0.5` threshold and the same numeric
threshold as the calibrated candidate. Calibrated classification and the
acceptance gate use the frozen candidate threshold. Probability reliability
metrics use the complete eligible final-test set and 15 equal-width bins on
`[0,1]`, consistent with Phase 2.4.

Uncertainty intervals use 2,000 registered-domain cluster bootstrap
replicates, seed `20261202`, and percentile 95% intervals. Each resample
draws registered-domain groups with replacement and includes all records in
each sampled group. This avoids treating rows within a domain as independent.

## Final-test results

The verified manifest contained 35,262 records (14,806 phishing; 20,456
legitimate). Static Phase 2.3 URL compatibility rules excluded six records,
all for embedded credentials. The eligible set has 35,256 rows (14,800
phishing; 20,456 legitimate) across 29,891 registered-domain groups. Direct
group intersections against train, validation, and calibration were all zero.
No DNS, TLS, RDAP, HTTP, or threat-feed request was made.

Execution note: two implementation attempts aborted before producing or
inspecting any metric tables. The first stopped in local IP-suffix
categorization before model inference. The second completed a raw B/XGBoost
batch prediction but stopped when the calibrator artifact envelope was passed
instead of the contained calibrator; no metrics were written or used to
change candidate, threshold, or acceptance decisions. One complete frozen
evaluation run then produced the reported outputs. The run summary records
these aborted attempts; the evaluator now refuses to reopen the test set once
a complete result exists.

The following table reports the calibrated candidates at their frozen
full-precision ML thresholds. Confusion matrix order is `TN / FP / FN / TP`.

| Model | Threshold | Accuracy | Precision | Phishing recall | Legitimate recall | F1 | ROC-AUC | PR-AUC | FPR | FNR | Brier | ECE | MCE | Log loss | TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| B/XGBoost + Platt | 0.03509030141572731 | 0.992882 | 0.987208 | 0.995946 | 0.990663 | 0.991558 | 0.998536 | 0.998803 | 0.009337 | 0.004054 | 0.002457 | 0.000694 | 0.498631 | 0.014167 | 20265 / 191 / 60 / 14740 |
| C/XGBoost + isotonic | 0.10738550126552582 | 0.991264 | 0.987683 | 0.991554 | 0.991054 | 0.989615 | 0.996760 | 0.996673 | 0.008946 | 0.008446 | 0.006272 | 0.001198 | 0.841107 | 0.030069 | 20273 / 183 / 125 / 14675 |
| B/Random Forest + Platt | 0.0637938124245071 | 0.992512 | 0.986089 | 0.996216 | 0.989832 | 0.991127 | 0.998534 | 0.998839 | 0.010168 | 0.003784 | 0.002548 | 0.001067 | 0.448667 | 0.014376 | 20248 / 208 / 56 / 14744 |

All three candidates pass the frozen internal classification gate on this
partition: phishing recall is at least `0.97` and FPR at most `0.02`. This is
an internal research acceptance result, not production approval.

Machine-readable results are in
[final_test_metrics.csv](research/phase2_5/output/final_test_metrics.csv),
[model_acceptance.csv](research/phase2_5/output/model_acceptance.csv), and
[performance_measurements.csv](research/phase2_5/output/performance_measurements.csv).
Confusion matrices, ROC/PR curves, reliability diagrams, and subgroup charts
are in [research/phase2_5/output/charts](research/phase2_5/output/charts).

### Raw probability baselines and calibration comparison

Raw baseline classification below uses the conventional `0.5` threshold.
Calibration candidates use the frozen probability thresholds above. For a
direct fixed-threshold comparison, raw probabilities were also classified
using the same numeric threshold as their calibrated candidate:

| Model | Raw threshold | Raw accuracy | Raw phishing recall | Raw legitimate recall | Raw FPR | Raw FNR | TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---:|---|
| B/XGBoost | 0.03509030141572731 | 0.992881 | 0.995946 | 0.990663 | 0.009337 | 0.004054 | 20265 / 191 / 60 / 14740 |
| C/XGBoost | 0.10738550126552582 | 0.980060 | 0.992905 | 0.970767 | 0.029233 | 0.007095 | 19858 / 598 / 105 / 14695 |
| B/Random Forest | 0.0637938124245071 | 0.988371 | 0.996351 | 0.982597 | 0.017403 | 0.003649 | 20100 / 356 / 54 / 14746 |

| Model | Probability source | Brier | ECE | MCE | Log loss | ROC-AUC | PR-AUC |
|---|---|---:|---:|---:|---:|---:|---:|
| B/XGBoost | Raw | 0.002469 | 0.000843 | 0.434535 | 0.014228 | 0.998536 | 0.998803 |
| B/XGBoost | Platt | 0.002457 | 0.000694 | 0.498631 | 0.014167 | 0.998536 | 0.998803 |
| C/XGBoost | Raw | 0.008538 | 0.027270 | 0.412632 | 0.050515 | 0.996671 | 0.997373 |
| C/XGBoost | Isotonic | 0.006272 | 0.001198 | 0.841107 | 0.030069 | 0.996760 | 0.996673 |
| B/Random Forest | Raw | 0.002711 | 0.006887 | 0.301000 | 0.018308 | 0.998534 | 0.998839 |
| B/Random Forest | Platt | 0.002548 | 0.001067 | 0.448667 | 0.014376 | 0.998534 | 0.998839 |

Raw classification at the conventional `0.5` threshold is included separately
to avoid conflating it with the lower, calibration-selected candidate
thresholds:

| Model | Accuracy | Precision | Phishing recall | Legitimate recall | F1 | TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---|
| B/XGBoost raw | 0.997334 | 0.999796 | 0.993851 | 0.999853 | 0.996815 | 20453 / 3 / 91 / 14709 |
| C/XGBoost raw | 0.992569 | 0.994490 | 0.987770 | 0.996040 | 0.991119 | 20375 / 81 / 181 / 14619 |
| B/Random Forest raw | 0.996993 | 0.999524 | 0.993311 | 0.999658 | 0.996408 | 20449 / 7 / 99 / 14701 |

Each selected calibrator passes the numeric frozen probability-calibration
criteria on this final test: lower Brier, no worse log loss, and ECE no more
than `0.005` above raw. MCE nevertheless increases for all three candidates.
For C/XGBoost isotonic the maximum occupied-bin error is `0.841107` in a bin
with one record; B/XGBoost Platt's maximum error is `0.498631` in a five-row
bin, and B/Random Forest Platt's is `0.448667` in a four-row bin. These sparse
tail bins make MCE unstable and prevent interpreting the overall calibration
pass as reliable per-URL confidence across the probability range.

For completeness, raw classification at the conventional `0.5` threshold is:

| Model | Accuracy | Precision | Phishing recall | Legitimate recall | F1 | TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---|
| B/XGBoost raw | 0.997334 | 0.999796 | 0.993851 | 0.999853 | 0.996815 | 20453 / 3 / 91 / 14709 |
| C/XGBoost raw | 0.992569 | 0.994490 | 0.987770 | 0.996040 | 0.991119 | 20375 / 81 / 181 / 14619 |
| B/Random Forest raw | 0.996993 | 0.999524 | 0.993311 | 0.999658 | 0.996408 | 20449 / 7 / 99 / 14701 |

### Domain-cluster uncertainty

Intervals are percentile 95% confidence intervals from the frozen 2,000
registered-domain bootstrap replicates, seed `20261202`. Below are calibrated
candidate intervals; raw comparison intervals, with the same numeric
threshold, are in the full CSV.

| Model | Brier | ECE | MCE | Log loss | ROC-AUC | PR-AUC | FPR | Phishing recall |
|---|---|---|---|---|---|---|---|---|
| B/XGBoost + Platt | 0.001964–0.002958 | 0.000581–0.001324 | 0.483225–0.639618 | 0.011591–0.016811 | 0.997997–0.999017 | 0.998333–0.999204 | 0.007716–0.011193 | 0.994773–0.997052 |
| C/XGBoost + isotonic | 0.005453–0.007093 | 0.000738–0.002214 | 0.212259–0.841107 | 0.026406–0.033692 | 0.995919–0.997564 | 0.995672–0.997545 | 0.007211–0.011105 | 0.989683–0.993320 |
| B/Random Forest + Platt | 0.002058–0.003075 | 0.000869–0.001828 | 0.211300–0.724319 | 0.011712–0.017097 | 0.998003–0.999024 | 0.998384–0.999236 | 0.008325–0.012614 | 0.995079–0.997244 |

All 2,000 replicates were valid for each listed interval. The raw and
calibrated bootstrap values are both retained in
[bootstrap_intervals.csv](research/phase2_5/output/bootstrap_intervals.csv).
The calibrated FPR and phishing-recall intervals remain within the frozen
classification gate for each candidate.

### Reliability bins and efficiency

Reliability uses 15 equal-width bins on `[0,1]`, left-closed/right-open
except the final bin includes `1`. Bin counts, mean predictions, observed
phishing rates, and absolute errors are in
[reliability_bin_counts.csv](research/phase2_5/output/reliability_bin_counts.csv).
Most models put nearly all mass near zero or one; several middle bins are
sparse. The maximum-error bins noted above illustrate why ECE/MCE must be
interpreted with counts.

Single-batch frozen-estimator prediction latency (feature extraction and
calibrator excluded):

| Model | Rows | Batch seconds | Milliseconds per URL |
|---|---:|---:|---:|
| B/XGBoost | 35,256 | 0.114624 | 0.003251 |
| C/XGBoost | 35,256 | 0.026882 | 0.000762 |
| B/Random Forest | 35,256 | 0.076773 | 0.002178 |

These are local batch measurements, not service latency or end-to-end scan
performance.

### Subgroup assessment

All subgroup decisions use the same frozen calibrated thresholds. Empty and
insufficient slices remain explicitly marked in
[subgroup_performance.csv](research/phase2_5/output/subgroup_performance.csv).
The supplemental reporting rule marks pooled slice metrics unavailable when
there are fewer than 30 registered-domain groups or fewer than 10 records of
either class.

| Subgroup | Coverage | B/XGBoost: phishing recall / FPR | C/XGBoost: phishing recall / FPR | B/Random Forest: phishing recall / FPR |
|---|---|---|---|---|
| `www` present | 26,398; 5,942 phishing, 20,456 legitimate | 0.991585 / 0.009337 | 0.989566 / 0.008946 | 0.991922 / 0.010168 |
| No `www` | 8,858; all phishing, 5,246 groups | 0.998871 / unavailable | 0.992888 / unavailable | 0.999097 / unavailable |
| HTTPS | 27,686; 7,230 phishing, 20,456 legitimate | 0.991701 / 0.009337 | 0.984094 / 0.008946 | 0.992254 / 0.010168 |
| HTTP | 7,570; all phishing | 1.000000 / unavailable | 0.998679 / unavailable | 1.000000 / unavailable |
| Short URL (`<=27` chars) | 15,768; 4,341 phishing, 11,427 legitimate | 0.995393 / 0.006738 | 0.984105 / 0.006126 | 0.995393 / 0.004726 |
| Long URL (`>27` chars) | 19,488; 10,459 phishing, 9,029 legitimate | 0.996176 / 0.012626 | 0.994646 / 0.012515 | 0.996558 / 0.017056 |

**Legitimate no-`www` performance is unavailable**: this final-test set has
zero legitimate no-`www` records. Accordingly, no false-positive rate or
benign accuracy can be measured for that subgroup. High phishing recall on
these rows does not establish performance on legitimate apex hostnames.

IP-literal coverage is only 80 phishing rows across 22 groups, below the
predeclared domain-group minimum; its performance is marked insufficient.
URLs with suspicious keywords number 612 (607 phishing and only 5 legitimate),
so the mixed-label pooled slice is also insufficient. Suffix group metrics
are available by registrable public suffix; for example `.com` has 17,192
rows (6,784 phishing, 10,408 legitimate), while `.org` has 2,791. Hosting
provider, registrar, and ASN categories cannot be reliably derived without
external data and were not queried; they are marked unavailable rather than
inferred from a suffix.

URL-redacted false-positive/false-negative records, including hashed stable
record IDs and both probability outputs, are in
[url_redacted_error_analysis.csv](research/phase2_5/output/url_redacted_error_analysis.csv).
It contains no literal submitted URLs or registered domains. Error counts by
candidate are B/XGBoost 191 FP / 60 FN, C/XGBoost 183 FP / 125 FN, and
B/Random Forest 208 FP / 56 FN at their frozen thresholds.

## External data acquisition and validation

No independent external dataset was acquired or scored. The evidence and
source-by-source blockers are documented in
[external_provenance.md](research/phase2_5/external_provenance.md). In brief:
PhishTank and OpenPhish are phishing-only feeds without independently
adjudicated benign comparators; product-use permissions/access were not
cleared. Tranco is a popularity list, not a legitimate label. URLhaus
describes malware distribution, which is not interchangeable with phishing.
The UCI PhiUSIIL record is the same source corpus already partitioned for
internal evaluation, not independent validation. No synthetic labels or
rank-list-derived benign labels were created.

## Acceptance decision

Internal final-test classification acceptance uses the frozen research gates:
phishing recall at least `0.97` and false-positive rate at most `0.02` at the
frozen calibrated threshold. Probability calibration is assessed separately
against the raw model using the frozen reliability criteria; MCE and bin
counts are reported as diagnostics and are not concealed.

External validation acceptance is **unavailable** because no suitable
independently labeled and legally cleared dataset was acquired. Production
readiness is assessed independently of internal test performance and requires
external validation and resolution of known dataset coverage/bias concerns.

| Candidate | Internal final-test classification | Probability calibration | External validation | Production readiness |
|---|---|---|---|---|
| B/XGBoost + Platt | **Pass** — recall 0.995946; FPR 0.009337 | **Pass numeric gates** — Brier, log loss, and ECE improve; MCE worsens in sparse bins | **Unavailable** — no eligible external benchmark | **Not ready** |
| C/XGBoost + isotonic | **Pass** — recall 0.991554; FPR 0.008946 | **Pass numeric gates** — Brier, log loss, and ECE improve; MCE is highly unstable in a one-row bin | **Unavailable** — no eligible external benchmark | **Not ready** |
| B/Random Forest + Platt | **Pass** — recall 0.996216; FPR 0.010168 | **Pass numeric gates** — Brier, log loss, and ECE improve; MCE worsens in sparse bins | **Unavailable** — no eligible external benchmark | **Not ready** |

These are research acceptance decisions only. In particular, passing a
domain-disjoint split from the same source does not establish independent
generalization. The missing legitimate no-`www` test subgroup and lack of
external data prevent production readiness. Although C/XGBoost raw output
at its frozen numeric threshold had FPR `0.029233`, isotonic-calibrated output
reduced it to `0.008946`; this difference is an evaluation result, not a
threshold adjustment.

## Verification, integrity, and limitations

The evaluator does not call network services. It checks all four partition
manifest hashes and domain separation before computing predictions. It reads
only the local PhiUSIIL rows referenced by the manifests for deterministic
feature extraction. It verifies protected production-file hashes before and
after evaluation without reading or hashing the production database. The
all-13-file protected source/frontend/deployed-model hash set matched its
Phase 2.3 baseline. The database was not read or hashed. The final integrity
record is [artifact_checksums.json](research/phase2_5/output/artifact_checksums.json);
the frozen model, calibrator, schema, protocol, and manifest hashes are
recorded there. All 15 generated SVG charts parsed as valid XML.

Phase 2.2, Phase 2.4, and Phase 2.5 research regression suites passed; Python
syntax compilation passed. The report's result tables are supported by the
generated output CSVs; no external metrics are reported because no external
records were acquired.

This final test is a one-time internal benchmark and must not be reused as an
untouched test set for a future training cycle. Any future model/feature/
threshold changes require a newly sourced, domain-disjoint, independently
adjudicated benchmark. The internal partition reproduces the collection
shortcut: no-`www` and HTTP subsets contain phishing labels only. This
explicitly demonstrates that legitimate no-`www` performance remains
unmeasurable here; the apparent subgroup successes must not be interpreted as
evidence that collection bias has been removed.
