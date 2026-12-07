# PhishGuard AI Phase 2.6.1 report

**Date:** 2026-12-02
**Scope:** Independent dataset discovery and evaluation-protocol design.
**Decision:** **No-go for Phase 2.6.2 dataset acquisition now.** Prepare an approval request for a narrow rights and evidence review. Acquisition requires explicit approval and a source that meets the conditions below.

## Executive summary

Phase 2.5 completed the frozen internal evaluation. PhiUSIIL contributes zero legitimate no-`www` examples, so it cannot estimate false positives for legitimate apex URLs. Strong internal results on the same collection process provide limited evidence of external performance. Phase 2.6.1 produced a source comparison, a plan for verified URL-level labels, a proposed sampling design, overlap safeguards and a draft protocol for the three frozen candidates. The old final-test partition remains retired as an untouched benchmark. [Historical dataset report](DATASET_ENGINEERING_REPORT.md), [Final validation](FINAL_VALIDATION_REPORT.md)

**Verified locally.** The active branch is `codex-development` at the handover commit `9a7d08a`. Local `main` and the protected tag `phase-2.5-complete` resolve to `40403a4`. The tracked tree was clean at the start. One untracked file predated Phase 2.6.1. [Project handover](PROJECT_HANDOVER.md)

**Evidence standard.** Published counts and methods are attributed to their official records, authors or providers. The design, sample targets and acceptance boundaries below are proposals. Source fields, post-filter subgroup counts and candidate performance remain unverified where records have not been acquired. The documents include no new model results.

## Sources investigated and recommendation

The source matrix covers 20 leads, including PhishTank, OpenPhish, PhishStorm, ISCX-URL2016, multiple Mendeley and UCI releases, two Zenodo deposits, two IEEE DataPort leads, PILU-90K, URLTran, PhreshPhish, PhishVN, PhiShark2026, URLhaus, and a proposed operator-attestation pathway seeded in part by public registry data. IEEE DataPort records were inaccessible during review. The comparison marks their exact fields and terms unverified. [Source research](research/phase2_6/DATASET_SOURCE_RESEARCH.md), [Comparison CSV](research/phase2_6/DATASET_COMPARISON.csv)

| Priority | Recommendation and supporting evidence |
| --- | --- |
| 1 | Seek a consented, dated partner cohort from a known sampling frame and operator evidence for independently adjudicated benign endpoints. This is the preferred route for population-level claims and to measure legitimate apex and non-`www` paths. A registry can support owner verification while URL-level behavior requires separate evidence. No partner cohort currently exists for this project. [CISA registry data](https://get.gov/about/data/), [Adjudication protocol](research/phase2_6/LABEL_ADJUDICATION_PROTOCOL.md) |
| 2 | Pursue a narrowly scoped PhreshPhish v1.0.1 cross-source diagnostic. Its authors document 168,060 test records, dates, original URLs and both classes. The maintainers confirm coverage of released URLs and labels and describe attributed commercial anti-phishing reuse. Missing row-level feed attribution, known label noise and possible overlap require independent review. The published class mix does not establish prevalence in the project target frame. [Release card](https://huggingface.co/datasets/phreshphish/phreshphish/blob/eca603e0ecd4f698f8d4d226c088659e72681239/README.md), [Paper](https://arxiv.org/abs/2507.10854), [Maintainer clarification](https://huggingface.co/datasets/phreshphish/phreshphish/discussions/14) |
| 3 | Consider PhishVN for regional diagnostics, PILU-90K for difficult legitimate login URLs, and lawful dated PhishTank/OpenPhish snapshots as positive supplements. Verify original URL fidelity, dates, rights and label evidence first. PhishVN's scheme artifact and domain-only records limit frozen-model compatibility. Positive feeds provide no benign comparator. [PhishVN study](https://doi.org/10.1016/j.dib.2026.113195), [PILU-90K study](https://doi.org/10.1109/ACCESS.2022.3168681), [PhishTank documentation](https://phishtank.org/developer_info.php), [OpenPhish documentation](https://openphish.com/phishing_feeds.html) |

## Licensing and access blockers

- Secure rights for the exact release, fields, intended use, retention and aggregate publication. PhreshPhish states CC BY 4.0 and its maintainers describe anti-phishing reuse with attribution. PhishStorm lists an unspecified license. The UNB and DataPort dataset-specific reuse terms reviewed here remain unresolved. [PhreshPhish reuse guidance](https://huggingface.co/datasets/phreshphish/phreshphish/discussions/10), [Aalto PhishStorm record](https://doi.org/10.24342/f49465b2-c68a-4182-9171-075f0ed797d5), [UNB ISCX record](https://www.unb.ca/cic/datasets/url-2016.html), [IEEE platform overview](https://spectrum.ieee.org/use-ieee-dataport-to-share-your-research-data-sets)
- OpenPhish product or organizational use requires provider permission under its terms, and PhishTank's provider page refers to the current Cisco agreement. Access to an archive can differ from permission to use it. Diagnostic feeds also require corroborating evidence and a blind historical overlap check. [OpenPhish terms](https://www.openphish.com/terms.html), [PhishTank terms](https://phishtank.org/terms.php)
- No ready source demonstrates eligible legitimate no-`www` coverage, independent benign labels, operational sampling probabilities and zero historical overlap together. Where evidence is absent, treat the source as a lead or conditional diagnostic.

## Proposed benchmark sizes and subgroup requirements

| Cohort and denominator | Minimum | Recommended | Ideal |
| --- | ---: | ---: | ---: |
| Representative legitimate | 2,000 | 10,000 | 30,000 |
| Representative phishing | 1,000 | 3,000 | 10,000 |
| Representative legitimate apex within the legitimate count | 500 | 2,000 | 5,000 |
| Targeted hostname diagnostic | 1,750 | 6,000 | 15,000 |

Sample sizes apply after exclusions. At a hypothetical 1% FPR, 500 independent legitimate apex observations give a 95% Wilson interval of 0.43%–2.32%. At 2,000, it narrows to 0.65%–1.54%. Cluster dependence and unequal weighting can widen intervals. Minimum decision group counts are 300 overall legitimate, 200 phishing, and 300 legitimate apex. Descriptive estimates require at least 100 relevant class rows and 50 groups per relevant class. [Benchmark design](research/phase2_6/BENCHMARK_DESIGN.md)

Require class-conditioned coverage of `www`, apex, non-`www` subdomains, HTTP/HTTPS, short/long URLs, suffixes, subdomain depth, and path/query patterns. Include verified IP literals by address family where feasible. Report pooled legitimate no-`www` false positives and the apex and non-`www` subdomain rates individually. Treat the targeted set as enriched. Estimate prevalence-dependent metrics for the representative frame only when its inclusion probabilities and evidence support those estimates. [Benchmark design](research/phase2_6/BENCHMARK_DESIGN.md)

## Acquisition and evaluation methodology

1. Confirm source terms, exact release, scope and minimal fields. Agree on a documented observation frame and a blinded evidence rubric. Two reviewers classify each exact URL and observation window independently, with a third reviewer adjudicating conflicts. Unsupported labels are excluded. [Acquisition plan](research/phase2_6/ACQUISITION_PLAN.md), [Adjudication protocol](research/phase2_6/LABEL_ADJUDICATION_PROTOCOL.md)
2. Obtain an authorized offline overlap attestation against the union of the historical train, validation, calibration and previously used test partitions. Use exact/canonical URL keys, pinned private-suffix-aware registered-domain groups, stable IDs, and dated source lineage. Leave the retired partition unopened. Freeze verified sample counts, manifests, exclusions, and a separate untouched reserve. [Leakage protocol](research/phase2_6/LEAKAGE_PREVENTION_PROTOCOL.md)
3. In a separately approved evaluation, use B/XGBoost + Platt at `0.03509030141572731`, C/XGBoost + isotonic at `0.10738550126552582`, and B/Random Forest + Platt at `0.0637938124245071`. Evaluate offline with the same eligible records and frozen input schema. Report confusion-based and ranking metrics, raw/calibrated reliability with counts, domain-cluster intervals, legitimate no-`www` and other subgroup results, paired-variant diagnostics, and coverage and exclusions. [Historical threshold record](research/phase2_5/execution_manifest.json), [External evaluation protocol draft](research/phase2_6/EXTERNAL_EVALUATION_PROTOCOL_DRAFT.json)
4. For research acceptance, propose at least 97% phishing recall and at most 2% overall and legitimate-apex FPR, confirmed by multiplicity-adjusted domain-cluster bounds. These represent draft budgets of 30 misses per 1,000 phishing URLs and 20 false alerts per 1,000 legitimate URLs in the frame. Report pass, fail, insufficient evidence and unavailable explicitly. Use a new untouched confirmation cohort for any future model, feature, calibration or threshold change. [Decision rules](research/phase2_6/BENCHMARK_DESIGN.md)

## Remaining risks and Phase 2.6.2 decision

Label errors, time-varying site behavior, unknown shared source lineage, survivor bias, incompatible source normalization, heavy domain clusters and unknown traffic prevalence can all limit valid conclusions. The rights assessment does not resolve prospective partner access, record-level label evidence, or the feasibility of the all-partition exclusion index. The proposed decision budgets need owner review before evaluation.

**No-go for acquisition today.** A later approval request should name the exact source, release and fields, document lawful reuse and a viable adjudication plan, and establish a permitted overlap path without reopening the retired partition. A narrow PhreshPhish feasibility subset and a separately scoped partner data request are the strongest starting points once those prerequisites are met. No dataset was downloaded, no historical partition was opened, and no candidate was loaded or scored during this phase.
