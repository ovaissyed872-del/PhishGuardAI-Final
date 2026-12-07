# PhishGuard AI — Phase 3.5: Independent ML Evaluation and Experimental Validation

**Review date:** 2026-12-02
**Disposition:** **Blocked — no independent evaluation performed.**
**Safety:** No dataset records were downloaded or inspected; no URL was visited, resolved, or sent to a provider. The retired Phase 2.5 test partition, production database, and model bundles were not opened for evaluation. No model was loaded, retrained, tuned, or changed.

## Executive summary

The official PhreshPhish v1.0.1 materials identify a potentially useful, recent cross-source dataset with URL, label, and capture-date fields, and state CC BY 4.0 licensing for anti-phishing use with attribution. However, the project's documented pre-acquisition gates remain unmet:

1. Selective retrieval of only `url`, `label`, and `date`, without transferring HTML or other columns, has not been demonstrated.
2. There is no project-authorized complete historical overlap index or signed overlap attestation covering all historical partitions while leaving the retired Phase 2.5 test partition unopened.
3. PhreshPhish labels are source-derived and may be noisy; row-level upstream feed provenance and per-record independent adjudication are unavailable.

Consequently, no dataset was acquired, no eligible evaluation manifest was frozen, and no predictions or metrics were produced. This is not a negative result about the model. It means independent performance, calibration, error patterns, and the requested heuristic/ML/hybrid comparison remain **unmeasured**. No plots, metrics CSV/JSON, or evaluation script were generated because there are no authorized, eligible records on which to validate them. Historical reports and synthetic fixtures were not substituted.

## Dataset provenance review

### PhreshPhish v1.0.1

The pinned official release card identifies revision `eca603e0ecd4f698f8d4d226c088659e72681239` and lists the following:

- Fields include `url`, `label`, and `date`; the same Parquet records also contain `html` and other fields.
- Published train size: 498,255 records (276,729 benign; 221,526 phish).
- Published test size: 168,060 records (91,260 benign; 76,800 phish). The card also describes a derived 118,738-record benchmark; it is not used here.
- The label strings are `phish` and `benign`.
- The v1.0.1 card describes additions collected March–December 2025; the paper and prior source review describe an overall collection beginning July 2024. The maintainer states that `date` is the scraper capture date, not the original feed submission or label-verification date.
- Phishing candidates are sourced from Netcraft, PhishTank, and APWG feeds. Benign candidates include anonymized Webroot telemetry and targeted brand search results. The maintainers say labels are covered by the release license and anti-phishing use, including commercial anti-phishing applications, is permitted with reasonable attribution.
- The card states CC BY 4.0 and an anti-phishing-only purpose. This is a research provenance record, not legal advice; retain the exact release, attribution, privacy, retention, and derivative-output approvals before acquisition.

Published class counts and source methodology do not establish independently adjudicated truth for every URL and observation time. Feed attribution is not published at row level; maintainers acknowledge labels can change with capture timing and that mislabels occur. Published materials do not establish class-stratified counts for `www`, apex/no-`www`, HTTP, or HTTPS. Those counts are **unverified**, not zero.

Official materials reviewed:

- [Pinned PhreshPhish v1.0.1 dataset card](https://huggingface.co/datasets/phreshphish/phreshphish/blob/eca603e0ecd4f698f8d4d226c088659e72681239/README.md)
- [PhreshPhish paper, arXiv:2507.10854](https://arxiv.org/abs/2507.10854)
- [Maintainer reuse, provenance, and label clarification](https://huggingface.co/datasets/phreshphish/phreshphish/discussions/14)
- [Maintainer discussion of columnar slices](https://huggingface.co/datasets/phreshphish/phreshphish/discussions/10)
- [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

These pages and existing project documentation were reviewed as metadata/provenance only. No dataset shard or individual record was retrieved. Other previously identified sources do not currently close the gap: phishing-only feeds lack a legitimate comparator; popularity rankings are not legitimate labels; malware labels are not automatically phishing; and older mixed datasets have unresolved rights, provenance, fidelity, or overlap concerns. The dataset source comparison and acquisition conditions are recorded in [DATASET_SOURCE_RESEARCH.md](research/phase2_6/DATASET_SOURCE_RESEARCH.md) and [ACQUISITION_PLAN.md](research/phase2_6/ACQUISITION_PLAN.md).

### Other candidate sources reviewed

| Source | Published evidence and label type | Decision for this evaluation |
|---|---|---|
| PhishVN v3.1.0 open tier | Authors report 53,116 records with phishing and benign labels; it is a Vietnam-focused source with multiple evidence tiers. The source review reports partially dated strata and normalized/redacted URL fields, so original scheme/path fidelity and exact record-level label provenance need confirmation. CC BY 4.0 is reported for the open tier. | Possible regional diagnostic after fidelity, rights, adjudication, and overlap checks; not a current common benchmark. |
| PhishStorm | Historical 2012 PhishTank positives and DMOZ-derived negatives; Aalto lists the license as unspecified. | Do not acquire until rights are cleared; old, balanced construction and source reuse limit generalization. |
| ISCX-URL2016 | Published multi-class corpus with benign, phishing, spam, malware, and defacement categories; exact URL schema and reuse terms are not verified in the project source review. | Do not collapse non-phishing abuse labels into phishing or use until schema and rights are verified. |
| PhishTank / OpenPhish | Phishing-oriented feeds, not a legitimate comparator. Product, research, archival, and redistribution terms depend on provider-specific access/permission. | Positive supplements only after rights and independent evidence review; insufficient alone. |
| URLhaus | Malware-distribution indicators, not inherently phishing labels. | Exclude from phishing ground truth unless an individual item receives separate phishing adjudication. |
| Tranco and popularity lists | Popularity ranking, not URL-specific evidence of legitimate behavior. | Never use as legitimate labels. |
| PhiUSIIL | Source of PhishGuard AI's historical training and partition data. A local CSV is present, but only its directory entry was observed; its records were not opened. | Not independent and cannot serve as this evaluation set. |

These are published-source assessments from the existing project source review, not new row-level inspections or rights determinations. More candidate-level provenance is preserved in [DATASET_COMPARISON.csv](research/phase2_6/DATASET_COMPARISON.csv).

## Blockers and resolution requirements

### 1. Field-projection safety

The card documents the three desired fields, but the prior feasibility review found no verified retrieval operation proving that only those columns are transferred. An ordinary streaming example is not evidence that HTML is excluded. The full dataset is documented as very large, so downloading full shards and discarding unwanted columns afterward is not acceptable.

**Required:** Demonstrate, against the pinned revision and without fetching record values, a retrieval path that explicitly requests only `url`, `label`, and `date`, and provides auditable evidence that `html` and every other field are neither transferred nor retained. If the source/client cannot guarantee this, obtain an author-provided three-column slice or stop.

### 2. Historical overlap

The project's leakage protocol requires exclusions against exact URLs, conservative canonical URLs, and registered-domain/IP groups from the union of historical train, validation, calibration, and previously used final-test records. No complete authorized index or custodian attestation is present in the handover materials. Prior project reports explicitly leave this route unresolved; limited external pilot observations do not establish full-corpus overlap.

**Required:** Obtain a signed attestation from an authorized overlap custodian that a blind index covers every historical partition, or approve a complete rights-cleared source-wide superset method that does not read, derive, or reconstruct the retired partition. The custodian should return only opaque IDs, exclusion decisions, aggregate counts, and coverage/version attestations. If no permissible complete route exists, stop and do not call the data independent.

### 3. Label quality and evaluation eligibility

The candidate release is suitable as a potential cross-source diagnostic, but published source labels are not equivalent to the project's required independently adjudicated labels. Its class-specific collection mechanisms, changing page states, unknown row-level feed lineage, hidden source overlap, and unknown inclusion probabilities prevent representative population claims. It should not be used to claim production acceptance without a stronger, independently evidenced cohort.

**Required:** Secure an approved label protocol and blinded adjudication for eligible records using safe, pre-existing evidence only. Keep URLs inert; do not visit, resolve, render, or submit them. Quarantine conflicts and unsupported labels, record exclusions, and do not use model output to adjudicate ground truth. For representative estimates, separately establish a sampling frame and inclusion probabilities.

## Evaluation and error analysis

| Requested result | Phase 3.5 status |
|---|---|
| Dataset size, class counts, exclusions, eligible sample count | Not measured; no records acquired |
| Accuracy, precision, recall, F1, specificity, FPR/FNR, confusion matrix | Not computed |
| ROC-AUC, PR-AUC, Brier score, calibration, inference latency | Not computed |
| Heuristic-only / ML-only / hybrid comparison | Not run; there is no common eligible sample |
| Phishing false negatives, legitimate false positives, overconfident errors | Not examined |
| Subdomain, IP-literal, shortener, brand, path/query, missing-feature analysis | Not measured; subgroup coverage is unverified |
| Training-to-independent distribution comparison | Not computed |
| Confusion/ROC/PR/comparison/calibration charts and metrics CSV/JSON | Not generated; publishing empty or synthetic results would be misleading |

The deployed model is recorded in [model_metadata.json](models/model_metadata.json) as Random Forest version `phiusiil-random_forest-phishing-1.0`; its target is class `1 = phishing` and its URL-only runtime schema has 12 ordered features. The loader applies an installed calibrator when present and reports calibration as not independently validated. These are implementation facts, not evaluation measurements. I did not deserialize the production model.

Historical research describes a strong collection shortcut in the original PhiUSIIL source, including class-associated `www` and HTTPS patterns; see [MODEL_RESEARCH_REPORT.md](MODEL_RESEARCH_REPORT.md). That is historical evidence about the training corpus, not new Phase 3.5 subgroup performance. The source distribution and false-positive/false-negative impact on independent traffic remain unmeasured.

When the gates are satisfied, a separately frozen offline evaluation should use the deployed artifact unchanged and a common eligible sample across configurations. It should fix its threshold and metric definitions before predictions; never tune on the independent test sample. Disable live threat intelligence and treat provider evidence as unavailable rather than simulated. For hybrid comparison, state explicitly how missing domain/TLS/provider evidence is represented. Redact URLs and domains from any retained errors. Preserve the planned acquisition, adjudication, leakage, subgroup, and uncertainty rules in [INDEPENDENT_DATASET_VALIDATION_PLAN.md](research/phase3_4/INDEPENDENT_DATASET_VALIDATION_PLAN.md), [LABEL_ADJUDICATION_PROTOCOL.md](research/phase2_6/LABEL_ADJUDICATION_PROTOCOL.md), and [LEAKAGE_PREVENTION_PROTOCOL.md](research/phase2_6/LEAKAGE_PREVENTION_PROTOCOL.md).

## Artifact integrity and verification

Production model artifact SHA-256 values were checked and match the fingerprints recorded in Phase 3.3:

| Artifact | SHA-256 | Result |
|---|---|---|
| `models/phishing_model.joblib` | `a0992dcb99b5b093655767034f131ddfdf2d48e6ee1511e3a142a3a8472bfc86` | Match |
| `models/phishing_preprocessing.joblib` | `2c7ecf1ff8144cc7385a638e2d94cd771cffe33404a4432e2dc6198f94296910` | Match |
| `models/model_metadata.json` | `db7fa4bc6b876687777791ed40fdfde10009cb1f95bb8d4e8456d62863195f79` | Match |

Commands executed:

| Command | Result |
|---|---|
| `python -m pytest backend/tests -q` | Passed: 97 tests |
| `python -m compileall -q backend` | Passed |
| `npm run build` | Passed: TypeScript and Vite production build. Existing large-chunk advisory: 865.81 kB minified JavaScript, above 500 kB. |
| `npm run lint` | Blocked: Windows Application Control blocked Oxlint's native binding; its WASI fallback package is unavailable. No security control was bypassed. |
| `Get-FileHash models\phishing_model.joblib, models\phishing_preprocessing.joblib, models\model_metadata.json -Algorithm SHA256` | All three hashes matched the previously recorded values above. |
| `Get-ChildItem -Force datasets` | Listed one local PhiUSIIL CSV; no dataset record was opened. |
| `git diff --check` | Passed; Git emitted only the existing `AGENTS.md` line-ending notice. |

The backend tests use Phase 3.1's temporary database/model paths and network mocks. No production database was accessed. The build, tests, and syntax check did not modify model artifacts. No external API or URL request was made.

## Recommendation

**Do not accept or promote the deployed model based on this phase.** Independent generalization, calibration, and hybrid detection performance are still unknown. Resolve the three blockers above in order: (1) prove URL/label/date-only retrieval, (2) secure complete blind historical-overlap clearance without opening the retired partition, and (3) define/complete approved label adjudication and sampling. Then freeze the eligible dataset manifest, metric/threshold protocol, and subgroup definitions before any offline scoring. If suitable eligible records cannot be obtained, preserve the current **evaluation unavailable** decision rather than manufacturing labels, metrics, or charts.

No model or threshold changes, dependency installations, commits, or pushes were made.
