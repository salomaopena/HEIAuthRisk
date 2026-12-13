# HEIAuthRisk: Successful Cloud Identity Authentication Events for Behavioral and Security Analysis

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24125311.svg)](https://doi.org/10.5281/zenodo.24125311)
![Dataset license: CC BY-NC 4.0](https://img.shields.io/badge/dataset-CC%20BY--NC%204.0-lightgrey)
![Code license: MIT](https://img.shields.io/badge/code-MIT-blue)

**HEIAuthRisk** is a pseudonymized dataset of successful authentications in cloud identity environments, built from real records of two higher-education institutions.

Release **v1.0.3** contains **73,527 successful authentication events** from **12,190 pseudonymized actors**, observed between **19 December 2025 and 12 August 2026**. Each event combines temporal, historical, network, geographic and authentication attributes with `provider_suspicious`, the operational flag set by the identity provider.

> **Important:** `provider_suspicious = 1` only means that the identity provider flagged the event. It is **not** ground truth of an attack, a compromise or confirmed malicious activity.

The release has two access levels:

| Schema | Attributes | Distribution |
|---|---:|---|
| Public | 44 | Open, in this repository |
| Restricted | 52 (the 44 public attributes plus 8 finer-grained ones) | Controlled access only |

Intended uses: open research, behavioral analysis, identity security, UEBA, risk-based authentication, and the development of independent anomaly-detection methods.

---

## Contents

1. [Key figures](#key-figures)
2. [Repository structure](#repository-structure)
3. [Requirements](#requirements)
4. [Installation](#installation)
5. [Minimum test](#minimum-test)
6. [Schemas](#schemas)
7. [Reproducing the analyses](#reproducing-the-analyses)
8. [Validation, integrity and audit](#validation-integrity-and-audit)
9. [Reproducibility levels](#reproducibility-levels)
10. [Versions](#versions)
11. [Data availability](#data-availability)
12. [Citation, license and contact](#citation)

### Documentation

| Document | Purpose |
|---|---|
| [Data Dictionary](public/docs/DATA_DICTIONARY.md) | Operational definition of the 44 public and 8 restricted attributes |
| [Schema](public/docs/SCHEMA.md) | Formal structure of the public and restricted schemas |
| [Data Audit Report](public/docs/DATA_AUDIT_REPORT.md) | Integrity, consistency and quality audit |
| [Privacy and Pseudonymization](public/docs/PRIVACY_PSEUDONYMIZATION.md) | Pseudonymization, data minimization and privacy limits |
| [Installation and Replication Guide](public/docs/INSTALLATION_AND_REPLICATION.md) | Installation and methodological replication |
| [Dataset Manifest](public/data/dataset_manifest_v1.json) | Machine-readable metadata, schema, row counts and SHA-256 hashes |
| [Changelog](CHANGELOG.md) | Release history |

---

## Key figures

| Metric | Value |
|---|---:|
| Authentication events | 73,527 |
| Pseudonymized actors | 12,190 |
| Institutions | 2 |
| Public / restricted attributes | 44 / 52 |
| `provider_suspicious = 1` | 7,196 (9.79%) |
| `provider_suspicious = 0` | 66,331 |
| Coverage (hour, UTC) | 2025-12-19 19:00 to 2026-08-12 16:00 |

---

## Repository structure

```text
HEIAuthRisk/
├── README.md
├── CHANGELOG.md
├── CITATION.cff
├── codemeta.json
├── .zenodo.json
├── LICENSE.txt                      # code license (MIT)
├── LICENSE-DATASET.txt              # dataset license (CC BY-NC 4.0)
├── requirements.txt
│
└── public/
    ├── data/
    │   ├── HEIAuthRisk_public_v1.csv            # public dataset (44 attributes)
    │   ├── HEIAuthRisk_public_demo_sample.csv   # small sample for tutorials and tests
    │   ├── dataset_manifest_v1.json             # metadata, schema and checksums
    │   ├── article_one_results/                 # outputs of the Article 1 notebook
    │   ├── article_two_results/                 # outputs of the Article 2 notebook
    │   ├── xgboost_shap_outputs/                # outputs of the XGBoost + SHAP notebook
    │   └── feature_enrichment_outputs/          # outputs of the feature-enrichment notebook
    │
    ├── docs/
    │   ├── DATA_DICTIONARY.md
    │   ├── SCHEMA.md
    │   ├── DATA_AUDIT_REPORT.md
    │   ├── PRIVACY_PSEUDONYMIZATION.md
    │   └── INSTALLATION_AND_REPLICATION.md
    │
    ├── notebooks/
    │   ├── article_one_results_analysis.ipynb   # Article 1: descriptive characterization (public data)
    │   ├── article1_xgboost_shap.ipynb          # Article 1: XGBoost + SHAP (public data)
    │   ├── article1_feature_enrichment.ipynb    # Article 1: current login vs. login + history (public data)
    │   ├── article_two_empirical_patterns.ipynb # Article 2: empirical patterns (public subset)
    │   └── benchmark_notebook.ipynb             # ML benchmark (requires the restricted file)
    │
    ├── src/
    │   ├── extract_suspicious_logins.py  # extraction from the Admin SDK Reports API
    │   ├── processed.py                  # cleaning, pseudonymization and feature pipeline
    │   ├── functions.py                  # shared helpers
    │   ├── validate_release.py           # public release validation
    │   ├── create_demo_sample.py         # builds the demo sample
    │   └── benchmark_ml.py               # ML benchmark (requires the restricted file)
    │
    └── tests/
        └── test_processed.py
```

The restricted dataset, credentials and HMAC keys are kept in a separate, restricted storage area that is not part of this repository.

---

## Requirements

- **Operating system:** Linux, macOS or Windows
- **Python:** 3.10 or later
- **GPU:** not required
- **Memory:** 4 GB of free RAM or more
- **Disk:** about 500 MB for the dataset, environment and derived results
- **Network:** only to install dependencies and download the repository

Main dependencies:

| Package | Used for |
|---|---|
| pandas, numpy | Data handling |
| matplotlib, seaborn | Figures |
| jupyter | Notebooks |
| scikit-learn, xgboost, shap | Models and explanations (Article 1, XGBoost + SHAP) |
| scipy, statsmodels, pymannkendall | Statistical tests (Article 2) |
| pytest | Tests |
| google-api-python-client, google-auth, python-dotenv | Extraction only (not needed to use the public data) |

Exact versions are listed in [`requirements.txt`](requirements.txt).

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/salomaopena/HEIAuthRisk.git
cd HEIAuthRisk

# 2. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate          # Linux/macOS
# .venv\Scripts\Activate.ps1       # Windows PowerShell

# 3. Install dependencies
pip install -r requirements.txt
```

No credentials or restricted files are needed to use the public dataset.

---

## Minimum test

Run from the repository root:

```bash
python -c "
import pandas as pd

df = pd.read_csv('public/data/HEIAuthRisk_public_v1.csv', low_memory=False)

assert len(df) == 73527, f'Unexpected number of events: {len(df)}'
assert len(df.columns) == 44, f'Unexpected number of attributes: {len(df.columns)}'
assert df['actor_pseudo_id'].nunique() == 12190
assert df['event_id'].is_unique, 'event_id must be unique'
assert df['provider_suspicious'].value_counts().to_dict() == {0: 66331, 1: 7196}
assert 'history_available' not in df.columns

print('Minimum test passed:', len(df), 'events,', len(df.columns), 'public attributes')
"
```

Expected output:

```text
Minimum test passed: 73527 events, 44 public attributes
```

For a full check against the manifest (row count, schema and SHA-256), run:

```bash
python public/src/validate_release.py
```

---

## Schemas

### Public schema (44 attributes)

File: `public/data/HEIAuthRisk_public_v1.csv`

The attributes are organized in six blocks:

1. identification and time;
2. activity and history;
3. network/IP;
4. geography;
5. authentication;
6. provider signal.

Public timestamps are generalized to the hour (`event_time_hour_utc`), and every public temporal feature (`hours_since_last_login`, `logins_24h`, etc.) is computed from that hourly value, so no public attribute carries finer timing information.

`travel_distance_band` and `min_travel_speed_band` give coarse bands of the displacement since the previous login, without coordinates, city, km or speed values.

See the [Data Dictionary](public/docs/DATA_DICTIONARY.md) and the [Schema](public/docs/SCHEMA.md).

### Restricted schema (52 attributes)

The restricted schema contains the 44 public attributes plus:

```text
event_time
institution_pseudo_id
network_pseudo_id
ip_city
latitude
longitude
travel_distance_km
travel_speed_kmh
```

In the restricted schema, the activity features (`hours_since_last_login`, `hours_since_first_login`, `logins_24h/7d/30d`, `login_rate_30d`) keep the same names but are computed from the exact `event_time`.

The restricted file is not distributed publicly (see [Data availability](#data-availability)).

### Demo sample

`public/data/HEIAuthRisk_public_demo_sample.csv` is a small subset for inspection, tutorials and quick software tests. Whole actors are sampled, not individual rows, so each selected actor's event sequence is preserved. The sample is **not** representative of the full dataset and must not be used to reproduce the statistics reported in the articles.

---

## Reproducing the analyses

| Notebook | Data needed | Outputs |
|---|---|---|
| [`article_one_results_analysis.ipynb`](public/notebooks/article_one_results_analysis.ipynb) | Public CSV | `public/data/article_one_results/` |
| [`article1_xgboost_shap.ipynb`](public/notebooks/article1_xgboost_shap.ipynb) | Public CSV | `public/data/xgboost_shap_outputs/` |
| [`article1_feature_enrichment.ipynb`](public/notebooks/article1_feature_enrichment.ipynb) | Public CSV | `public/data/feature_enrichment_outputs/` |
| [`article_two_empirical_patterns.ipynb`](public/notebooks/article_two_empirical_patterns.ipynb) | Public CSV | `public/data/article_two_results/`. Reduced analysis: the full Article 2 analysis needs restricted fields (exact time, travel speed, networks) and is not replicable from the public file |
| [`benchmark_notebook.ipynb`](public/notebooks/benchmark_notebook.ipynb) | Restricted CSV | Benchmark results |

The notebooks look for the public CSV at `public/data/HEIAuthRisk_public_v1.csv`. For `article_one_results_analysis.ipynb` you can set another location with the `HEIAuthRisk_PUBLIC_CSV` environment variable.

### Article 1: descriptive characterization

`article_one_results_analysis.ipynb` reproduces the following analyses.

1. **Dataset overview.** Number of events, actors, public time coverage and provider-flag counts (see [Key figures](#key-figures)).
2. **Activity and observed history.** Events per actor, single-event and recurring actors, events with prior history, Gini coefficient, and the share of events of the most active 1% and 10% of actors. Prior history is defined as `prior_event_count > 0`.
3. **Authentication.** Distributions of `login_type`, `login_challenge_method` and `provider_suspicious`, and the derived novelty, change and recent-diversity attributes.
4. **Geography.** Distribution by country and continent, recent country diversity, and geographic change and novelty. Normalized country values are kept as they are.
5. **Network.** `actor_network_id` supports, within one actor, first network occurrence, network change, distinct networks over 24 h, 7 days and 30 days, and the cumulative number of networks seen.
6. **Missingness.** A missing-value report for the 44 public attributes. Some missing values are structural; for example, `hours_since_last_login` is empty on each actor's first observed event.

### Article 1: XGBoost + SHAP

`article1_xgboost_shap.ipynb` trains a model to predict the provider flag and explains it with SHAP. On the public schema, test-set results over five seeds (`public/src/multi_seed_evaluation.py`) are:

| Model (public schema, 39 predictors) | ROC-AUC | PR-AUC |
|---|---:|---:|
| Decision Tree (max_depth = 6) | 0.758 | 0.464 |
| XGBoost (max_depth = 6) | 0.948 ± 0.003 | 0.626 ± 0.011 |

The article takes its reference results from the restricted schema (exact time, travel distance and speed): XGBoost 0.952 / 0.645 and Decision Tree 0.904 / 0.505. The public schema approximates them with XGBoost, less closely with a single tree.

Precision and recall at the threshold selected on the validation set vary widely between seeds, so compare models by ROC-AUC and PR-AUC.

A robustness check without the `month` attribute is run by setting `HEIAUTHRISK_EXCLUDE_FEATURES=month` before running the notebook; its outputs are in `public/data/xgboost_shap_outputs_no_month/`.

`public/src/actor_behavior_analysis.py` compares each account with its own history (Mantel-Haenszel odds ratios, one stratum per actor); outputs are in `public/data/actor_behavior_outputs/`.

### Article 1: feature enrichment

`article1_feature_enrichment.ipynb` answers the question *what do we gain by turning raw login records into this dataset?* On the same temporal test set and with the same models, it compares the fields of the current login alone (**Login**: hour, day of week, month, weekend, IP version, country, continent, login type, challenge method) with the current login plus each block of account-history attributes (**Activity++**, **Network++**, **Geo++**, **Auth++**). The decision threshold is chosen on the validation set; XGBoost is run with five seeds (mean ± sd), and the Decision Tree's `min_samples_leaf` is tuned for each feature set.

| Feature set (XGBoost) | ROC-AUC (%) | PR-AUC (%) | F1 (%) |
|---|---:|---:|---:|
| Login | 79.51 ± 0.32 | 29.37 ± 0.57 | 32.71 ± 1.01 |
| Login + Network++ | 89.63 ± 0.28 | 41.53 ± 0.39 | 39.30 ± 0.95 |
| Login + Geo++ | 86.63 ± 0.93 | 42.95 ± 1.23 | 46.06 ± 1.89 |
| Login + all history (full) | 94.75 ± 0.34 | 62.58 ± 1.05 | 52.46 ± 5.11 |

Full tables for both models, per-seed runs and LaTeX versions are in `public/data/feature_enrichment_outputs/`.

---

## Validation, integrity and audit

`dataset_manifest_v1.json` records the dataset and schema version, row and actor counts, coverage period, column names and order, the SHA-256 of each file, pseudonymization rules and processing counts.

Public SHA-256 of `HEIAuthRisk_public_v1.csv` (v1.0.2):

```text
5d585e817af53bdcfd7e3d9556efa7e1bb491d7a490afd023fc70d340915a1af
```

The full release gate runs on the restricted data and is not distributed. It checks, among other things:

- the exact 44/52 schemas and SHA-256 hashes;
- public/restricted alignment by `event_id`, uniqueness and value domains;
- absence of prohibited attributes;
- independent reconstruction of temporal, network, geographic, authentication and mobility features;
- missingness, temporal invariants and per-institution statistics.

A release is considered validated only when the gate ends with `RELEASE VALIDATION: PASS`. Results are summarized in the [Data Audit Report](public/docs/DATA_AUDIT_REPORT.md).

---

## Reproducibility levels

| Level | What is possible |
|---|---|
| **Public analytical reproducibility** | Run every analysis directly on the 44 public attributes. |
| **Reconstruction of public attributes** | Recompute the temporal, network, geographic and authentication indicators that depend only on public columns. |
| **Methodological replication** | Another institution with legitimate access to its own logs can reuse the extraction and processing code to build a structurally comparable dataset. |
| **Full reconstruction** | Not public: rebuilding the exact 73,527 events requires the original institutional logs and the private pseudonymization keys. |

Details: [Installation and Replication Guide](public/docs/INSTALLATION_AND_REPLICATION.md).

---

## Versions

**v1.0.3** (this release) has the same dataset files as v1.0.2. It changes the SHAP analysis, which now explains the same trees that produce the scores, and the drawing of the article figures.

**v1.0.2** keeps the events, actors and pseudonyms of v1.0.1 and adds `travel_distance_band` and `min_travel_speed_band`. All public temporal features (`hours_since_last_login`, `hours_since_first_login`, `logins_24h/7d/30d`, `login_rate_30d`) are now computed from the published hour, because values derived from exact timestamps allowed the true time behind the hourly value to be narrowed down. Model results changed (see the [Changelog](CHANGELOG.md)).

**v1.0.1** contains the same 73,527 events, attributes and values as v1.0; all counts and results of Article 1 are unchanged. Only the pseudonyms differ:

- identifiers are regenerated with new secret institutional keys, so `event_id`, `actor_pseudo_id` and `actor_network_id` in v1.0.1 cannot be linked to those of v1.0;
- each identifier type now uses its own HMAC namespace (see [Privacy and Pseudonymization](public/docs/PRIVACY_PSEUDONYMIZATION.md));
- the CSV is written with LF line endings, so its SHA-256 matches the manifest on every platform.

Because the release order breaks ties by `event_id`, the only same-actor, same-millisecond pair in the dataset swapped places; this changes per-row values of those two events but no aggregate.

v1.0 is superseded and should no longer be used.

A future **v2** is being built with an expanded extractor that records more event types and attributes than v1 (failed logins, logouts, password changes, ASN, among others). Two input files used in v1 cannot be extracted again with the expanded attribute set, because the identity platform no longer provides logs for that period. They are therefore not part of v2. v2 will be published as a separate release with its own documentation, and its counts will not be directly comparable with v1.

See the [Changelog](CHANGELOG.md).

---

## Data availability

**Repository:** <https://github.com/salomaopena/HEIAuthRisk>

**DOI (Zenodo):** <https://doi.org/10.5281/zenodo.24125311>

**Restricted data:** the restricted schema is not released as an open file. Justified requests may be considered after an assessment of the scientific purpose, the privacy risks and the applicable institutional requirements. Where appropriate, access is limited to the minimum subset of attributes the research needs.

---

## Citation

Please cite the dataset using [`CITATION.cff`](CITATION.cff):

```text
Pena, S. B. N.; Quincozes, S. E.; Miani, R. S.
HEIAuthRisk: A Dataset of Successful Cloud Identity Authentication Events
for Behavioral and Security Analysis. Version 1.0.3. 2026.
https://doi.org/10.5281/zenodo.24125311
```

## License

- **Dataset:** CC BY-NC 4.0, see [LICENSE-DATASET.txt](LICENSE-DATASET.txt)
- **Code:** MIT, see [LICENSE.txt](LICENSE.txt)

## Contact

**Corresponding author:** Salomão Bento Nilo Pena
Instituto Superior de Ciências da Educação da Huíla (ISCED-Huíla); Universidade Federal de Uberlândia (UFU)
salomao.pena@isced-huila.edu.ao
