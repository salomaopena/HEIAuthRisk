# Changelog

All notable changes to HEIAuthRisk are documented in this file.
The project follows [Semantic Versioning](https://semver.org/).

## 1.0.3 — 2026-12

Dataset files are identical to 1.0.2 (`dataset_version` stays 1.0.2).

- `article1_xgboost_shap.ipynb`: SHAP now explains the trees up to the early-stopping iteration, the same ones that produce the scores. Performance metrics are unchanged; SHAP values change slightly.
- Article figures are drawn at their printed size by the notebooks.

## 1.0.2 — 2026-12

Same 73,527 events, 12,190 actors, keys and pseudonyms as 1.0.1. Schema is now 44 public / 52 restricted attributes.

- Privacy fix: public `hours_since_last_login`, `hours_since_first_login`, `logins_24h`, `logins_7d`, `logins_30d` and `login_rate_30d` are computed from `event_time_hour_utc`. In earlier releases they came from exact timestamps, which let the true time behind the hourly value be narrowed down (median about 200 s for actors with ten or more events). The restricted schema keeps the exact values.
- New public attributes `travel_distance_band` and `min_travel_speed_band` (coarse bands; the speed bound uses published hours only).
- Public XGBoost test results over five seeds: ROC-AUC 0.948, PR-AUC 0.626. Reference results on the restricted schema: 0.952 / 0.645.
- New `public/src/actor_behavior_analysis.py` (within-actor analysis) and `public/src/multi_seed_evaluation.py`.
- Tests extended: no sub-hour information in public temporal features and travel bands.

## 1.0.1 — 2026-12

Re-pseudonymized release. Same 73,527 events, 12,190 actors, attributes and values as 1.0.0; all counts and descriptive tables are unchanged. Model results changed slightly (see below).

- Identifiers regenerated with newly generated secret institutional keys (the 1.0.0 keys were retired). `event_id`, `actor_pseudo_id` and `actor_network_id` cannot be linked to 1.0.0.
- HMAC domain separation: each identifier type (actor, network, actor network, event, institution) uses its own namespace.
- Minimum key length of 32 characters enforced by the pipeline.
- The extraction script now hashes e-mail and IP with HMAC-SHA256 and a secret salt (`ANON_SALT`) instead of plain SHA-256.
- CSV files written with LF line endings and stored byte-for-byte in git (`.gitattributes`), so the SHA-256 in the manifest matches on every platform.
- The only same-actor, same-millisecond event pair swapped order (ties are broken by `event_id`); no aggregate changes.
- Demo sample regenerated from 1.0.1.
- Article 1 XGBoost results moved from ROC-AUC 0.8999 / PR-AUC 0.4007 to 0.9015 / 0.4045, because row order within each hour now follows the new `event_id` and the model uses row subsampling.
- Decision Tree baseline: `min_samples_leaf` is now tuned on validation PR-AUC (selected: 50); test ROC-AUC 0.7795, PR-AUC 0.2741.
- `article1_xgboost_shap.ipynb` accepts `HEIAUTHRISK_EXCLUDE_FEATURES` for ablations; results without `month` are in `public/data/xgboost_shap_outputs_no_month/`.
- Contextual signal synthesis gains a Temporal domain and flag rates with and without each signal.
- New notebook `article1_feature_enrichment.ipynb`: same temporal test, current-login fields only versus current login plus account-history blocks.
- `article_two_empirical_patterns.ipynb` adapted to the v1.0.1 public schema (`provider_suspicious`, `HEIAuthRisk_public_v1.csv`). `is_night_login` and `is_business_hours` are derived from `event_hour` (UTC) with fixed windows, and signals that need restricted fields (`impossible_travel`, travel speed, users per network) were removed. The public notebook is a reduced version; the full analysis needs restricted fields. Outputs go to `public/data/article_two_results/`.
- `public/tests/test_processed.py` rewritten for the 1.0.1 pipeline (schema, keys and salt, pseudonym formats, determinism, history features).
- Documentation aligned: README rewritten, audit report recomputed, `hours_since_first_login` column name fixed in the schema and dictionary, `validate_release.py` updated to v1.

## 1.0.0 — 2026-11

Initial public release.

- Pseudonymized dataset of 73,527 successful Cloud Identity authentication events associated with 12,190 actor pseudonyms from two higher-education institutions.
- Public schema with 42 attributes covering authentication context, observed history, recent login frequency, and network and geographic novelty.
- Provider-generated `provider_suspicious` operational signal (not forensic ground truth of account compromise).
- Institution-specific HMAC pseudonymization applied in the processing stage.
- Public timestamps generalized to hour-level UTC; normalized country values preserved.
- Manifest, checksums, and integrity checks.
- Validation code, data dictionary, and privacy/provenance documentation.
- Public characterization notebook for the descriptive statistics of Article 1.
- Restricted tier, raw institutional logs, credentials, and HMAC keys are not part of the public release.
