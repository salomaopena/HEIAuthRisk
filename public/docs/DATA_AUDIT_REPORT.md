# Quality and Audit Report — HEIAuthRisk v1.0.1 (42/50)

## 1. Scope

The release contains **73,527 events**, **12,190 pseudonymized actors**, **2 institutions**, 42 public attributes, and 50 restricted attributes. The exact observed period is from **2025-12-19 19:56:08.276 UTC** to **2026-08-12 16:14:21.545 UTC**.

The 42/50 schema was generated from the consolidated internal dataset of 73,527 events, preserving the same `event_id`, `actor_pseudo_id`, `institution_pseudo_id`, and `network_pseudo_id`. Processing of the 19 raw files removed 241 empty rows and 89 duplicate rows (see `dataset_manifest_v1.json`).

## 2. Core Statistics

- actors with a single event: **347 (2.85%)**;
- recurring actors: **11,843 (97.15%)**;
- events with prior history (`prior_event_count>0`): **61,337 (83.42%)**;
- first observed events: **12,190 (16.58%)**;
- Q1/median/Q3 of events per actor: **3 / 3 / 4**;
- maximum per actor: **1,846**;
- activity Gini: **0.537548**;
- top 1% of actors: **29.93%** of events;
- top 10%: **52.99%**.

## 3. Provider Signal

- `provider_suspicious=0`: **66,331**;
- `provider_suspicious=1`: **7,196**;
- flagged proportion: **9.7869%**.

This proportion describes operational flagging by the provider, not the prevalence of confirmed attacks.

## 4. Authentication and Geography

`login_type`: `google_password` 35,452; `reauth` 27,280; `exchange` 10,795.

The dataset contains **23 distinct known countries** and three rows with a missing country. The largest volumes are Angola (47,313) and Brazil (25,281). `continent` is derived deterministically from `ip_country`.

## 5. Actor-Scoped Public Network

`actor_network_id` has **37,685 distinct values** in the public release. The identifier is actor-scoped, and validation confirms that no `actor_network_id` is shared across different actors. The restricted `network_pseudo_id` remains available only for controlled studies that need to recognize the same network across actors.

## 6. Observed Missingness

### Public

- `hours_since_last_login`: **12,190**
- `country_changed`: **6**
- `continent_changed`: **6**
- `ip_version`: **4**
- `ip_country`: **3**
- `continent`: **3**
- `is_new_country`: **3**
- `is_new_continent`: **3**

All other public attributes are complete.

`hours_since_last_login` has 12,190 structurally missing values: one for each actor's first observed event. Missing values in change attributes may also occur in the row immediately following a missing source value, because comparison with the previous event becomes undefined.

### Restricted — Additional Missing Values

- `ip_city`: **3**
- `latitude`: **2,045**
- `longitude`: **2,045**
- `travel_distance_km`: **14,855**
- `travel_speed_kmh`: **16,119**

## 7. Integrity and Hashes

- Public SHA-256 (`HEIAuthRisk_public_v1.csv`): `efe0ae97050bf6d55cea5354b55b21f16ad1ad24e4a08b3aa8e8bb9ecc468bd2`
- Restricted SHA-256 (`HEIAuthRisk_restricted_v1.csv`): `ac097f713cb36733bbb6dd4464c0492ce90c42f8fc18a25c89f319d83c35ab9f`
- public/restricted rows: 73,527 / 73,527, aligned by `event_id` in the same order;
- public/restricted columns: 42 / 50, the first 42 restricted columns identical to the public schema;
- `event_id`: unique in both files;
- `provider_suspicious` domain: {0,1};
- `history_available`: absent from both scientific schemas;
- login, network, and country window invariants: validated;
- `latitude`/`longitude` pair: aligned missingness.

## 8. Reproducibility

The public release allows recomputation of features based on `event_time_hour_utc`, `actor_network_id`, `ip_country`, `login_type`, and `login_challenge_method`. The exact login windows and intervals in hours were calculated using the restricted `event_time` and are published as derived values.

The public checks in this report can be repeated with `python public/src/validate_release.py`.
