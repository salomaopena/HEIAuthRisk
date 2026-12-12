"""
Tests for public/src/processed.py (HEIAuthRisk v1.0.2, 44/52 schema).

processed.py is a top-to-bottom script, so every test runs it as a real
subprocess against small synthetic raw CSV files in an isolated temporary
project:

    <tmp>/src/processed.py          (copy of the script under test)
    <tmp>/data/raw/...               (synthetic raw files)
    <tmp>/data/processed/...         (outputs)

Run from the repository root:

    pytest public/tests/test_processed.py -v
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest

PACKAGE_ROOT = Path(__file__).resolve().parents[1]      # public/ or restricted/
PROCESSED_SCRIPT = PACKAGE_ROOT / "src" / "processed.py"
MANIFEST = next(
    p for p in (PACKAGE_ROOT / "data" / "dataset_manifest_v1.json",
                PACKAGE_ROOT / "data" / "processed" / "dataset_manifest_v1.json")
    if p.exists()
)

TEST_KEY = "test-key-0123456789abcdef-0123456789abcdef"      # >= 32 chars, never used for real data
OTHER_KEY = "other-key-fedcba9876543210-fedcba9876543210"
SHORT_KEY = "too-short"

RESTRICTED_ONLY = [
    "event_time", "institution_pseudo_id", "network_pseudo_id", "ip_city",
    "latitude", "longitude", "travel_distance_km", "travel_speed_kmh",
]
EXACT_TIME = [
    "hours_since_last_login", "hours_since_first_login",
    "logins_24h", "logins_7d", "logins_30d", "login_rate_30d",
]
INTERNAL_FIELDS = ["actor_email_hash", "ip_hash", "ip_region", "source_file_id"]
ID_COLUMNS = ["event_id", "actor_pseudo_id", "actor_network_id", "network_pseudo_id", "institution_pseudo_id"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_row(record_id, time="10:00:00.000", day="01", actor="aaaa1111bbbb2222",
             ip="1111aaaa2222bbbb", country="Angola", city="Luanda",
             lat=-8.8371, lon=13.2333, suspicious="False",
             login_type="google_password", challenge="password", ip_version=4):
    return {
        "record_id": record_id,
        "event_time": f"2026-05-{day}T{time}Z",
        "actor_email_hash": actor,
        "ip_hash": ip,
        "ip_version": ip_version,
        "ip_country": country,
        "ip_region": "XX",
        "ip_city": city,
        "continent": "legacy-field-ignored",
        "latitude": lat,
        "longitude": lon,
        "event_name": "login_success",
        "is_suspicious": suspicious,
        "login_type": login_type,
        "login_challenge_method": challenge,
        "login_status": "success",
    }


def write_raw(path: Path, rows, sep=",", encoding="utf-8"):
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(path, index=False, sep=sep, encoding=encoding)


@pytest.fixture
def project(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "data" / "raw").mkdir(parents=True)
    (tmp_path / "data" / "processed").mkdir(parents=True)
    (tmp_path / "src" / "processed.py").write_text(
        PROCESSED_SCRIPT.read_text(encoding="utf-8"), encoding="utf-8"
    )
    return tmp_path


def run(project_root: Path, env_keys=None):
    """Run processed.py with only the given HMAC keys in the environment."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("HMAC_SECRET_KEY")}
    env.update({"HMAC_SECRET_KEY": TEST_KEY} if env_keys is None else env_keys)
    return subprocess.run(
        [sys.executable, str(project_root / "src" / "processed.py")],
        cwd=str(project_root), capture_output=True, text=True, env=env,
    )


def run_ok(project_root: Path, env_keys=None):
    result = run(project_root, env_keys)
    assert result.returncode == 0, result.stdout + result.stderr
    return result


def outputs(project_root: Path):
    d = project_root / "data" / "processed"
    public = pd.read_csv(d / "HEIAuthRisk_public_v1.csv", low_memory=False)
    restricted = pd.read_csv(d / "HEIAuthRisk_restricted_v1.csv", low_memory=False)
    manifest = json.loads((d / "dataset_manifest_v1.json").read_text(encoding="utf-8"))
    return public, restricted, manifest


def by_time(df):
    return df.sort_values("event_time").reset_index(drop=True)


RAW = lambda p, name="suspicious_login_logs0.csv": p / "data" / "raw" / name


# ---------------------------------------------------------------------------
# Outputs and schema
# ---------------------------------------------------------------------------

def test_produces_public_restricted_and_manifest(project):
    write_raw(RAW(project), [make_row(i, f"10:0{i}:00.000") for i in range(1, 6)])
    run_ok(project)
    public, restricted, manifest = outputs(project)

    assert len(public) == len(restricted) == manifest["rows"] == 5
    assert public.shape[1] == 44 and restricted.shape[1] == 52
    assert manifest["dataset_version"] == "1.0.2"


def test_public_columns_match_the_release_manifest(project):
    write_raw(RAW(project), [make_row(1)])
    run_ok(project)
    public, restricted, manifest = outputs(project)

    release = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert list(public.columns) == release["public_columns"]
    assert list(restricted.columns) == release["restricted_columns"]
    assert list(restricted.columns[:44]) == list(public.columns)
    assert list(restricted.columns[44:]) == RESTRICTED_ONLY


def test_internal_and_restricted_fields_never_reach_public(project):
    write_raw(RAW(project), [make_row(1)])
    run_ok(project)
    public, restricted, _ = outputs(project)

    for col in INTERNAL_FIELDS + ["history_available", "is_suspicious"]:
        assert col not in public.columns and col not in restricted.columns
    for col in RESTRICTED_ONLY:
        assert col not in public.columns


def test_public_and_restricted_rows_are_aligned(project):
    rows = [make_row(i, f"1{i}:00:00.000", actor=f"actor{i % 2}xxxxxxxxxxx") for i in range(5)]
    write_raw(RAW(project), rows)
    run_ok(project)
    public, restricted, _ = outputs(project)

    assert public["event_id"].is_unique
    assert public["event_id"].tolist() == restricted["event_id"].tolist()
    shared = [c for c in public.columns if c not in EXACT_TIME]
    pd.testing.assert_frame_equal(public[shared], restricted[shared])


def test_public_time_is_hourly_and_restricted_time_is_exact(project):
    write_raw(RAW(project), [make_row(1, "10:37:12.345")])
    run_ok(project)
    public, restricted, _ = outputs(project)

    assert pd.Timestamp(public["event_time_hour_utc"].iloc[0]) == pd.Timestamp("2026-05-01T10:00:00Z")
    assert pd.Timestamp(restricted["event_time"].iloc[0]) == pd.Timestamp("2026-05-01T10:37:12.345Z")


# ---------------------------------------------------------------------------
# Input handling
# ---------------------------------------------------------------------------

def test_no_raw_files_raises(project):
    result = run(project)
    assert result.returncode != 0


def test_files_are_combined_and_cross_file_duplicates_removed(project):
    shared = make_row(1, "10:00:00.000")
    write_raw(RAW(project, "suspicious_login_logs0.csv"), [shared, make_row(2, "11:00:00.000")])
    write_raw(RAW(project, "suspicious_login_logs1.csv"), [shared, make_row(3, "12:00:00.000")])
    run_ok(project)
    public, _, manifest = outputs(project)

    assert len(public) == 3
    assert manifest["removed_duplicate_rows"] == 1
    assert manifest["raw_file_count"] == 2


def test_schema_mismatch_between_files_raises(project):
    write_raw(RAW(project, "suspicious_login_logs0.csv"), [make_row(1)])
    other = make_row(2, "11:00:00.000")
    other["extra_column"] = "x"
    write_raw(RAW(project, "suspicious_login_logs1.csv"), [other])
    result = run(project)
    assert result.returncode != 0
    assert "different raw schema" in result.stdout + result.stderr


def test_semicolon_and_cp1252_files_are_read(project):
    write_raw(RAW(project, "suspicious_login_logs0.csv"), [make_row(1, city="Lubango")], sep=";")
    write_raw(RAW(project, "suspicious_login_logs1.csv"),
              [make_row(2, "11:00:00.000", city="São Tomé")], encoding="cp1252")
    run_ok(project)
    _, restricted, _ = outputs(project)
    assert set(restricted["ip_city"]) == {"Lubango", "São Tomé"}


def test_completely_empty_rows_are_removed(project):
    path = RAW(project)
    write_raw(path, [make_row(1)])
    with path.open("a", encoding="utf-8") as fh:
        fh.write("," * 15 + "\n")
    run_ok(project)
    public, _, manifest = outputs(project)
    assert len(public) == 1
    assert manifest["removed_empty_rows"] == 1


# ---------------------------------------------------------------------------
# Keys, salt and pseudonyms
# ---------------------------------------------------------------------------

def test_missing_key_raises(project):
    write_raw(RAW(project), [make_row(1)])
    result = run(project, env_keys={})
    assert result.returncode != 0
    assert "HMAC_SECRET_KEY" in result.stdout + result.stderr


def test_short_key_is_rejected(project):
    write_raw(RAW(project), [make_row(1)])
    result = run(project, env_keys={"HMAC_SECRET_KEY": SHORT_KEY})
    assert result.returncode != 0
    assert "shorter than 32" in result.stdout + result.stderr


def test_same_input_and_key_give_byte_identical_lf_output(project, tmp_path_factory):
    rows = [make_row(i, f"1{i}:00:00.000", actor=f"actor{i % 3}xxxxxxxxxxx") for i in range(6)]
    write_raw(RAW(project), rows)
    run_ok(project)
    first = (project / "data" / "processed" / "HEIAuthRisk_public_v1.csv").read_bytes()
    run_ok(project)
    second = (project / "data" / "processed" / "HEIAuthRisk_public_v1.csv").read_bytes()

    assert first == second
    assert b"\r\n" not in first


def test_manifest_hash_matches_written_file(project):
    import hashlib
    write_raw(RAW(project), [make_row(1)])
    run_ok(project)
    d = project / "data" / "processed"
    manifest = json.loads((d / "dataset_manifest_v1.json").read_text(encoding="utf-8"))
    for name, info in manifest["files"].items():
        assert hashlib.sha256((d / name).read_bytes()).hexdigest() == info["sha256"]


def test_key_rotation_changes_every_id_but_no_other_value(project):
    rows = [make_row(i, f"1{i}:00:00.000", actor=f"actor{i % 2}xxxxxxxxxxx", ip=f"ip{i % 3}xxxxxxxxxxxxx")
            for i in range(6)]
    write_raw(RAW(project), rows)
    run_ok(project, {"HMAC_SECRET_KEY": TEST_KEY})
    _, a, _ = outputs(project)
    run_ok(project, {"HMAC_SECRET_KEY": OTHER_KEY})
    _, b, _ = outputs(project)

    a, b = by_time(a), by_time(b)
    for col in ID_COLUMNS:
        assert not set(a[col].dropna()) & set(b[col].dropna()), col
    other = [c for c in a.columns if c not in ID_COLUMNS]
    pd.testing.assert_frame_equal(a[other], b[other])


def test_raw_hashes_never_appear_in_outputs(project):
    actor, ip = "deadbeefdeadbeef", "cafebabecafebabe"
    write_raw(RAW(project), [make_row(1, actor=actor, ip=ip)])
    run_ok(project)
    for name in ["HEIAuthRisk_public_v1.csv", "HEIAuthRisk_restricted_v1.csv"]:
        text = (project / "data" / "processed" / name).read_text(encoding="utf-8")
        assert actor not in text and ip not in text


def test_identifier_formats(project):
    write_raw(RAW(project), [make_row(1)])
    run_ok(project)
    _, r, _ = outputs(project)
    row = r.iloc[0]

    assert row["event_id"].startswith("E") and len(row["event_id"]) == 33
    assert row["actor_pseudo_id"].startswith("U") and len(row["actor_pseudo_id"]) == 17
    assert row["network_pseudo_id"].startswith("N") and len(row["network_pseudo_id"]) == 17
    assert row["actor_network_id"].startswith("AN") and len(row["actor_network_id"]) == 18
    assert row["institution_pseudo_id"].startswith("I") and len(row["institution_pseudo_id"]) == 11


def test_namespaces_separate_identifier_types(project):
    # Same raw value used as actor hash and as IP hash: pseudonyms must differ.
    same = "0123456789abcdef"
    write_raw(RAW(project), [make_row(1, actor=same, ip=same)])
    run_ok(project)
    _, r, _ = outputs(project)
    assert r["actor_pseudo_id"].iloc[0][1:] != r["network_pseudo_id"].iloc[0][1:]


def test_same_actor_keeps_one_pseudonym(project):
    rows = [make_row(i, f"1{i}:00:00.000", actor="sameactorsameact") for i in range(4)]
    write_raw(RAW(project), rows)
    run_ok(project)
    public, _, _ = outputs(project)
    assert public["actor_pseudo_id"].nunique() == 1


def test_actor_network_id_is_not_shared_across_actors(project):
    rows = [make_row(1, "10:00:00.000", actor="actorAxxxxxxxxxx", ip="sharedipsharedip"),
            make_row(2, "11:00:00.000", actor="actorBxxxxxxxxxx", ip="sharedipsharedip")]
    write_raw(RAW(project), rows)
    run_ok(project)
    _, r, _ = outputs(project)

    assert r["actor_network_id"].nunique() == 2       # public, actor-scoped
    assert r["network_pseudo_id"].nunique() == 1      # restricted, institution-scoped


def test_each_institution_needs_its_own_key(project):
    write_raw(project / "data" / "raw" / "inst_a" / "suspicious_login_logs0.csv", [make_row(1)])
    write_raw(project / "data" / "raw" / "inst_b" / "suspicious_login_logs0.csv", [make_row(2, "11:00:00.000")])
    result = run(project, {"HMAC_SECRET_KEY_INST_A": TEST_KEY})
    assert result.returncode != 0
    assert "HMAC_SECRET_KEY_INST_B" in result.stdout + result.stderr


def test_same_raw_actor_in_two_institutions_gets_different_pseudonyms(project):
    same_actor = "sameactorsameact"
    write_raw(project / "data" / "raw" / "inst_a" / "suspicious_login_logs0.csv", [make_row(1, actor=same_actor)])
    write_raw(project / "data" / "raw" / "inst_b" / "suspicious_login_logs0.csv",
              [make_row(2, "11:00:00.000", actor=same_actor)])
    run_ok(project, {"HMAC_SECRET_KEY_INST_A": TEST_KEY, "HMAC_SECRET_KEY_INST_B": OTHER_KEY})
    _, r, manifest = outputs(project)

    assert r["actor_pseudo_id"].nunique() == 2
    assert r["institution_pseudo_id"].nunique() == 2
    assert manifest["institution_count_restricted"] == 2


# ---------------------------------------------------------------------------
# Behavioral features
# ---------------------------------------------------------------------------

def test_history_features_follow_the_actor_sequence(project):
    rows = [make_row(1, "10:00:00.000", actor="historyactorhist"),
            make_row(2, "12:30:00.000", actor="historyactorhist"),
            make_row(3, "13:00:00.000", actor="historyactorhist")]
    write_raw(RAW(project), rows)
    run_ok(project)
    public, restricted, _ = outputs(project)
    r = public.sort_values("prior_event_count")

    assert r["prior_event_count"].tolist() == [0, 1, 2]
    assert pd.isna(r["hours_since_last_login"].iloc[0])
    # intervals are between published hours (10, 12, 13), not exact times
    assert r["hours_since_last_login"].iloc[1:].tolist() == [2.0, 1.0]
    assert r["hours_since_first_login"].tolist() == [0.0, 2.0, 3.0]
    assert r["logins_24h"].tolist() == [1, 2, 3]
    # the restricted schema keeps the exact intervals
    exact = restricted.sort_values("prior_event_count")
    assert exact["hours_since_last_login"].iloc[1:].tolist() == [2.5, 0.5]
    assert exact["hours_since_first_login"].tolist() == [0.0, 2.5, 3.0]


def test_public_temporal_features_carry_no_sub_hour_information(project):
    rows = [make_row(1, "10:59:30.000", actor="leakactorleakact"),
            make_row(2, "11:00:10.000", actor="leakactorleakact"),
            make_row(3, "11:59:50.000", actor="leakactorleakact")]
    write_raw(RAW(project), rows)
    run_ok(project)
    public, _, _ = outputs(project)
    public = public.sort_values("prior_event_count")

    assert public["hours_since_last_login"].iloc[1:].tolist() == [1.0, 0.0]
    assert public["hours_since_first_login"].tolist() == [0.0, 1.0, 1.0]
    assert public["logins_24h"].tolist() == [1, 2, 3]


def test_one_first_event_per_actor(project):
    rows = [make_row(i, f"1{i}:00:00.000", actor=f"actor{i % 3}xxxxxxxxxxx") for i in range(7)]
    write_raw(RAW(project), rows)
    run_ok(project)
    public, _, _ = outputs(project)

    first = public["prior_event_count"] == 0
    assert first.sum() == public["actor_pseudo_id"].nunique() == 3
    assert public.loc[first, "hours_since_last_login"].isna().all()


def test_network_novelty_and_change(project):
    actor = "networkactornetw"
    rows = [make_row(1, "10:00:00.000", actor=actor, ip="ipAxxxxxxxxxxxxx"),
            make_row(2, "11:00:00.000", actor=actor, ip="ipAxxxxxxxxxxxxx"),
            make_row(3, "12:00:00.000", actor=actor, ip="ipBxxxxxxxxxxxxx"),
            make_row(4, "13:00:00.000", actor=actor, ip="ipAxxxxxxxxxxxxx")]
    write_raw(RAW(project), rows)
    run_ok(project)
    _, r, _ = outputs(project)
    r = by_time(r)

    assert r["is_new_ip"].tolist() == [1, 0, 1, 0]
    assert r["ip_changed"].tolist() == [0, 0, 1, 1]
    assert r["networks_seen_to_date"].tolist() == [1, 1, 2, 2]


def test_country_spelling_variants_do_not_create_a_change(project):
    actor = "countryactorcoun"
    rows = [make_row(1, "10:00:00.000", actor=actor, country="Netherlands"),
            make_row(2, "11:00:00.000", actor=actor, country="The Netherlands")]
    write_raw(RAW(project), rows)
    run_ok(project)
    public, _, _ = outputs(project)
    public = public.sort_values("prior_event_count")

    assert set(public["ip_country"]) == {"Netherlands"}
    assert set(public["continent"]) == {"Europe"}
    assert public["country_changed"].iloc[1] == 0
    assert public["is_new_country"].iloc[1] == 0


def test_rare_countries_are_not_grouped_as_other(project):
    rows = [make_row(1, country="Namibia")] + [
        make_row(i, f"1{i}:00:00.000", actor=f"angola{i}xxxxxxxxx") for i in range(2, 8)
    ]
    write_raw(RAW(project), rows)
    run_ok(project)
    public, _, _ = outputs(project)

    assert (public["ip_country"] == "Namibia").sum() == 1
    assert not (public["ip_country"] == "Other").any()


def test_unmapped_country_stops_the_pipeline(project):
    write_raw(RAW(project), [make_row(1, country="Atlantis")])
    result = run(project)
    assert result.returncode != 0
    assert "Unmapped ip_country" in result.stdout + result.stderr


def test_provider_signal_is_binary(project):
    rows = [make_row(1, "10:00:00.000", suspicious="True"),
            make_row(2, "11:00:00.000", suspicious="False", actor="otheractorothera")]
    write_raw(RAW(project), rows)
    run_ok(project)
    public, _, manifest = outputs(project)

    assert sorted(public["provider_suspicious"].tolist()) == [0, 1]
    assert manifest["provider_suspicious_positive"] == 1


def test_invalid_provider_signal_stops_the_pipeline(project):
    write_raw(RAW(project), [make_row(1, suspicious="maybe")])
    result = run(project)
    assert result.returncode != 0
    assert "provider_suspicious must be binary" in result.stdout + result.stderr


def test_repeated_challenge_methods_are_collapsed(project):
    write_raw(RAW(project), [make_row(1, challenge="password|password|password")])
    run_ok(project)
    public, _, _ = outputs(project)
    assert public["login_challenge_method"].iloc[0] == "password"


def test_invalid_coordinates_are_cleared_in_restricted(project):
    write_raw(RAW(project), [make_row(1, lat=123.0, lon=13.2)])
    run_ok(project)
    _, r, _ = outputs(project)
    assert pd.isna(r["latitude"].iloc[0]) and pd.isna(r["longitude"].iloc[0])


def test_travel_bands_follow_distance_and_hourly_interval(project):
    actor = "travelactortrave"
    rows = [make_row(1, "10:00:00.000", actor=actor),
            make_row(2, "11:00:00.000", actor=actor),
            make_row(3, "12:00:00.000", actor=actor, country="Portugal",
                     city="Lisbon", lat=38.7219, lon=-9.1398)]
    write_raw(RAW(project), rows)
    run_ok(project)
    public, restricted, _ = outputs(project)
    public = public.sort_values("prior_event_count")

    assert pd.isna(public["travel_distance_band"].iloc[0])
    assert public["travel_distance_band"].iloc[1:].tolist() == [0, 4]   # 2000-8000 km
    assert public["min_travel_speed_band"].iloc[1:].tolist() == [0, 3]  # over 900 km/h
    assert "travel_distance_km" not in public.columns


@pytest.mark.parametrize("lat, lon", [(-88.371, 132.333), (-882.396, 132.318)])
def test_shifted_decimal_point_in_coordinates_is_repaired(project, lat, lon):
    write_raw(RAW(project), [make_row(1, lat=lat, lon=lon)])
    run_ok(project)
    _, r, _ = outputs(project)

    assert -9.0 < r["latitude"].iloc[0] < -8.8
    assert 13.2 < r["longitude"].iloc[0] < 13.3


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
