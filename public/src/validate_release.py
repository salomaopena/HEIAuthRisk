from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pandas as pd

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data"
PUBLIC_FILE = DATA_DIR / "HEIAuthRisk_public_v1.csv"
MANIFEST_FILE = DATA_DIR / "dataset_manifest_v1.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    df = pd.read_csv(PUBLIC_FILE, low_memory=False)
    manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))

    assert len(df) == manifest["rows"], "Unexpected row count"
    assert list(df.columns) == manifest["public_columns"], "Public columns differ from the manifest"
    assert df["event_id"].is_unique, "event_id must be unique"
    assert df["actor_pseudo_id"].nunique() == manifest["unique_users"], "Unexpected number of actors"
    assert set(df["provider_suspicious"].dropna().unique()).issubset({0, 1}), "Invalid provider_suspicious values"
    assert int(df["provider_suspicious"].sum()) == manifest["provider_suspicious_positive"], (
        "Unexpected number of provider_suspicious = 1 events"
    )
    assert "history_available" not in df.columns, "history_available must not be released"

    expected_hash = manifest["files"][PUBLIC_FILE.name]["sha256"]
    actual_hash = sha256_file(PUBLIC_FILE)
    assert actual_hash == expected_hash, "Public CSV SHA-256 does not match manifest"

    # Prior history is defined as prior_event_count > 0; one first event per actor.
    first_events = df["prior_event_count"] == 0
    assert first_events.sum() == manifest["unique_users"], "Expected exactly one first observed event per actor"
    assert df.loc[first_events, "hours_since_last_login"].isna().all(), (
        "hours_since_last_login must be empty on first observed events"
    )
    assert not (first_events & (df["country_changed"] == 1)).any(), (
        "country_changed cannot be 1 on a first observed event"
    )

    print(
        f"HEIAuthRisk v1 public release validation passed: "
        f"{len(df)} events, {df.shape[1]} attributes, {df['actor_pseudo_id'].nunique()} actors."
    )


if __name__ == "__main__":
    main()
