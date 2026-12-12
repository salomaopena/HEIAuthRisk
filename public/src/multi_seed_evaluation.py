"""Test-set metrics of the Article 1 models over several random seeds.

Same data split, attributes, hyperparameters and threshold rule as
public/notebooks/article1_xgboost_shap.ipynb, repeated for five seeds, because
the recall obtained at the validation-selected threshold varies with the seed.

    python public/src/multi_seed_evaluation.py --schema public \
        --data public/data/HEIAuthRisk_public_v1.csv --out public/data/multi_seed_outputs
    python public/src/multi_seed_evaluation.py --schema restricted \
        --data <restricted CSV> --out <controlled-access folder>

"public" is the replication model (hourly time, travel bands); "restricted" is
the reference model (exact time, travel distance and speed). Both outputs
contain aggregate metrics only.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score, average_precision_score, f1_score, precision_recall_curve,
    precision_score, recall_score, roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

TARGET = "provider_suspicious"
SEEDS = [42, 43, 44, 45, 46]
LEAF_GRID = [1, 2, 5, 10, 20, 50, 100, 200, 500]
CATEGORICAL = ["ip_country", "continent", "login_type", "login_challenge_method"]
NOT_INPUTS = ["event_id", "actor_pseudo_id", "actor_network_id", "event_time_hour_utc", TARGET]
BANDS = ["travel_distance_band", "min_travel_speed_band"]
EXACT_MOBILITY = ["travel_distance_km", "travel_speed_kmh"]
RESTRICTED_NOT_USED = ["event_time", "institution_pseudo_id", "network_pseudo_id",
                       "ip_city", "latitude", "longitude"]


def feature_sets(columns, schema):
    """Attribute lists, with and without mobility, in CSV column order."""
    excluded = set(NOT_INPUTS) | set(RESTRICTED_NOT_USED) | set(BANDS) | set(EXACT_MOBILITY)
    base = [c for c in columns if c not in excluded]
    mobility = BANDS if schema == "public" else EXACT_MOBILITY
    keep = set(base) | set(mobility)
    return {"without_mobility": base, "with_mobility": [c for c in columns if c in keep]}


def split(df):
    """Chronological 70/15/15 split that keeps complete UTC hours together."""
    d = df.sort_values(["event_time_hour_utc", "event_id"], kind="mergesort").reset_index(drop=True)
    hours = d["event_time_hour_utc"]
    a, b = hours[int(len(d) * 0.70)], hours[int(len(d) * 0.85)]
    return d[hours < a], d[(hours >= a) & (hours < b)], d[hours >= b]


def evaluate(parts, features, seed):
    train, valid, test = parts
    categorical = [c for c in features if c in CATEGORICAL]
    numeric = [c for c in features if c not in CATEGORICAL]
    prep = ColumnTransformer([
        ("num", SimpleImputer(strategy="median"), numeric),
        ("cat", Pipeline([("imputer", SimpleImputer(strategy="most_frequent")),
                          ("onehot", OneHotEncoder(handle_unknown="ignore"))]), categorical),
    ], sparse_threshold=1.0)
    X = [prep.fit_transform(train[features]), prep.transform(valid[features]), prep.transform(test[features])]
    y = [p[TARGET].astype(int).to_numpy() for p in parts]

    xgb = XGBClassifier(
        n_estimators=1000, max_depth=6, learning_rate=0.03, min_child_weight=2,
        subsample=0.85, colsample_bytree=0.85, objective="binary:logistic",
        eval_metric="logloss", tree_method="hist",
        scale_pos_weight=(y[0] == 0).sum() / (y[0] == 1).sum(),
        early_stopping_rounds=30, random_state=seed, n_jobs=-1,
    )
    xgb.fit(X[0], y[0], eval_set=[(X[0], y[0]), (X[1], y[1])], verbose=False)

    trees = [DecisionTreeClassifier(max_depth=6, class_weight="balanced",
                                    min_samples_leaf=leaf, random_state=seed).fit(X[0], y[0])
             for leaf in LEAF_GRID]
    tree = max(trees, key=lambda m: average_precision_score(y[1], m.predict_proba(X[1])[:, 1]))

    for name, model in (("Decision Tree", tree), ("XGBoost", xgb)):
        p_valid = model.predict_proba(X[1])[:, 1]
        p_test = model.predict_proba(X[2])[:, 1]
        precision, recall, thresholds = precision_recall_curve(y[1], p_valid)
        f1 = 2 * precision * recall / (precision + recall + 1e-10)
        predicted = p_test >= thresholds[np.argmax(f1[:-1])]
        yield {
            "model": name,
            "ROC-AUC": roc_auc_score(y[2], p_test),
            "PR-AUC": average_precision_score(y[2], p_test),
            "precision": precision_score(y[2], predicted),
            "recall": recall_score(y[2], predicted),
            "F1": f1_score(y[2], predicted),
            "accuracy": accuracy_score(y[2], predicted),
            "flagged_detected": int((predicted & (y[2] == 1)).sum()),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--schema", choices=["public", "restricted"], required=True)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    df = pd.read_csv(args.data, low_memory=False)
    parts = split(df)
    runs = []
    for label, features in feature_sets(df.columns, args.schema).items():
        for seed in SEEDS:
            for row in evaluate(parts, features, seed):
                runs.append({"schema": args.schema, "features": label,
                             "n_features": len(features), "seed": seed, **row})
    runs = pd.DataFrame(runs)
    metrics = runs.columns[5:]
    summary = runs.groupby(["schema", "features", "model"])[list(metrics)].agg(["mean", "std"]).round(4)
    summary.columns = [f"{m}_{s}" for m, s in summary.columns]

    args.out.mkdir(parents=True, exist_ok=True)
    runs.to_csv(args.out / f"multi_seed_runs_{args.schema}.csv", index=False)
    summary.reset_index().to_csv(args.out / f"multi_seed_summary_{args.schema}.csv", index=False)
    print(summary.T.to_string())


if __name__ == "__main__":
    main()
