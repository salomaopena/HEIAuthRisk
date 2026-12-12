"""Actor-level (UEBA) analysis of behaviours associated with provider-flagged logins.

Two views, run on the public release by default or on the restricted schema
(python actor_behavior_analysis.py <csv> <output folder>):

1. Between actors: actors with and without any flagged login, compared inside
   strata of activity volume (more events give more chances of being flagged).
2. Within actors: for the same account, is a behaviour more frequent in the
   flagged logins than in the unflagged ones? Mantel-Haenszel odds ratio with one
   stratum per actor and Robins-Breslow-Greenland 95% confidence interval.
   Only actors with both kinds of login, and with variation in the behaviour,
   contribute. The first observed event of each actor is excluded, because every
   category is new there by construction.

Results are associations with the provider's flag.
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd

BASE = Path(__file__).resolve().parents[1]
DATA = BASE / "data" / "HEIAuthRisk_public_v1.csv"
OUT = BASE / "data" / "actor_behavior_outputs"
if len(sys.argv) == 3:
    DATA, OUT = Path(sys.argv[1]), Path(sys.argv[2])

ACTOR = "actor_pseudo_id"
LABEL = "provider_suspicious"


def behaviour_flags(df: pd.DataFrame) -> dict[str, pd.Series]:
    gap = df["hours_since_last_login"]
    # Displacement from the previous login: exact values if the restricted
    # columns are present, otherwise the public bands (same thresholds).
    if "travel_distance_km" in df.columns:
        km, speed = df["travel_distance_km"], df["travel_speed_kmh"]
        far = (km > 100).astype(float).where(km.notna())
        fast = (speed > 900).astype(float).where(speed.notna())
    else:
        km, speed = df["travel_distance_band"], df["min_travel_speed_band"]
        far = (km >= 2).astype(float).where(km.notna())
        fast = (speed >= 3).astype(float).where(speed.notna())
    return {
        "new_network": df["is_new_ip"],
        "network_changed": df["ip_changed"],
        "new_challenge": df["is_new_challenge"],
        "challenge_changed": df["challenge_changed"],
        "new_login_type": df["is_new_login_type"],
        "login_type_changed": df["login_type_changed"],
        "country_changed": df["country_changed"],
        "moved_over_100_km": far,
        "speed_over_900_kmh": fast,
        "return_after_30_days": (gap >= 720).astype(float).where(gap.notna()),
        "second_login_same_clock_hour": (gap < 1).astype(float).where(gap.notna()),
        "weekend_utc": df["is_weekend"],
    }


def mantel_haenszel(actor: pd.Series, exposed: pd.Series, flagged: pd.Series) -> dict:
    """Odds ratio of being flagged when the behaviour is present, one stratum per key.

    The "actors" column counts informative strata (actor-months in one subset).
    """
    t = pd.DataFrame({"actor": actor, "x": exposed, "y": flagged}).dropna()
    t["a"] = ((t.x == 1) & (t.y == 1)).astype(int)
    t["b"] = ((t.x == 1) & (t.y == 0)).astype(int)
    t["c"] = ((t.x == 0) & (t.y == 1)).astype(int)
    t["d"] = ((t.x == 0) & (t.y == 0)).astype(int)
    s = t.groupby("actor")[["a", "b", "c", "d"]].sum()
    n = s.sum(axis=1)
    # informative strata: both outcomes and both behaviour states present
    keep = (
        (s.a + s.c > 0) & (s.b + s.d > 0) & (s.a + s.b > 0) & (s.c + s.d > 0)
    )
    s, n = s[keep], n[keep]
    r, q = s.a * s.d / n, s.b * s.c / n
    p, w = (s.a + s.d) / n, (s.b + s.c) / n
    R, Q = r.sum(), q.sum()
    odds_ratio = R / Q
    var = (
        (p * r).sum() / (2 * R**2)
        + (p * q + w * r).sum() / (2 * R * Q)
        + (w * q).sum() / (2 * Q**2)
    )
    half = 1.96 * np.sqrt(var)
    return {
        "actors": int(keep.sum()),
        "odds_ratio": odds_ratio,
        "ci_low": np.exp(np.log(odds_ratio) - half),
        "ci_high": np.exp(np.log(odds_ratio) + half),
    }


def crude_odds_ratio(exposed: pd.Series, flagged: pd.Series) -> float:
    t = pd.DataFrame({"x": exposed, "y": flagged}).dropna()
    a = ((t.x == 1) & (t.y == 1)).sum()
    b = ((t.x == 1) & (t.y == 0)).sum()
    c = ((t.x == 0) & (t.y == 1)).sum()
    d = ((t.x == 0) & (t.y == 0)).sum()
    return (a * d) / (b * c)


def within_actor(df: pd.DataFrame) -> pd.DataFrame:
    later = df[df["prior_event_count"] > 0]
    size = df.groupby(ACTOR).size()
    heavy = set(size.sort_values(ascending=False).head(int(len(size) * 0.01)).index)
    subsets = {
        "all_later_events": later,
        "without_exchange": later[later["login_type"] != "exchange"],
        "without_top_1pct_actors": later[~later[ACTOR].isin(heavy)],
        "history_of_1_to_4": later[later["prior_event_count"] <= 4],
        "history_of_5_or_more": later[later["prior_event_count"] >= 5],
        # same comparison, but only between logins of one actor in one month
        "same_actor_and_month": later,
    }
    rows = []
    for subset, part in subsets.items():
        stratum = part[ACTOR]
        if subset == "same_actor_and_month":
            stratum = part[ACTOR] + "|" + part["event_time_hour_utc"].str[:7]
        for name, x in behaviour_flags(part).items():
            rows.append(
                {
                    "subset": subset,
                    "behaviour": name,
                    "crude_odds_ratio": crude_odds_ratio(x, part[LABEL]),
                    **mantel_haenszel(stratum, x, part[LABEL]),
                }
            )
    return pd.DataFrame(rows)


def actor_profiles(df: pd.DataFrame) -> pd.DataFrame:
    later = df[df["prior_event_count"] > 0]
    profile = df.groupby(ACTOR).agg(
        events=(LABEL, "size"),
        flagged=(LABEL, "sum"),
        networks=("actor_network_id", "nunique"),
        countries=("ip_country", "nunique"),
        login_types=("login_type", "nunique"),
        challenges=("login_challenge_method", "nunique"),
        weekend_share=("is_weekend", "mean"),
    )
    profile["new_network_rate"] = later.groupby(ACTOR)["is_new_ip"].mean()
    profile["median_hours_between_logins"] = later.groupby(ACTOR)[
        "hours_since_last_login"
    ].median()
    return profile


def between_actors(profile: pd.DataFrame) -> pd.DataFrame:
    p = profile[profile["events"] > 1].copy()
    p["stratum"] = pd.cut(
        p["events"],
        [1, 2, 3, 4, 9, 49, np.inf],
        labels=["2", "3", "4", "5-9", "10-49", "50+"],
    )
    p["group"] = np.where(p["flagged"] > 0, "ever_flagged", "never_flagged")
    for col in ("networks", "countries", "login_types", "challenges"):
        p[f"more_than_one_{col}"] = (p[col] > 1).astype(int)
    measures = [c for c in p.columns if c.startswith("more_than_one_")] + [
        "new_network_rate",
        "weekend_share",
    ]
    out = p.groupby(["stratum", "group"], observed=True)[measures].mean()
    out.insert(0, "actors", p.groupby(["stratum", "group"], observed=True).size())
    out["median_hours_between_logins"] = p.groupby(
        ["stratum", "group"], observed=True
    )["median_hours_between_logins"].median()
    return out.reset_index()


def main() -> None:
    df = pd.read_csv(DATA)
    OUT.mkdir(parents=True, exist_ok=True)

    profile = actor_profiles(df)
    within = within_actor(df)
    between = between_actors(profile)
    within.to_csv(OUT / "within_actor_odds_ratios.csv", index=False)
    between.to_csv(OUT / "between_actor_profiles.csv", index=False)

    ever = profile["flagged"] > 0
    mixed = ever & (profile["flagged"] < profile["events"])
    pd.set_option("display.width", 200)
    print(f"actors={len(profile)} ever_flagged={ever.sum()} mixed={mixed.sum()}")
    print(within.round(3).to_string(index=False))
    print(between.round(3).to_string(index=False))


if __name__ == "__main__":
    main()
