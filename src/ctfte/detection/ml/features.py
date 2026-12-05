"""Per (user, time-bucket) behavioural features for anomaly detection.

Two layers:

* the 19 original *volumetric* features (always computed, so legacy models keep working);
* behavioural features (rarity, novelty, sequence, temporal shape, change vs history, trailing-hour
  context) computed against a train-only :class:`~ctfte.detection.ml.reference.BehaviorReference`
  when one is supplied. See docs/ml-methodology.md.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import DISCOVERY_ACTIONS, PRIVILEGE_ACTION_SEVERITY, STORAGE_DOWNLOAD_ACTIONS
from ctfte.detection.ml.reference import BehaviorReference, event_columns
from ctfte.domain.context import EntityContext

FEATURE_NAMES: list[str] = [
    "n_events", "n_auth_fail", "n_auth_success", "fail_ratio", "n_distinct_ips", "n_distinct_actions",
    "n_distinct_services", "n_discovery", "n_priv_changes", "n_downloads", "log_bytes", "n_errors",
    "n_new_ip", "n_new_country", "n_distinct_targets", "n_no_mfa", "off_hours", "is_service", "is_privileged",
]
# ---- behavioural feature groups ------------------------------------------------------------------
# NOTE: novelty is expressed as continuous surprise (-log smoothed probability), not as 0/1 counters. An
# Isolation Forest cannot split a feature that is constant in the training data, so a "never seen" counter
# that is always 0 in training would be invisible to it, whereas a surprise value has variance in training.
NOVELTY_FEATURES: list[str] = [
    "n_unseen_actions", "frac_unseen_events", "max_action_surprise", "mean_action_surprise", "max_pop_rarity",
    "max_service_surprise", "max_resource_surprise", "max_target_surprise", "max_ip_surprise", "max_country_surprise",
    "max_attr_surprise",  # the single most surprising of the five attributes above: concentrates the novelty signal
]
SEQUENCE_FEATURES: list[str] = ["max_bigram_surprise", "mean_bigram_surprise", "n_unseen_bigrams"]
TEMPORAL_FEATURES: list[str] = ["gap_mean_log", "gap_min_log", "gap_cv", "span_log", "hour_surprise"]
CHANGE_FEATURES: list[str] = ["volume_z", "novel_share"]
CONTEXT_FEATURES: list[str] = [  # trailing 60 minutes ending at the end of the bucket (causal)
    "h_log_events", "h_distinct_actions", "h_unseen_actions", "h_discovery", "h_priv_changes", "h_novel_share",
    "h_max_resource_surprise",
]
# Compact set: ONE summary per behavioural family plus two volumes. An Isolation Forest picks features at
# random at every split, so with ~50 features an anomaly that is extreme in only one or two of them is
# diluted; a small set keeps each family's share of splits meaningful.
COMPACT_FEATURES: list[str] = [
    "max_attr_surprise", "max_action_surprise", "max_bigram_surprise", "hour_surprise", "volume_z", "gap_mean_log",
    "log_bytes", "n_events",
]
COMPACT_CONTEXT: list[str] = ["h_unseen_actions", "h_distinct_actions", "h_novel_share"]
BEHAVIOR_FEATURES: list[str] = NOVELTY_FEATURES + SEQUENCE_FEATURES + TEMPORAL_FEATURES + CHANGE_FEATURES
FEATURE_SETS: dict[str, list[str]] = {
    "legacy": FEATURE_NAMES,  # the original 19 volumetric features
    "rarity_only": BEHAVIOR_FEATURES,  # ablation: nothing that is purely volumetric
    "behavioral": FEATURE_NAMES + BEHAVIOR_FEATURES,
    "behavioral_ctx": FEATURE_NAMES + BEHAVIOR_FEATURES + CONTEXT_FEATURES,  # + trailing-hour window
    "compact": COMPACT_FEATURES,
    "compact_ctx": COMPACT_FEATURES + COMPACT_CONTEXT,
}
CONTEXT_BUCKETS = 4  # trailing window = this many buckets (4 x 15 min = 60 min)
META_COLUMNS = ["user_name", "bucket_start", "bucket_end", "first_ts", "last_ts", "event_uids", "ips", "services"]


def build_unit_features(
    d: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig, reference: BehaviorReference | None = None, *,
    loo: bool = False,
) -> pd.DataFrame:
    """`d` must come from history.prepare_frame. Returns one row per (user, bucket).

    Without ``reference`` only the 19 volumetric features are returned (legacy behaviour). With a
    reference the behavioural columns are added; ``loo=True`` must be used ONLY for the frame the
    reference was fitted on (training), see reference.py.
    """
    if d.empty:
        return pd.DataFrame(columns=META_COLUMNS + FEATURE_NAMES)
    w = pd.DataFrame(
        {
            "user_name": d["user_name"],
            "bucket_start": d["timestamp"].dt.floor(f"{cfg.bucket_minutes}min"),
            "timestamp": d["timestamp"],
            "event_uid": d["event_uid"],
            "source_ip": d["source_ip"],
            "event_action": d["event_action"],
            "cloud_service": d["cloud_service"],
            "target_user": d["target_user"],
            "auth_fail": d["is_auth_fail"],
            "auth_success": d["is_auth_success"],
            "is_discovery": d["event_action"].isin(DISCOVERY_ACTIONS),
            "is_priv": d["event_action"].isin(PRIVILEGE_ACTION_SEVERITY.keys()),
            "is_download": d["event_action"].isin(STORAGE_DOWNLOAD_ACTIONS),
            "is_error": d["event_outcome"].eq("failure") & ~d["is_auth"],
            "bytes_out": d["bytes_out"].fillna(0).astype(float),
            "new_ip": d["new_ip_flag"],
            "new_country": d["new_country_flag"],
            "no_mfa": d["is_auth_success"] & d["mfa_used"].eq(False),
        }
    )
    g = w.groupby(["user_name", "bucket_start"], sort=True)
    f = g.agg(
        n_events=("event_uid", "size"),
        n_auth_fail=("auth_fail", "sum"),
        n_auth_success=("auth_success", "sum"),
        n_distinct_ips=("source_ip", "nunique"),
        n_distinct_actions=("event_action", "nunique"),
        n_distinct_services=("cloud_service", "nunique"),
        n_discovery=("is_discovery", "sum"),
        n_priv_changes=("is_priv", "sum"),
        n_downloads=("is_download", "sum"),
        bytes_out=("bytes_out", "sum"),
        n_errors=("is_error", "sum"),
        n_new_ip=("new_ip", "sum"),
        n_new_country=("new_country", "sum"),
        n_distinct_targets=("target_user", "nunique"),
        n_no_mfa=("no_mfa", "sum"),
        first_ts=("timestamp", "min"),
        last_ts=("timestamp", "max"),
        event_uids=("event_uid", list),
        ips=("source_ip", list),
        services=("cloud_service", list),
    ).reset_index()
    f["ips"] = f["ips"].map(lambda xs: sorted({x for x in xs if isinstance(x, str)}))
    f["services"] = f["services"].map(lambda xs: sorted({x for x in xs if isinstance(x, str)}))
    f["fail_ratio"] = f["n_auth_fail"] / np.maximum(f["n_auth_fail"] + f["n_auth_success"], 1)
    f["log_bytes"] = np.log1p(f["bytes_out"])
    hour = f["bucket_start"].dt.hour
    f["off_hours"] = (~hour.between(cfg.business_hours_start, cfg.business_hours_end - 1)).astype(int)
    f["is_service"] = f["user_name"].map(lambda u: int(ctx.is_service(str(u))))
    f["is_privileged"] = f["user_name"].map(lambda u: int(ctx.is_privileged(str(u))))
    f["bucket_end"] = f["bucket_start"] + pd.Timedelta(minutes=cfg.bucket_minutes)
    f[FEATURE_NAMES] = f[FEATURE_NAMES].astype(float)
    if reference is None:
        return f[META_COLUMNS + FEATURE_NAMES]
    extra = _behavior_features(d, f, reference, cfg, loo)
    f = f.merge(extra, on=["user_name", "bucket_start"], how="left", validate="one_to_one")
    all_extra = BEHAVIOR_FEATURES + CONTEXT_FEATURES
    f[all_extra] = f[all_extra].fillna(0.0).astype(float)
    return f[META_COLUMNS + FEATURE_NAMES + all_extra]


def _behavior_features(
    d: pd.DataFrame, f: pd.DataFrame, ref: BehaviorReference, cfg: DetectionConfig, loo: bool
) -> pd.DataFrame:
    ev = event_columns(d, cfg.bucket_minutes)
    st = ref.event_stats(ev, loo=loo)
    e = pd.concat([ev, st], axis=1)
    e["tok_unseen"] = e["tok"].where(e["unseen_tok"])
    prev_bucket = e.groupby("user")["bucket_start"].shift(1)
    e["gap_in"] = e["gap_s"].where(prev_bucket == e["bucket_start"])
    e["tsec"] = e["ts"].astype("int64") / 1e9
    g = e.groupby(["user", "bucket_start"], sort=True)
    out = g.agg(
        n_unseen_actions=("tok_unseen", "nunique"), frac_unseen_events=("unseen_tok", "mean"),
        max_action_surprise=("act_surprise", "max"), mean_action_surprise=("act_surprise", "mean"),
        max_pop_rarity=("pop_rarity", "max"), max_service_surprise=("service_surprise", "max"),
        max_resource_surprise=("root_surprise", "max"), max_target_surprise=("target_surprise", "max"),
        max_ip_surprise=("ip_surprise", "max"), max_country_surprise=("country_surprise", "max"),
        max_bigram_surprise=("bigram_surprise", "max"), mean_bigram_surprise=("bigram_surprise", "mean"),
        n_unseen_bigrams=("unseen_bigram", "sum"), hour_surprise=("hour_surprise", "mean"),
        novel_share=("any_novel", "mean"), gap_mean=("gap_in", "mean"), gap_min=("gap_in", "min"), gap_std=("gap_in", "std"),
        t_first=("tsec", "min"), t_last=("tsec", "max"), n_events=("tok", "size"),
    ).reset_index().rename(columns={"user": "user_name"})
    width = cfg.bucket_minutes * 60.0
    out["max_attr_surprise"] = out[
        ["max_service_surprise", "max_resource_surprise", "max_target_surprise", "max_ip_surprise", "max_country_surprise"]
    ].max(axis=1)
    out["gap_mean_log"] = np.log1p(out["gap_mean"].fillna(width))
    out["gap_min_log"] = np.log1p(out["gap_min"].fillna(width))
    out["gap_cv"] = (out["gap_std"].fillna(0.0) / (out["gap_mean"].fillna(width) + 1.0)).clip(0, 10)
    out["span_log"] = np.log1p(out["t_last"] - out["t_first"])
    out["volume_z"] = ref.volume_z(out["user_name"], out["n_events"], loo=loo)
    ctxf = _context_features(e, cfg)
    out = out.merge(ctxf, on=["user_name", "bucket_start"], how="left")
    keep = ["user_name", "bucket_start"] + BEHAVIOR_FEATURES + CONTEXT_FEATURES
    return out[keep]


def _context_features(e: pd.DataFrame, cfg: DetectionConfig) -> pd.DataFrame:
    """Complementary longer window: the same behaviour measured over the trailing hour (never the future)."""
    action = e["tok"].str.split(":").str[0]
    e = e.assign(is_disc=action.isin(DISCOVERY_ACTIONS), is_priv=action.isin(PRIVILEGE_ACTION_SEVERITY.keys()))
    width = pd.Timedelta(minutes=cfg.bucket_minutes)
    rows = []
    for user, g in e.groupby("user", sort=False):
        starts = g["bucket_start"].to_numpy()
        for b in np.unique(starts):
            lo = np.searchsorted(starts, b - (CONTEXT_BUCKETS - 1) * width.to_timedelta64(), side="left")
            hi = np.searchsorted(starts, b, side="right")
            w = g.iloc[lo:hi]
            rows.append(
                (
                    user, pd.Timestamp(b), float(np.log1p(len(w))), float(w["tok"].nunique()), float(w["tok_unseen"].nunique()),
                    float(w["is_disc"].sum()), float(w["is_priv"].sum()), float(w["any_novel"].mean()), float(w["root_surprise"].max()),
                )
            )
    cols = ["user_name", "bucket_start", *CONTEXT_FEATURES]
    out = pd.DataFrame(rows, columns=cols)
    out["bucket_start"] = pd.to_datetime(out["bucket_start"], utc=True)
    return out
