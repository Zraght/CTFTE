"""Frame preparation shared by rules and ML: ordering, boolean flags and per-user history flags."""
from __future__ import annotations

import numpy as np
import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import EventCategory, Outcome

_EPOCH = pd.Timestamp("1970-01-01", tz="UTC")


def epoch_seconds(series: pd.Series) -> np.ndarray:
    return (series - _EPOCH).dt.total_seconds().to_numpy(dtype=float)


def prepare_frame(df: pd.DataFrame, cfg: DetectionConfig) -> pd.DataFrame:
    """Return a time-ordered copy with helper columns. Idempotent."""
    d = df.sort_values(["timestamp", "event_uid"], kind="mergesort").reset_index(drop=True)
    d["is_auth"] = d["event_category"].eq(EventCategory.AUTHENTICATION.value)
    d["is_auth_fail"] = d["is_auth"] & d["event_outcome"].eq(Outcome.FAILURE.value)
    d["is_auth_success"] = d["is_auth"] & d["event_outcome"].eq(Outcome.SUCCESS.value)
    d["new_ip_flag"] = False
    d["new_country_flag"] = False
    mask = d["is_auth_success"] & d["source_ip"].notna()
    s = d.loc[mask]
    if not s.empty:
        prior = s.groupby("user_name").cumcount()
        first_ip = ~s.duplicated(subset=["user_name", "source_ip"])
        d.loc[s.index, "new_ip_flag"] = (first_ip & (prior >= cfg.new_login_min_history)).to_numpy()
        sc = s[s["source_country"].notna()]
        if not sc.empty:
            first_c = ~sc.duplicated(subset=["user_name", "source_country"])
            d.loc[sc.index, "new_country_flag"] = (first_c & (prior.loc[sc.index] >= cfg.new_login_min_history)).to_numpy()
    return d
