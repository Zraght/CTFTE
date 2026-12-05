"""Train-only behavioural reference used by the rarity / novelty / sequence features.

``BehaviorReference.fit`` summarises the *training* frame only (per-identity action, service, resource,
target, origin and hour counts; population action and transition counts). Scoring then asks "how
surprising is this event given what was seen during training?".

Leakage control
---------------
* Statistics are fitted on the training frame and frozen: events of the scored period never update them.
* When the model is trained, the features of a training bucket are computed with the bucket's *own*
  events removed from the counts (leave-one-bucket-out). Otherwise every training event would be
  "seen" by construction and the model would learn that novelty never occurs.
* Nothing here looks at labels.

The object is a plain container of ``dict[str, int]``; it is stored inside the (signed) model artifact.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

SEQUENCE_GAP = pd.Timedelta(minutes=30)  # a larger pause starts a new action sequence
START = "<START>"
SEP = "\x1f"
ALPHA = 0.5  # additive smoothing for rarity (Lidstone)


def action_token(action: pd.Series, outcome: pd.Series) -> pd.Series:
    """An action together with its outcome: a failed login is not the same behaviour as a successful one."""
    return action.astype(str) + ":" + outcome.astype(str)


def resource_root(resource: pd.Series) -> pd.Series:
    """Bucket / application level of a resource (object keys are too fine-grained to be a useful vocabulary)."""
    # element-wise on purpose: an all-null column has no string dtype and would break the .str accessor
    return resource.map(lambda v: v.split("/", 1)[0] if isinstance(v, str) else None).astype(object)


def _key(*cols: pd.Series) -> pd.Series:
    out = cols[0].astype(str)
    for c in cols[1:]:
        out = out + SEP + c.astype(str)
    return out


def event_columns(d: pd.DataFrame, bucket_minutes: int) -> pd.DataFrame:
    """Normalised per-event view (sorted by identity and time) with sequence context."""
    ev = pd.DataFrame(
        {
            "user": d["user_name"].astype(str).to_numpy(), "ts": d["timestamp"].to_numpy(),
            "tok": action_token(d["event_action"], d["event_outcome"]).to_numpy(),
            "service": d["cloud_service"].astype(str).to_numpy(),
            "ip": d["source_ip"].to_numpy(), "country": d["source_country"].to_numpy(),
            "root": resource_root(d["target_resource"]).to_numpy(), "target": d["target_user"].to_numpy(),
            "uid": d["event_uid"].to_numpy(),
        }
    )
    ev["ts"] = pd.to_datetime(ev["ts"], utc=True)
    ev = ev.sort_values(["user", "ts", "uid"], kind="mergesort").reset_index(drop=True)
    ev["bucket_start"] = ev["ts"].dt.floor(f"{bucket_minutes}min")
    prev_tok = ev.groupby("user")["tok"].shift(1)
    gap = ev["ts"] - ev.groupby("user")["ts"].shift(1)
    ev["prev"] = prev_tok.where(gap <= SEQUENCE_GAP, START).fillna(START)
    ev["gap_s"] = gap.dt.total_seconds()
    ev["hour"] = ev["ts"].dt.hour
    return ev


@dataclass
class BehaviorReference:
    """Frozen statistics of the training period."""

    user_total: dict[str, int] = field(default_factory=dict)
    user_tok: dict[str, int] = field(default_factory=dict)
    user_service: dict[str, int] = field(default_factory=dict)
    user_root: dict[str, int] = field(default_factory=dict)
    user_target: dict[str, int] = field(default_factory=dict)
    user_ip: dict[str, int] = field(default_factory=dict)
    user_country: dict[str, int] = field(default_factory=dict)
    user_hour: dict[str, int] = field(default_factory=dict)
    service_total: dict[str, int] = field(default_factory=dict)
    service_tok: dict[str, int] = field(default_factory=dict)
    prev_total: dict[str, int] = field(default_factory=dict)
    bigram: dict[str, int] = field(default_factory=dict)
    vocabulary: int = 1  # number of distinct action tokens (+1 for unseen)
    n_events: int = 0
    n_users: int = 0
    _attr_totals: dict[str, dict[str, int]] = field(default_factory=dict)  # user -> events carrying the attribute
    _attr_vocab: dict[str, int] = field(default_factory=dict)  # distinct values (+1 for unseen)
    # per-user bucket statistics for "change vs history" features
    user_bucket_stats: dict[str, tuple[float, float, int]] = field(default_factory=dict)  # sum, sumsq, n of log1p(events)

    @classmethod
    def fit(cls, d: pd.DataFrame, bucket_minutes: int = 15) -> BehaviorReference:
        ev = event_columns(d, bucket_minutes)
        has = lambda s: s.notna()  # noqa: E731

        def counts(key: pd.Series) -> dict[str, int]:
            return {str(k): int(v) for k, v in Counter(key.tolist()).items()}

        attr_tot, attr_vocab = {}, {}
        for name, col in (("root", "root"), ("target", "target"), ("ip", "ip"), ("country", "country")):
            sub = ev.loc[has(ev[col])]
            attr_tot[name] = counts(sub["user"])
            attr_vocab[name] = int(sub[col].nunique()) + 1
        per_bucket = np.log1p(ev.groupby(["user", "bucket_start"]).size().rename("n")).reset_index()
        stats = {
            str(u): (float(g["n"].sum()), float((g["n"] ** 2).sum()), int(len(g))) for u, g in per_bucket.groupby("user")
        }
        return cls(
            user_total=counts(ev["user"]), user_tok=counts(_key(ev["user"], ev["tok"])),
            user_service=counts(_key(ev["user"], ev["service"])),
            user_root=counts(_key(ev.loc[has(ev["root"]), "user"], ev.loc[has(ev["root"]), "root"])),
            user_target=counts(_key(ev.loc[has(ev["target"]), "user"], ev.loc[has(ev["target"]), "target"])),
            user_ip=counts(_key(ev.loc[has(ev["ip"]), "user"], ev.loc[has(ev["ip"]), "ip"])),
            user_country=counts(_key(ev.loc[has(ev["country"]), "user"], ev.loc[has(ev["country"]), "country"])),
            user_hour=counts(_key(ev["user"], ev["hour"])),
            service_total=counts(ev["service"]), service_tok=counts(_key(ev["service"], ev["tok"])),
            prev_total=counts(ev["prev"]), bigram=counts(_key(ev["prev"], ev["tok"])),
            vocabulary=int(ev["tok"].nunique()) + 1, n_events=len(ev), n_users=int(ev["user"].nunique()),
            user_bucket_stats=stats, _attr_totals=attr_tot, _attr_vocab=attr_vocab,
        )

    # ---- event-level statistics -------------------------------------------------------------
    def event_stats(self, ev: pd.DataFrame, *, loo: bool) -> pd.DataFrame:
        """Per-event novelty flags and surprise values. ``loo`` removes each bucket's own events (training only)."""
        out = pd.DataFrame(index=ev.index)
        grp_size = ev.groupby(["user", "bucket_start"])["tok"].transform("size")

        def rest(key: pd.Series, table: dict[str, int]) -> np.ndarray:
            cnt = key.map(table).fillna(0).to_numpy(dtype=float)
            if loo:
                cnt = cnt - ev.groupby([key, ev["user"], ev["bucket_start"]])["tok"].transform("size").to_numpy(dtype=float)
            return np.maximum(cnt, 0.0)

        def surprise(cnt: np.ndarray, total: np.ndarray, vocab: float) -> np.ndarray:
            return -np.log((cnt + ALPHA) / (np.maximum(total, 0.0) + ALPHA * vocab))

        k_tok = _key(ev["user"], ev["tok"])
        user_tot = ev["user"].map(self.user_total).fillna(0).to_numpy(dtype=float) - (grp_size.to_numpy(dtype=float) if loo else 0.0)
        c_tok = rest(k_tok, self.user_tok)
        out["unseen_tok"] = c_tok <= 0
        out["act_surprise"] = surprise(c_tok, user_tot, self.vocabulary)

        # population rarity of the operation within its cloud service
        k_st = _key(ev["service"], ev["tok"])
        svc_group = ev.groupby(["service", "user", "bucket_start"])["tok"].transform("size").to_numpy(dtype=float)
        svc_tot = ev["service"].map(self.service_total).fillna(0).to_numpy(dtype=float) - (svc_group if loo else 0.0)
        out["pop_rarity"] = surprise(rest(k_st, self.service_tok), svc_tot, self.vocabulary)

        c_svc = rest(_key(ev["user"], ev["service"]), self.user_service)
        out["unseen_service"] = c_svc <= 0
        out["service_surprise"] = surprise(c_svc, user_tot, float(len(self.service_total) + 1))
        for name, col, table in (("root", "root", self.user_root), ("target", "target", self.user_target),
                                 ("ip", "ip", self.user_ip), ("country", "country", self.user_country)):
            present = ev[col].notna()
            flag = np.zeros(len(ev), dtype=bool)
            surp = np.zeros(len(ev))  # 0 when the attribute is absent: no information, not "novel"
            if present.any():
                sub = ev.loc[present]
                cnt = sub[col].astype(str)
                k = _key(sub["user"], cnt)
                c = k.map(table).fillna(0).to_numpy(dtype=float)
                if loo:
                    c = c - sub.groupby([k, sub["user"], sub["bucket_start"]])["tok"].transform("size").to_numpy(dtype=float)
                flag[present.to_numpy()] = c <= 0
                # denominator = identity's events that carry this attribute (not all events)
                tot_k = sub["user"].map(self._attr_totals[name]).fillna(0).to_numpy(dtype=float)
                if loo:
                    tot_k = tot_k - sub.groupby(["user", "bucket_start"])["tok"].transform("size").to_numpy(dtype=float)
                surp[present.to_numpy()] = surprise(np.maximum(c, 0.0), tot_k, float(self._attr_vocab[name]))
            out[f"unseen_{name}"] = flag
            out[f"{name}_surprise"] = surp

        k_hour = _key(ev["user"], ev["hour"])
        h_cnt = k_hour.map(self.user_hour).fillna(0).to_numpy(dtype=float)
        if loo:
            h_cnt = h_cnt - ev.groupby([k_hour, ev["user"], ev["bucket_start"]])["tok"].transform("size").to_numpy(dtype=float)
        out["hour_surprise"] = surprise(np.maximum(h_cnt, 0.0), user_tot, 24.0)

        k_bg = _key(ev["prev"], ev["tok"])
        bg_cnt = k_bg.map(self.bigram).fillna(0).to_numpy(dtype=float)
        prev_tot = ev["prev"].map(self.prev_total).fillna(0).to_numpy(dtype=float)
        if loo:
            same = ev.groupby([k_bg, ev["user"], ev["bucket_start"]])["tok"].transform("size").to_numpy(dtype=float)
            same_prev = ev.groupby(["prev", ev["user"], ev["bucket_start"]])["tok"].transform("size").to_numpy(dtype=float)
            bg_cnt, prev_tot = bg_cnt - same, prev_tot - same_prev
        bg_cnt = np.maximum(bg_cnt, 0.0)
        out["unseen_bigram"] = bg_cnt <= 0
        out["bigram_surprise"] = surprise(bg_cnt, prev_tot, self.vocabulary)
        out["any_novel"] = out[["unseen_tok", "unseen_service", "unseen_root", "unseen_target", "unseen_ip", "unseen_country"]].any(axis=1)
        return out

    def volume_z(self, users: pd.Series, n_events: pd.Series, *, loo: bool) -> np.ndarray:
        """z-score of log1p(events in bucket) against the identity's own bucket history (0 when unknown)."""
        x = np.log1p(n_events.to_numpy(dtype=float))
        res = np.zeros(len(x))
        for i, (u, xi) in enumerate(zip(users.astype(str), x, strict=True)):
            s, ss, n = self.user_bucket_stats.get(u, (0.0, 0.0, 0))
            if loo:
                s, ss, n = s - xi, ss - xi * xi, n - 1
            if n < 5:  # not enough history to define "usual": neutral instead of inventing a deviation
                continue
            mean = s / n
            var = max(ss / n - mean * mean, 0.0)
            res[i] = float(np.clip((xi - mean) / (np.sqrt(var) + 0.25), -10.0, 10.0))
        return res
