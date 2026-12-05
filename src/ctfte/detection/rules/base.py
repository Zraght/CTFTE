"""Rule interface and shared helpers for deterministic detections."""
from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

import numpy as np
import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import MITRE_CATALOG, Severity
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection, make_detection_key


def burst_episodes(
    ts: np.ndarray, window_s: float, threshold: float, weights: np.ndarray | None = None
) -> list[tuple[int, int, int]]:
    """Find merged index ranges where a rolling window sum reaches `threshold`.

    `ts` must be sorted epoch seconds. Returns (lo, hi, first_hit) inclusive index triples.
    """
    n = len(ts)
    if n == 0:
        return []
    w = np.ones(n) if weights is None else np.asarray(weights, dtype=float)
    cs = np.concatenate([[0.0], np.cumsum(w)])
    starts = np.searchsorted(ts, ts - window_s, side="left")
    sums = cs[np.arange(n) + 1] - cs[starts]
    episodes: list[list[int]] = []
    for i in np.nonzero(sums >= threshold)[0]:
        lo, hi = int(starts[i]), int(i)
        if episodes and lo <= episodes[-1][1]:
            episodes[-1][1] = max(hi, episodes[-1][1])
        else:
            episodes.append([lo, hi, hi])
    return [(a, b, c) for a, b, c in episodes]


def top_value(series: pd.Series) -> str | None:
    s = series.dropna()
    return str(s.value_counts().index[0]) if not s.empty else None


class Rule(ABC):
    rule_id: str
    name: str
    technique_id: str
    description: str

    @abstractmethod
    def evaluate(self, df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig) -> list[Detection]:
        """`df` is a prepared, time-ordered frame (see history.prepare_frame)."""

    def build(
        self, rows: pd.DataFrame, *, name: str, severity: Severity, confidence: float, conditions: dict[str, Any],
        entity_key: str, users: list[str], ips: list[str], description: str,
        trigger_time: datetime | None = None, authorized: bool = False, extra: dict[str, Any] | None = None,
    ) -> Detection:
        uids = rows["event_uid"].tolist()
        first = rows["timestamp"].min().to_pydatetime()
        last = rows["timestamp"].max().to_pydatetime()
        info = MITRE_CATALOG[self.technique_id]
        return Detection(
            detection_key=make_detection_key(self.rule_id, entity_key, uids[0]),
            source="rule", rule_id=self.rule_id, name=name, severity=severity,
            technique_id=self.technique_id, tactic=", ".join(info["tactics"]),
            first_seen=first, last_seen=last, trigger_time=trigger_time or last, event_uids=uids,
            entity_key=entity_key, users=users, ips=ips,
            services=sorted(set(rows["cloud_service"].dropna())), description=description,
            base_confidence=max(0.0, min(confidence, 0.99)), authorized_change=authorized,
            explanation={
                "type": "rule", "rule_id": self.rule_id, "rule_name": self.name, "technique": self.technique_id,
                "conditions_met": conditions, "supporting_event_count": len(uids), **(extra or {}),
            },
        )
