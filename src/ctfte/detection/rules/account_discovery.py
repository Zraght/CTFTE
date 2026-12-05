"""T1087 - Account Discovery: bursts of identity enumeration API calls."""
from __future__ import annotations

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import DISCOVERY_ACTIONS, Severity
from ctfte.detection.history import epoch_seconds
from ctfte.detection.rules.base import Rule, burst_episodes, top_value
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection


class AccountDiscoveryRule(Rule):
    rule_id = "R-T1087-001"
    name = "Account / role enumeration burst"
    technique_id = "T1087"
    description = "Many identity-listing API calls with several distinct actions by one principal in a short window."

    def evaluate(self, df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig) -> list[Detection]:
        disc = df[df["event_action"].isin(DISCOVERY_ACTIONS) & df["event_outcome"].eq("success")]
        out: list[Detection] = []
        for user, g in disc.groupby("user_name"):
            ts = epoch_seconds(g["timestamp"])
            for lo, hi, first_hit in burst_episodes(ts, cfg.discovery_window_s, cfg.discovery_min_calls):
                ep = g.iloc[lo : hi + 1]
                actions = sorted(ep["event_action"].unique())
                if len(actions) < cfg.discovery_min_distinct_actions:
                    continue
                n = len(ep)
                ip = top_value(ep["source_ip"])
                out.append(
                    self.build(
                        ep, name=f"Account enumeration by {user} ({n} calls)",
                        severity=Severity.HIGH if n >= 3 * cfg.discovery_min_calls else Severity.MEDIUM,
                        confidence=0.60, entity_key=f"user:{user}", users=[str(user)], ips=[ip] if ip else [],
                        trigger_time=g.iloc[first_hit]["timestamp"].to_pydatetime(),
                        description=f"{n} identity-listing calls using {len(actions)} distinct actions.",
                        conditions={
                            "window_seconds": cfg.discovery_window_s, "threshold_calls": cfg.discovery_min_calls,
                            "observed_calls": n, "distinct_actions": actions,
                            "min_distinct_actions": cfg.discovery_min_distinct_actions,
                        },
                    )
                )
        return out
