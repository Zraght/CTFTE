"""T1110 - Brute Force / Password Spraying from a single source IP."""
from __future__ import annotations

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import Severity
from ctfte.detection.history import epoch_seconds
from ctfte.detection.rules.base import Rule, burst_episodes
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection


class BruteForceRule(Rule):
    rule_id = "R-T1110-001"
    name = "Authentication failure burst from one source"
    technique_id = "T1110"
    description = (
        "Many failed authentications from one source IP inside a short window. Reported as password "
        "spraying when the failures target several distinct accounts."
    )

    def evaluate(self, df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig) -> list[Detection]:
        fails = df[df["is_auth_fail"] & df["source_ip"].notna()]
        out: list[Detection] = []
        for ip, g in fails.groupby("source_ip"):
            ts = epoch_seconds(g["timestamp"])
            for lo, hi, first_hit in burst_episodes(ts, cfg.brute_force_window_s, cfg.brute_force_min_failures):
                ep = g.iloc[lo : hi + 1]
                users = sorted(ep["user_name"].unique())
                spray = len(users) >= cfg.spray_min_distinct_users
                n = len(ep)
                if spray:
                    name, sev, conf, kind = f"Password spraying from {ip}", Severity.HIGH, 0.70, "password_spraying"
                else:
                    sev = Severity.HIGH if n >= 3 * cfg.brute_force_min_failures else Severity.MEDIUM
                    name, conf, kind = f"Brute-force authentication failures from {ip}", 0.60, "brute_force"
                out.append(
                    self.build(
                        ep, name=name, severity=sev, confidence=conf, entity_key=f"ip:{ip}", users=users, ips=[str(ip)],
                        trigger_time=g.iloc[first_hit]["timestamp"].to_pydatetime(),
                        description=f"{n} failed logins from {ip} against {len(users)} account(s) within the burst.",
                        conditions={
                            "window_seconds": cfg.brute_force_window_s, "threshold_failures": cfg.brute_force_min_failures,
                            "observed_failures": n, "distinct_accounts": len(users),
                            "spray_distinct_accounts_threshold": cfg.spray_min_distinct_users,
                        },
                        extra={"kind": kind},
                    )
                )
        return out
