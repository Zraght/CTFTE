"""T1078 - Valid Accounts: success after repeated failures, and logins from anomalous origins."""
from __future__ import annotations

import numpy as np
import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import Severity
from ctfte.detection.history import epoch_seconds
from ctfte.detection.rules.base import Rule
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection


def _is_false(v: object) -> bool:
    return v is False or (isinstance(v, (bool, np.bool_)) and not bool(v))


class ValidAccountsRule(Rule):
    rule_id = "R-T1078-001"
    name = "Suspicious use of a valid account"
    technique_id = "T1078"
    description = (
        "(a) a successful login that follows repeated failures for the same account and source, or "
        "(b) a first-seen source IP for an account with established history, scored by additional "
        "risk points (new country, off-hours, no MFA)."
    )

    def evaluate(self, df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig) -> list[Detection]:
        return self._success_after_failures(df, cfg) + self._anomalous_origin(df, ctx, cfg)

    def _success_after_failures(self, df: pd.DataFrame, cfg: DetectionConfig) -> list[Detection]:
        auth = df[df["is_auth"] & df["source_ip"].notna()]
        out: list[Detection] = []
        window = cfg.success_after_failures_window_s
        for (user, ip), g in auth.groupby(["user_name", "source_ip"]):
            ts = epoch_seconds(g["timestamp"])
            fail = g["is_auth_fail"].to_numpy()
            last_emit = -np.inf
            for j in np.nonzero(g["is_auth_success"].to_numpy())[0]:
                if ts[j] - last_emit < window:
                    continue
                lo = int(np.searchsorted(ts, ts[j] - window, side="left"))
                idx = [k for k in range(lo, j) if fail[k]]
                if len(idx) < cfg.success_after_failures_min:
                    continue
                last_emit = ts[j]
                rows = g.iloc[idx + [int(j)]]
                out.append(
                    self.build(
                        rows, name=f"Successful login for {user} after {len(idx)} failures from {ip}",
                        severity=Severity.HIGH, confidence=0.85, entity_key=f"user:{user}", users=[str(user)], ips=[str(ip)],
                        trigger_time=g.iloc[int(j)]["timestamp"].to_pydatetime(),
                        description="A login succeeded right after repeated failures from the same source: possible credential guessing success.",
                        conditions={
                            "failures_before_success": len(idx), "threshold": cfg.success_after_failures_min,
                            "window_seconds": window,
                        },
                        extra={"subtype": "success_after_failures", "related_techniques": ["T1110"]},
                    )
                )
        return out

    def _anomalous_origin(self, df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig) -> list[Detection]:
        out: list[Detection] = []
        cand = df[df["is_auth_success"] & df["new_ip_flag"]]
        for _, r in cand.iterrows():
            ip = r["source_ip"]
            if ctx.is_trusted_ip(ip):
                continue
            ts = r["timestamp"]
            factors = {"new_source_ip": 1}
            if r["new_country_flag"]:
                factors["new_country"] = 2
            if not (cfg.business_hours_start <= ts.hour < cfg.business_hours_end):
                factors["off_hours_utc"] = 1
            if _is_false(r["mfa_used"]):
                factors["mfa_not_used"] = 1
            points = sum(factors.values())
            if points < cfg.new_login_points_threshold:
                continue
            sev = Severity.HIGH if points >= 5 else Severity.MEDIUM if points == 4 else Severity.LOW
            conf = min(0.90, 0.40 + 0.15 * (points - cfg.new_login_points_threshold))
            user = str(r["user_name"])
            out.append(
                self.build(
                    df.loc[[r.name]], name=f"Login for {user} from a never-seen origin {ip}",
                    severity=sev, confidence=conf, entity_key=f"user:{user}", users=[user], ips=[str(ip)],
                    description="First successful login from this IP for an account with established history, with additional risk factors.",
                    conditions={"risk_points": points, "threshold_points": cfg.new_login_points_threshold, "factors": factors},
                    extra={"subtype": "anomalous_origin"},
                )
            )
        return out
