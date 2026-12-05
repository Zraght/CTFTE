"""T1567 (volume heuristic) - bulk data egress from cloud storage."""
from __future__ import annotations

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import STORAGE_DOWNLOAD_ACTIONS, Severity
from ctfte.detection.history import epoch_seconds
from ctfte.detection.rules.base import Rule, burst_episodes, top_value
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection


class ExfiltrationRule(Rule):
    rule_id = "R-T1567-001"
    name = "Bulk data download from cloud storage"
    technique_id = "T1567"
    description = (
        "A principal downloads an unusually large volume of objects in a short window. This is a volume "
        "proxy for exfiltration: the engine has no visibility of the destination web service (needs network/DLP "
        "telemetry), so it cannot confirm T1567 on its own."
    )

    def evaluate(self, df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig) -> list[Detection]:
        dl = df[df["event_action"].isin(STORAGE_DOWNLOAD_ACTIONS) & df["event_outcome"].eq("success")]
        out: list[Detection] = []
        for user, g in dl.groupby("user_name"):
            ts = epoch_seconds(g["timestamp"])
            weights = g["bytes_out"].to_numpy(dtype=float)
            for lo, hi, first_hit in burst_episodes(ts, cfg.exfil_window_s, cfg.exfil_min_bytes, weights):
                ep = g.iloc[lo : hi + 1]
                if len(ep) < cfg.exfil_min_objects:
                    continue
                total = int(ep["bytes_out"].sum())
                ip = top_value(ep["source_ip"])
                conf = 0.70 - (0.10 if ctx.is_trusted_ip(ip) else 0.0)
                out.append(
                    self.build(
                        ep, name=f"Bulk download by {user}: {total / 1024**2:.0f} MiB in {len(ep)} objects",
                        severity=Severity.HIGH, confidence=conf, entity_key=f"user:{user}", users=[str(user)],
                        ips=[ip] if ip else [], trigger_time=g.iloc[first_hit]["timestamp"].to_pydatetime(),
                        description="Download volume and object count exceeded thresholds inside the window.",
                        conditions={
                            "window_seconds": cfg.exfil_window_s, "threshold_bytes": cfg.exfil_min_bytes,
                            "observed_bytes": total, "threshold_objects": cfg.exfil_min_objects, "observed_objects": len(ep),
                            "source_ip_trusted": ctx.is_trusted_ip(ip),
                        },
                    )
                )
        return out
