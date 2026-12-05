"""Deterministic rule engine."""
from __future__ import annotations

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.detection.contextualize import contextualize_service_accounts
from ctfte.detection.rules import default_rules
from ctfte.detection.rules.base import Rule
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection


class RuleEngine:
    def __init__(self, rules: list[Rule] | None = None) -> None:
        self.rules = rules or default_rules()

    def run(self, df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig) -> list[Detection]:
        if df.empty:
            return []
        out: list[Detection] = []
        for rule in self.rules:
            out.extend(rule.evaluate(df, ctx, cfg))
        contextualize_service_accounts(out, df, ctx, cfg)
        return sorted(out, key=lambda d: (d.first_seen, d.rule_id or ""))
