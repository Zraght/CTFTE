"""Pure detection pipeline: events frame -> rule detections + ML signals + fused alerts (no I/O)."""
from __future__ import annotations

from dataclasses import dataclass, field

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.detection.engine import RuleEngine
from ctfte.detection.history import prepare_frame
from ctfte.detection.hybrid import fuse, make_ml_signals
from ctfte.detection.ml.anomaly import AnomalyModel, train_anomaly_model
from ctfte.detection.ml.features import build_unit_features
from ctfte.detection.ml.reference import BehaviorReference
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection


@dataclass
class PipelineResult:
    rule_detections: list[Detection] = field(default_factory=list)
    ml_signals: list[Detection] = field(default_factory=list)
    all_detections: list[Detection] = field(default_factory=list)
    scored_units: pd.DataFrame | None = None

    @property
    def alerts(self) -> list[Detection]:
        return [d for d in self.all_detections if d.is_alert]


def run_detection(
    df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig, model: AnomalyModel | None = None,
    engine: RuleEngine | None = None,
) -> PipelineResult:
    if df.empty:
        return PipelineResult()
    prepared = prepare_frame(df, cfg)
    rule_dets = (engine or RuleEngine()).run(prepared, ctx, cfg)
    ml_signals: list[Detection] = []
    scored = None
    if model is not None:
        scored = build_unit_features(prepared, ctx, cfg, model.reference)  # legacy models carry no reference
        if not scored.empty:
            scored["anomaly_score"] = model.score(scored)
            ml_signals = make_ml_signals(scored, model, cfg)
    fused = fuse(rule_dets, ml_signals, scored, ctx, cfg, model_present=model is not None)
    return PipelineResult(rule_dets, ml_signals, fused, scored)


def training_features(df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig) -> pd.DataFrame:
    return build_unit_features(prepare_frame(df, cfg), ctx, cfg)


def train_from_frame(
    df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig, *, seed: int | None = None, feature_set: str | None = None,
    n_estimators: int | None = None, max_samples: int | None = None,
) -> AnomalyModel:
    """Train on a benign baseline frame. The only place where train-time features are built, so that the
    leave-one-bucket-out rule can never be forgotten: the reference is fitted on ``df`` and the training
    features exclude each bucket's own events."""
    fset = feature_set or cfg.ml_feature_set
    prepared = prepare_frame(df, cfg)
    if fset == "legacy":
        feats, ref = build_unit_features(prepared, ctx, cfg), None
    else:
        ref = BehaviorReference.fit(prepared, cfg.bucket_minutes)
        feats = build_unit_features(prepared, ctx, cfg, ref, loo=True)
    return train_anomaly_model(
        feats, seed=cfg.ml_seed if seed is None else seed, feature_set=fset, reference=ref,
        n_estimators=n_estimators or cfg.ml_n_estimators, max_samples=max_samples or cfg.ml_max_samples,
    )
