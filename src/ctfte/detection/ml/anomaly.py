"""Unsupervised anomaly model (Isolation Forest) with percentile-calibrated scores and SHAP explanations."""
from __future__ import annotations

import hmac
import io
import logging
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from ctfte.detection.ml.features import FEATURE_SETS
from ctfte.detection.ml.reference import BehaviorReference
from ctfte.errors import IntegrityViolation
from ctfte.utils import sha256_hex, utcnow

log = logging.getLogger(__name__)
MODEL_FORMAT_VERSION = 2  # 2 adds feature_set + train-only behaviour reference (1 = legacy volumetric model)


@dataclass
class AnomalyModel:
    estimator: IsolationForest
    feature_names: list[str]
    reference_scores: np.ndarray  # sorted raw anomaly scores on the training (baseline) data
    medians: np.ndarray
    stds: np.ndarray
    trained_at: datetime
    n_samples: int
    params: dict[str, Any]
    feature_set: str = "legacy"
    reference: BehaviorReference | None = None  # frozen train-only history (None for legacy models)

    # ---- scoring -----------------------------------------------------------------------
    def _matrix(self, feats: pd.DataFrame) -> np.ndarray:
        return feats[self.feature_names].to_numpy(dtype=float)

    def score(self, feats: pd.DataFrame) -> np.ndarray:
        """Anomaly Score in [0, 1]: share of baseline buckets that are LESS anomalous than this one.

        0.99 means 'more unusual than 99% of the training baseline'. It is a percentile rank, not a
        probability of maliciousness.
        """
        if feats.empty:
            return np.array([])
        raw = -self.estimator.score_samples(self._matrix(feats))
        return np.searchsorted(self.reference_scores, raw, side="right") / len(self.reference_scores)

    # ---- explainability ----------------------------------------------------------------
    def explain(self, feats: pd.DataFrame, top_k: int = 5) -> list[dict[str, Any]]:
        """Per-row feature attributions. SHAP TreeExplainer when available, else standardised deviation."""
        X = self._matrix(feats)
        if X.shape[0] == 0:
            return []
        method = "shap_tree_explainer"
        try:
            import shap  # heavy import: only when an explanation is needed

            values = np.asarray(shap.TreeExplainer(self.estimator).shap_values(X))
            if values.ndim == 1:
                values = values.reshape(1, -1)
            if values.shape != X.shape:
                raise ValueError("unexpected SHAP output shape")
        except Exception as exc:  # noqa: BLE001 - explanation must never break detection
            log.warning("SHAP unavailable (%s); using standardised deviation fallback", exc)
            values = (X - self.medians) / (self.stds + 1e-6)
            method = "standardized_deviation_fallback"
        out = []
        for i in range(X.shape[0]):
            order = np.argsort(-np.abs(values[i]))[:top_k]
            out.append(
                {
                    "method": method,
                    "top_features": [
                        {
                            "feature": self.feature_names[j],
                            "value": round(float(X[i, j]), 4),
                            "baseline_median": round(float(self.medians[j]), 4),
                            "contribution": round(float(values[i, j]), 6),
                        }
                        for j in order
                    ],
                    "note": "Contributions explain this model's score for this bucket; they do not prove malicious intent.",
                }
            )
        return out

    # ---- persistence -------------------------------------------------------------------
    def _payload(self) -> dict[str, Any]:
        return {
            "format": MODEL_FORMAT_VERSION, "estimator": self.estimator, "feature_names": self.feature_names,
            "reference_scores": self.reference_scores, "medians": self.medians, "stds": self.stds,
            "trained_at": self.trained_at, "n_samples": self.n_samples, "params": self.params,
            "feature_set": self.feature_set, "reference": self.reference,
        }

    def to_bytes(self) -> bytes:
        buf = io.BytesIO()
        joblib.dump(self._payload(), buf)
        return buf.getvalue()

    def save(self, path: Path) -> str:
        """Plain save (tests/tools). The application uses ``application.model_store.ModelStore`` instead, which
        also signs the artifact and writes it with restrictive permissions."""
        path.parent.mkdir(parents=True, exist_ok=True)
        data = self.to_bytes()
        path.write_bytes(data)
        return sha256_hex(data)

    @classmethod
    def from_bytes(cls, data: bytes) -> AnomalyModel:
        """Deserialise. SECURITY: joblib uses pickle, which executes code chosen by whoever wrote the bytes.
        Call this ONLY with bytes whose integrity AND authenticity were verified (see ModelStore)."""
        p = joblib.load(io.BytesIO(data))
        if not isinstance(p, dict) or p.get("format") not in (1, MODEL_FORMAT_VERSION) or not isinstance(p.get("estimator"), IsolationForest):
            raise IntegrityViolation("model artifact has an unexpected structure; refusing to use it")
        return cls(
            estimator=p["estimator"], feature_names=p["feature_names"], reference_scores=p["reference_scores"],
            medians=p["medians"], stds=p["stds"], trained_at=p["trained_at"], n_samples=p["n_samples"], params=p["params"],
            feature_set=p.get("feature_set", "legacy"), reference=p.get("reference"),
        )

    @classmethod
    def load(cls, path: Path, expected_sha256: str) -> AnomalyModel:
        """Hash-checked load. The file is read ONCE and the verified bytes are the ones deserialised
        (no check-then-reopen race). A hash alone is not authenticity: see ModelStore for signatures."""
        data = Path(path).read_bytes()
        if not hmac.compare_digest(sha256_hex(data), expected_sha256):
            raise IntegrityViolation("model artifact hash mismatch; refusing to load")
        return cls.from_bytes(data)


def train_anomaly_model(
    feats: pd.DataFrame, *, seed: int = 42, n_estimators: int = 200, feature_set: str = "legacy",
    reference: BehaviorReference | None = None, max_samples: int = 256,
) -> AnomalyModel:
    """Fit on a baseline assumed to be predominantly benign (see docs: poisoning is a known limitation).

    ``feats`` must have been built with ``loo=True`` against ``reference`` when ``feature_set`` is
    behavioural (see ``pipeline.train_from_frame``, which does this correctly).
    """
    if feature_set not in FEATURE_SETS:
        raise ValueError(f"unknown feature set '{feature_set}'; choose one of {sorted(FEATURE_SETS)}")
    if feature_set != "legacy" and reference is None:
        raise ValueError("behavioural feature sets require the train-only BehaviorReference")
    names = list(FEATURE_SETS[feature_set])
    X = feats[names].to_numpy(dtype=float)
    est = IsolationForest(
        n_estimators=n_estimators, max_samples=min(max_samples, len(X)), contamination="auto", random_state=seed, n_jobs=1
    )
    est.fit(X)
    raw = -est.score_samples(X)
    return AnomalyModel(
        estimator=est, feature_names=names, reference_scores=np.sort(raw),
        medians=np.median(X, axis=0), stds=X.std(axis=0), trained_at=utcnow(), n_samples=len(X),
        params={"algorithm": "IsolationForest", "n_estimators": n_estimators, "seed": seed,
                "max_samples": min(max_samples, len(X)), "feature_set": feature_set, "n_features": len(names)},
        feature_set=feature_set, reference=reference,
    )
