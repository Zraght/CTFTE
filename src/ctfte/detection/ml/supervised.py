"""Supervised classification - ONLY when adequately labelled data exists.

The default pipeline is unsupervised because real labelled cloud-attack data is not available. This
module provides the eligibility gate and a trainer that refuses to run on inadequate labels.
"""
from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import brier_score_loss, f1_score, precision_score, recall_score

from ctfte.detection.ml.features import FEATURE_NAMES

MIN_POSITIVES = 50
MIN_NEGATIVES = 200
MIN_MINORITY_RATIO = 0.02


def assess_labels(y: np.ndarray) -> dict[str, Any]:
    pos, neg = int((y == 1).sum()), int((y == 0).sum())
    ratio = min(pos, neg) / max(pos + neg, 1)
    reasons = []
    if pos < MIN_POSITIVES:
        reasons.append(f"need >= {MIN_POSITIVES} positive labels (have {pos})")
    if neg < MIN_NEGATIVES:
        reasons.append(f"need >= {MIN_NEGATIVES} negative labels (have {neg})")
    if ratio < MIN_MINORITY_RATIO:
        reasons.append(f"minority class ratio {ratio:.3f} below {MIN_MINORITY_RATIO}")
    return {"eligible": not reasons, "positives": pos, "negatives": neg, "minority_ratio": round(ratio, 4), "reasons": reasons}


def train_classifier_if_eligible(feats: pd.DataFrame, y: np.ndarray, seed: int = 42) -> dict[str, Any]:
    """Time-ordered 70/30 split (no shuffling) to avoid leakage; reports metrics and Brier score."""
    gate = assess_labels(y)
    if not gate["eligible"]:
        return {"trained": False, "assessment": gate}
    X = feats[FEATURE_NAMES].to_numpy(dtype=float)
    cut = int(len(X) * 0.7)
    clf = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=seed, n_jobs=1)
    clf.fit(X[:cut], y[:cut])
    proba = clf.predict_proba(X[cut:])[:, 1]
    pred = (proba >= 0.5).astype(int)
    return {
        "trained": True, "assessment": gate,
        "holdout": {
            "precision": float(precision_score(y[cut:], pred, zero_division=0)),
            "recall": float(recall_score(y[cut:], pred, zero_division=0)),
            "f1": float(f1_score(y[cut:], pred, zero_division=0)),
            "brier": float(brier_score_loss(y[cut:], proba)),
        },
        "note": "Probabilities are only meaningful if the Brier score / reliability are acceptable on real data.",
    }
