"""Feature-set selection on VALIDATION seeds only.

Declared selection rule (fixed before looking at test data):

1. candidates are the named feature sets in ``ml.features.FEATURE_SETS``; model type, ``n_estimators``
   (200), ``max_samples`` (256) and the alert threshold (percentile 0.99) are NOT tuned;
2. a candidate is *admissible* when its mean benign-unit false-positive rate over the validation seeds
   is <= ``MAX_MEAN_FPR`` (0.03, i.e. at most 3x the nominal 1% implied by the 0.99 percentile);
3. among admissible candidates take the highest mean instance-level recall; candidates within
   ``TIE_MARGIN`` (0.02) of the best are considered tied and the one with fewer features wins.

Seed 42 (test) and the calibration / robustness seeds are never touched here.
"""
from __future__ import annotations

import statistics
from typing import Any

from ctfte.application.experiment import VALIDATION_SEEDS, run_seed
from ctfte.config import DetectionConfig
from ctfte.detection.ml.features import FEATURE_SETS

MAX_MEAN_FPR = 0.03
TIE_MARGIN = 0.02


def _summary(values: list[float]) -> dict[str, float]:
    return {"mean": round(statistics.mean(values), 4), "std": round(statistics.pstdev(values), 4)}


def select_feature_set(
    cfg: DetectionConfig, seeds: tuple[int, ...] = VALIDATION_SEEDS, candidates: list[str] | None = None,
) -> dict[str, Any]:
    names = candidates or list(FEATURE_SETS)
    table: dict[str, dict[str, Any]] = {}
    for fs in names:
        inst, unit_r, fpr = [], [], []
        for seed in seeds:
            ml = run_seed(seed, cfg, extended=True, feature_set=fs).report["configurations"]["ml_only"]
            inst.append(ml["instance_recall"])
            unit_r.append(ml["unit_metrics"]["recall"])
            fpr.append(ml["unit_metrics"]["false_positive_rate"])
        table[fs] = {
            "n_features": len(FEATURE_SETS[fs]), "instance_recall": _summary(inst), "unit_recall": _summary(unit_r),
            "false_positive_rate": _summary(fpr), "admissible": statistics.mean(fpr) <= MAX_MEAN_FPR,
        }
    admissible = {k: v for k, v in table.items() if v["admissible"]}
    chosen = None
    if admissible:
        best = max(v["instance_recall"]["mean"] for v in admissible.values())
        tied = [k for k, v in admissible.items() if best - v["instance_recall"]["mean"] <= TIE_MARGIN]
        chosen = min(tied, key=lambda k: (table[k]["n_features"], k))
    return {
        "validation_seeds": list(seeds), "rule": {"max_mean_fpr": MAX_MEAN_FPR, "tie_margin": TIE_MARGIN},
        "fixed": {"algorithm": "IsolationForest", "n_estimators": cfg.ml_n_estimators, "max_samples": cfg.ml_max_samples,
                  "alert_percentile_threshold": cfg.ml_alert_threshold},
        "candidates": table, "selected": chosen,
    }
