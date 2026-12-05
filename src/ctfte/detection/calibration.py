"""Calibration of Threat Confidence: metrics, calibrators, selection rule and reliability diagrams.

Threat Confidence is a heuristic evidence score. It is only allowed to be read as a probability if an
experiment shows that it is reliable, and only AFTER mapping it through a calibrator fitted on data that
is independent of both the model training and the test set (see application/calibration_experiment.py).

Calibrators are stored as plain JSON (no pickle).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

MIN_CALIBRATION_SAMPLES = 100  # below this (or with < MIN_PER_CLASS of a class) no calibration is attempted
MIN_PER_CLASS = 10
ISOTONIC_MIN_SAMPLES = 1000  # isotonic regression is a step function with many degrees of freedom: needs volume
ISOTONIC_MIN_REL_GAIN = 0.02  # ...and must beat Platt by >= 2% relative CV Brier to be preferred


# ---- metrics -----------------------------------------------------------------------------------
def brier_score(p: np.ndarray, y: np.ndarray) -> float:
    p, y = np.asarray(p, dtype=float), np.asarray(y, dtype=float)
    if len(p) == 0:
        raise ValueError("Brier score of an empty set is undefined")
    return float(np.mean((p - y) ** 2))


def reliability_table(p: np.ndarray, y: np.ndarray, n_bins: int = 10) -> list[dict[str, Any]]:
    """Equal-width bins on [0, 1]; the last bin includes 1.0. Empty bins are kept (count 0)."""
    p, y = np.asarray(p, dtype=float), np.asarray(y, dtype=float)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    idx = np.minimum(np.digitize(p, edges[1:-1], right=False), n_bins - 1)
    rows = []
    for b in range(n_bins):
        m = idx == b
        n = int(m.sum())
        rows.append(
            {
                "bin": f"[{edges[b]:.1f}, {edges[b + 1]:.1f}{']' if b == n_bins - 1 else ')'}", "lo": float(edges[b]),
                "hi": float(edges[b + 1]), "count": n,
                "mean_predicted": float(p[m].mean()) if n else None, "observed_fraction": float(y[m].mean()) if n else None,
            }
        )
    return rows


def expected_calibration_error(p: np.ndarray, y: np.ndarray, n_bins: int = 10) -> float:
    """ECE = sum_b (n_b / N) * |observed_b - predicted_b| over equal-width bins."""
    table = reliability_table(p, y, n_bins)
    n = sum(r["count"] for r in table)
    if n == 0:
        raise ValueError("ECE of an empty set is undefined")
    return float(sum(r["count"] / n * abs(r["observed_fraction"] - r["mean_predicted"]) for r in table if r["count"]))


def calibration_metrics(p: np.ndarray, y: np.ndarray, n_bins: int = 10) -> dict[str, Any]:
    p, y = np.asarray(p, dtype=float), np.asarray(y, dtype=int)
    out: dict[str, Any] = {
        "n": int(len(y)), "positives": int(y.sum()), "prevalence": round(float(y.mean()), 4) if len(y) else None,
        "brier_score": round(brier_score(p, y), 4), "ece": round(expected_calibration_error(p, y, n_bins), 4),
        "bins": reliability_table(p, y, n_bins),
    }
    out["roc_auc"] = round(float(roc_auc_score(y, p)), 4) if 0 < y.sum() < len(y) else None  # discrimination, not calibration
    # skill against the trivial predictor "always the prevalence" (>0 means better than ignoring the score)
    base = brier_score(np.full(len(y), y.mean()), y) if len(y) else None
    out["brier_skill_vs_prevalence"] = round(1 - brier_score(p, y) / base, 4) if base else None
    return out


# ---- calibrators -------------------------------------------------------------------------------
@dataclass
class Calibrator:
    """Maps a raw Threat Confidence in [0, 1] to an estimated probability. JSON-serialisable."""

    method: str  # "identity" | "platt" | "isotonic"
    params: dict[str, Any] = field(default_factory=dict)
    fitted_on: dict[str, Any] = field(default_factory=dict)

    def transform(self, scores: np.ndarray) -> np.ndarray:
        s = np.clip(np.asarray(scores, dtype=float), 0.0, 1.0)
        if self.method == "identity":
            return s
        if self.method == "platt":
            z = self.params["a"] * s + self.params["b"]
            return 1.0 / (1.0 + np.exp(-z))
        if self.method == "isotonic":
            return np.clip(np.interp(s, self.params["x"], self.params["y"]), 0.0, 1.0)
        raise ValueError(f"unknown calibrator method '{self.method}'")

    def to_dict(self) -> dict[str, Any]:
        return {"method": self.method, "params": self.params, "fitted_on": self.fitted_on, "format": 1}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Calibrator:
        if d.get("method") not in {"identity", "platt", "isotonic"}:
            raise ValueError("invalid calibrator file")
        return cls(method=d["method"], params=d.get("params", {}), fitted_on=d.get("fitted_on", {}))


def fit_platt(scores: np.ndarray, labels: np.ndarray) -> Calibrator:
    lr = LogisticRegression(C=1e6, solver="lbfgs", max_iter=1000)  # effectively unregularised
    lr.fit(np.asarray(scores, dtype=float).reshape(-1, 1), np.asarray(labels, dtype=int))
    return Calibrator("platt", {"a": float(lr.coef_[0, 0]), "b": float(lr.intercept_[0])})


def fit_isotonic(scores: np.ndarray, labels: np.ndarray) -> Calibrator:
    iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
    iso.fit(np.asarray(scores, dtype=float), np.asarray(labels, dtype=float))
    return Calibrator("isotonic", {"x": [float(v) for v in iso.X_thresholds_], "y": [float(v) for v in iso.y_thresholds_]})


def _cv_brier(fit, scores: np.ndarray, labels: np.ndarray, groups: np.ndarray) -> float | None:
    """Leave-one-group-out Brier (groups = independent worlds/seeds, so folds never share a world)."""
    uniq = np.unique(groups)
    if len(uniq) < 2:
        return None
    errs, n = 0.0, 0
    for g in uniq:
        tr, te = groups != g, groups == g
        if len(np.unique(labels[tr])) < 2:
            return None
        cal = fit(scores[tr], labels[tr])
        errs += float(np.sum((cal.transform(scores[te]) - labels[te]) ** 2))
        n += int(te.sum())
    return errs / n


def select_calibrator(scores: np.ndarray, labels: np.ndarray, groups: np.ndarray | None = None) -> tuple[Calibrator, dict[str, Any]]:
    """Choose and fit a calibrator with a transparent, data-volume-aware rule.

    * too little or too imbalanced data -> identity, flagged ``calibrated=False`` (no probability claim);
    * Platt scaling (2 parameters) is the default for small/medium data;
    * isotonic regression only with >= 1000 samples AND >= 2% relative cross-validated Brier gain;
    * if the chosen calibrator does not beat the raw score in cross-validation -> identity.
    """
    s, y = np.asarray(scores, dtype=float), np.asarray(labels, dtype=int)
    pos, neg = int(y.sum()), int(len(y) - y.sum())
    info: dict[str, Any] = {"n": int(len(y)), "positives": pos, "negatives": neg}
    if len(y) < MIN_CALIBRATION_SAMPLES or pos < MIN_PER_CLASS or neg < MIN_PER_CLASS:
        info.update(selected="identity", calibrated=False, reason=(
            f"insufficient or too imbalanced data (need >= {MIN_CALIBRATION_SAMPLES} samples and >= {MIN_PER_CLASS} per class)"))
        return Calibrator("identity", fitted_on=info), info
    grp = np.asarray(groups) if groups is not None else np.arange(len(y)) % 5  # 5 interleaved folds if no worlds given
    cv = {
        "raw": _cv_brier(lambda a, b: Calibrator("identity"), s, y, grp),
        "platt": _cv_brier(fit_platt, s, y, grp),
        "isotonic": _cv_brier(fit_isotonic, s, y, grp),
    }
    info["cv_brier"] = {k: None if v is None else round(v, 4) for k, v in cv.items()}
    choice = "platt"
    if len(y) >= ISOTONIC_MIN_SAMPLES and cv["isotonic"] is not None and cv["platt"] is not None \
            and cv["isotonic"] < cv["platt"] * (1 - ISOTONIC_MIN_REL_GAIN):
        choice = "isotonic"
    elif len(y) < ISOTONIC_MIN_SAMPLES:
        info["isotonic_note"] = f"not eligible: n={len(y)} < {ISOTONIC_MIN_SAMPLES} (step function would overfit)"
    if cv[choice] is None or cv["raw"] is None or cv[choice] >= cv["raw"]:
        info.update(selected="identity", calibrated=False, reason="calibrator does not improve cross-validated Brier over the raw score")
        return Calibrator("identity", fitted_on=info), info
    cal = fit_platt(s, y) if choice == "platt" else fit_isotonic(s, y)
    info.update(selected=choice, calibrated=True)
    cal.fitted_on = info
    return cal, info


# ---- reliability diagram (dependency-free SVG) -------------------------------------------------
def reliability_svg(curves: dict[str, list[dict[str, Any]]], title: str = "Reliability diagram") -> str:
    """Observed fraction vs mean predicted probability per non-empty bin, one polyline per curve."""
    w = h = 420
    m = 52
    inner = w - 2 * m
    colors = ["#c0392b", "#2471a3", "#1e8449", "#7d3c98"]
    x = lambda v: m + v * inner  # noqa: E731
    y = lambda v: h - m - v * inner  # noqa: E731
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h + 30 + 18 * len(curves)}" font-family="sans-serif" font-size="11">',
        f'<rect width="100%" height="100%" fill="white"/><text x="{w / 2}" y="18" text-anchor="middle" font-size="13">{title}</text>',
        f'<rect x="{m}" y="{m}" width="{inner}" height="{inner}" fill="none" stroke="#999"/>',
        f'<line x1="{x(0)}" y1="{y(0)}" x2="{x(1)}" y2="{y(1)}" stroke="#999" stroke-dasharray="4 3"/>',
    ]
    for t in (0, 0.25, 0.5, 0.75, 1):
        parts.append(f'<text x="{x(t)}" y="{h - m + 16}" text-anchor="middle">{t:g}</text><text x="{m - 8}" y="{y(t) + 4}" text-anchor="end">{t:g}</text>')
    parts.append(f'<text x="{w / 2}" y="{h - 12}" text-anchor="middle">mean predicted probability</text>')
    parts.append(f'<text transform="rotate(-90)" x="{-h / 2}" y="14" text-anchor="middle">observed fraction</text>')
    for i, (name, table) in enumerate(curves.items()):
        c = colors[i % len(colors)]
        pts = [(r["mean_predicted"], r["observed_fraction"], r["count"]) for r in table if r["count"]]
        if len(pts) > 1:
            parts.append(f'<polyline fill="none" stroke="{c}" stroke-width="2" points="{" ".join(f"{x(a):.1f},{y(b):.1f}" for a, b, _ in pts)}"/>')
        for a, b, n in pts:
            parts.append(f'<circle cx="{x(a):.1f}" cy="{y(b):.1f}" r="{3 + min(n, 60) ** 0.5 / 2:.1f}" fill="{c}" fill-opacity="0.6"><title>{name}: n={n}</title></circle>')
        parts.append(f'<rect x="{m}" y="{h + 6 + 18 * i}" width="12" height="12" fill="{c}"/><text x="{m + 18}" y="{h + 16 + 18 * i}">{name}</text>')
    parts.append("</svg>")
    return "".join(parts)
