"""Threat Confidence calibration experiment with strictly separated data roles.

* train       - each seed's benign baseline trains that seed's anomaly model (as always);
* calibration - unit-level (confidence, label) pairs from CALIBRATION_SEEDS fit the calibrator;
* test        - seed 42 (original and extended) and the robustness seeds are only ever *evaluated*.

All numbers are computed over every evaluation unit (true negatives and false negatives included).
"""
from __future__ import annotations

from typing import Any

import pandas as pd

from ctfte.application.experiment import CALIBRATION_SEEDS, ROBUSTNESS_SEEDS, TEST_SEEDS, run_seed
from ctfte.config import DetectionConfig
from ctfte.detection.calibration import Calibrator, calibration_metrics, reliability_svg, select_calibrator
from ctfte.detection.evaluation import build_unit_table
from ctfte.domain.context import EntityContext


def _units(seed: int, cfg: DetectionConfig, *, extended: bool, ctx: EntityContext | None) -> pd.DataFrame:
    run = run_seed(seed, cfg, extended=extended, context=ctx)
    t = build_unit_table(run.frame, run.dataset.truth, run.result, run.dataset.eval_start, cfg)
    t["seed"] = seed
    return t


def _slim(m: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in m.items() if k != "bins"}


def _evaluate(calibrator: Calibrator, t: pd.DataFrame) -> dict[str, Any]:
    y = t["malicious"].to_numpy().astype(int)
    raw = t["threat_confidence"].to_numpy()
    before, after = calibration_metrics(raw, y), calibration_metrics(calibrator.transform(raw), y)
    return {"before": _slim(before), "after": _slim(after), "bins_before": before["bins"], "bins_after": after["bins"]}


def run_calibration_experiment(cfg: DetectionConfig, ctx: EntityContext | None = None) -> tuple[dict[str, Any], Calibrator, str]:
    """Returns (report, fitted calibrator for the extended scenario set, reliability-diagram SVG).

    A calibrator is only valid for the population it was fitted on (class prevalence in particular), so one
    is fitted per scenario set and each is evaluated on test data of the SAME set. The cross-application
    (extended calibrator on the original set) is reported on purpose: it shows the prevalence-shift failure.
    """
    out: dict[str, Any] = {}
    calibrators: dict[str, Calibrator] = {}
    pooled_curves: dict[str, list[dict[str, Any]]] = {}
    for set_name, extended in (("original", False), ("extended", True)):
        cal_units = pd.concat([_units(s, cfg, extended=extended, ctx=ctx) for s in CALIBRATION_SEEDS], ignore_index=True)
        scores = cal_units["threat_confidence"].to_numpy()
        labels = cal_units["malicious"].to_numpy().astype(int)
        calibrator, info = select_calibrator(scores, labels, cal_units["seed"].to_numpy())
        calibrator.fitted_on = {**info, "calibration_seeds": list(CALIBRATION_SEEDS), "scenario_set": set_name}
        calibrators[set_name] = calibrator
        tests_def = {f"seed_42_{set_name}_scenarios": [TEST_SEEDS[0]]}
        if extended:
            tests_def["robustness_seeds_pooled"] = list(ROBUSTNESS_SEEDS)
        tests: dict[str, Any] = {}
        for name, seeds in tests_def.items():
            t = pd.concat([_units(s, cfg, extended=extended, ctx=ctx) for s in seeds], ignore_index=True)
            tests[name] = _evaluate(calibrator, t)
            if name == "robustness_seeds_pooled":
                pooled_curves = {"raw Threat Confidence": tests[name]["bins_before"], f"calibrated ({calibrator.method})": tests[name]["bins_after"]}
        out[set_name] = {
            "calibration_set": {"n": int(len(labels)), "positives": int(labels.sum()), "raw": _slim(calibration_metrics(scores, labels))},
            "selection": info, "calibrator": calibrator.to_dict(), "test": tests,
        }
    # prevalence-shift demonstration: calibrator fitted on the extended mix, applied to the original scenario set
    shift_units = _units(TEST_SEEDS[0], cfg, extended=False, ctx=ctx)
    out["cross_application_extended_calibrator_on_original"] = _slim_cross(_evaluate(calibrators["extended"], shift_units))
    report = {
        "protocol": {
            "train": "benign baseline of each seed (model training only)", "calibration_seeds": list(CALIBRATION_SEEDS),
            "test_seeds": list(TEST_SEEDS), "robustness_seeds": list(ROBUSTNESS_SEEDS),
            "population": "all evaluation units (TN and FN included)",
        },
        **out,
        "claim": (
            "Calibrated probabilities may be quoted only for the calibrator method above, fitted on the listed seeds, for the matching "
            "scenario mix, and only for the synthetic lab. Raw Threat Confidence remains an uncalibrated evidence score."
        ),
    }
    return report, calibrators["extended"], reliability_svg(pooled_curves, "Reliability: robustness seeds (held out)")


def _slim_cross(e: dict[str, Any]) -> dict[str, Any]:
    return {"before": e["before"], "after": e["after"], "note": "calibrator fitted on a different class prevalence: calibration does not transfer"}
