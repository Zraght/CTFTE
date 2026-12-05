"""Phase 3: Threat Confidence calibration methodology (all units, separated roles, honest small-data behaviour)."""
import json
import xml.etree.ElementTree as ET

import numpy as np
import pytest

from ctfte.application.calibration_experiment import run_calibration_experiment
from ctfte.application.experiment import CALIBRATION_SEEDS, ROBUSTNESS_SEEDS, TEST_SEEDS, run_seed
from ctfte.config import DetectionConfig
from ctfte.detection.calibration import (
    Calibrator,
    brier_score,
    calibration_metrics,
    expected_calibration_error,
    fit_isotonic,
    fit_platt,
    reliability_svg,
    reliability_table,
    select_calibrator,
)
from ctfte.detection.evaluation import build_unit_table

CFG = DetectionConfig()


# ---- metrics ----------------------------------------------------------------------------------
def test_brier_score_exact_values():
    assert brier_score(np.array([1.0, 0.0]), np.array([1, 0])) == 0.0
    assert brier_score(np.array([0.0, 1.0]), np.array([1, 0])) == 1.0
    assert brier_score(np.array([0.5, 0.5]), np.array([1, 0])) == pytest.approx(0.25)
    assert brier_score(np.array([0.2, 0.8]), np.array([0, 1])) == pytest.approx(0.04)
    with pytest.raises(ValueError):
        brier_score(np.array([]), np.array([]))


def test_ece_exact_values_and_perfect_calibration():
    p = np.array([0.0, 0.2, 0.8, 1.0])
    y = np.array([0, 0, 1, 1])
    assert expected_calibration_error(p, y) == pytest.approx(0.1)  # (0.2 + 0.2) / 4
    assert expected_calibration_error(np.full(1000, 0.3), (np.arange(1000) % 10 < 3).astype(int)) == pytest.approx(0.0, abs=1e-9)
    assert expected_calibration_error(np.full(10, 0.9), np.zeros(10, dtype=int)) == pytest.approx(0.9)
    with pytest.raises(ValueError):
        expected_calibration_error(np.array([]), np.array([]))


def test_reliability_table_covers_every_sample_and_includes_one():
    p = np.array([0.0, 0.05, 0.5, 0.99, 1.0])
    t = reliability_table(p, np.array([0, 0, 1, 1, 1]))
    assert sum(r["count"] for r in t) == 5 and t[-1]["count"] == 2  # 1.0 falls in the last bin


def test_calibration_metrics_reports_discrimination_separately():
    m = calibration_metrics(np.array([0.1, 0.2, 0.8, 0.9]), np.array([0, 0, 1, 1]))
    assert m["roc_auc"] == 1.0 and m["brier_score"] < 0.05 and m["brier_skill_vs_prevalence"] >= 0.89


# ---- all units, TN and FN included ----------------------------------------------------------
@pytest.fixture(scope="module")
def run42():
    return run_seed(TEST_SEEDS[0], CFG, extended=True)


@pytest.fixture(scope="module")
def run42_legacy():
    return run_seed(TEST_SEEDS[0], CFG, extended=True, feature_set="legacy")


def test_calibration_population_is_every_evaluation_unit(run42):
    cal = run42.report["calibration"]
    assert cal["n"] == run42.report["units"]["total"]
    assert cal["legacy_alerts_only_n"] < cal["n"]  # the old methodology silently dropped units without alerts
    table = build_unit_table(run42.frame, run42.dataset.truth, run42.result, run42.dataset.eval_start, CFG)
    tn = table[(~table["malicious"]) & (table["threat_confidence"] == 0)]
    assert len(tn) > 0, "true negatives without any alert must be part of the evaluation"
    assert len(table) == cal["n"] and int(table["malicious"].sum()) == cal["positives"]


def test_false_negatives_are_part_of_the_calibration_population(run42_legacy):
    table = build_unit_table(run42_legacy.frame, run42_legacy.dataset.truth, run42_legacy.result, run42_legacy.dataset.eval_start, CFG)
    missed = table[table["malicious"] & ~table["flag_hybrid"]]
    assert len(missed) > 0, "stealth scenarios the system misses must count against its calibration"
    assert (missed["threat_confidence"] < 0.5).all()


def test_the_three_scores_are_distinct_and_not_mixed(run42):
    rule_only = next(d for d in run42.result.rule_detections if d.anomaly_score is None or True)
    d = rule_only.to_dict()
    assert {"anomaly_score", "threat_confidence", "risk_score"} <= set(d)
    ml = run42.result.ml_signals[0]
    assert ml.anomaly_score is not None and ml.risk_score != ml.anomaly_score * 100  # risk is contextual, not a rescaled anomaly
    assert 0 <= ml.threat_confidence <= 1 and 0 <= ml.risk_score <= 100


# ---- calibrator selection under different data volumes -----------------------------------------
def _synthetic(n, power, seed):
    rng = np.random.default_rng(seed)
    s = rng.uniform(0, 1, n)
    y = (rng.uniform(0, 1, n) < s**power).astype(int)
    return s, y


def _step(n, seed):
    """Reliability is a step (5% below 0.7, 95% above): a 2-parameter sigmoid cannot follow it, isotonic can."""
    rng = np.random.default_rng(seed)
    s = rng.uniform(0, 1, n)
    return s, (rng.uniform(0, 1, n) < np.where(s > 0.7, 0.95, 0.05)).astype(int)


def test_small_data_is_not_calibrated_and_says_so():
    s, y = _synthetic(60, 2, 0)
    cal, info = select_calibrator(s, y)
    assert cal.method == "identity" and info["calibrated"] is False and "insufficient" in info["reason"]
    assert np.array_equal(cal.transform(s), s)


def test_very_imbalanced_data_is_not_calibrated():
    s = np.random.default_rng(1).uniform(0, 1, 500)
    y = np.zeros(500, dtype=int)
    y[:4] = 1
    cal, info = select_calibrator(s, y)
    assert cal.method == "identity" and not info["calibrated"]


def test_medium_data_uses_platt_and_isotonic_is_not_eligible():
    s, y = _synthetic(600, 3, 2)
    groups = np.arange(600) % 4
    cal, info = select_calibrator(s, y, groups)
    assert info["selected"] in {"platt", "identity"} and cal.method != "isotonic"
    assert "not eligible" in info["isotonic_note"]


def test_large_nonlinear_data_selects_isotonic_and_improves_held_out_brier():
    s, y = _step(4000, 3)
    groups = np.arange(4000) % 4
    cal, info = select_calibrator(s, y, groups)
    assert cal.method == "isotonic" and info["calibrated"]
    s_t, y_t = _step(4000, 99)  # independent test data
    assert brier_score(cal.transform(s_t), y_t) < brier_score(s_t, y_t)
    assert expected_calibration_error(cal.transform(s_t), y_t) < expected_calibration_error(s_t, y_t)


def test_calibrator_json_roundtrip_is_monotone_and_rejects_garbage():
    s, y = _synthetic(800, 2, 4)
    for cal in (fit_platt(s, y), fit_isotonic(s, y)):
        again = Calibrator.from_dict(json.loads(json.dumps(cal.to_dict())))
        grid = np.linspace(0, 1, 101)
        out = again.transform(grid)
        assert np.allclose(out, cal.transform(grid)) and (np.diff(out) >= -1e-12).all() and out.min() >= 0 and out.max() <= 1
    with pytest.raises(ValueError):
        Calibrator.from_dict({"method": "pickle"})


def test_reliability_diagram_is_valid_svg():
    s, y = _synthetic(400, 2, 5)
    svg = reliability_svg({"raw": reliability_table(s, y)})
    assert ET.fromstring(svg).tag.endswith("svg")


# ---- full experiment: separation of train / calibration / test ---------------------------------
@pytest.fixture(scope="module")
def experiment():
    return run_calibration_experiment(CFG)


def test_calibration_experiment_separates_roles_and_reports_before_after(experiment):
    report, calibrator, svg = experiment
    p = report["protocol"]
    assert not set(p["calibration_seeds"]) & (set(p["test_seeds"]) | set(p["robustness_seeds"]))
    assert set(p["calibration_seeds"]) == set(CALIBRATION_SEEDS) and set(p["robustness_seeds"]) == set(ROBUSTNESS_SEEDS)
    for mix in ("original", "extended"):
        for t in report[mix]["test"].values():
            assert {"brier_score", "ece"} <= set(t["before"]) and {"brier_score", "ece"} <= set(t["after"])
    pooled = report["extended"]["test"]["robustness_seeds_pooled"]
    assert pooled["after"]["ece"] < pooled["before"]["ece"] and pooled["after"]["brier_score"] <= pooled["before"]["brier_score"]
    assert calibrator.method in {"platt", "identity"} and ET.fromstring(svg) is not None


def test_prevalence_shift_is_reported_not_hidden(experiment):
    cross = experiment[0]["cross_application_extended_calibrator_on_original"]
    assert "does not transfer" in cross["note"]
    assert "Raw Threat Confidence remains an uncalibrated" in experiment[0]["claim"]
