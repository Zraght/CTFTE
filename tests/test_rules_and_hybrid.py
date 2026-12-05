import pytest

from ctfte.application.lab import _frame
from ctfte.config import DetectionConfig
from ctfte.detection.evaluation import evaluate_pipeline
from ctfte.detection.ml.anomaly import train_anomaly_model
from ctfte.detection.pipeline import run_detection, training_features
from ctfte.synthetic.generator import generate_lab_dataset

CFG = DetectionConfig()


@pytest.fixture(scope="module")
def lab():
    ds = generate_lab_dataset(42)
    return ds, _frame(ds.all_records())


def test_generator_is_reproducible():
    a, b = generate_lab_dataset(7), generate_lab_dataset(7)
    assert [r.payload for r in a.evaluation] == [r.payload for r in b.evaluation]


def test_every_scenario_instance_triggers_its_expected_rules(lab):
    ds, df = lab
    result = run_detection(df, ds.context, CFG, model=None)
    key_uid = {(s, n): u for s, n, u in zip(df["source_type"], df["native_id"], df["event_uid"])}
    from ctfte.synthetic.generator import SCENARIOS

    expected = {s.scenario_id: set(s.expected_rules) for s in SCENARIOS}
    for inst in ds.truth:
        uids = {key_uid[k] for k in inst.events}
        fired = {d.rule_id for d in result.rule_detections if uids & set(d.event_uids)}
        assert expected[inst.scenario_id] <= fired, (inst.instance_id, fired)


def test_authorized_change_is_marked_and_downrated(lab):
    ds, df = lab
    result = run_detection(df, ds.context, CFG, model=None)
    auth = [d for d in result.rule_detections if d.authorized_change]
    assert auth and all(str(d.severity) == "low" for d in auth)


def test_hybrid_pipeline_and_evaluation_structure(lab):
    ds, df = lab
    base = _frame(ds.baseline)
    model = train_anomaly_model(training_features(base, ds.context, CFG))
    assert model.n_samples >= CFG.ml_min_train_buckets
    result = run_detection(df, ds.context, CFG, model)
    for d in result.all_detections:
        assert 0.0 <= d.threat_confidence <= 1.0 and 0.0 <= d.risk_score <= 100.0
    report = evaluate_pipeline(df, ds.truth, result, ds.eval_start, CFG, model_available=True)
    assert set(report["configurations"]) == {"rules_only", "ml_only", "hybrid"}
    for c in report["configurations"].values():
        assert {"precision", "recall", "f1", "false_positive_rate"} <= set(c["unit_metrics"])
    # the authorised change must not become a hybrid alert
    assert all(not (d.authorized_change and d.is_alert) for d in result.all_detections)


def test_classifier_gate_refuses_inadequate_labels():
    import numpy as np

    from ctfte.detection.ml.supervised import assess_labels

    gate = assess_labels(np.array([0] * 300 + [1] * 3))
    assert gate["eligible"] is False and gate["reasons"]
