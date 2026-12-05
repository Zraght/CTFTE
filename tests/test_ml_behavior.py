"""Phase 2: behavioural ML features, stealth detection, reproducibility and leakage control."""
import copy

import numpy as np
import pandas as pd
import pytest

from ctfte.application.experiment import (
    CALIBRATION_SEEDS,
    ROBUSTNESS_SEEDS,
    TEST_SEEDS,
    VALIDATION_SEEDS,
    assert_roles_disjoint,
    records_to_frame,
    run_seed,
)
from ctfte.application.model_selection import select_feature_set
from ctfte.config import DetectionConfig
from ctfte.detection.history import prepare_frame
from ctfte.detection.ml.anomaly import train_anomaly_model
from ctfte.detection.ml.features import FEATURE_SETS, build_unit_features
from ctfte.detection.ml.reference import BehaviorReference
from ctfte.detection.pipeline import run_detection, train_from_frame
from ctfte.synthetic.generator import generate_lab_dataset

CFG = DetectionConfig()
SEED = VALIDATION_SEEDS[0]  # mechanism tests use a validation seed, never the test seed


@pytest.fixture(scope="module")
def ds():
    return generate_lab_dataset(SEED, extended=True)


@pytest.fixture(scope="module")
def base_frame(ds):
    return records_to_frame(ds.baseline)


@pytest.fixture(scope="module")
def ref_and_feats(ds, base_frame):
    prep = prepare_frame(base_frame, CFG)
    ref = BehaviorReference.fit(prep, CFG.bucket_minutes)
    return ref, build_unit_features(prep, ds.context, CFG, ref, loo=True), prep


# ---- novelty / rarity -------------------------------------------------------------------------
def test_novel_action_and_resource_are_more_surprising_than_anything_in_training(ds, ref_and_feats):
    ref, train_feats, _ = ref_and_feats
    full = prepare_frame(records_to_frame(ds.all_records()), CFG)
    feats = build_unit_features(full, ds.context, CFG, ref)
    ku = {(s, n): u for s, n, u in zip(*[records_to_frame(ds.all_records())[c] for c in ("source_type", "native_id", "event_uid")], strict=True)}

    def unit_for(scenario):
        uids = {ku[k] for t in ds.truth if t.scenario_id == scenario for k in t.events}
        ev = full[full["event_uid"].isin(uids)]
        user = ev["user_name"].iloc[0]
        b = ev["timestamp"].min().floor(f"{CFG.bucket_minutes}min")
        return feats[(feats["user_name"] == user) & (feats["bucket_start"] == b)].iloc[0]

    iam = unit_for("SCN-STEALTH-SINGLE-ACTION-IAM")  # first IAM write ever by erin.ops
    assert iam["n_unseen_actions"] >= 1
    assert iam["max_action_surprise"] > train_feats["max_action_surprise"].quantile(0.99)
    exfil = unit_for("SCN-STEALTH-SLOW-EXFIL")  # bucket nobody used before
    assert exfil["max_resource_surprise"] > train_feats["max_resource_surprise"].max()
    origin = unit_for("SCN-STEALTH-NEW-ORIGIN")  # new IP
    assert origin["max_ip_surprise"] > train_feats["max_ip_surprise"].max()


def test_novelty_features_have_variance_in_training(ref_and_feats):
    """An Isolation Forest cannot split a constant feature: dead features would make novelty invisible."""
    _, feats, _ = ref_and_feats
    for name in FEATURE_SETS["compact"]:
        assert feats[name].std() > 0, f"{name} is constant in training and therefore useless to the model"


def test_sequence_features_flag_unusual_order():
    rows = []
    t0 = pd.Timestamp("2025-03-03 10:00", tz="UTC")
    for day in range(30):  # routine: login -> list -> get, always in this order
        for i, (act, svc) in enumerate([("login", "identity"), ("ListObjects", "storage"), ("GetObject", "storage")]):
            rows.append(_row("u1", t0 + pd.Timedelta(days=day, seconds=30 * i), act, svc))
    train = pd.DataFrame(rows)
    prep = prepare_frame(train, CFG)
    ref = BehaviorReference.fit(prep, CFG.bucket_minutes)
    odd = pd.DataFrame([_row("u1", t0 + pd.Timedelta(days=40, seconds=30 * i), a, s) for i, (a, s) in enumerate(
        [("GetObject", "storage"), ("login", "identity"), ("GetObject", "storage")])])
    f_odd = build_unit_features(prepare_frame(odd, CFG), _ctx(), CFG, ref)
    f_ok = build_unit_features(prepare_frame(train.iloc[:3].copy(), CFG), _ctx(), CFG, ref)
    assert f_odd["max_bigram_surprise"].iloc[0] > f_ok["max_bigram_surprise"].iloc[0]


def _ctx():
    from ctfte.domain.context import EntityContext

    return EntityContext()


def _row(user, ts, action, service):
    return {
        "event_uid": f"{user}-{ts.value}-{action}", "timestamp": ts, "ingested_at": ts, "source_type": "cloud_api", "native_id": f"{user}{ts.value}",
        "user_name": user, "source_ip": "198.51.100.10", "source_country": "US", "event_action": action, "cloud_service": service,
        "event_outcome": "success", "target_resource": None, "target_user": None, "user_type": "Human", "mfa_used": None,
        "bytes_out": 0, "session_id": None, "user_agent": "sdk", "late": False, "event_category": "api", "request_params": {},
    }


# ---- stealth behaviour ------------------------------------------------------------------------
def test_improved_ml_detects_more_than_the_legacy_model_without_more_false_positives():
    new = run_seed(SEED, CFG, extended=True).report["configurations"]["ml_only"]
    old = run_seed(SEED, CFG, extended=True, feature_set="legacy").report["configurations"]["ml_only"]
    assert new["instance_recall"] >= old["instance_recall"] + 0.25
    assert new["unit_metrics"]["false_positive_rate"] <= 0.04  # no indiscriminate increase of false positives
    assert CFG.ml_alert_threshold == 0.99  # not lowered to buy recall


def test_isolated_low_volume_actions_are_detected_by_behaviour_not_volume():
    r = run_seed(SEED, CFG, extended=True)
    inst = r.report["per_instance"]["SCN-STEALTH-SINGLE-ACTION-IAM#1"]["configs"]["ml_only"]
    assert inst["detected"] is True
    # the unit has a handful of events: a volumetric detector could not have fired
    ku = {(s, n): u for s, n, u in zip(r.frame.source_type, r.frame.native_id, r.frame.event_uid, strict=True)}
    t = next(t for t in r.dataset.truth if t.instance_id == "SCN-STEALTH-SINGLE-ACTION-IAM#1")
    assert len(t.events) <= 3 and all(ku[e] for e in t.events)  # login + one listing + the single IAM write


def test_per_technique_breakdown_is_reported():
    rep = run_seed(SEED, CFG, extended=True).report
    for tech in ("T1078", "T1087", "T1098", "T1110", "T1567"):
        row = rep["per_technique"][tech]
        assert {"instances", "malicious_units", "ml_only", "rules_only", "hybrid"} <= set(row)
        assert 0 <= row["ml_only"]["unit_recall"] <= 1


# ---- reproducibility --------------------------------------------------------------------------
def test_training_is_reproducible_for_the_same_seed(base_frame, ds):
    a = train_from_frame(base_frame, ds.context, CFG, seed=7)
    b = train_from_frame(base_frame, ds.context, CFG, seed=7)
    c = train_from_frame(base_frame, ds.context, CFG, seed=8)
    assert np.array_equal(a.reference_scores, b.reference_scores)
    assert not np.array_equal(a.reference_scores, c.reference_scores)
    assert a.params == b.params and a.params["feature_set"] == CFG.ml_feature_set


def test_whole_experiment_is_reproducible():
    r1 = run_seed(SEED, CFG, extended=True).report
    r2 = run_seed(SEED, CFG, extended=True).report
    assert r1["configurations"] == r2["configurations"] and r1["per_technique"] == r2["per_technique"]


# ---- leakage control --------------------------------------------------------------------------
def test_seed_roles_are_disjoint_and_test_seed_is_the_original_benchmark():
    assert_roles_disjoint()
    assert TEST_SEEDS == (42,)
    groups = [set(VALIDATION_SEEDS), set(CALIBRATION_SEEDS), set(TEST_SEEDS), set(ROBUSTNESS_SEEDS)]
    assert sum(len(g) for g in groups) == len(set().union(*groups))


def test_model_selection_never_touches_test_or_calibration_seeds(monkeypatch):
    used = []
    import ctfte.application.model_selection as ms

    def spy(seed, cfg, **kw):
        used.append(seed)
        return run_seed(seed, cfg, **{**kw, "feature_set": "compact"})

    monkeypatch.setattr(ms, "run_seed", spy)
    out = select_feature_set(CFG, candidates=["compact"])
    assert set(used) == set(VALIDATION_SEEDS) and not set(used) & (set(TEST_SEEDS) | set(CALIBRATION_SEEDS) | set(ROBUSTNESS_SEEDS))
    assert out["selected"] == "compact"


def test_reference_is_fitted_on_training_only_and_frozen_during_scoring(ds, base_frame):
    model = train_from_frame(base_frame, ds.context, CFG, seed=SEED)
    expected = BehaviorReference.fit(prepare_frame(base_frame, CFG), CFG.bucket_minutes)
    assert model.reference.user_tok == expected.user_tok and model.reference.n_events == expected.n_events
    before = copy.deepcopy(model.reference)
    run_detection(records_to_frame(ds.all_records()), ds.context, CFG, model)  # scoring evaluation data...
    assert model.reference == before  # ...must not update the reference
    # an event that exists only in the evaluation period is unknown to the reference
    assert "erin.ops\x1fCreateAccessKey:success" not in model.reference.user_tok


def test_leave_one_bucket_out_prevents_self_explanation():
    t0 = pd.Timestamp("2025-03-03 10:00", tz="UTC")
    rows = [_row("u1", t0 + pd.Timedelta(days=d), "GetObject", "storage") for d in range(20)]
    rows.append(_row("u1", t0 + pd.Timedelta(days=21), "DeleteObject", "storage"))  # appears exactly once in training
    prep = prepare_frame(pd.DataFrame(rows), CFG)
    ref = BehaviorReference.fit(prep, CFG.bucket_minutes)
    loo = build_unit_features(prep, _ctx(), CFG, ref, loo=True)
    naive = build_unit_features(prep, _ctx(), CFG, ref, loo=False)
    once = loo[loo["n_unseen_actions"] > 0]
    assert len(once) == 1  # with LOO the one-off action is novel for its own bucket...
    assert naive["n_unseen_actions"].sum() == 0  # ...without LOO the training data would hide it from itself


def test_unknown_feature_set_and_missing_reference_are_rejected(base_frame, ds):
    prep = prepare_frame(base_frame, CFG)
    feats = build_unit_features(prep, ds.context, CFG)
    with pytest.raises(ValueError):
        train_anomaly_model(feats, feature_set="does-not-exist")
    with pytest.raises(ValueError):
        train_anomaly_model(feats, feature_set="compact")  # behavioural sets need the train-only reference


def test_original_dataset_is_unchanged_by_extended_scenarios():
    a, b = generate_lab_dataset(42), generate_lab_dataset(42, extended=True)
    assert [r.payload for r in a.baseline] == [r.payload for r in b.baseline]
    assert {str(r.payload) for r in a.evaluation} <= {str(r.payload) for r in b.evaluation}
    assert [t.instance_id for t in a.truth] == [t.instance_id for t in b.truth if t.group == "original"]
