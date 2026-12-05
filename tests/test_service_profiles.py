"""Phase 1: service-account behaviour profiles (no blanket exclusions, deviations still alert)."""
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from ctfte.application.experiment import records_to_frame, run_seed
from ctfte.config import DetectionConfig
from ctfte.detection.pipeline import run_detection
from ctfte.domain.context import EntityContext
from ctfte.domain.service_profiles import (
    ActivityWindow,
    Observation,
    ProfileException,
    RunLimit,
    ServiceAccountProfile,
    assess,
)
from ctfte.synthetic.generator import build_lab_context, generate_lab_dataset

CFG = DetectionConfig()
SVC = ("svc-etl", "svc-inventory")


@pytest.fixture(scope="module")
def run():
    return run_seed(42, CFG, extended=True)


def _uids(run_, instance):
    ku = {(s, n): u for s, n, u in zip(run_.frame.source_type, run_.frame.native_id, run_.frame.event_uid, strict=True)}
    return {ku[k] for t in run_.dataset.truth if t.scenario_id == instance for k in t.events}


def _svc_rule_detections(run_, account, rule_id):
    return [d for d in run_.result.rule_detections if d.rule_id == rule_id and d.entity_key == f"user:{account}"]


# ---- legitimate activity ---------------------------------------------------------------------
@pytest.mark.parametrize("account,rule", [("svc-etl", "R-T1567-001"), ("svc-inventory", "R-T1087-001")])
def test_legitimate_service_activity_is_traced_but_not_alerted(run, account, rule):
    attack_uids = set().union(*(_uids(run, t.scenario_id) for t in run.dataset.truth))
    benign = [d for d in _svc_rule_detections(run, account, rule) if not (set(d.event_uids) & attack_uids)]
    assert benign, "the raw rule signal must still exist (traceability): profiles never delete detections"
    for d in benign:
        assert d.profile_conformant and d.suppressed_reason == "service_profile_conformant" and not d.is_alert
        sp = d.explanation["service_profile"]
        assert sp["conformant"] and not sp["deviations"] and sp["effect"] == "counter_evidence"
        assert sp["rule_confidence_after_profile"] < sp["rule_confidence_before_profile"]
    assert {c["status"] for c in sp["checks"].values()} <= {"conforms", "not_declared"}


def test_no_p2_false_positives_for_service_accounts_on_original_benchmark():
    r = run_seed(42, CFG).result
    ds = generate_lab_dataset(42)
    assert not [a for a in r.alerts if set(a.users) & set(SVC) and a.first_seen >= ds.eval_start and not a.explanation.get("service_profile", {}).get("deviations")]


# ---- deviations / compromise ------------------------------------------------------------------
@pytest.mark.parametrize("scenario", ["SCN-SVC-ETL-COMPROMISE", "SCN-SVC-INVENTORY-COMPROMISE", "SCN-SVC-INVENTORY-PERSISTENCE"])
def test_compromised_service_account_still_alerts_with_explained_deviations(run, scenario):
    uids = _uids(run, scenario)
    alerts = [a for a in run.result.alerts if uids & set(a.event_uids)]
    assert alerts, f"{scenario} must alert"
    for a in alerts:
        sp = a.explanation["service_profile"]
        assert sp["deviations"], "alert must carry the profile deviations that justify it"
        assert not a.profile_conformant


def test_deviation_dimensions_are_specific(run):
    etl = [a for a in run.result.alerts if _uids(run, "SCN-SVC-ETL-COMPROMISE") & set(a.event_uids)][0]
    dev = set(etl.explanation["service_profile"]["deviations"])
    assert {"origin", "schedule", "volume"} <= dev
    assert etl.explanation["service_profile"]["checks"]["actions"]["status"] == "conforms"  # same action: not a deviation
    pivot = [a for a in run.result.alerts if "svc-inventory" in a.users and a.first_seen.hour == 10 and a.first_seen.minute >= 40]
    assert pivot and {"schedule", "volume"} <= set(pivot[0].explanation["service_profile"]["deviations"])
    assert "origin" not in pivot[0].explanation["service_profile"]["deviations"]  # legitimate host, still caught


def test_t1087_and_t1567_rules_are_not_disabled(run):
    by_rule = {d.rule_id for d in run.result.rule_detections}
    assert {"R-T1087-001", "R-T1567-001", "R-T1098-001", "R-T1110-001"} <= by_rule
    # non-service identities keep full rule behaviour
    heidi = [d for d in run.result.rule_detections if d.rule_id == "R-T1087-001" and d.entity_key == "user:heidi.data"]
    assert heidi and all(not d.profile_conformant and "service_profile" not in d.explanation for d in heidi)


def test_service_account_without_profile_gets_no_leniency():
    ctx = build_lab_context()
    stripped = EntityContext.model_validate({**ctx.model_dump(mode="json"), "service_profiles": []})
    ds = generate_lab_dataset(42)
    df = records_to_frame(ds.all_records())
    alerts = run_detection(df, stripped, CFG, model=None).alerts
    assert any("svc-inventory" in a.users for a in alerts), "without a profile the original (noisy) behaviour is preserved"


def test_victim_service_account_of_brute_force_is_not_excused():
    # detections keyed to an IP (brute force against accounts) never use the victim's profile
    from ctfte.detection.contextualize import _actor
    from ctfte.domain.detections import Detection

    d = Detection.__new__(Detection)
    d.entity_key = "ip:203.0.113.5"
    assert _actor(d) is None


# ---- profile model ---------------------------------------------------------------------------
def test_profile_validation_rejects_dangerous_or_malformed_config():
    with pytest.raises(ValidationError):
        ServiceAccountProfile(account="x", allowed_ip_ranges=["not-an-ip"])
    with pytest.raises(ValidationError):
        ServiceAccountProfile(account="x", allowed_actions=["*"])  # a bare wildcard is "allow everything", not a profile
    with pytest.raises(ValidationError):
        ActivityWindow(start="25:00", end="03:00")
    with pytest.raises(ValidationError):
        EntityContext(service_accounts=["a"], service_profiles=[ServiceAccountProfile(account="b")])  # must be listed
    with pytest.raises(ValueError):
        EntityContext(service_accounts=["a"], service_profiles=[ServiceAccountProfile(account="a"), ServiceAccountProfile(account="A")])


def test_lab_context_json_matches_code():
    import json
    from pathlib import Path

    on_disk = EntityContext.model_validate(json.loads((Path(__file__).parents[1] / "config" / "lab_context.json").read_text()))
    assert on_disk.model_dump(mode="json") == build_lab_context().model_dump(mode="json")


def _obs(**kw):
    base = dict(behavior="download", start=datetime(2025, 1, 6, 2, 30, tzinfo=UTC), end=datetime(2025, 1, 6, 2, 40, tzinfo=UTC),
                services=frozenset({"storage"}), actions=frozenset({"GetObject"}), resources=("corp-data/reports/1.csv",),
                source_ips=("198.51.100.203",), n_events=40, n_bytes=500_000_000, runs_in_day=1)
    base.update(kw)
    return Observation(**base)


PROFILE = build_lab_context().profile_for("svc-etl")


def test_assess_conforming_and_each_dimension_deviates():
    assert assess(PROFILE, _obs()).conformant
    for kw, dim in [
        ({"source_ips": ("203.0.113.9",)}, "origin"), ({"actions": frozenset({"GetObject", "DeleteObject"})}, "actions"),
        ({"resources": ("hr-confidential/x",)}, "resources"), ({"services": frozenset({"storage", "iam"})}, "services"),
        ({"start": datetime(2025, 1, 6, 14, 0, tzinfo=UTC), "end": datetime(2025, 1, 6, 14, 5, tzinfo=UTC)}, "schedule"),
        ({"n_bytes": 5_000_000_000}, "volume"), ({"runs_in_day": 9}, "frequency"),
    ]:
        assert dim in assess(PROFILE, _obs(**kw)).deviations, dim


def test_time_boxed_ticketed_exception_relaxes_only_what_it_names():
    ex = ProfileException(ticket="CHG-1", start=datetime(2025, 1, 6, 0, 0, tzinfo=UTC), end=datetime(2025, 1, 7, 0, 0, tzinfo=UTC),
                          relax=["origin"], extra_ip_ranges=["203.0.113.0/28"])
    p = PROFILE.model_copy(update={"exceptions": [ex]})
    new_origin = _obs(source_ips=("203.0.113.9",))
    res = assess(p, new_origin)
    assert res.conformant and res.exceptions_applied == ["CHG-1"]
    assert "origin" in assess(p, _obs(source_ips=("192.0.2.1",))).deviations  # outside the declared extra range
    late = _obs(source_ips=("203.0.113.9",), start=datetime(2025, 1, 9, 2, 30, tzinfo=UTC), end=datetime(2025, 1, 9, 2, 40, tzinfo=UTC))
    assert "origin" in assess(p, late).deviations  # exception expired
    assert "volume" in assess(p, _obs(source_ips=("203.0.113.9",), n_bytes=5_000_000_000)).deviations  # not relaxed


def test_activity_window_wraps_midnight_and_uses_tolerance():
    w = ActivityWindow(start="23:00", end="01:00")
    assert w.contains(datetime(2025, 1, 6, 23, 30, tzinfo=UTC)) and w.contains(datetime(2025, 1, 7, 0, 30, tzinfo=UTC))
    assert not w.contains(datetime(2025, 1, 7, 2, 0, tzinfo=UTC))
    assert w.contains(datetime(2025, 1, 7, 1, 4, tzinfo=UTC), tolerance_s=300)


def test_documented_limitation_perfect_mimicry_is_conformant():
    """A profile cannot flag an attacker who reproduces origin, schedule, actions, resources AND volume."""
    assert assess(PROFILE, _obs()).conformant  # same observation for the legitimate job and a perfect mimic


def test_undeclared_dimensions_give_no_evidence():
    res = assess(ServiceAccountProfile(account="s"), _obs())
    assert not res.conformant and not res.deviations  # nothing verifiable => no leniency


def test_ml_disagreement_overrides_profile_damping():
    from ctfte.detection.scoring import compute_risk
    from ctfte.domain.detections import Detection

    run_ = run_seed(42, CFG)
    d = next(x for x in run_.result.rule_detections if x.profile_conformant)
    ctx = build_lab_context()
    damped, _ = compute_risk(d, ctx, CFG, related=0, baseline_consistent=False, profile_conformant=True)
    undamped, _ = compute_risk(d, ctx, CFG, related=0, baseline_consistent=False, profile_conformant=False)
    assert damped < undamped and isinstance(d, Detection)
    assert RunLimit(max_events=1).max_events == 1
