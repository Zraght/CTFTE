from datetime import UTC, datetime, timedelta

from ctfte.constants import Severity
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection
from ctfte.incidents.correlation import correlate, summarize

T0 = datetime(2025, 3, 10, 2, 0, tzinfo=UTC)


def det(key, rule, tech, minutes, users, ips, risk=60.0):
    t = T0 + timedelta(minutes=minutes)
    return Detection(detection_key=key, source="rule", name=key, severity=Severity.HIGH, first_seen=t, last_seen=t + timedelta(minutes=2),
                     trigger_time=t, event_uids=[key], rule_id=rule, technique_id=tech, users=users, ips=ips,
                     threat_confidence=0.7, risk_score=risk, is_alert=True)


def test_alerts_sharing_identity_or_ip_are_one_incident():
    ctx = EntityContext(trusted_ip_prefixes=["198.51.100.0/24"])
    alerts = [
        det("a", "R-T1110-001", "T1110", 0, ["ivan"], ["203.0.113.7"]),
        det("b", "R-T1078-001", "T1078", 10, ["ivan"], ["203.0.113.7"]),
        det("c", "R-T1087-001", "T1087", 20, ["ivan"], []),
        det("d", "R-T1098-001", "T1098", 400, ["ivan"], []),  # beyond the gap: separate incident
        det("e", "R-T1087-001", "T1087", 5, ["judy"], ["198.51.100.5"]),  # trusted IP must not glue users
        det("f", "R-T1087-001", "T1087", 6, ["kim"], ["198.51.100.5"]),
    ]
    clusters = correlate(alerts, ctx, gap_s=3600)
    groups = sorted(sorted(d.detection_key for d in c.detections) for c in clusters)
    assert groups == [["a", "b", "c"], ["d"], ["e"], ["f"]]


def test_summary_scores_reward_multi_stage_chains():
    ctx = EntityContext()
    cl = correlate([det("a", "R1", "T1110", 0, ["u"], []), det("b", "R2", "T1078", 5, ["u"], []), det("c", "R3", "T1098", 9, ["u"], [])], ctx, 3600)[0]
    s = summarize(cl)
    assert [t["id"] for t in s["techniques"]] == ["T1110", "T1078", "T1098"]
    assert s["risk_score"] == 70.0 and s["severity"] == "critical"
