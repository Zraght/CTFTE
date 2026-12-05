from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from ctfte.ingestion.normalizer import compute_dedup_key, normalize_event

NOW = datetime(2025, 3, 3, 12, tzinfo=UTC)


def auth(**kw):
    base = {"event_id": "a-1", "event_time": "2025-03-03T10:00:00Z", "user": "Bob.Dev", "source_ip": "198.51.100.12",
            "result": "failure", "geo_country": "us"}
    return {**base, **kw}


def test_identity_event_is_normalised():
    e = normalize_event("identity_auth", "idp", auth(), NOW)
    assert e.user_name == "bob.dev" and e.event_outcome == "failure" and e.event_category == "authentication"
    assert e.source_country == "US" and e.timestamp.tzinfo is not None
    ecs = e.to_ecs()
    assert ecs["event"]["action"] == "login" and ecs["source"]["ip"] == "198.51.100.12"


def test_naive_timestamp_is_rejected():
    with pytest.raises(ValidationError):
        normalize_event("identity_auth", "idp", auth(event_time="2025-03-03T10:00:00"), NOW)


def test_invalid_ip_becomes_none_but_event_is_kept():
    assert normalize_event("identity_auth", "idp", auth(source_ip="not-an-ip"), NOW).source_ip is None


def test_cloud_api_event():
    raw = {"eventID": "c-1", "eventTime": "2025-03-03T10:00:00Z", "eventSource": "iam.cloud.example", "eventName": "AttachUserPolicy",
           "userIdentity": {"userName": "alice.admin"}, "sourceIPAddress": "198.51.100.10",
           "requestParameters": {"userName": "Erin.Ops", "policyArn": "arn:p/ReadOnlyAccess"}, "bytesOut": 5}
    e = normalize_event("cloud_api", "api", raw, NOW)
    assert e.event_category == "iam" and e.target_user == "erin.ops" and e.bytes_out == 5 and e.event_outcome == "success"


def test_cloud_api_requires_a_principal():
    raw = {"eventID": "c-2", "eventTime": "2025-03-03T10:00:00Z", "eventSource": "iam.x", "eventName": "ListUsers", "userIdentity": {}}
    with pytest.raises(ValidationError):
        normalize_event("cloud_api", "api", raw, NOW)


def test_control_characters_are_stripped_and_dedup_is_stable():
    e = normalize_event("identity_auth", "idp", auth(user="bob\x00.dev"), NOW)
    assert e.user_name == "bob.dev"
    assert compute_dedup_key("idp", "identity_auth", "a-1") == e.dedup_key
