from datetime import UTC, datetime

from ctfte.forensics.custody import CustodyService
from ctfte.ingestion.service import IngestService


def payload(i: int, ts: str, user="bob.dev"):
    return {"event_id": f"e-{i}", "event_time": ts, "user": user, "source_ip": "198.51.100.12", "result": "success"}


def service(db_session, settings):
    return IngestService(db_session, settings, CustodyService(db_session), clock=lambda: datetime(2025, 3, 4, tzinfo=UTC))


def test_idempotent_ingestion(db_session, settings):
    svc = service(db_session, settings)
    batch = [payload(1, "2025-03-03T10:00:00Z"), payload(2, "2025-03-03T10:01:00Z")]
    first = svc.ingest("identity_auth", "idp", batch)
    again = svc.ingest("identity_auth", "idp", batch)
    assert first.accepted == 2 and again.accepted == 0 and again.duplicates == 2


def test_rejects_invalid_and_keeps_valid(db_session, settings):
    svc = service(db_session, settings)
    res = svc.ingest("identity_auth", "idp", [payload(1, "2025-03-03T10:00:00Z"), {"event_id": "bad"}, "not-an-object"])
    assert res.accepted == 1 and len(res.rejected) == 2


def test_future_events_are_rejected(db_session, settings):
    res = service(db_session, settings).ingest("identity_auth", "idp", [payload(1, "2030-01-01T00:00:00Z")])
    assert res.accepted == 0 and len(res.rejected) == 1


def test_late_event_detection(db_session, settings):
    svc = service(db_session, settings)
    svc.ingest("identity_auth", "idp", [payload(1, "2025-03-03T12:00:00Z")])
    res = svc.ingest("identity_auth", "idp", [payload(2, "2025-03-03T10:00:00Z"), payload(3, "2025-03-03T11:00:00Z")])
    assert res.accepted == 2 and res.out_of_order == 2 and res.late == 2 and len(res.late_event_uids) == 2


def test_small_disorder_is_not_late(db_session, settings):
    svc = service(db_session, settings)
    svc.ingest("identity_auth", "idp", [payload(1, "2025-03-03T12:00:00Z")])
    res = svc.ingest("identity_auth", "idp", [payload(2, "2025-03-03T11:58:00Z")])
    assert res.out_of_order == 1 and res.late == 0
