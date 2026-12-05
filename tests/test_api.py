import pytest


@pytest.fixture
def seeded(client, admin):
    r = client.post("/v1/lab/seed", json={"seed": 42, "deliver_late": True}, headers=admin)
    assert r.status_code == 200, r.text
    return r.json()


def test_authentication_and_rbac(client, admin):
    assert client.get("/v1/incidents").status_code == 401
    assert client.get("/v1/incidents", headers={"X-API-Key": "wrong-key-wrong-key-wrong-key"}).status_code == 401
    created = client.post("/v1/admin/api-keys", json={"name": "viewer-1", "role": "viewer"}, headers=admin)
    assert created.status_code == 200
    viewer = {"X-API-Key": created.json()["api_key"]}
    assert client.get("/v1/incidents", headers=viewer).status_code == 200
    assert client.post("/v1/analysis/run", headers=viewer).status_code == 403
    assert client.get("/v1/admin/api-keys", headers=viewer).status_code == 403
    audit = client.get("/v1/admin/audit", headers=admin).json()["items"]
    assert any(a["action"] == "authz.denied" for a in audit)


def test_ingest_endpoint_validates_and_is_idempotent(client, admin):
    body = {"source_type": "identity_auth", "source_name": "idp", "events": [
        {"event_id": "x-1", "event_time": "2025-03-03T10:00:00Z", "user": "bob.dev", "result": "success"}, {"bad": True}]}
    r1 = client.post("/v1/ingest/events", json=body, headers=admin).json()
    r2 = client.post("/v1/ingest/events", json=body, headers=admin).json()
    assert r1["ingest"]["accepted"] == 1 and r1["ingest"]["rejected_count"] == 1
    assert r2["ingest"]["accepted"] == 0 and r2["ingest"]["duplicates"] == 1


def test_end_to_end_incident_forensics_and_playbooks(client, admin, seeded):
    assert seeded["late_delivery"]["late"] >= 1
    incidents = client.get("/v1/incidents", headers=admin).json()["items"]
    assert incidents
    top = max(incidents, key=lambda i: len(i["techniques"]))
    iid = top["id"]
    revs = client.get(f"/v1/incidents/{iid}/revisions", headers=admin).json()["revisions"]
    assert revs[0]["reason"] == "initial_correlation"

    # a report is refused until evidence is preserved and a manifest exists
    assert client.get(f"/v1/incidents/{iid}/report", headers=admin).status_code == 409
    assert client.post(f"/v1/incidents/{iid}/evidence/preserve", headers=admin).status_code == 200
    assert client.post(f"/v1/incidents/{iid}/manifest", headers=admin).status_code == 200
    verify = client.post(f"/v1/incidents/{iid}/evidence/verify", headers=admin).json()
    assert verify["ok"] is True and verify["custody_chain"]["ok"] is True
    rep = client.get(f"/v1/incidents/{iid}/report", headers=admin)
    assert rep.status_code == 200 and "Incident Report" in rep.text and "ADVISORY" in rep.text
    assert client.get("/v1/admin/custody/verify", headers=admin).json()["ok"] is True

    # advisory is read-only; human-approved records decisions but never executes
    adv = client.post(f"/v1/incidents/{iid}/playbook-runs", json={"mode": "advisory"}, headers=admin).json()
    step = next(s for s in adv["steps"] if s["requires_approval"])
    r = client.post(f"/v1/playbook-runs/{adv['run_id']}/steps/{step['step_id']}/decision", json={"decision": "approve"}, headers=admin)
    assert r.status_code == 409
    ha = client.post(f"/v1/incidents/{iid}/playbook-runs", json={"mode": "human_approved"}, headers=admin).json()
    step = next(s for s in ha["steps"] if s["requires_approval"])
    r = client.post(f"/v1/playbook-runs/{ha['run_id']}/steps/{step['step_id']}/decision", json={"decision": "approve", "notes": "ok"}, headers=admin)
    assert r.status_code == 200
    assert next(s for s in r.json()["steps"] if s["step_id"] == step["step_id"])["status"] == "approved"


def test_security_headers_and_error_shape(client):
    r = client.get("/v1/incidents")
    assert r.headers["x-content-type-options"] == "nosniff" and "x-request-id" in r.headers
    assert r.json()["error"]["code"] == "unauthenticated"
