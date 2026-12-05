"""Forensic timeline reconstruction for an incident."""
from __future__ import annotations

from typing import Any

from ctfte.infrastructure.db.models import DetectionRow, IncidentRow
from ctfte.infrastructure.db.repositories import EventRepository
from ctfte.utils import iso


def build_timeline(
    events: EventRepository, incident: IncidentRow, detections: list[DetectionRow], *, context_minutes: int = 5, limit: int = 600,
) -> dict[str, Any]:
    from datetime import timedelta

    evidence_uids: dict[str, list[str]] = {}
    for d in detections:
        for uid in d.event_uids:
            evidence_uids.setdefault(uid, []).append(d.id)
    rows = {r.event_uid: r for r in events.get_many(list(evidence_uids))}
    pad = timedelta(minutes=context_minutes)
    for r in events.context_events(incident.users, incident.ips, incident.start_time - pad, incident.end_time + pad):
        rows.setdefault(r.event_uid, r)
    entries: list[dict[str, Any]] = []
    for uid, r in rows.items():
        entries.append(
            {
                "timestamp": iso(r.timestamp), "type": "event", "event_uid": uid, "action": r.event_action,
                "outcome": r.event_outcome, "user": r.user_name, "source_ip": r.source_ip, "service": r.cloud_service,
                "target_user": r.target_user, "is_late": r.is_late, "in_evidence": uid in evidence_uids,
                "detections": evidence_uids.get(uid, []),
            }
        )
    for d in detections:
        entries.append(
            {
                "timestamp": iso(d.trigger_time), "type": "detection", "detection_id": d.id, "name": d.name,
                "technique_id": d.technique_id, "severity": d.severity, "risk_score": d.risk_score, "source": d.source,
            }
        )
    entries.sort(key=lambda e: (e["timestamp"], 0 if e["type"] == "event" else 1, e.get("event_uid", e.get("detection_id", ""))))
    truncated = len(entries) > limit
    return {"incident_id": incident.id, "entries": entries[:limit], "total_entries": len(entries), "truncated": truncated}
