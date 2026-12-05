"""Evidence preservation and integrity verification."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ctfte.constants import SCHEMA_VERSION, IncidentStatus
from ctfte.errors import ConflictError, IntegrityViolation, NotFoundError
from ctfte.forensics.custody import CustodyService
from ctfte.incidents.service import IncidentService, incident_to_dict
from ctfte.incidents.timeline import build_timeline
from ctfte.infrastructure.db.models import EvidenceItemRow
from ctfte.infrastructure.db.repositories import EventRepository, detection_row_to_dict, event_row_to_record
from ctfte.utils import canonical_json, iso, new_id, sha256_hex, utcnow


def item_to_dict(i: EvidenceItemRow, with_content: bool = False) -> dict[str, Any]:
    d = {
        "evidence_id": i.id, "incident_id": i.incident_id, "kind": i.kind, "source_ref": i.source_ref,
        "sha256": i.sha256, "size_bytes": i.size_bytes, "acquired_at": iso(i.acquired_at), "acquired_by": i.acquired_by,
        "derived_from": i.derived_from, "transformation": i.transformation,
    }
    if with_content:
        d["content"] = i.content
    return d


class EvidenceService:
    def __init__(self, session: Session, custody: CustodyService, incidents: IncidentService) -> None:
        self.session, self.custody, self.incidents = session, custody, incidents
        self.events = EventRepository(session)

    def items(self, incident_id: str) -> list[EvidenceItemRow]:
        return list(self.session.scalars(select(EvidenceItemRow).where(EvidenceItemRow.incident_id == incident_id).order_by(EvidenceItemRow.acquired_at, EvidenceItemRow.id)))

    # ---- preservation ---------------------------------------------------------------------
    def preserve(self, incident_id: str, actor: str, role: str | None = None) -> dict[str, Any]:
        inc = self.incidents.get(incident_id)
        if inc.status == IncidentStatus.MERGED.value:
            raise ConflictError(f"incident was merged into {inc.merged_into}; preserve evidence on that incident")
        detections = self.incidents.detections_of(inc)
        uids = sorted({u for d in detections for u in d.event_uids})
        existing = {(i.kind, i.source_ref, i.sha256): i.id for i in self.items(incident_id)}
        raw_evidence: dict[str, str] = {k[1]: v for k, v in existing.items() if k[0] == "raw_event"}
        added: dict[str, int] = {}

        def add(kind: str, ref: str, content: str, derived_from: str | None = None, transformation: str | None = None) -> str:
            digest = sha256_hex(content)
            key = (kind, ref, digest)
            if key in existing:
                return existing[key]
            eid = "ev_" + new_id()[:20]
            self.session.add(
                EvidenceItemRow(
                    id=eid, incident_id=incident_id, kind=kind, source_ref=ref, sha256=digest,
                    size_bytes=len(content.encode("utf-8")), content=content, acquired_at=utcnow(), acquired_by=actor,
                    derived_from=derived_from, transformation=transformation,
                )
            )
            existing[key] = eid
            added[kind] = added.get(kind, 0) + 1
            return eid

        for row in self.events.get_many(uids):
            raw = self.events.get_raw(row.raw_event_id)
            if raw is None or sha256_hex(raw.raw_json) != raw.raw_sha256:
                raise IntegrityViolation(f"original record for event {row.event_uid} is missing or fails its stored hash")
            raw_eid = add("raw_event", raw.id, raw.raw_json)
            raw_evidence[raw.id] = raw_eid
            add("normalized_event", row.event_uid, canonical_json(event_row_to_record(row)), raw_eid, f"normalize:{row.source_type}@{SCHEMA_VERSION}")
        for d in detections:
            add("detection_snapshot", d.id, canonical_json(detection_row_to_dict(d, with_events=True)), None, "detect:rules+ml@v1")
        timeline = build_timeline(self.events, inc, detections)
        add("timeline_snapshot", inc.id, canonical_json(timeline), None, "timeline:reconstruct@v1")
        add("incident_snapshot", inc.id, canonical_json(incident_to_dict(inc)), None, "correlate:incident@v1")
        self.session.flush()
        all_items = self.items(incident_id)
        root = sha256_hex("".join(sorted(i.sha256 for i in all_items)))
        self.custody.record(
            "evidence_preserved", actor, role=role, incident_id=incident_id,
            detail={"operation_id": new_id(), "added": added, "total_items": len(all_items), "items_root_sha256": root, "incident_revision": inc.revision},
        )
        self.session.commit()
        return {"incident_id": incident_id, "added": added, "total_items": len(all_items), "items_root_sha256": root}

    # ---- verification ---------------------------------------------------------------------
    def verify(self, incident_id: str, actor: str, role: str | None = None) -> dict[str, Any]:
        self.incidents.get(incident_id)
        items = self.items(incident_id)
        ids = {i.id for i in items}
        failures: list[dict[str, str]] = []
        for it in items:
            if sha256_hex(it.content) != it.sha256:
                failures.append({"evidence_id": it.id, "kind": it.kind, "reason": "preserved_content_hash_mismatch"})
            if it.derived_from and it.derived_from not in ids:
                failures.append({"evidence_id": it.id, "kind": it.kind, "reason": "missing_parent_evidence"})
            if it.kind == "raw_event":
                raw = self.events.get_raw(it.source_ref)
                if raw is not None and raw.raw_sha256 != it.sha256:
                    failures.append({"evidence_id": it.id, "kind": it.kind, "reason": "source_record_diverged_from_preserved_copy"})
        chain = self.custody.verify_chain()
        ok = not failures and chain["ok"] and bool(items)
        result = {"incident_id": incident_id, "ok": ok, "items_checked": len(items), "failures": failures, "custody_chain": chain, "verified_at": iso(utcnow())}
        if not items:
            result["note"] = "no evidence preserved yet"
        self.custody.record("integrity_verified", actor, role=role, incident_id=incident_id, detail={"ok": ok, "items": len(items), "failures": len(failures), "custody_chain_ok": chain["ok"]})
        self.session.commit()
        return result

    def get_item(self, incident_id: str, evidence_id: str, actor: str, role: str | None = None) -> dict[str, Any]:
        it = self.session.get(EvidenceItemRow, evidence_id)
        if it is None or it.incident_id != incident_id:
            raise NotFoundError(f"evidence '{evidence_id}' not found for incident {incident_id}")
        self.custody.record("evidence_accessed", actor, role=role, incident_id=incident_id, evidence_id=evidence_id, detail={"kind": it.kind, "sha256": it.sha256})
        self.session.commit()
        return item_to_dict(it, with_content=True)
