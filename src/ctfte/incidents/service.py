"""Incident lifecycle: create/update/merge from correlation clusters, revisions, triage updates."""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ctfte.constants import IncidentStatus, Verdict
from ctfte.errors import ConflictError, NotFoundError, ValidationFailure
from ctfte.incidents.correlation import Cluster, summarize
from ctfte.infrastructure.db.models import DetectionRow, IncidentRevisionRow, IncidentRow
from ctfte.utils import iso, sha256_hex, utcnow

_ALLOWED = {
    IncidentStatus.OPEN: {IncidentStatus.INVESTIGATING, IncidentStatus.CLOSED},
    IncidentStatus.INVESTIGATING: {IncidentStatus.OPEN, IncidentStatus.CLOSED},
    IncidentStatus.CLOSED: {IncidentStatus.OPEN},
}


def incident_to_dict(i: IncidentRow) -> dict[str, Any]:
    return {
        "id": i.id, "title": i.title, "status": i.status, "verdict": i.verdict, "severity": i.severity,
        "priority": i.priority, "risk_score": i.risk_score, "threat_confidence": i.threat_confidence,
        "anomaly_score": i.anomaly_score, "techniques": i.techniques, "users": i.users, "ips": i.ips,
        "services": i.services, "detection_ids": i.detection_ids, "start_time": iso(i.start_time),
        "end_time": iso(i.end_time), "summary": i.summary, "revision": i.revision, "merged_into": i.merged_into,
        "analyst_notes": i.analyst_notes, "created_at": iso(i.created_at), "updated_at": iso(i.updated_at),
    }


class IncidentService:
    def __init__(self, session: Session) -> None:
        self.session = session

    # ---- queries ------------------------------------------------------------------------
    def get(self, incident_id: str) -> IncidentRow:
        row = self.session.get(IncidentRow, incident_id)
        if row is None:
            raise NotFoundError(f"incident '{incident_id}' not found")
        return row

    def list(self, *, status: str | None, min_risk: float | None, limit: int, offset: int) -> tuple[int, list[IncidentRow]]:
        stmt = select(IncidentRow)
        stmt = stmt.where(IncidentRow.status == status) if status else stmt.where(IncidentRow.status != IncidentStatus.MERGED.value)
        if min_risk is not None:
            stmt = stmt.where(IncidentRow.risk_score >= min_risk)
        total = self.session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        rows = list(self.session.scalars(stmt.order_by(IncidentRow.risk_score.desc(), IncidentRow.start_time).limit(limit).offset(offset)))
        return total, rows

    def detections_of(self, incident: IncidentRow) -> list[DetectionRow]:
        from ctfte.infrastructure.db.repositories import DetectionRepository

        return DetectionRepository(self.session).get_many(list(incident.detection_ids))

    def revisions(self, incident_id: str) -> list[dict[str, Any]]:
        self.get(incident_id)
        rows = self.session.scalars(select(IncidentRevisionRow).where(IncidentRevisionRow.incident_id == incident_id).order_by(IncidentRevisionRow.revision))
        return [{"revision": r.revision, "reason": r.reason, "actor": r.actor, "changes": r.changes, "created_at": iso(r.created_at)} for r in rows]

    # ---- correlation output -> incidents --------------------------------------------------
    def apply_clusters(self, clusters: list[Cluster], late_uids: set[str], actor: str = "system") -> dict[str, int]:
        active = list(self.session.scalars(select(IncidentRow).where(IncidentRow.status != IncidentStatus.MERGED.value)))
        by_detection: dict[str, IncidentRow] = {}
        for inc in active:
            for did in inc.detection_ids:
                by_detection[did] = inc
        created = updated = merged = 0
        for cluster in clusters:
            ids = set(cluster.detection_ids)
            matched = {by_detection[i].id: by_detection[i] for i in ids if i in by_detection}
            prior = self._prior_incidents(cluster, exclude=set(matched))
            data = summarize(cluster, prior)
            if not matched:
                inc = self._create(cluster, data, actor)
                active.append(inc)
                for did in ids:
                    by_detection[did] = inc
                created += 1
                continue
            primary = min(matched.values(), key=lambda i: (i.created_at, i.id))
            reason = (
                "late_event_reprocessing"
                if any(u in late_uids for d in cluster.detections for u in d.event_uids)
                else "new_or_rescored_signals"
            )
            for other in matched.values():
                if other.id != primary.id:
                    self._merge(other, primary, actor)
                    merged += 1
            ids_union = ids
            if self._update(primary, cluster, data, ids_union, reason if len(matched) == 1 else "incident_merge", actor):
                updated += 1
            for did in ids_union:
                by_detection[did] = primary
        self.session.commit()
        return {"created": created, "updated": updated, "merged": merged}

    def _prior_incidents(self, cluster: Cluster, exclude: set[str]) -> int:
        users = cluster.users
        if not users:
            return 0
        n = 0
        for inc in self.session.scalars(select(IncidentRow).where(IncidentRow.start_time < cluster.start, IncidentRow.status != IncidentStatus.MERGED.value)):
            if inc.id not in exclude and set(inc.users) & set(users):
                n += 1
        return n

    def _create(self, cluster: Cluster, data: dict[str, Any], actor: str) -> IncidentRow:
        now = utcnow()
        inc = IncidentRow(
            id="INC-" + sha256_hex(cluster.detection_ids[0])[:10].upper(), status=IncidentStatus.OPEN.value,
            verdict=Verdict.UNKNOWN.value, analyst_notes="", revision=1, created_at=now, updated_at=now,
            users=cluster.users, ips=cluster.ips, services=cluster.services, detection_ids=cluster.detection_ids,
            start_time=cluster.start, end_time=cluster.end, **data,
        )
        self.session.add(inc)
        self.session.flush()
        self._revision(inc, "initial_correlation", actor, {"detections_added": cluster.detection_ids, "risk_score": data["risk_score"]})
        return inc

    def _update(self, inc: IncidentRow, cluster: Cluster, data: dict[str, Any], ids: set[str], reason: str, actor: str) -> bool:
        old_ids = set(inc.detection_ids)
        added, removed = sorted(ids - old_ids), sorted(old_ids - ids)
        before = (inc.risk_score, inc.severity, inc.title)
        changed = bool(added or removed or before != (data["risk_score"], data["severity"], data["title"]))
        if not changed:
            return False
        for k, v in data.items():
            setattr(inc, k, v)
        inc.users, inc.ips, inc.services = cluster.users, cluster.ips, cluster.services
        inc.detection_ids = sorted(ids)
        inc.start_time, inc.end_time = cluster.start, cluster.end
        inc.revision += 1
        inc.updated_at = utcnow()
        self._revision(inc, reason, actor, {"detections_added": added, "detections_removed": removed, "risk_before": before[0], "risk_after": data["risk_score"], "severity_before": before[1], "severity_after": data["severity"]})
        return True

    def _merge(self, other: IncidentRow, primary: IncidentRow, actor: str) -> None:
        other.status, other.merged_into = IncidentStatus.MERGED.value, primary.id
        other.revision += 1
        other.updated_at = utcnow()
        self._revision(other, "merged_into_other_incident", actor, {"merged_into": primary.id})

    def _revision(self, inc: IncidentRow, reason: str, actor: str, changes: dict[str, Any]) -> None:
        self.session.add(IncidentRevisionRow(incident_id=inc.id, revision=inc.revision, reason=reason, actor=actor, changes=changes, created_at=utcnow()))

    # ---- analyst triage ---------------------------------------------------------------------
    def update_triage(self, incident_id: str, *, status: str | None, verdict: str | None, notes: str | None, actor: str) -> IncidentRow:
        inc = self.get(incident_id)
        if inc.status == IncidentStatus.MERGED.value:
            raise ConflictError(f"incident was merged into {inc.merged_into}")
        changes: dict[str, Any] = {}
        if status and status != inc.status:
            try:
                new = IncidentStatus(status)
            except ValueError as exc:
                raise ValidationFailure(f"invalid status '{status}'") from exc
            if new not in _ALLOWED.get(IncidentStatus(inc.status), set()):
                raise ConflictError(f"transition {inc.status} -> {status} is not allowed")
            changes["status"] = [inc.status, status]
            inc.status = status
        if verdict and verdict != inc.verdict:
            try:
                Verdict(verdict)
            except ValueError as exc:
                raise ValidationFailure(f"invalid verdict '{verdict}'") from exc
            changes["verdict"] = [inc.verdict, verdict]
            inc.verdict = verdict
        if notes is not None and notes != inc.analyst_notes:
            changes["analyst_notes"] = "updated"
            inc.analyst_notes = notes[:5000]
        if changes:
            inc.revision += 1
            inc.updated_at = utcnow()
            self._revision(inc, "analyst_update", actor, changes)
        self.session.commit()
        return inc
