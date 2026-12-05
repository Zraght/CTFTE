"""Repositories for the event and detection aggregates."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pandas as pd
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ctfte.domain.detections import Detection
from ctfte.domain.events import EVENT_COLUMNS, event_record_to_ecs
from ctfte.infrastructure.db.models import DetectionRow, EventRow, RawEventRow
from ctfte.utils import utcnow


def event_row_to_record(row: EventRow) -> dict[str, Any]:
    return {c: getattr(row, c) for c in EVENT_COLUMNS}


def event_row_to_dict(row: EventRow) -> dict[str, Any]:
    return {**event_record_to_ecs(event_row_to_record(row)), "raw_event_id": row.raw_event_id}


def events_to_frame(records: list[dict[str, Any]]) -> pd.DataFrame:
    if not records:
        df = pd.DataFrame(columns=EVENT_COLUMNS)
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        return df
    df = pd.DataFrame.from_records(records, columns=EVENT_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


def _chunks(items: list, size: int = 500):
    for i in range(0, len(items), size):
        yield items[i : i + size]


class EventRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def existing_keys(self, keys: list[str]) -> set[str]:
        found: set[str] = set()
        for chunk in _chunks(keys):
            found.update(self.session.scalars(select(EventRow.dedup_key).where(EventRow.dedup_key.in_(chunk))))
        return found

    def max_timestamp(self, source_name: str) -> datetime | None:
        return self.session.scalar(select(func.max(EventRow.timestamp)).where(EventRow.source_name == source_name))

    def get(self, event_uid: str) -> EventRow | None:
        return self.session.get(EventRow, event_uid)

    def get_many(self, uids: list[str]) -> list[EventRow]:
        rows: list[EventRow] = []
        for chunk in _chunks(list(uids)):
            rows.extend(self.session.scalars(select(EventRow).where(EventRow.event_uid.in_(chunk))))
        return rows

    def get_raw(self, raw_id: str) -> RawEventRow | None:
        return self.session.get(RawEventRow, raw_id)

    def fetch_frame(self, since: datetime | None = None, until: datetime | None = None) -> pd.DataFrame:
        stmt = select(EventRow).order_by(EventRow.timestamp)
        if since is not None:
            stmt = stmt.where(EventRow.timestamp >= since)
        if until is not None:
            stmt = stmt.where(EventRow.timestamp <= until)
        return events_to_frame([event_row_to_record(r) for r in self.session.scalars(stmt)])

    def search(
        self, *, user: str | None, ip: str | None, action: str | None, outcome: str | None,
        since: datetime | None, until: datetime | None, limit: int, offset: int,
    ) -> tuple[int, list[EventRow]]:
        stmt = select(EventRow)
        if user:
            stmt = stmt.where(EventRow.user_name == user.lower())
        if ip:
            stmt = stmt.where(EventRow.source_ip == ip)
        if action:
            stmt = stmt.where(EventRow.event_action == action)
        if outcome:
            stmt = stmt.where(EventRow.event_outcome == outcome)
        if since:
            stmt = stmt.where(EventRow.timestamp >= since)
        if until:
            stmt = stmt.where(EventRow.timestamp <= until)
        total = self.session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        rows = list(self.session.scalars(stmt.order_by(EventRow.timestamp.desc()).limit(limit).offset(offset)))
        return total, rows

    def context_events(
        self, users: list[str], ips: list[str], start: datetime, end: datetime, limit: int = 500
    ) -> list[EventRow]:
        from sqlalchemy import or_

        conds = []
        if users:
            conds.append(EventRow.user_name.in_(users))
        if ips:
            conds.append(EventRow.source_ip.in_(ips))
        if not conds:
            return []
        stmt = (
            select(EventRow)
            .where(EventRow.timestamp >= start, EventRow.timestamp <= end, or_(*conds))
            .order_by(EventRow.timestamp)
            .limit(limit)
        )
        return list(self.session.scalars(stmt))


_DET_FIELDS = [
    "source", "rule_id", "name", "technique_id", "tactic", "severity", "entity_key", "users", "ips", "services",
    "first_seen", "last_seen", "trigger_time", "event_uids", "description", "explanation", "base_confidence",
    "anomaly_score", "threat_confidence", "risk_score", "risk_breakdown", "is_alert", "suppressed_reason",
    "authorized_change",
]


class DetectionRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def upsert(self, d: Detection) -> None:
        """Insert or update. Rule detections are matched on (rule, entity, overlapping time) so that
        late events extending an episode update the existing detection instead of duplicating it."""
        row = self.session.get(DetectionRow, d.detection_key)
        if row is None and d.source == "rule":
            pad = timedelta(seconds=60)
            row = self.session.scalars(
                select(DetectionRow)
                .where(
                    DetectionRow.rule_id == d.rule_id,
                    DetectionRow.entity_key == d.entity_key,
                    DetectionRow.first_seen <= d.last_seen + pad,
                    DetectionRow.last_seen >= d.first_seen - pad,
                )
                .order_by(DetectionRow.first_seen)
                .limit(1)
            ).first()
        now = utcnow()
        if row is None:
            row = DetectionRow(id=d.detection_key, created_at=now)
            self.session.add(row)
        else:
            d.detection_key = row.id
        for name in _DET_FIELDS:
            value = getattr(d, name)
            setattr(row, name, str(value) if name == "severity" else value)
        row.entity_user = d.entity_user
        row.entity_ip = d.entity_ip
        row.updated_at = now

    def get(self, detection_id: str) -> DetectionRow | None:
        return self.session.get(DetectionRow, detection_id)

    def get_many(self, ids: list[str]) -> list[DetectionRow]:
        rows: list[DetectionRow] = []
        for chunk in _chunks(list(ids)):
            rows.extend(self.session.scalars(select(DetectionRow).where(DetectionRow.id.in_(chunk))))
        return sorted(rows, key=lambda r: (r.first_seen, r.id))

    def search(
        self, *, source: str | None, rule_id: str | None, technique: str | None, user: str | None,
        ip: str | None, alerts_only: bool, min_risk: float | None, limit: int, offset: int,
    ) -> tuple[int, list[DetectionRow]]:
        stmt = select(DetectionRow)
        if source:
            stmt = stmt.where(DetectionRow.source == source)
        if rule_id:
            stmt = stmt.where(DetectionRow.rule_id == rule_id)
        if technique:
            stmt = stmt.where(DetectionRow.technique_id == technique)
        if user:
            stmt = stmt.where(DetectionRow.entity_user == user.lower())
        if ip:
            stmt = stmt.where(DetectionRow.entity_ip == ip)
        if alerts_only:
            stmt = stmt.where(DetectionRow.is_alert.is_(True))
        if min_risk is not None:
            stmt = stmt.where(DetectionRow.risk_score >= min_risk)
        total = self.session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        rows = list(self.session.scalars(stmt.order_by(DetectionRow.risk_score.desc()).limit(limit).offset(offset)))
        return total, rows


def detection_row_to_dict(r: DetectionRow, with_events: bool = False) -> dict[str, Any]:
    from ctfte.utils import iso

    d = {
        "id": r.id, "source": r.source, "rule_id": r.rule_id, "name": r.name, "technique_id": r.technique_id,
        "tactic": r.tactic, "severity": r.severity, "users": r.users, "ips": r.ips, "services": r.services,
        "first_seen": iso(r.first_seen), "last_seen": iso(r.last_seen), "trigger_time": iso(r.trigger_time),
        "event_count": len(r.event_uids), "anomaly_score": r.anomaly_score,
        "threat_confidence": round(r.threat_confidence, 4), "risk_score": r.risk_score, "is_alert": r.is_alert,
        "suppressed_reason": r.suppressed_reason, "authorized_change": r.authorized_change,
        "description": r.description, "explanation": r.explanation, "risk_breakdown": r.risk_breakdown,
    }
    if with_events:
        d["event_uids"] = r.event_uids
    return d
