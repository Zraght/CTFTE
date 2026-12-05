"""ORM models. Append-only tables are protected by DB triggers (see immutability.py)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from ctfte.domain.events import NormalizedEvent
from ctfte.infrastructure.db.base import Base, JSONType, UTCDateTime

IMMUTABLE_TABLES = ["raw_events", "evidence_items", "evidence_manifests", "custody_log", "audit_log"]


class RawEventRow(Base):
    """Original telemetry exactly as received (canonical JSON text). Append-only."""

    __tablename__ = "raw_events"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    dedup_key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    source_type: Mapped[str] = mapped_column(String(32))
    source_name: Mapped[str] = mapped_column(String(128))
    batch_id: Mapped[str] = mapped_column(String(32), index=True)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime)
    raw_json: Mapped[str] = mapped_column(Text)
    raw_sha256: Mapped[str] = mapped_column(String(64))


class EventRow(Base):
    """Derived, normalised event."""

    __tablename__ = "events"
    event_uid: Mapped[str] = mapped_column(String(40), primary_key=True)
    dedup_key: Mapped[str] = mapped_column(String(64), unique=True)
    native_id: Mapped[str] = mapped_column(String(128))
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime)
    source_type: Mapped[str] = mapped_column(String(32))
    source_name: Mapped[str] = mapped_column(String(128))
    event_category: Mapped[str] = mapped_column(String(32))
    event_action: Mapped[str] = mapped_column(String(128), index=True)
    event_outcome: Mapped[str] = mapped_column(String(16))
    cloud_provider: Mapped[str] = mapped_column(String(32))
    cloud_service: Mapped[str] = mapped_column(String(64))
    cloud_region: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_name: Mapped[str] = mapped_column(String(256), index=True)
    user_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    source_country: Mapped[str | None] = mapped_column(String(2), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    session_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    mfa_used: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    target_user: Mapped[str | None] = mapped_column(String(256), nullable=True)
    target_resource: Mapped[str | None] = mapped_column(String(512), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    failure_reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
    bytes_out: Mapped[int] = mapped_column(BigInteger, default=0)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    is_late: Mapped[bool] = mapped_column(Boolean, default=False)
    lateness_seconds: Mapped[int] = mapped_column(Integer, default=0)
    raw_event_id: Mapped[str] = mapped_column(ForeignKey("raw_events.id"), index=True)

    __table_args__ = (Index("ix_events_source_ts", "source_name", "timestamp"),)

    @classmethod
    def from_event(cls, e: NormalizedEvent, raw_event_id: str) -> EventRow:
        return cls(**e.to_record(), raw_event_id=raw_event_id)


class DetectionRow(Base):
    __tablename__ = "detections"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source: Mapped[str] = mapped_column(String(16), index=True)
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(256))
    technique_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    tactic: Mapped[str | None] = mapped_column(String(256), nullable=True)
    severity: Mapped[str] = mapped_column(String(16))
    entity_key: Mapped[str] = mapped_column(String(300), index=True)
    entity_user: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    entity_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    users: Mapped[list] = mapped_column(JSONType, default=list)
    ips: Mapped[list] = mapped_column(JSONType, default=list)
    services: Mapped[list] = mapped_column(JSONType, default=list)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    trigger_time: Mapped[datetime] = mapped_column(UTCDateTime)
    event_uids: Mapped[list] = mapped_column(JSONType, default=list)
    description: Mapped[str] = mapped_column(Text, default="")
    explanation: Mapped[dict] = mapped_column(JSONType, default=dict)
    base_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    threat_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    risk_breakdown: Mapped[dict] = mapped_column(JSONType, default=dict)
    is_alert: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    suppressed_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    authorized_change: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class IncidentRow(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    title: Mapped[str] = mapped_column(String(512))
    status: Mapped[str] = mapped_column(String(16), index=True)
    verdict: Mapped[str] = mapped_column(String(32), default="unknown")
    analyst_notes: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16))
    priority: Mapped[str] = mapped_column(String(2))
    risk_score: Mapped[float] = mapped_column(Float, index=True)
    threat_confidence: Mapped[float] = mapped_column(Float)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    techniques: Mapped[list] = mapped_column(JSONType, default=list)
    users: Mapped[list] = mapped_column(JSONType, default=list)
    ips: Mapped[list] = mapped_column(JSONType, default=list)
    services: Mapped[list] = mapped_column(JSONType, default=list)
    detection_ids: Mapped[list] = mapped_column(JSONType, default=list)
    start_time: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    end_time: Mapped[datetime] = mapped_column(UTCDateTime)
    summary: Mapped[str] = mapped_column(Text, default="")
    revision: Mapped[int] = mapped_column(Integer, default=1)
    merged_into: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class IncidentRevisionRow(Base):
    __tablename__ = "incident_revisions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    revision: Mapped[int] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(String(64))
    actor: Mapped[str] = mapped_column(String(128))
    changes: Mapped[dict] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    __table_args__ = (UniqueConstraint("incident_id", "revision"),)


class EvidenceItemRow(Base):
    """Preserved evidence copy. Append-only."""

    __tablename__ = "evidence_items"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    source_ref: Mapped[str] = mapped_column(String(128))
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    content: Mapped[str] = mapped_column(Text)
    acquired_at: Mapped[datetime] = mapped_column(UTCDateTime)
    acquired_by: Mapped[str] = mapped_column(String(128))
    derived_from: Mapped[str | None] = mapped_column(String(32), nullable=True)
    transformation: Mapped[str | None] = mapped_column(String(128), nullable=True)
    __table_args__ = (UniqueConstraint("incident_id", "kind", "source_ref", "sha256"),)


class ManifestRow(Base):
    """Signed evidence manifest. Append-only."""

    __tablename__ = "evidence_manifests"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    content: Mapped[str] = mapped_column(Text)
    content_sha256: Mapped[str] = mapped_column(String(64))
    signature_b64: Mapped[str] = mapped_column(Text)
    signature_algorithm: Mapped[str] = mapped_column(String(32))
    signing_key_id: Mapped[str] = mapped_column(String(32))
    public_key_b64: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    created_by: Mapped[str] = mapped_column(String(128))
    __table_args__ = (UniqueConstraint("incident_id", "version"),)


class CustodyLogRow(Base):
    """Hash-chained chain-of-custody log. Append-only."""

    __tablename__ = "custody_log"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime)
    action: Mapped[str] = mapped_column(String(64), index=True)
    actor: Mapped[str] = mapped_column(String(128))
    role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    incident_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    evidence_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    detail: Mapped[str] = mapped_column(Text)  # canonical JSON text (exact bytes are hashed)
    prev_hash: Mapped[str] = mapped_column(String(64), unique=True)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True)


class AuditLogRow(Base):
    """Administrative / security audit trail. Append-only."""

    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    actor: Mapped[str] = mapped_column(String(128))
    role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    resource: Mapped[str | None] = mapped_column(String(256), nullable=True)
    outcome: Mapped[str] = mapped_column(String(16))
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[dict] = mapped_column(JSONType, default=dict)


class PlaybookRunRow(Base):
    __tablename__ = "playbook_runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    mode: Mapped[str] = mapped_column(String(16))
    steps: Mapped[list] = mapped_column(JSONType, default=list)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
    __table_args__ = (UniqueConstraint("incident_id", "mode"),)


class ApiKeyRow(Base):
    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    role: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    key_prefix: Mapped[str] = mapped_column(String(16))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    created_by: Mapped[str] = mapped_column(String(128))
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class ModelRegistryRow(Base):
    __tablename__ = "ml_models"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    path: Mapped[str] = mapped_column(String(512))
    sha256: Mapped[str] = mapped_column(String(64))
    trained_at: Mapped[datetime] = mapped_column(UTCDateTime)
    trained_by: Mapped[str] = mapped_column(String(128))
    n_samples: Mapped[int] = mapped_column(Integer)
    feature_names: Mapped[list] = mapped_column(JSONType, default=list)
    params: Mapped[dict] = mapped_column(JSONType, default=dict)
    active: Mapped[bool] = mapped_column(Boolean, default=False)
