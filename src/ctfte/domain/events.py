"""Normalised event model (ECS/OCSF-inspired; not a conformant implementation of either)."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ctfte.constants import SCHEMA_VERSION
from ctfte.utils import iso


@dataclass(frozen=True)
class NormalizedEvent:
    event_uid: str
    dedup_key: str
    native_id: str
    timestamp: datetime  # occurrence time (UTC)
    ingested_at: datetime  # processing time (UTC)
    source_type: str
    source_name: str
    event_category: str
    event_action: str
    event_outcome: str
    cloud_provider: str
    cloud_service: str
    cloud_region: str | None
    user_name: str
    user_type: str | None
    source_ip: str | None
    source_country: str | None
    user_agent: str | None
    session_id: str | None
    mfa_used: bool | None
    target_user: str | None
    target_resource: str | None
    error_code: str | None
    failure_reason: str | None
    bytes_out: int
    attributes: dict[str, Any] = field(default_factory=dict)
    is_late: bool = False
    lateness_seconds: int = 0

    def to_record(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    def to_ecs(self) -> dict[str, Any]:
        return event_record_to_ecs(self.to_record())


EVENT_COLUMNS: list[str] = [f.name for f in dataclasses.fields(NormalizedEvent)]


def event_record_to_ecs(r: dict[str, Any]) -> dict[str, Any]:
    """ECS-style nested view of a normalised event record."""
    ts, ing = r["timestamp"], r["ingested_at"]
    return {
        "@timestamp": iso(ts) if isinstance(ts, datetime) else ts,
        "event": {
            "id": r["native_id"],
            "uid": r["event_uid"],
            "kind": "event",
            "category": [r["event_category"]],
            "action": r["event_action"],
            "outcome": r["event_outcome"],
            "ingested": iso(ing) if isinstance(ing, datetime) else ing,
            "provider": r["source_name"],
            "dataset": r["source_type"],
        },
        "source": {"ip": r["source_ip"], "geo": {"country_iso_code": r["source_country"]}},
        "user": {"name": r["user_name"], "type": r["user_type"], "target": {"name": r["target_user"]}},
        "user_agent": {"original": r["user_agent"]},
        "cloud": {
            "provider": r["cloud_provider"],
            "service": {"name": r["cloud_service"]},
            "region": r["cloud_region"],
        },
        "session": {"id": r["session_id"]},
        "error": {"code": r["error_code"], "message": r["failure_reason"]},
        "ctfte": {
            "schema_version": SCHEMA_VERSION,
            "late": r["is_late"],
            "lateness_seconds": r["lateness_seconds"],
            "mfa_used": r["mfa_used"],
            "target_resource": r["target_resource"],
            "bytes_out": r["bytes_out"],
            "attributes": r["attributes"],
        },
    }
