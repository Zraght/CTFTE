"""Detection (signal) model shared by rules, ML and hybrid fusion."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ctfte.constants import Severity
from ctfte.utils import iso, sha256_hex


def noisy_or(values: list[float]) -> float:
    """Combine independent evidence strengths: 1 - prod(1 - p_i). Heuristic, NOT a calibrated probability."""
    p = 1.0
    for v in values:
        p *= 1.0 - min(max(float(v), 0.0), 1.0)
    return 1.0 - p


def make_detection_key(*parts: object) -> str:
    return sha256_hex("|".join(str(p) for p in parts))


@dataclass
class Detection:
    detection_key: str
    source: str  # "rule" | "ml"
    name: str
    severity: Severity
    first_seen: datetime
    last_seen: datetime
    trigger_time: datetime
    event_uids: list[str]
    rule_id: str | None = None
    technique_id: str | None = None
    tactic: str | None = None
    entity_key: str = ""
    users: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    description: str = ""
    explanation: dict[str, Any] = field(default_factory=dict)
    base_confidence: float = 0.5
    anomaly_score: float | None = None
    threat_confidence: float = 0.0
    risk_score: float = 0.0
    risk_breakdown: dict[str, Any] = field(default_factory=dict)
    is_alert: bool = False
    suppressed_reason: str | None = None
    authorized_change: bool = False
    profile_conformant: bool = False  # matched a service-account profile on every checked dimension

    @property
    def entity_user(self) -> str | None:
        return self.users[0] if self.users else None

    @property
    def entity_ip(self) -> str | None:
        return self.ips[0] if self.ips else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.detection_key,
            "source": self.source,
            "rule_id": self.rule_id,
            "name": self.name,
            "technique_id": self.technique_id,
            "tactic": self.tactic,
            "severity": str(self.severity),
            "users": self.users,
            "ips": self.ips,
            "services": self.services,
            "first_seen": iso(self.first_seen),
            "last_seen": iso(self.last_seen),
            "trigger_time": iso(self.trigger_time),
            "event_count": len(self.event_uids),
            "anomaly_score": self.anomaly_score,
            "threat_confidence": round(self.threat_confidence, 4),
            "risk_score": self.risk_score,
            "is_alert": self.is_alert,
            "suppressed_reason": self.suppressed_reason,
            "authorized_change": self.authorized_change,
            "service_profile_conformant": self.profile_conformant,
            "description": self.description,
            "explanation": self.explanation,
            "risk_breakdown": self.risk_breakdown,
        }
