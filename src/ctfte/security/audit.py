"""Administrative audit trail (append-only table)."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ctfte.infrastructure.db.models import AuditLogRow
from ctfte.utils import iso, utcnow


class AuditService:
    def __init__(self, session: Session) -> None:
        self.session = session

    def record(
        self, *, actor: str, action: str, role: str | None = None, resource: str | None = None,
        outcome: str = "success", source_ip: str | None = None, request_id: str | None = None,
        detail: dict[str, Any] | None = None, commit: bool = True,
    ) -> None:
        self.session.add(
            AuditLogRow(
                timestamp=utcnow(), actor=actor, role=role, action=action, resource=resource, outcome=outcome,
                source_ip=source_ip, request_id=request_id, detail=detail or {},
            )
        )
        if commit:
            self.session.commit()

    def list(self, *, action: str | None, actor: str | None, limit: int, offset: int) -> list[dict[str, Any]]:
        stmt = select(AuditLogRow)
        if action:
            stmt = stmt.where(AuditLogRow.action == action)
        if actor:
            stmt = stmt.where(AuditLogRow.actor == actor)
        rows = self.session.scalars(stmt.order_by(AuditLogRow.id.desc()).limit(limit).offset(offset))
        return [
            {
                "id": r.id, "timestamp": iso(r.timestamp), "actor": r.actor, "role": r.role, "action": r.action,
                "resource": r.resource, "outcome": r.outcome, "source_ip": r.source_ip, "request_id": r.request_id,
                "detail": r.detail,
            }
            for r in rows
        ]
