"""Playbook runs: Advisory (read-only) and Human-approved (explicit analyst authorisation).

CTFTE records recommendations and approvals. It NEVER executes actions on external systems.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ctfte.constants import Role
from ctfte.errors import AuthorizationError, ConflictError, NotFoundError, ValidationFailure
from ctfte.incidents.service import IncidentService
from ctfte.infrastructure.db.models import PlaybookRunRow
from ctfte.response.playbooks import recommend_steps
from ctfte.utils import iso, new_id, utcnow

MODES = ("advisory", "human_approved")
DECISIONS = {"approve": "approved", "reject": "rejected", "mark_completed": "completed_externally"}


def run_to_dict(r: PlaybookRunRow) -> dict[str, Any]:
    return {
        "run_id": r.id, "incident_id": r.incident_id, "mode": r.mode, "steps": r.steps, "created_by": r.created_by,
        "created_at": iso(r.created_at), "updated_at": iso(r.updated_at),
        "execution_notice": "CTFTE does not execute any step. Approved steps must be carried out by a human in the target system.",
    }


class PlaybookService:
    def __init__(self, session: Session, incidents: IncidentService) -> None:
        self.session, self.incidents = session, incidents

    def create_or_get(self, incident_id: str, mode: str, actor: str) -> PlaybookRunRow:
        if mode not in MODES:
            raise ValidationFailure(f"mode must be one of {MODES}")
        inc = self.incidents.get(incident_id)
        run = self.session.scalars(select(PlaybookRunRow).where(PlaybookRunRow.incident_id == incident_id, PlaybookRunRow.mode == mode)).first()
        if run is not None:
            return run
        now = utcnow()
        run = PlaybookRunRow(
            id=new_id(), incident_id=incident_id, mode=mode, created_by=actor, created_at=now, updated_at=now,
            steps=recommend_steps([t["id"] for t in inc.techniques]),
        )
        self.session.add(run)
        self.session.commit()
        return run

    def list(self, incident_id: str) -> list[PlaybookRunRow]:
        self.incidents.get(incident_id)
        return list(self.session.scalars(select(PlaybookRunRow).where(PlaybookRunRow.incident_id == incident_id)))

    def decide(self, run_id: str, step_id: str, decision: str, notes: str | None, actor: str, role: Role) -> PlaybookRunRow:
        run = self.session.get(PlaybookRunRow, run_id)
        if run is None:
            raise NotFoundError("playbook run not found")
        if run.mode != "human_approved":
            raise ConflictError("advisory runs are read-only; create a 'human_approved' run to record decisions")
        if decision not in DECISIONS:
            raise ValidationFailure(f"decision must be one of {sorted(DECISIONS)}")
        steps = [dict(s) for s in run.steps]
        step = next((s for s in steps if s["step_id"] == step_id), None)
        if step is None:
            raise NotFoundError(f"step '{step_id}' not found")
        if decision in ("approve", "reject") and not step["requires_approval"]:
            raise ConflictError("this step does not require approval")
        if decision == "approve" and step["risk"] == "high" and role != Role.ADMIN:
            raise AuthorizationError("high-risk steps can only be approved by an admin")
        if decision == "mark_completed" and step["status"] != "approved" and step["requires_approval"]:
            raise ConflictError("only approved steps can be marked as completed")
        step.update(status=DECISIONS[decision], decided_by=actor, decided_at=iso(utcnow()), notes=(notes or "")[:2000])
        run.steps = steps  # reassign so the JSON change is persisted
        run.updated_at = utcnow()
        self.session.commit()
        return run
