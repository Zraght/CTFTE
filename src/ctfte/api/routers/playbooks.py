from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from ctfte.api.deps import audit_ctx, get_services, require
from ctfte.application.container import Services
from ctfte.constants import Permission
from ctfte.errors import AuthorizationError
from ctfte.response.service import run_to_dict
from ctfte.security.auth import Principal

router = APIRouter(prefix="/v1", tags=["response playbooks"])


class RunRequest(BaseModel):
    mode: Literal["advisory", "human_approved"] = "advisory"


class Decision(BaseModel):
    decision: Literal["approve", "reject", "mark_completed"]
    notes: str | None = Field(default=None, max_length=2000)


@router.post("/incidents/{incident_id}/playbook-runs", summary="Create (or fetch) the advisory / human-approved playbook run")
def create_run(incident_id: str, body: RunRequest, principal: Principal = Depends(require(Permission.PLAYBOOKS_READ)), svc: Services = Depends(get_services)) -> dict:
    if body.mode == "human_approved" and not principal.can(Permission.PLAYBOOKS_APPROVE):
        raise AuthorizationError("creating a human_approved run requires playbooks:approve")
    return run_to_dict(svc.playbooks.create_or_get(incident_id, body.mode, principal.name))


@router.get("/incidents/{incident_id}/playbook-runs", dependencies=[Depends(require(Permission.PLAYBOOKS_READ))])
def list_runs(incident_id: str, svc: Services = Depends(get_services)) -> dict:
    return {"incident_id": incident_id, "runs": [run_to_dict(r) for r in svc.playbooks.list(incident_id)]}


@router.post("/playbook-runs/{run_id}/steps/{step_id}/decision", summary="Record a human decision. CTFTE never executes the step.")
def decide(run_id: str, step_id: str, body: Decision, request: Request, principal: Principal = Depends(require(Permission.PLAYBOOKS_APPROVE)), svc: Services = Depends(get_services)) -> dict:
    run = svc.playbooks.decide(run_id, step_id, body.decision, body.notes, principal.name, principal.role)
    svc.audit.record(action="playbook.decision", resource=f"{run_id}/{step_id}", detail={"decision": body.decision, "incident_id": run.incident_id}, **audit_ctx(request, principal))
    return run_to_dict(run)
