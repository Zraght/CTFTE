from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from ctfte.api.deps import audit_ctx, get_services, require
from ctfte.application.container import Services
from ctfte.constants import Permission
from ctfte.incidents.service import incident_to_dict
from ctfte.incidents.timeline import build_timeline
from ctfte.infrastructure.db.repositories import detection_row_to_dict
from ctfte.security.auth import Principal

router = APIRouter(prefix="/v1", tags=["incidents"])


class TriageUpdate(BaseModel):
    status: Literal["open", "investigating", "closed"] | None = None
    verdict: Literal["unknown", "true_positive", "false_positive", "benign_true_positive"] | None = None
    analyst_notes: str | None = Field(default=None, max_length=5000)


@router.post("/analysis/run", tags=["analysis"], summary="Re-run detection and correlation over stored events")
def run_analysis(request: Request, principal: Principal = Depends(require(Permission.ANALYSIS_RUN)), svc: Services = Depends(get_services)) -> dict:
    summary = svc.analysis.run(actor=principal.name).to_dict()
    svc.audit.record(action="analysis.run", resource="all", detail=summary, **audit_ctx(request, principal))
    return summary


@router.get("/incidents", dependencies=[Depends(require(Permission.INCIDENTS_READ))])
def list_incidents(
    status: str | None = None, min_risk: float | None = None, limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0), svc: Services = Depends(get_services),
) -> dict:
    total, rows = svc.incidents.list(status=status, min_risk=min_risk, limit=limit, offset=offset)
    return {"total": total, "items": [incident_to_dict(r) for r in rows]}


@router.get("/incidents/{incident_id}", dependencies=[Depends(require(Permission.INCIDENTS_READ))])
def get_incident(incident_id: str, svc: Services = Depends(get_services)) -> dict:
    inc = svc.incidents.get(incident_id)
    return {**incident_to_dict(inc), "detections": [detection_row_to_dict(d) for d in svc.incidents.detections_of(inc)]}


@router.get("/incidents/{incident_id}/timeline", dependencies=[Depends(require(Permission.INCIDENTS_READ))])
def get_timeline(incident_id: str, context_minutes: int = Query(5, ge=0, le=60), svc: Services = Depends(get_services)) -> dict:
    inc = svc.incidents.get(incident_id)
    return build_timeline(svc.events, inc, svc.incidents.detections_of(inc), context_minutes=context_minutes)


@router.get("/incidents/{incident_id}/revisions", dependencies=[Depends(require(Permission.INCIDENTS_READ))])
def get_revisions(incident_id: str, svc: Services = Depends(get_services)) -> dict:
    return {"incident_id": incident_id, "revisions": svc.incidents.revisions(incident_id)}


@router.patch("/incidents/{incident_id}", summary="Analyst triage update (status, verdict, notes)")
def update_incident(
    incident_id: str, body: TriageUpdate, request: Request,
    principal: Principal = Depends(require(Permission.INCIDENTS_WRITE)), svc: Services = Depends(get_services),
) -> dict:
    inc = svc.incidents.update_triage(incident_id, status=body.status, verdict=body.verdict, notes=body.analyst_notes, actor=principal.name)
    svc.audit.record(action="incident.update", resource=incident_id, detail=body.model_dump(exclude_none=True, exclude={"analyst_notes"}), **audit_ctx(request, principal))
    return incident_to_dict(inc)
