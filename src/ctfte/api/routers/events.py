from datetime import datetime

from fastapi import APIRouter, Depends, Query

from ctfte.api.deps import aware, get_services, require
from ctfte.application.container import Services
from ctfte.constants import Permission
from ctfte.errors import NotFoundError
from ctfte.infrastructure.db.repositories import detection_row_to_dict, event_row_to_dict

router = APIRouter(prefix="/v1", tags=["events & detections"], dependencies=[])


@router.get("/events", dependencies=[Depends(require(Permission.EVENTS_READ))])
def list_events(
    user: str | None = None, ip: str | None = None, action: str | None = None, outcome: str | None = None,
    since: datetime | None = None, until: datetime | None = None,
    limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), svc: Services = Depends(get_services),
) -> dict:
    total, rows = svc.events.search(user=user, ip=ip, action=action, outcome=outcome, since=aware(since), until=aware(until), limit=limit, offset=offset)
    return {"total": total, "items": [event_row_to_dict(r) for r in rows]}


@router.get("/events/{event_uid}", dependencies=[Depends(require(Permission.EVENTS_READ))])
def get_event(event_uid: str, svc: Services = Depends(get_services)) -> dict:
    row = svc.events.get(event_uid)
    if row is None:
        raise NotFoundError("event not found")
    return event_row_to_dict(row)


@router.get("/detections", dependencies=[Depends(require(Permission.DETECTIONS_READ))])
def list_detections(
    source: str | None = None, rule_id: str | None = None, technique: str | None = None, user: str | None = None,
    ip: str | None = None, alerts_only: bool = False, min_risk: float | None = None,
    limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), svc: Services = Depends(get_services),
) -> dict:
    total, rows = svc.detections.search(source=source, rule_id=rule_id, technique=technique, user=user, ip=ip, alerts_only=alerts_only, min_risk=min_risk, limit=limit, offset=offset)
    return {"total": total, "items": [detection_row_to_dict(r) for r in rows]}


@router.get("/detections/{detection_id}", dependencies=[Depends(require(Permission.DETECTIONS_READ))])
def get_detection(detection_id: str, svc: Services = Depends(get_services)) -> dict:
    row = svc.detections.get(detection_id)
    if row is None:
        raise NotFoundError("detection not found")
    return detection_row_to_dict(row, with_events=True)


@router.get("/rules", dependencies=[Depends(require(Permission.DETECTIONS_READ))])
def rules_catalog() -> dict:
    from ctfte.constants import MITRE_CATALOG
    from ctfte.detection.rules import rule_catalog

    return {"rules": rule_catalog(), "mitre_techniques_implemented": MITRE_CATALOG}
