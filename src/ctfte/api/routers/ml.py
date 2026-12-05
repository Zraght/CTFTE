from datetime import datetime

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from ctfte.api.deps import audit_ctx, aware, get_services, require
from ctfte.application.container import Services
from ctfte.constants import Permission
from ctfte.security.auth import Principal

router = APIRouter(prefix="/v1/ml", tags=["machine learning"])


class TrainRequest(BaseModel):
    since: datetime | None = None
    until: datetime | None = None


@router.post("/train", summary="Train the unsupervised anomaly model on stored (assumed benign) events")
def train(request: Request, body: TrainRequest | None = None, principal: Principal = Depends(require(Permission.ML_MANAGE)), svc: Services = Depends(get_services)) -> dict:
    body = body or TrainRequest()
    out = svc.models.train(since=aware(body.since), until=aware(body.until), actor=principal.name)
    svc.audit.record(action="ml.train", resource=out["model_id"], detail={"n_samples": out["n_samples"], "sha256": out["sha256"]}, **audit_ctx(request, principal))
    return out


@router.get("/model", dependencies=[Depends(require(Permission.DETECTIONS_READ))])
def active_model(svc: Services = Depends(get_services)) -> dict:
    return svc.models.get_active_dict()
