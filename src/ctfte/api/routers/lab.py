from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from ctfte.api.deps import audit_ctx, get_services, require
from ctfte.application.container import Services
from ctfte.application.lab import run_lab_evaluation, seed_lab
from ctfte.constants import Permission
from ctfte.errors import NotFoundError
from ctfte.security.auth import Principal
from ctfte.synthetic.generator import generate_lab_dataset, scenario_catalog

router = APIRouter(prefix="/v1/lab", tags=["lab"])


class SeedRequest(BaseModel):
    seed: int = 42
    train_model: bool = True
    deliver_late: bool = False


class EvalRequest(BaseModel):
    seed: int = 42


def _lab_enabled(svc: Services) -> None:
    if svc.settings.env == "production":
        raise NotFoundError("lab endpoints are disabled in production")


@router.get("/scenarios", dependencies=[Depends(require(Permission.LAB_RUN))])
def scenarios() -> dict:
    return {"scenarios": scenario_catalog()}


@router.post("/seed", summary="Generate synthetic telemetry and push it through the real ingestion/analysis pipeline")
def seed(body: SeedRequest, request: Request, principal: Principal = Depends(require(Permission.LAB_RUN)), svc: Services = Depends(get_services)) -> dict:
    _lab_enabled(svc)
    out = seed_lab(svc, generate_lab_dataset(body.seed), train_model=body.train_model, deliver_late=body.deliver_late, actor=principal.name)
    svc.audit.record(action="lab.seed", resource=f"seed:{body.seed}", detail={"train_model": body.train_model, "deliver_late": body.deliver_late}, **audit_ctx(request, principal))
    return out


@router.post("/evaluate", summary="Run the rules vs ML vs hybrid experiment (in memory, nothing stored)")
def evaluate(body: EvalRequest, principal: Principal = Depends(require(Permission.LAB_RUN)), svc: Services = Depends(get_services)) -> dict:
    _lab_enabled(svc)
    return run_lab_evaluation(svc.settings, body.seed)
