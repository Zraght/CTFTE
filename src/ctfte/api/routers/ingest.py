from typing import Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from ctfte.api.deps import get_services, require
from ctfte.application.container import Services
from ctfte.constants import Permission
from ctfte.security.auth import Principal

router = APIRouter(prefix="/v1", tags=["ingestion"])


class IngestRequest(BaseModel):
    source_type: Literal["identity_auth", "cloud_api"]
    source_name: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._\-]+$")
    events: list[dict[str, Any]] = Field(min_length=1)


@router.post("/ingest/events", summary="Ingest a batch of raw events (validated, idempotent)")
def ingest_events(
    body: IngestRequest, analyze: bool = True,
    principal: Principal = Depends(require(Permission.INGEST_WRITE)), svc: Services = Depends(get_services),
) -> dict:
    res = svc.ingest.ingest(body.source_type, body.source_name, body.events, actor=principal.name, role=principal.role.value)
    out: dict[str, Any] = {"ingest": res.to_dict()}
    if analyze and res.accepted:
        out["analysis"] = svc.analysis.run(since=res.min_ts, actor=principal.name, late_uids=set(res.late_event_uids)).to_dict()
    return out
