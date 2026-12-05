from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from ctfte.api.deps import audit_ctx, get_services, require
from ctfte.application.container import Services
from ctfte.constants import Permission, Role
from ctfte.errors import ConflictError, NotFoundError
from ctfte.infrastructure.db.models import ApiKeyRow
from ctfte.security.auth import Principal, create_api_key
from ctfte.utils import iso, utcnow

router = APIRouter(prefix="/v1/admin", tags=["administration"])


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=3, max_length=128, pattern=r"^[A-Za-z0-9._\- ]+$")
    role: Role
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


def _key_dict(k: ApiKeyRow) -> dict[str, Any]:
    return {
        "id": k.id, "name": k.name, "role": k.role, "prefix": k.key_prefix, "active": k.active,
        "created_at": iso(k.created_at), "created_by": k.created_by,
        "expires_at": iso(k.expires_at) if k.expires_at else None, "last_used_at": iso(k.last_used_at) if k.last_used_at else None,
    }


@router.post("/api-keys", summary="Create an API key (plaintext is returned ONCE)")
def create_key(body: ApiKeyCreate, request: Request, principal: Principal = Depends(require(Permission.ADMIN_MANAGE)), svc: Services = Depends(get_services)) -> dict:
    row, plaintext = create_api_key(svc.session, svc.settings, name=body.name, role=body.role, created_by=principal.name)
    if body.expires_in_days:
        row.expires_at = utcnow() + timedelta(days=body.expires_in_days)
        svc.session.commit()
    svc.audit.record(action="api_key.create", resource=row.id, detail={"name": row.name, "role": row.role}, **audit_ctx(request, principal))
    return {**_key_dict(row), "api_key": plaintext, "note": "Store this key now; it cannot be retrieved again."}


@router.get("/api-keys")
def list_keys(principal: Principal = Depends(require(Permission.ADMIN_MANAGE)), svc: Services = Depends(get_services)) -> dict:
    return {"items": [_key_dict(k) for k in svc.session.scalars(select(ApiKeyRow).order_by(ApiKeyRow.created_at))]}


@router.delete("/api-keys/{key_id}", summary="Revoke an API key")
def revoke_key(key_id: str, request: Request, principal: Principal = Depends(require(Permission.ADMIN_MANAGE)), svc: Services = Depends(get_services)) -> dict:
    row = svc.session.get(ApiKeyRow, key_id)
    if row is None:
        raise NotFoundError("API key not found")
    if row.id == principal.key_id:
        raise ConflictError("you cannot revoke the key you are authenticated with")
    row.active = False
    svc.session.commit()
    svc.audit.record(action="api_key.revoke", resource=key_id, detail={"name": row.name}, **audit_ctx(request, principal))
    return _key_dict(row)


@router.get("/audit", summary="Administrative audit trail")
def audit_log(action: str | None = None, actor: str | None = None, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
              principal: Principal = Depends(require(Permission.AUDIT_READ)), svc: Services = Depends(get_services)) -> dict:
    return {"items": svc.audit.list(action=action, actor=actor, limit=limit, offset=offset)}


@router.get("/custody/verify", summary="Verify the global hash-chained custody log")
def verify_custody(principal: Principal = Depends(require(Permission.AUDIT_READ)), svc: Services = Depends(get_services)) -> dict:
    return svc.custody.verify_chain()


@router.get("/metrics", summary="Engine metrics (in-process)")
def metrics(principal: Principal = Depends(require(Permission.ADMIN_MANAGE)), svc: Services = Depends(get_services)) -> dict:
    return svc.metrics.snapshot()
