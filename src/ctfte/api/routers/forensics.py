import json
from typing import Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import PlainTextResponse, Response

from ctfte.api.deps import audit_ctx, get_services, require
from ctfte.application.container import Services
from ctfte.constants import Permission
from ctfte.forensics.evidence import item_to_dict
from ctfte.security.auth import Principal

router = APIRouter(prefix="/v1/incidents/{incident_id}", tags=["forensics"])


@router.post("/evidence/preserve", summary="Preserve evidence copies (raw + normalized + snapshots); idempotent")
def preserve(incident_id: str, request: Request, principal: Principal = Depends(require(Permission.EVIDENCE_WRITE)), svc: Services = Depends(get_services)) -> dict:
    out = svc.evidence.preserve(incident_id, principal.name, principal.role.value)
    svc.audit.record(action="evidence.preserve", resource=incident_id, detail=out["added"], **audit_ctx(request, principal))
    return out


@router.get("/evidence", dependencies=[Depends(require(Permission.EVIDENCE_READ))])
def list_evidence(incident_id: str, svc: Services = Depends(get_services)) -> dict:
    svc.incidents.get(incident_id)
    return {"incident_id": incident_id, "items": [item_to_dict(i) for i in svc.evidence.items(incident_id)]}


@router.get("/evidence/{evidence_id}", summary="Read one evidence item (access is recorded in the custody log)")
def get_evidence(incident_id: str, evidence_id: str, principal: Principal = Depends(require(Permission.EVIDENCE_READ)), svc: Services = Depends(get_services)) -> dict:
    return svc.evidence.get_item(incident_id, evidence_id, principal.name, principal.role.value)


@router.post("/evidence/verify", summary="Verify hashes, custody chain and the latest manifest signature")
def verify(incident_id: str, principal: Principal = Depends(require(Permission.EVIDENCE_READ)), svc: Services = Depends(get_services)) -> dict:
    return svc.manifests.verify_all(incident_id, principal.name, principal.role.value)


@router.post("/manifest", summary="Generate a new signed evidence manifest version")
def create_manifest(incident_id: str, request: Request, principal: Principal = Depends(require(Permission.EVIDENCE_WRITE)), svc: Services = Depends(get_services)) -> dict:
    out = svc.manifests.generate(incident_id, principal.name, principal.role.value)
    svc.audit.record(action="manifest.generate", resource=incident_id, detail={"manifest_id": out["manifest_id"]}, **audit_ctx(request, principal))
    return out


@router.get("/manifest")
def get_manifest(incident_id: str, version: int | None = None, principal: Principal = Depends(require(Permission.EVIDENCE_READ)), svc: Services = Depends(get_services)) -> dict:
    return svc.manifests.get(incident_id, version, principal.name, principal.role.value)


@router.get("/custody", dependencies=[Depends(require(Permission.EVIDENCE_READ))])
def custody(incident_id: str, svc: Services = Depends(get_services)) -> dict:
    svc.incidents.get(incident_id)
    return {"incident_id": incident_id, "entries": svc.custody.for_incident(incident_id)}


@router.get("/report", summary="Incident report (markdown or json); refused if integrity verification fails")
def report(incident_id: str, request: Request, format: Literal["markdown", "json"] = "markdown",
           principal: Principal = Depends(require(Permission.REPORTS_READ)), svc: Services = Depends(get_services)) -> Response:
    content, media = svc.reports.generate(incident_id, "json" if format == "json" else "md", principal.name, principal.role.value)
    svc.audit.record(action="report.generate", resource=incident_id, detail={"format": format}, **audit_ctx(request, principal))
    if format == "json":
        return Response(content=json.dumps(json.loads(content), indent=2), media_type=media)
    return PlainTextResponse(content, media_type=media)
