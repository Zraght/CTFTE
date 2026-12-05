"""FastAPI dependencies: DB session, service container, authentication and RBAC."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

from fastapi import Depends, Request
from fastapi.security import APIKeyHeader
from sqlalchemy.orm import Session

from ctfte.application.container import Services
from ctfte.constants import Permission
from ctfte.errors import AuthenticationError, AuthorizationError, RateLimited
from ctfte.security.audit import AuditService
from ctfte.security.auth import Principal, authenticate
from ctfte.security.client_ip import resolve_client_ip

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False, description="API key (see /v1/admin/api-keys)")


def client_ip(request: Request) -> str | None:
    """Peer address, or the forwarded client address only when the peer is a configured trusted proxy."""
    peer = request.client.host if request.client else None
    trusted = getattr(request.app.state, "trusted_networks", [])
    return resolve_client_ip(peer, request.headers.get("x-forwarded-for"), trusted)


def get_session(request: Request) -> Iterator[Session]:
    session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def get_services(request: Request, session: Session = Depends(get_session)) -> Services:
    st = request.app.state
    return Services(session, st.settings, st.context, st.signer, st.metrics)


def audit_ctx(request: Request, principal: Principal) -> dict[str, Any]:
    return {"actor": principal.name, "role": principal.role.value, "source_ip": client_ip(request), "request_id": getattr(request.state, "request_id", None)}


def require(permission: Permission) -> Callable[..., Principal]:
    def dependency(request: Request, session: Session = Depends(get_session), api_key: str | None = Depends(_api_key_header)) -> Principal:
        audit = AuditService(session)
        ip = client_ip(request)
        base = {"source_ip": ip, "request_id": getattr(request.state, "request_id", None), "resource": request.url.path}
        failures = request.app.state.auth_failures
        # Failed-authentication budget per CLIENT IP (never per presented key: rotating guesses must not evade it).
        blocked = failures.peek(f"ip:{ip}")
        if not blocked.allowed:
            audit.record(actor="unknown", action="auth.throttled", outcome="denied", **base)
            raise RateLimited("too many failed authentication attempts", retry_after_s=blocked.retry_after_s)
        if not api_key:
            failures.check(f"ip:{ip}")
            audit.record(actor="anonymous", action="auth.missing_key", outcome="denied", **base)
            raise AuthenticationError("API key required (X-API-Key header)")
        principal = authenticate(session, api_key, request.app.state.settings.pepper)
        if principal is None:
            failures.check(f"ip:{ip}")
            audit.record(actor="unknown", action="auth.invalid_key", outcome="denied", **base)
            raise AuthenticationError("invalid, expired or revoked API key")
        quota = request.app.state.principal_limiter.check(f"key:{principal.key_id}")
        if not quota.allowed:
            raise RateLimited("API key request quota exceeded", retry_after_s=quota.retry_after_s)
        if not principal.can(permission):
            audit.record(actor=principal.name, role=principal.role.value, action="authz.denied", outcome="denied", detail={"required": permission.value}, **base)
            raise AuthorizationError(f"role '{principal.role.value}' lacks permission '{permission.value}'")
        request.state.principal = principal
        return principal

    return dependency


def aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
