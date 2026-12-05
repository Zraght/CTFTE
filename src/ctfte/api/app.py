"""FastAPI application factory (presentation layer)."""
from __future__ import annotations

import logging
import re
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from ctfte import __version__
from ctfte.api.deps import client_ip
from ctfte.api.routers import admin, events, forensics, health, incidents, ingest, lab, ml, playbooks
from ctfte.config import Settings, get_settings
from ctfte.domain.context import load_context
from ctfte.errors import CTFTEError, RateLimited
from ctfte.forensics.signing import load_signer
from ctfte.infrastructure.db.session import create_db_engine, init_database, make_session_factory
from ctfte.logging_config import configure_logging, register_secrets, request_id_var
from ctfte.security.auth import ensure_bootstrap_admin
from ctfte.security.body_limit import BodySizeLimitMiddleware
from ctfte.security.client_ip import parse_networks
from ctfte.security.metrics import Metrics
from ctfte.security.rate_limit import RateLimiter

log = logging.getLogger("ctfte.api")
_RID = re.compile(r"^[A-Za-z0-9\-]{8,64}$")
_DOC_PATHS = ("/docs", "/openapi.json", "/redoc")


def _error(status: int, code: str, message: str, rid: str, details=None) -> JSONResponse:
    body: dict = {"error": {"code": code, "message": message, "request_id": rid}}
    if details is not None:
        body["error"]["details"] = details
    return JSONResponse(status_code=status, content=body)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_json)
    register_secrets(settings.secret_values())
    engine = create_db_engine(settings)
    init_database(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        ensure_bootstrap_admin(session, settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        engine.dispose()

    app = FastAPI(
        title="CTFTE - Cloud Threat Detection, Forensics & Triage Engine", version=__version__, lifespan=lifespan,
        docs_url="/docs" if settings.docs_enabled else None, redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = factory
    app.state.context = load_context(settings.context_file)
    app.state.signer = load_signer(settings)
    app.state.metrics = Metrics()
    app.state.trusted_networks = parse_networks(settings.trusted_proxies)
    limiter = RateLimiter(settings.rate_limit_per_minute, max_keys=settings.rate_limit_max_tracked_keys)
    app.state.auth_failures = RateLimiter(settings.auth_failure_limit_per_minute, max_keys=settings.rate_limit_max_tracked_keys)
    app.state.principal_limiter = RateLimiter(settings.rate_limit_per_minute, max_keys=settings.rate_limit_max_tracked_keys)
    if settings.env == "production":
        log.warning("rate limiting is per process (in-memory): with several workers/replicas the effective limit is multiplied; "
                    "enforce a global quota at the gateway or plug a shared RateLimitBackend (docs/security.md)")
    # Added BEFORE the guard so that the guard (outer) still decorates 413 responses with its headers.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        rid = request.headers.get("x-request-id", "")
        if not _RID.match(rid):
            rid = uuid.uuid4().hex
        request.state.request_id = rid
        token = request_id_var.set(rid)
        try:
            decision = None if request.url.path.startswith("/health") else limiter.check(f"ip:{client_ip(request)}")
            if decision is not None and not decision.allowed:
                response = _error(429, "rate_limited", "too many requests", rid)
                response.headers["Retry-After"] = str(decision.retry_after_s)
            else:
                response = await call_next(request)
                if decision is not None and limiter.enabled:
                    response.headers["RateLimit-Limit"] = str(decision.limit)
                    response.headers["RateLimit-Remaining"] = str(decision.remaining)
        finally:
            request_id_var.reset(token)
        response.headers["X-Request-ID"] = rid
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if not request.url.path.startswith(_DOC_PATHS):
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        app.state.metrics.inc(f"http_responses_{response.status_code // 100}xx")
        return response

    @app.exception_handler(CTFTEError)
    async def _ctfte_error(request: Request, exc: CTFTEError):
        resp = _error(exc.status_code, exc.code, exc.message, getattr(request.state, "request_id", "-"), exc.details)
        if isinstance(exc, RateLimited):
            resp.headers["Retry-After"] = str(exc.retry_after_s)
        return resp

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        errs = [{"loc": [str(p) for p in e["loc"]], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        return _error(422, "validation_error", "request validation failed", getattr(request.state, "request_id", "-"), errs)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        return _error(exc.status_code, "http_error", str(exc.detail), getattr(request.state, "request_id", "-"))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.exception("unhandled error")  # details stay in logs, never in the response
        return _error(500, "internal_error", "internal server error", getattr(request.state, "request_id", "-"))

    app.include_router(health.router)
    for r in (ingest, events, incidents, forensics, playbooks, ml, lab, admin):
        app.include_router(r.router)
    return app
