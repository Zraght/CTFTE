"""Raw -> normalised events. Each source has an explicit adapter (add new sources here)."""
from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from ctfte.constants import SERVICE_CATEGORY, EventCategory, Outcome, SourceType
from ctfte.domain.events import NormalizedEvent
from ctfte.ingestion.schemas import CloudApiRaw, IdentityAuthRaw, validate_payload
from ctfte.utils import sha256_hex


def compute_dedup_key(source_name: str, source_type: str, native_id: str) -> str:
    """Idempotency key: the same (source, type, native id) is the same event, however often delivered."""
    return sha256_hex(f"{source_name}|{source_type}|{native_id}")


def _lc(v: str | None) -> str | None:
    return v.strip().lower() if v else None


def _identity(m: IdentityAuthRaw, source_name: str, ingested_at: datetime) -> NormalizedEvent:
    dedup = compute_dedup_key(source_name, SourceType.IDENTITY_AUTH.value, m.event_id)
    return NormalizedEvent(
        event_uid=f"evt_{dedup[:32]}",
        dedup_key=dedup,
        native_id=m.event_id,
        timestamp=m.event_time.astimezone(UTC),
        ingested_at=ingested_at,
        source_type=SourceType.IDENTITY_AUTH.value,
        source_name=source_name,
        event_category=EventCategory.AUTHENTICATION.value,
        event_action="login",
        event_outcome=Outcome.SUCCESS.value if m.result == "success" else Outcome.FAILURE.value,
        cloud_provider="generic",
        cloud_service="identity",
        cloud_region=None,
        user_name=_lc(m.user) or "unknown",
        user_type=None,
        source_ip=m.source_ip,
        source_country=m.geo_country.upper() if m.geo_country else None,
        user_agent=m.user_agent,
        session_id=m.session_id,
        mfa_used=m.mfa_used,
        target_user=None,
        target_resource=m.application,
        error_code=None,
        failure_reason=m.failure_reason,
        bytes_out=0,
        attributes={"application": m.application, "auth_method": m.auth_method},
    )


def _cloud_api(m: CloudApiRaw, source_name: str, ingested_at: datetime) -> NormalizedEvent:
    dedup = compute_dedup_key(source_name, SourceType.CLOUD_API.value, m.eventID)
    service = m.eventSource.split(".")[0].strip().lower() or "unknown"
    params: dict[str, Any] = m.requestParameters or {}
    target_user = _lc(params.get("userName")) if service in {"iam", "sts"} and isinstance(params.get("userName"), str) else None
    bucket, key = params.get("bucketName"), params.get("key")
    resource = f"{bucket}/{key}" if isinstance(bucket, str) and isinstance(key, str) else (bucket if isinstance(bucket, str) else None)
    return NormalizedEvent(
        event_uid=f"evt_{dedup[:32]}",
        dedup_key=dedup,
        native_id=m.eventID,
        timestamp=m.eventTime.astimezone(UTC),
        ingested_at=ingested_at,
        source_type=SourceType.CLOUD_API.value,
        source_name=source_name,
        event_category=SERVICE_CATEGORY.get(service, EventCategory.API.value),
        event_action=m.eventName,
        event_outcome=Outcome.FAILURE.value if m.errorCode else Outcome.SUCCESS.value,
        cloud_provider="generic",
        cloud_service=service,
        cloud_region=m.region,
        user_name=_lc(m.principal_name) or "unknown",
        user_type=m.userIdentity.type,
        source_ip=m.sourceIPAddress,
        source_country=m.sourceCountry.upper() if m.sourceCountry else None,
        user_agent=m.userAgent,
        session_id=m.sessionId,
        mfa_used=m.mfaAuthenticated,
        target_user=target_user,
        target_resource=resource,
        error_code=m.errorCode,
        failure_reason=None,
        bytes_out=int(m.bytesOut or 0),
        attributes={"request": params},
    )


_ADAPTERS: dict[str, Callable[[Any, str, datetime], NormalizedEvent]] = {
    SourceType.IDENTITY_AUTH.value: _identity,
    SourceType.CLOUD_API.value: _cloud_api,
}


def normalize_event(source_type: str, source_name: str, payload: dict[str, Any], ingested_at: datetime) -> NormalizedEvent:
    """Validate then normalise. Raises pydantic.ValidationError / ValueError on bad input."""
    model = validate_payload(source_type, payload)
    return _ADAPTERS[source_type](model, source_name, ingested_at)
