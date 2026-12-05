"""Strict validation of untrusted raw telemetry. Raw payloads are never trusted or executed."""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from ctfte.constants import (
    MAX_REQUEST_PARAMS_BYTES,
    MAX_REQUEST_PARAMS_DEPTH,
    SourceType,
)

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SAFE_ID = r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$"
ACTION_NAME = r"^[A-Za-z][A-Za-z0-9_.:\-]{0,127}$"


def _depth(obj: Any, level: int = 0) -> int:
    if isinstance(obj, dict):
        return max([_depth(v, level + 1) for v in obj.values()] or [level + 1])
    if isinstance(obj, list):
        return max([_depth(v, level + 1) for v in obj] or [level + 1])
    return level


def _clean(obj: Any) -> Any:
    if isinstance(obj, str):
        return _CTRL.sub("", obj)[:1024]
    if isinstance(obj, dict):
        return {str(_CTRL.sub("", str(k)))[:128]: _clean(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean(v) for v in obj[:100]]
    return obj


def _norm_ip(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None  # not an IP (e.g. a service hostname); raw payload still preserved


class UntrustedModel(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True, str_max_length=2048)

    @field_validator("*", mode="before")
    @classmethod
    def _strip_control_chars(cls, v: Any) -> Any:
        return _CTRL.sub("", v) if isinstance(v, str) else v


class IdentityAuthRaw(UntrustedModel):
    """CTFTE Identity Auth v1: one authentication attempt reported by an identity provider."""

    event_id: str = Field(pattern=SAFE_ID)
    event_time: AwareDatetime
    user: str = Field(min_length=1, max_length=256)
    source_ip: str | None = None
    user_agent: str | None = Field(default=None, max_length=512)
    result: Literal["success", "failure"]
    failure_reason: str | None = Field(default=None, max_length=128)
    mfa_used: bool | None = None
    application: str | None = Field(default=None, max_length=128)
    session_id: str | None = Field(default=None, max_length=128)
    geo_country: str | None = Field(default=None, pattern=r"^[A-Za-z]{2}$")
    auth_method: str | None = Field(default=None, max_length=64)

    @field_validator("source_ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        return _norm_ip(v)


class UserIdentityRaw(UntrustedModel):
    type: str | None = Field(default=None, max_length=64)
    userName: str | None = Field(default=None, max_length=256)
    arn: str | None = Field(default=None, max_length=512)
    principalId: str | None = Field(default=None, max_length=256)


class CloudApiRaw(UntrustedModel):
    """CTFTE Cloud API v1: audit record of one cloud API call (field names inspired by CloudTrail)."""

    eventID: str = Field(pattern=SAFE_ID)
    eventTime: AwareDatetime
    eventSource: str = Field(min_length=1, max_length=128)
    eventName: str = Field(pattern=ACTION_NAME)
    region: str | None = Field(default=None, max_length=64)
    userIdentity: UserIdentityRaw
    sourceIPAddress: str | None = None
    sourceCountry: str | None = Field(default=None, pattern=r"^[A-Za-z]{2}$")
    userAgent: str | None = Field(default=None, max_length=512)
    sessionId: str | None = Field(default=None, max_length=128)
    errorCode: str | None = Field(default=None, max_length=128)
    requestParameters: dict[str, Any] | None = None
    bytesOut: int | None = Field(default=None, ge=0, le=10**13)
    mfaAuthenticated: bool | None = None

    @field_validator("sourceIPAddress")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        return _norm_ip(v)

    @field_validator("requestParameters")
    @classmethod
    def _params(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        if v is None:
            return v
        if _depth(v) > MAX_REQUEST_PARAMS_DEPTH:
            raise ValueError("requestParameters is nested too deeply")
        if len(json.dumps(v, default=str)) > MAX_REQUEST_PARAMS_BYTES:
            raise ValueError("requestParameters is too large")
        return _clean(v)

    @model_validator(mode="after")
    def _principal(self) -> CloudApiRaw:
        if not self.principal_name:
            raise ValueError("userIdentity has no usable principal (userName, arn or principalId)")
        return self

    @property
    def principal_name(self) -> str | None:
        ui = self.userIdentity
        if ui.userName:
            return ui.userName
        if ui.arn:
            return ui.arn.rsplit("/", 1)[-1] or None
        return ui.principalId


SCHEMAS: dict[str, type[BaseModel]] = {
    SourceType.IDENTITY_AUTH.value: IdentityAuthRaw,
    SourceType.CLOUD_API.value: CloudApiRaw,
}


def validate_payload(source_type: str, payload: dict[str, Any]) -> BaseModel:
    return SCHEMAS[source_type].model_validate(payload)
