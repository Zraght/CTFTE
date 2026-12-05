"""Application error hierarchy mapped to consistent API error responses."""
from __future__ import annotations

from typing import Any


class CTFTEError(Exception):
    code = "internal_error"
    status_code = 500

    def __init__(self, message: str, *, details: Any = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details


class ValidationFailure(CTFTEError):
    code = "validation_error"
    status_code = 422


class NotFoundError(CTFTEError):
    code = "not_found"
    status_code = 404


class ConflictError(CTFTEError):
    code = "conflict"
    status_code = 409


class AuthenticationError(CTFTEError):
    code = "unauthenticated"
    status_code = 401


class AuthorizationError(CTFTEError):
    code = "forbidden"
    status_code = 403


class IntegrityViolation(CTFTEError):
    code = "integrity_violation"
    status_code = 409


class PayloadTooLarge(CTFTEError):
    code = "payload_too_large"
    status_code = 413


class RateLimited(CTFTEError):
    code = "rate_limited"
    status_code = 429

    def __init__(self, message: str, *, retry_after_s: int = 60) -> None:
        super().__init__(message)
        self.retry_after_s = retry_after_s
