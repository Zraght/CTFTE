"""API-key authentication. Keys are random, shown once, and stored only as HMAC-SHA256 digests."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ctfte.config import Settings
from ctfte.constants import ROLE_PERMISSIONS, Permission, Role
from ctfte.errors import ConflictError, ValidationFailure
from ctfte.infrastructure.db.models import ApiKeyRow
from ctfte.utils import new_id, utcnow

KEY_PREFIX = "ctfte_"


@dataclass(frozen=True)
class Principal:
    key_id: str
    name: str
    role: Role

    def can(self, permission: Permission) -> bool:
        return permission in ROLE_PERMISSIONS[self.role]


def hash_api_key(key: str, pepper: bytes) -> str:
    return hmac.new(pepper, key.encode(), hashlib.sha256).hexdigest()


def generate_api_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(32)


def authenticate(session: Session, api_key: str, pepper: bytes) -> Principal | None:
    digest = hash_api_key(api_key, pepper)
    row = session.scalars(select(ApiKeyRow).where(ApiKeyRow.key_hash == digest)).first()
    if row is None or not row.active or not hmac.compare_digest(row.key_hash, digest):
        return None
    now = utcnow()
    if row.expires_at and row.expires_at < now:
        return None
    if row.last_used_at is None or now - row.last_used_at > timedelta(minutes=5):
        row.last_used_at = now
        session.commit()
    return Principal(key_id=row.id, name=row.name, role=Role(row.role))


def create_api_key(
    session: Session, settings: Settings, *, name: str, role: Role, created_by: str, key: str | None = None,
) -> tuple[ApiKeyRow, str]:
    if session.scalars(select(ApiKeyRow).where(ApiKeyRow.name == name)).first():
        raise ConflictError(f"an API key named '{name}' already exists")
    plaintext = key or generate_api_key()
    if len(plaintext) < 24:
        raise ValidationFailure("API key must be at least 24 characters")
    row = ApiKeyRow(
        id=new_id(), name=name, role=role.value, key_hash=hash_api_key(plaintext, settings.pepper),
        key_prefix=plaintext[:10], active=True, created_at=utcnow(), created_by=created_by,
    )
    session.add(row)
    session.commit()
    return row, plaintext


def ensure_bootstrap_admin(session: Session, settings: Settings) -> bool:
    """Register CTFTE_BOOTSTRAP_ADMIN_KEY (if configured) as an admin key. Returns True if changed."""
    if not settings.bootstrap_admin_key:
        return False
    secret = settings.bootstrap_admin_key.get_secret_value()
    digest = hash_api_key(secret, settings.pepper)
    row = session.scalars(select(ApiKeyRow).where(ApiKeyRow.name == "bootstrap-admin")).first()
    if row is None:
        create_api_key(session, settings, name="bootstrap-admin", role=Role.ADMIN, created_by="system", key=secret)
        return True
    if row.key_hash != digest or not row.active:  # key rotated through configuration
        row.key_hash, row.key_prefix, row.active = digest, secret[:10], True
        session.commit()
        return True
    return False
