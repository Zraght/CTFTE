"""Environmental context used for triage: identities, assets, trusted networks, authorised changes."""
from __future__ import annotations

import ipaddress
import json
import logging
from datetime import datetime
from pathlib import Path

from pydantic import AwareDatetime, BaseModel, Field, PrivateAttr, model_validator

from ctfte.domain.service_profiles import ServiceAccountProfile, ServiceProfileSet

log = logging.getLogger(__name__)


class AuthorizedChange(BaseModel):
    ticket: str
    actor: str
    actions: list[str]
    target_user: str | None = None
    start: AwareDatetime
    end: AwareDatetime


class EntityContext(BaseModel):
    privileged_users: list[str] = Field(default_factory=list)
    service_accounts: list[str] = Field(default_factory=list)
    discovery_allowlist: list[str] = Field(
        default_factory=list,
        description="DEPRECATED blanket allowlist for T1087. Prefer `service_profiles`; entries are still traced, never silently skipped.",
    )
    service_profiles: list[ServiceAccountProfile] = Field(default_factory=list)
    trusted_ip_prefixes: list[str] = Field(default_factory=list)
    asset_criticality: dict[str, float] = Field(
        default_factory=lambda: {"iam": 0.9, "identity": 0.5, "storage": 0.7, "compute": 0.6}
    )
    default_asset_criticality: float = 0.4
    authorized_changes: list[AuthorizedChange] = Field(default_factory=list)
    _profiles: ServiceProfileSet = PrivateAttr(default_factory=lambda: ServiceProfileSet([]))

    @model_validator(mode="after")
    def _index_profiles(self) -> EntityContext:
        known = {u.lower() for u in self.service_accounts}
        for p in self.service_profiles:
            if p.account not in known:
                raise ValueError(f"service profile for '{p.account}' requires it to be listed in service_accounts")
        self._profiles = ServiceProfileSet(self.service_profiles)
        for ip in self.trusted_ip_prefixes:
            ipaddress.ip_network(ip, strict=False)
        return self

    def profile_for(self, user: str) -> ServiceAccountProfile | None:
        """Expected-behaviour profile of a service account, if one is configured."""
        return self._profiles.get(user)

    def is_privileged(self, user: str) -> bool:
        return user.lower() in {u.lower() for u in self.privileged_users}

    def is_service(self, user: str) -> bool:
        return user.lower() in {u.lower() for u in self.service_accounts}

    def identity_privilege(self, user: str) -> float:
        if self.is_privileged(user):
            return 1.0
        return 0.6 if self.is_service(user) else 0.3

    def asset_criticality_for(self, service: str) -> float:
        return self.asset_criticality.get(service, self.default_asset_criticality)

    def is_discovery_allowlisted(self, user: str) -> bool:
        return user.lower() in {u.lower() for u in self.discovery_allowlist}

    def is_trusted_ip(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in ipaddress.ip_network(p, strict=False) for p in self.trusted_ip_prefixes)

    def find_authorized_change(
        self, actor: str, action: str, target: str | None, when: datetime
    ) -> AuthorizedChange | None:
        for ch in self.authorized_changes:
            if ch.actor.lower() != actor.lower() or action not in ch.actions:
                continue
            if ch.target_user and (target or "").lower() != ch.target_user.lower():
                continue
            if ch.start <= when <= ch.end:
                return ch
        return None


def load_context(path: Path | None) -> EntityContext:
    if path is None:
        return EntityContext()
    ctx = EntityContext.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))
    if ctx.discovery_allowlist:
        log.warning(
            "discovery_allowlist is deprecated (blanket exclusion): migrate %s to service_profiles",
            ctx.discovery_allowlist,
        )
    return ctx
