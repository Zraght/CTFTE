"""Expected-behaviour profiles for service accounts.

A profile is *declarative configuration*, not code: it says what a given non-human identity is expected
to do (cloud services, actions, resources, origins, schedule, volumes and frequency). A detection made
by a rule for that identity is then *assessed* against the profile, dimension by dimension:

* every dimension conforms  -> counter-evidence: the detection is kept (signal and traceability are
  preserved) but its Threat Confidence and Risk Score are damped;
* one or more dimensions deviate -> additional evidence: confidence is raised and, with several
  deviations, severity is bumped. A compromised service account therefore still alerts.

There is deliberately NO "ignore this account" switch: leniency is only ever earned by matching the
declared profile on every checked dimension, and it is recorded in the detection explanation.

Semantics of empty lists: an empty ``allowed_ip_ranges`` / ``activity_windows`` / ``resources`` means
"this dimension is not declared" and it is not checked (and is reported as such). Declare every
dimension you can; an undeclared dimension can never be a source of leniency to attackers that the
operator did not intend, but it also gives no evidence of conformance.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, Field, field_validator, model_validator

DIMENSIONS: tuple[str, ...] = ("services", "actions", "resources", "origin", "schedule", "volume", "frequency")
Dimension = Literal["services", "actions", "resources", "origin", "schedule", "volume", "frequency"]
_HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")

# Which behaviour class (key of ``ServiceAccountProfile.limits``) a technique belongs to.
TECHNIQUE_BEHAVIOR: dict[str, str] = {"T1087": "discovery", "T1567": "download", "T1098": "iam_change"}
DEFAULT_BEHAVIOR = "default"


def _hhmm_to_minutes(value: str) -> int:
    h, m = value.split(":")
    return int(h) * 60 + int(m)


class ActivityWindow(BaseModel):
    """A recurring UTC time window. ``end`` earlier than ``start`` wraps over midnight."""

    days: list[int] = Field(default_factory=lambda: list(range(7)), description="0 = Monday ... 6 = Sunday (UTC)")
    start: str
    end: str

    @field_validator("start", "end")
    @classmethod
    def _check_hhmm(cls, v: str) -> str:
        if not _HHMM.match(v):
            raise ValueError("time must be HH:MM (24h, UTC)")
        return v

    @field_validator("days")
    @classmethod
    def _check_days(cls, v: list[int]) -> list[int]:
        if not v or any(d < 0 or d > 6 for d in v):
            raise ValueError("days must be a non-empty list of integers 0-6")
        return sorted(set(v))

    def contains(self, ts: datetime, tolerance_s: int = 0) -> bool:
        """True when ``ts`` (UTC) is inside the window, widened by ``tolerance_s`` on both sides."""
        minute = ts.hour * 60 + ts.minute + ts.second / 60.0
        s, e = _hhmm_to_minutes(self.start), _hhmm_to_minutes(self.end)
        tol = tolerance_s / 60.0
        if s <= e:
            return ts.weekday() in self.days and (s - tol) <= minute <= (e + tol)
        # window wraps midnight: [s, 24h) on day d  and  [0, e] on day d+1
        if ts.weekday() in self.days and minute >= s - tol:
            return True
        return ((ts.weekday() - 1) % 7) in self.days and minute <= e + tol


class RunLimit(BaseModel):
    """Expected size of ONE run (burst/episode) of a behaviour class, and how often it may run."""

    max_events: int | None = Field(default=None, ge=1)
    max_bytes: int | None = Field(default=None, ge=1)
    max_distinct_actions: int | None = Field(default=None, ge=1)
    max_runs_per_day: int | None = Field(default=None, ge=1)


class ProfileException(BaseModel):
    """Time-boxed, ticketed relaxation of specific dimensions (e.g. a planned migration)."""

    ticket: str = Field(min_length=1, max_length=64)
    reason: str = ""
    start: AwareDatetime
    end: AwareDatetime
    relax: list[Dimension] = Field(min_length=1)
    extra_ip_ranges: list[str] = Field(default_factory=list)
    extra_actions: list[str] = Field(default_factory=list)
    extra_resources: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check(self) -> ProfileException:
        if self.end <= self.start:
            raise ValueError("exception end must be after start")
        _validate_cidrs(self.extra_ip_ranges)
        return self

    def active_at(self, ts: datetime) -> bool:
        return self.start <= ts <= self.end


def _validate_cidrs(values: list[str]) -> list[str]:
    for v in values:
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid IP range '{v}'") from exc
    return values


def _validate_globs(values: list[str]) -> list[str]:
    for v in values:
        if not v or v.strip() in {"*", "**"}:
            raise ValueError("a bare '*' pattern is not an expectation; list concrete actions/resources")
    return values


class ServiceAccountProfile(BaseModel):
    account: str = Field(min_length=1, max_length=256)
    description: str = ""
    owner: str = ""
    allowed_services: list[str] = Field(default_factory=list)
    allowed_actions: list[str] = Field(default_factory=list, description="fnmatch globs, case-sensitive")
    resources: list[str] = Field(default_factory=list, description="fnmatch globs on target_resource (bucket/key)")
    allowed_ip_ranges: list[str] = Field(default_factory=list)
    activity_windows: list[ActivityWindow] = Field(default_factory=list)
    schedule_tolerance_s: int = Field(default=300, ge=0, le=3600)
    limits: dict[str, RunLimit] = Field(default_factory=dict)
    exceptions: list[ProfileException] = Field(default_factory=list)

    @field_validator("account")
    @classmethod
    def _norm(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("allowed_ip_ranges")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        return _validate_cidrs(v)

    @field_validator("allowed_actions", "resources")
    @classmethod
    def _globs(cls, v: list[str]) -> list[str]:
        return _validate_globs(v)

    @field_validator("allowed_services")
    @classmethod
    def _services(cls, v: list[str]) -> list[str]:
        return [s.strip().lower() for s in v]


@dataclass(frozen=True)
class Observation:
    """What a detection observed about the actor; built from event rows by the caller."""

    behavior: str
    start: datetime
    end: datetime
    services: frozenset[str]
    actions: frozenset[str]
    resources: tuple[str, ...]
    source_ips: tuple[str, ...]
    n_events: int
    n_bytes: int
    runs_in_day: int = 1


@dataclass
class ProfileAssessment:
    account: str
    checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    exceptions_applied: list[str] = field(default_factory=list)

    @property
    def deviations(self) -> list[str]:
        return [d for d, c in self.checks.items() if c["status"] == "deviation"]

    @property
    def conforming_dimensions(self) -> list[str]:
        return [d for d, c in self.checks.items() if c["status"] == "conforms"]

    @property
    def conformant(self) -> bool:
        """Conformant only if at least one dimension was verifiable and none deviated."""
        return not self.deviations and bool(self.conforming_dimensions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "service_account_profile", "account": self.account, "conformant": self.conformant,
            "deviations": self.deviations, "conforming_dimensions": self.conforming_dimensions,
            "exceptions_applied": self.exceptions_applied, "checks": self.checks,
        }


def _glob_ok(value: str, patterns: list[str]) -> bool:
    return any(fnmatchcase(value, p) for p in patterns)


def _ip_ok(ip: str, ranges: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(r, strict=False) for r in ranges)


def _check(status: str, expected: Any, observed: Any, note: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {"status": status, "expected": expected, "observed": observed}
    if note:
        out["note"] = note
    return out


def assess(profile: ServiceAccountProfile, obs: Observation) -> ProfileAssessment:
    """Compare an observation with the profile. Pure function: no I/O, no hidden state."""
    res = ProfileAssessment(account=profile.account)
    relaxed: dict[str, ProfileException] = {}
    for ex in profile.exceptions:
        if ex.active_at(obs.start) and ex.active_at(obs.end):
            for dim in ex.relax:
                relaxed.setdefault(dim, ex)
    res.exceptions_applied = sorted({ex.ticket for ex in relaxed.values()})

    def extra(dim: str, attr: str) -> list[str]:
        ex = relaxed.get(dim)
        return list(getattr(ex, attr)) if ex else []

    # services -----------------------------------------------------------------------------
    if profile.allowed_services:
        bad = sorted(obs.services - set(profile.allowed_services))
        res.checks["services"] = _check("conforms" if not bad else "deviation", profile.allowed_services, sorted(obs.services))
    else:
        res.checks["services"] = _check("not_declared", [], sorted(obs.services))
    # actions ------------------------------------------------------------------------------
    if profile.allowed_actions:
        patterns = profile.allowed_actions + extra("actions", "extra_actions")
        bad = sorted(a for a in obs.actions if not _glob_ok(a, patterns))
        res.checks["actions"] = _check("conforms" if not bad else "deviation", patterns, sorted(obs.actions),
                                       f"unexpected actions: {bad}" if bad else "")
    else:
        res.checks["actions"] = _check("not_declared", [], sorted(obs.actions))
    # resources ----------------------------------------------------------------------------
    if profile.resources:
        patterns = profile.resources + extra("resources", "extra_resources")
        bad = sorted({r for r in obs.resources if not _glob_ok(r, patterns)})
        res.checks["resources"] = _check("conforms" if not bad else "deviation", patterns, sorted(set(obs.resources))[:10],
                                         f"unexpected resources: {bad[:10]}" if bad else "")
    else:
        res.checks["resources"] = _check("not_declared", [], sorted(set(obs.resources))[:10])
    # origin -------------------------------------------------------------------------------
    if profile.allowed_ip_ranges:
        ranges = profile.allowed_ip_ranges + extra("origin", "extra_ip_ranges")
        bad = sorted({ip for ip in obs.source_ips if not _ip_ok(ip, ranges)})
        res.checks["origin"] = _check("conforms" if not bad else "deviation", ranges, sorted(set(obs.source_ips)),
                                      f"unexpected origins: {bad}" if bad else "")
    else:
        res.checks["origin"] = _check("not_declared", [], sorted(set(obs.source_ips)))
    # schedule -----------------------------------------------------------------------------
    if profile.activity_windows:
        inside = all(
            any(w.contains(t, profile.schedule_tolerance_s) for w in profile.activity_windows) for t in (obs.start, obs.end)
        )
        res.checks["schedule"] = _check("conforms" if inside else "deviation",
                                        [f"{'/'.join(map(str, w.days))} {w.start}-{w.end} UTC" for w in profile.activity_windows],
                                        [obs.start.isoformat(), obs.end.isoformat()])
    else:
        res.checks["schedule"] = _check("not_declared", [], [obs.start.isoformat(), obs.end.isoformat()])
    # volume and frequency -----------------------------------------------------------------
    limit = profile.limits.get(obs.behavior) or profile.limits.get(DEFAULT_BEHAVIOR)
    if limit and any(v is not None for v in (limit.max_events, limit.max_bytes, limit.max_distinct_actions)):
        over: list[str] = []
        if limit.max_events is not None and obs.n_events > limit.max_events:
            over.append(f"events {obs.n_events} > {limit.max_events}")
        if limit.max_bytes is not None and obs.n_bytes > limit.max_bytes:
            over.append(f"bytes {obs.n_bytes} > {limit.max_bytes}")
        if limit.max_distinct_actions is not None and len(obs.actions) > limit.max_distinct_actions:
            over.append(f"distinct actions {len(obs.actions)} > {limit.max_distinct_actions}")
        if "volume" in relaxed:
            over = []
        res.checks["volume"] = _check("conforms" if not over else "deviation",
                                      limit.model_dump(exclude_none=True, exclude={"max_runs_per_day"}),
                                      {"events": obs.n_events, "bytes": obs.n_bytes, "distinct_actions": len(obs.actions)},
                                      "; ".join(over))
    else:
        res.checks["volume"] = _check("not_declared", {}, {"events": obs.n_events, "bytes": obs.n_bytes})
    if limit and limit.max_runs_per_day is not None:
        over_f = obs.runs_in_day > limit.max_runs_per_day and "frequency" not in relaxed
        res.checks["frequency"] = _check("deviation" if over_f else "conforms", {"max_runs_per_day": limit.max_runs_per_day},
                                         {"runs_in_day": obs.runs_in_day})
    else:
        res.checks["frequency"] = _check("not_declared", {}, {"runs_in_day": obs.runs_in_day})
    return res


class ServiceProfileSet:
    """Lookup of profiles by (case-insensitive) account name."""

    def __init__(self, profiles: list[ServiceAccountProfile]) -> None:
        self._by_account: dict[str, ServiceAccountProfile] = {}
        for p in profiles:
            if p.account in self._by_account:
                raise ValueError(f"duplicate service profile for account '{p.account}'")
            self._by_account[p.account] = p

    def get(self, account: str) -> ServiceAccountProfile | None:
        return self._by_account.get(account.strip().lower())

    def __len__(self) -> int:
        return len(self._by_account)

    def accounts(self) -> list[str]:
        return sorted(self._by_account)


__all__ = [
    "DEFAULT_BEHAVIOR", "DIMENSIONS", "TECHNIQUE_BEHAVIOR", "ActivityWindow", "Observation", "ProfileAssessment",
    "ProfileException", "RunLimit", "ServiceAccountProfile", "ServiceProfileSet", "assess",
]
