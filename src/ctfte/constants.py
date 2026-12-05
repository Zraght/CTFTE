"""Centralised constants, enumerations and vocabularies (single source of truth)."""
from __future__ import annotations

from enum import StrEnum

SCHEMA_VERSION = "ctfte-event-1.0"
GENESIS_HASH = "0" * 64
ANOMALY_RULE_ID = "ML-IFOREST-001"

# Untrusted input limits
MAX_RAW_EVENT_BYTES = 64 * 1024
MAX_REQUEST_PARAMS_BYTES = 8 * 1024
MAX_REQUEST_PARAMS_DEPTH = 5


class SourceType(StrEnum):
    IDENTITY_AUTH = "identity_auth"
    CLOUD_API = "cloud_api"


class EventCategory(StrEnum):
    AUTHENTICATION = "authentication"
    IAM = "iam"
    STORAGE = "storage"
    COMPUTE = "compute"
    API = "api"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: list[Severity] = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
SEVERITY_RANK: dict[str, int] = {s.value: i for i, s in enumerate(SEVERITY_ORDER)}
SEVERITY_WEIGHT: dict[str, float] = {
    Severity.INFO.value: 0.10,
    Severity.LOW.value: 0.30,
    Severity.MEDIUM.value: 0.50,
    Severity.HIGH.value: 0.75,
    Severity.CRITICAL.value: 0.95,
}


def bump_severity(severity: Severity | str, steps: int = 1) -> Severity:
    rank = min(SEVERITY_RANK[str(severity)] + steps, len(SEVERITY_ORDER) - 1)
    return SEVERITY_ORDER[max(rank, 0)]


def max_severity(values: list[Severity | str]) -> Severity:
    return SEVERITY_ORDER[max(SEVERITY_RANK[str(v)] for v in values)]


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CLOSED = "closed"
    MERGED = "merged"


class Verdict(StrEnum):
    UNKNOWN = "unknown"
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    BENIGN = "benign_true_positive"


class Role(StrEnum):
    VIEWER = "viewer"
    INGESTOR = "ingestor"
    ANALYST = "analyst"
    ADMIN = "admin"


class Permission(StrEnum):
    EVENTS_READ = "events:read"
    DETECTIONS_READ = "detections:read"
    INCIDENTS_READ = "incidents:read"
    INCIDENTS_WRITE = "incidents:write"
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_WRITE = "evidence:write"
    REPORTS_READ = "reports:read"
    PLAYBOOKS_READ = "playbooks:read"
    PLAYBOOKS_APPROVE = "playbooks:approve"
    INGEST_WRITE = "ingest:write"
    ANALYSIS_RUN = "analysis:run"
    ML_MANAGE = "ml:manage"
    ADMIN_MANAGE = "admin:manage"
    AUDIT_READ = "audit:read"
    LAB_RUN = "lab:run"


_VIEWER = {Permission.EVENTS_READ, Permission.DETECTIONS_READ, Permission.INCIDENTS_READ, Permission.PLAYBOOKS_READ}
_ANALYST = _VIEWER | {
    Permission.INCIDENTS_WRITE,
    Permission.EVIDENCE_READ,
    Permission.EVIDENCE_WRITE,
    Permission.REPORTS_READ,
    Permission.PLAYBOOKS_APPROVE,
    Permission.ANALYSIS_RUN,
}
ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset(_VIEWER),
    Role.INGESTOR: frozenset({Permission.INGEST_WRITE}),
    Role.ANALYST: frozenset(_ANALYST),
    Role.ADMIN: frozenset(Permission),
}

# --- MITRE ATT&CK: ONLY techniques implemented by this project -------------------------------
MITRE_CATALOG: dict[str, dict] = {
    "T1110": {"name": "Brute Force", "tactics": ["Credential Access"]},
    "T1078": {
        "name": "Valid Accounts",
        "tactics": ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"],
    },
    "T1087": {"name": "Account Discovery", "tactics": ["Discovery"]},
    "T1098": {"name": "Account Manipulation", "tactics": ["Persistence", "Privilege Escalation"]},
    "T1567": {"name": "Exfiltration Over Web Service", "tactics": ["Exfiltration"]},
}


def mitre_info(technique_id: str | None) -> dict | None:
    if not technique_id:
        return None
    entry = MITRE_CATALOG.get(technique_id)
    return {"id": technique_id, **entry} if entry else {"id": technique_id, "name": "unknown", "tactics": []}


# --- Event vocabularies --------------------------------------------------------------------
SERVICE_CATEGORY: dict[str, str] = {
    "identity": EventCategory.AUTHENTICATION.value,
    "iam": EventCategory.IAM.value,
    "sts": EventCategory.IAM.value,
    "storage": EventCategory.STORAGE.value,
    "s3": EventCategory.STORAGE.value,
    "compute": EventCategory.COMPUTE.value,
    "ec2": EventCategory.COMPUTE.value,
}

DISCOVERY_ACTIONS: frozenset[str] = frozenset(
    {
        "ListUsers", "ListRoles", "ListGroups", "ListAccessKeys", "ListAttachedUserPolicies",
        "ListUserPolicies", "ListGroupsForUser", "ListMFADevices", "GetAccountAuthorizationDetails",
    }
)

PRIVILEGE_ACTION_SEVERITY: dict[str, Severity] = {
    "AttachUserPolicy": Severity.MEDIUM,
    "AttachRolePolicy": Severity.MEDIUM,
    "PutUserPolicy": Severity.MEDIUM,
    "PutRolePolicy": Severity.MEDIUM,
    "CreateAccessKey": Severity.MEDIUM,
    "CreateUser": Severity.MEDIUM,
    "CreateLoginProfile": Severity.MEDIUM,
    "UpdateLoginProfile": Severity.MEDIUM,
    "AddUserToGroup": Severity.MEDIUM,
    "UpdateAssumeRolePolicy": Severity.HIGH,
    "DeactivateMFADevice": Severity.HIGH,
    "DeleteVirtualMFADevice": Severity.HIGH,
}
ADMIN_POLICY_MARKERS: tuple[str, ...] = ("AdministratorAccess", "FullAccess")
ADMIN_GROUP_NAMES: frozenset[str] = frozenset({"admins", "administrators"})

STORAGE_DOWNLOAD_ACTIONS: frozenset[str] = frozenset({"GetObject", "SelectObjectContent"})
