"""Reproducible synthetic telemetry lab (no real data, no external calls).

Everything is derived from a seed and a fixed base date, so the same seed always yields byte-identical
telemetry (native event ids are sequential). Ground truth is kept OUTSIDE the telemetry.
"""
from __future__ import annotations

import math
import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from ctfte.constants import SourceType
from ctfte.domain.context import AuthorizedChange, EntityContext
from ctfte.domain.service_profiles import ActivityWindow, RunLimit, ServiceAccountProfile

LAB_BASE = datetime(2025, 3, 3, tzinfo=UTC)  # a Monday
BASELINE_DAYS = 7
EVAL_DAYS = 3
SOURCE_AUTH, SOURCE_API = "lab-idp", "lab-cloudapi"
REGION = "us-east-1"
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) CTFTE-Lab"
SDK_UA = "cloud-sdk/1.4 CTFTE-Lab"
ATTACK_UA = "python-requests/2.31"
POLICY_ADMIN = "arn:cloud:iam::policy/AdministratorAccess"
POLICY_RO = "arn:cloud:iam::policy/ReadOnlyAccess"
DISCOVERY_CYCLE = ["ListUsers", "ListRoles", "ListGroups", "ListAccessKeys", "GetAccountAuthorizationDetails", "ListAttachedUserPolicies"]

# name -> (kind, host number). corp ip = 198.51.100.N (trusted), home ip = 192.0.2.N
USERS: dict[str, tuple[str, int]] = {
    "alice.admin": ("privileged", 10), "carol.secops": ("privileged", 11), "bob.dev": ("regular", 12),
    "dana.analyst": ("regular", 13), "erin.ops": ("regular", 14), "frank.fin": ("regular", 15),
    "grace.hr": ("regular", 16), "heidi.data": ("regular", 17), "ivan.eng": ("regular", 18), "judy.sales": ("regular", 19),
}
SERVICE_IPS = {"svc-inventory": "198.51.100.201", "svc-backup": "198.51.100.202", "svc-etl": "198.51.100.203"}


def corp_ip(user: str) -> str:
    return f"198.51.100.{USERS[user][1]}"


def home_ip(user: str) -> str:
    return f"192.0.2.{USERS[user][1]}"


def build_lab_service_profiles() -> list[ServiceAccountProfile]:
    """Expected behaviour of the lab's service accounts, declared from the *documented legitimate jobs*
    in ``_service_jobs`` (what an operator would write down), never from the attack scenarios."""
    mib = 1024 * 1024
    return [
        ServiceAccountProfile(
            account="svc-inventory", owner="platform-team",
            description="Inventory scanner: enumerates identities every 6 hours (at minute :05).",
            allowed_services=["iam"], allowed_actions=["ListUsers", "ListRoles", "ListGroups", "ListAccessKeys"],
            allowed_ip_ranges=[f"{SERVICE_IPS['svc-inventory']}/32"],
            activity_windows=[ActivityWindow(start=f"{h:02d}:00", end=f"{h:02d}:30") for h in (0, 6, 12, 18)],
            limits={"discovery": RunLimit(max_events=20, max_distinct_actions=4, max_runs_per_day=6)},
        ),
        ServiceAccountProfile(
            account="svc-etl", owner="data-engineering",
            description="Nightly ETL: reads report objects from corp-data between 02:00 and 04:00 UTC.",
            allowed_services=["storage"], allowed_actions=["GetObject"], resources=["corp-data/reports/*"],
            allowed_ip_ranges=[f"{SERVICE_IPS['svc-etl']}/32"],
            activity_windows=[ActivityWindow(start="02:00", end="04:00")],
            limits={"download": RunLimit(max_events=60, max_bytes=800 * mib, max_runs_per_day=2)},
        ),
        ServiceAccountProfile(
            account="svc-backup", owner="infrastructure",
            description="Nightly backup: reads report objects between 00:30 and 02:00 UTC.",
            allowed_services=["storage"], allowed_actions=["GetObject"], resources=["corp-data/reports/*"],
            allowed_ip_ranges=[f"{SERVICE_IPS['svc-backup']}/32"],
            activity_windows=[ActivityWindow(start="00:30", end="02:00")],
            limits={"download": RunLimit(max_events=40, max_bytes=300 * mib, max_runs_per_day=2)},
        ),
    ]


def build_lab_context() -> EntityContext:
    return EntityContext(
        privileged_users=["alice.admin", "carol.secops"],
        service_accounts=list(SERVICE_IPS),
        service_profiles=build_lab_service_profiles(),
        trusted_ip_prefixes=["198.51.100.0/24"],
        authorized_changes=[
            AuthorizedChange(
                ticket="CHG-1042", actor="alice.admin", actions=["AttachUserPolicy"], target_user="erin.ops",
                start=LAB_BASE + timedelta(days=8, hours=9, minutes=30), end=LAB_BASE + timedelta(days=8, hours=11),
            )
        ],
    )


@dataclass
class RawRecord:
    source_type: str
    source_name: str
    payload: dict[str, Any]
    ts: datetime


@dataclass
class GroundTruthInstance:
    scenario_id: str
    instance_id: str
    techniques: list[str]
    start: datetime
    end: datetime
    users: list[str]
    ips: list[str]
    events: list[tuple[str, str]]  # (source_type, native_id) of malicious events
    group: str = "original"  # "original" (baseline benchmark scenarios) | "extended" (added later, reported separately)


@dataclass
class LabDataset:
    seed: int
    baseline: list[RawRecord]
    evaluation: list[RawRecord]
    truth: list[GroundTruthInstance]
    eval_start: datetime
    late_native_ids: set[str] = field(default_factory=set)
    context: EntityContext = field(default_factory=build_lab_context)

    def records_main(self) -> list[RawRecord]:
        return [r for r in self.baseline + self.evaluation if r.payload.get("eventID", r.payload.get("event_id")) not in self.late_native_ids]

    def records_late(self) -> list[RawRecord]:
        return [r for r in self.evaluation if r.payload.get("eventID", r.payload.get("event_id")) in self.late_native_ids]

    def all_records(self) -> list[RawRecord]:
        return self.baseline + self.evaluation


def _iso(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class _World:
    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.n_auth = 0
        self.n_api = 0
        self.records: list[RawRecord] = []
        self._capture: list[tuple[str, str, datetime]] | None = None
        self.late_ids: set[str] = set()

    def sid(self) -> str:
        return f"sess-{self.rng.getrandbits(48):012x}"

    def _emit(self, st: SourceType, name: str, payload: dict[str, Any], ts: datetime, nid: str) -> str:
        self.records.append(RawRecord(st.value, name, payload, ts))
        if self._capture is not None:
            self._capture.append((st.value, nid, ts))
        return nid

    def auth(self, ts: datetime, user: str, ip: str, success: bool, *, country: str = "US", mfa: bool = True,
             reason: str | None = None, ua: str = BROWSER_UA, session: str | None = None) -> str:
        self.n_auth += 1
        nid = f"auth-{self.n_auth:07d}"
        payload = {
            "event_id": nid, "event_time": _iso(ts), "user": user, "source_ip": ip, "user_agent": ua,
            "result": "success" if success else "failure", "failure_reason": None if success else (reason or "invalid_credentials"),
            "mfa_used": mfa if success else None, "application": "cloud-console", "session_id": session,
            "geo_country": country, "auth_method": "password",
        }
        return self._emit(SourceType.IDENTITY_AUTH, SOURCE_AUTH, payload, ts, nid)

    def api(self, ts: datetime, user: str, ip: str, service: str, action: str, *, params: dict | None = None,
            bytes_out: int = 0, country: str = "US", ua: str = SDK_UA, session: str | None = None, utype: str = "IAMUser") -> str:
        self.n_api += 1
        nid = f"api-{self.n_api:07d}"
        payload = {
            "eventID": nid, "eventTime": _iso(ts), "eventSource": f"{service}.cloud.example", "eventName": action,
            "region": REGION, "userIdentity": {"type": utype, "userName": user}, "sourceIPAddress": ip,
            "sourceCountry": country, "userAgent": ua, "sessionId": session, "errorCode": None,
            "requestParameters": params, "bytesOut": bytes_out,
        }
        return self._emit(SourceType.CLOUD_API, SOURCE_API, payload, ts, nid)

    def begin(self) -> None:
        self._capture = []

    def end(self) -> list[tuple[str, str, datetime]]:
        cap, self._capture = self._capture or [], None
        return cap

    def take(self) -> list[RawRecord]:
        recs = sorted(self.records, key=lambda r: (r.ts, r.payload.get("eventID", r.payload.get("event_id"))))
        self.records = []
        return recs


# ------------------------------------------------------------------------------------------------
# Benign behaviour
# ------------------------------------------------------------------------------------------------
def _get_object(w: _World, t: datetime, user: str, ip: str, sid: str | None, size: int | None = None, utype: str = "IAMUser") -> None:
    size = size if size is not None else min(int(w.rng.lognormvariate(math.log(2_000_000), 0.8)), 50_000_000)
    w.api(t, user, ip, "storage", "GetObject", params={"bucketName": "corp-data", "key": f"reports/{w.rng.randint(1, 500)}.csv"}, bytes_out=size, session=sid, utype=utype)


def _benign_op(w: _World, t: datetime, user: str, kind: str, ip: str, sid: str) -> None:
    r = w.rng.random()
    if kind == "privileged" and r < 0.45:
        w.api(t, user, ip, "iam", w.rng.choice(["ListUsers", "ListRoles", "ListGroups"]), session=sid)
    elif r < 0.55:
        w.api(t, user, ip, "iam", "GetUser", params={"userName": user}, session=sid)
    elif r < 0.75:
        w.api(t, user, ip, "compute", "DescribeInstances", session=sid)
    elif r < 0.88:
        w.api(t, user, ip, "storage", "ListObjects", params={"bucketName": "corp-data"}, session=sid)
    else:
        _get_object(w, t, user, ip, sid)


def _benign_session(w: _World, user: str, kind: str, ip: str, start: datetime) -> None:
    t, sid = start, w.sid()
    if w.rng.random() < 0.10:  # ordinary typos before a successful login
        for _ in range(w.rng.randint(1, 3)):
            w.auth(t, user, ip, False)
            t += timedelta(seconds=w.rng.randint(15, 40))
    w.auth(t, user, ip, True, mfa=w.rng.random() < 0.95, session=sid)
    for _ in range(w.rng.randint(4, 12) if kind == "regular" else w.rng.randint(4, 9)):
        t += timedelta(seconds=w.rng.randint(20, 180))
        _benign_op(w, t, user, kind, ip, sid)
    if kind == "privileged" and w.rng.random() < 0.25:
        t += timedelta(seconds=60)
        target = w.rng.choice([u for u, (k, _) in USERS.items() if k == "regular"])
        w.api(t, user, ip, "iam", "AttachUserPolicy", params={"userName": target, "policyArn": POLICY_RO}, session=sid)


def _service_jobs(w: _World, day0: datetime) -> None:
    ip = SERVICE_IPS["svc-inventory"]
    for hour in (0, 6, 12, 18):  # inventory scanner: legitimate enumeration bursts
        t = day0 + timedelta(hours=hour, minutes=5)
        for i in range(12):
            w.api(t + timedelta(seconds=5 * i), "svc-inventory", ip, "iam", DISCOVERY_CYCLE[i % 4], utype="ServiceAccount")
    t, ip = day0 + timedelta(hours=1), SERVICE_IPS["svc-backup"]
    for i in range(30):  # nightly backup, below the exfil threshold
        _get_object(w, t + timedelta(seconds=10 * i), "svc-backup", ip, None, size=4_000_000 + w.rng.randint(0, 500_000), utype="ServiceAccount")
    t, ip = day0 + timedelta(hours=2, minutes=30), SERVICE_IPS["svc-etl"]
    for _ in range(45):  # nightly ETL, ABOVE the exfil threshold (benign hard case)
        t += timedelta(seconds=w.rng.randint(8, 15))
        _get_object(w, t, "svc-etl", ip, None, size=14_000_000 + w.rng.randint(0, 1_000_000), utype="ServiceAccount")


def _benign_day(w: _World, day_index: int) -> None:
    day0 = LAB_BASE + timedelta(days=day_index)
    weekday = day0.weekday() < 5
    for user, (kind, _) in USERS.items():
        sessions = w.rng.randint(1, 2) if weekday else (1 if w.rng.random() < 0.3 else 0)
        for _ in range(sessions):
            start = day0 + timedelta(hours=w.rng.randint(8, 15), minutes=w.rng.randint(0, 59), seconds=w.rng.randint(0, 59))
            ip = corp_ip(user) if w.rng.random() < 0.65 else home_ip(user)
            _benign_session(w, user, kind, ip, start)
    _service_jobs(w, day0)


def _benign_eval_cases(w: _World) -> None:
    d8 = LAB_BASE + timedelta(days=8)
    # Legitimate travel: new IP + new country, business hours, MFA used.
    t, sid = d8 + timedelta(hours=10, minutes=15), w.sid()
    w.auth(t, "bob.dev", "203.0.113.201", True, country="CA", mfa=True, session=sid)
    for i in range(4):
        w.api(t + timedelta(seconds=60 * (i + 1)), "bob.dev", "203.0.113.201", "compute", "DescribeInstances", country="CA", session=sid)
    # Authorised change (ticket CHG-1042): rule fires, context should damp it.
    w.api(d8 + timedelta(hours=10), "alice.admin", corp_ip("alice.admin"), "iam", "AttachUserPolicy",
          params={"userName": "erin.ops", "policyArn": POLICY_ADMIN}, session=w.sid())
    # Forgetful user: 5 failures then success from the corporate network.
    t = LAB_BASE + timedelta(days=9, hours=9)
    for i in range(5):
        w.auth(t + timedelta(seconds=30 * i), "heidi.data", corp_ip("heidi.data"), False)
    w.auth(t + timedelta(seconds=200), "heidi.data", corp_ip("heidi.data"), True, mfa=True, session=w.sid())


# ------------------------------------------------------------------------------------------------
# Attack scenarios
# ------------------------------------------------------------------------------------------------
def _brute_force(w: _World, t0: datetime, p: dict) -> None:
    step = p["duration"] / p["n"]
    for i in range(p["n"]):
        w.auth(t0 + timedelta(seconds=i * step), p["user"], p["ip"], False, country=p["country"], ua=ATTACK_UA)


def _spray(w: _World, t0: datetime, p: dict) -> None:
    total = len(p["users"]) * 2
    step = p["duration"] / total
    for i in range(total):
        w.auth(t0 + timedelta(seconds=i * step), p["users"][i % len(p["users"])], p["ip"], False, country=p["country"], ua=ATTACK_UA)


def _valid_account(w: _World, t0: datetime, p: dict) -> None:
    sid = w.sid()
    w.auth(t0, p["user"], p["ip"], True, country=p["country"], mfa=False, ua=ATTACK_UA, session=sid)
    w.api(t0 + timedelta(seconds=40), p["user"], p["ip"], "iam", "GetUser", params={"userName": p["user"]}, country=p["country"], ua=ATTACK_UA, session=sid)
    for i in range(3):
        w.api(t0 + timedelta(seconds=90 + 30 * i), p["user"], p["ip"], "storage", "ListObjects", params={"bucketName": "corp-data"}, country=p["country"], ua=ATTACK_UA, session=sid)


def _discovery(w: _World, t0: datetime, p: dict) -> None:
    step = p["duration"] / p["n"]
    for i in range(p["n"]):
        w.api(t0 + timedelta(seconds=i * step), p["user"], p["ip"], "iam", DISCOVERY_CYCLE[i % len(DISCOVERY_CYCLE)], country=p.get("country", "US"), ua=ATTACK_UA)


def _priv_esc(w: _World, t0: datetime, p: dict) -> None:
    u, ip = p["user"], p["ip"]
    if p["variant"] == "policy":
        w.api(t0, u, ip, "iam", "AttachUserPolicy", params={"userName": u, "policyArn": POLICY_ADMIN}, ua=ATTACK_UA)
        w.api(t0 + timedelta(seconds=40), u, ip, "iam", "CreateAccessKey", params={"userName": u}, ua=ATTACK_UA)
    else:
        w.api(t0, u, ip, "iam", "AddUserToGroup", params={"userName": u, "groupName": "admins"}, ua=ATTACK_UA)


def _exfil(w: _World, t0: datetime, p: dict) -> None:
    step = p["duration"] / p["n"]
    for i in range(p["n"]):
        _get_object(w, t0 + timedelta(seconds=i * step), p["user"], p["ip"], None, size=p["size"])


def _full_chain(w: _World, t0: datetime, p: dict) -> None:
    u, ip, cc = p["user"], p["ip"], p["country"]
    for i in range(14):
        w.auth(t0 + timedelta(seconds=i * 20), u, ip, False, country=cc, ua=ATTACK_UA)
    sid = w.sid()
    t = t0 + timedelta(minutes=7)
    w.auth(t, u, ip, True, country=cc, mfa=False, ua=ATTACK_UA, session=sid)
    for i in range(15):
        w.api(t + timedelta(minutes=3, seconds=i * 12), u, ip, "iam", DISCOVERY_CYCLE[i % len(DISCOVERY_CYCLE)], country=cc, ua=ATTACK_UA, session=sid)
    for ev in (
        w.api(t + timedelta(minutes=8), u, ip, "iam", "AttachUserPolicy", params={"userName": u, "policyArn": POLICY_ADMIN}, country=cc, ua=ATTACK_UA, session=sid),
        w.api(t + timedelta(minutes=9), u, ip, "iam", "CreateAccessKey", params={"userName": u}, country=cc, ua=ATTACK_UA, session=sid),
    ):
        w.late_ids.add(ev)  # delivered late in the demo to exercise incident updates
    for i in range(50):
        _get_object(w, t + timedelta(minutes=13, seconds=i * 9), u, ip, sid, size=20_000_000)


@dataclass(frozen=True)
class ScenarioDef:
    scenario_id: str
    name: str
    description: str
    techniques: list[str]
    expected_rules: list[str]
    builder: Callable[[_World, datetime, dict], None]
    instances: list[dict[str, Any]]
    group: str = "original"


def _at(day: int, hh: int, mm: int = 0) -> datetime:
    return LAB_BASE + timedelta(days=day, hours=hh, minutes=mm)


SCENARIOS: list[ScenarioDef] = [
    ScenarioDef("SCN-BRUTE-FORCE", "Brute force against one account", "Dozens of failed logins for one account from a single external IP, no success.",
                ["T1110"], ["R-T1110-001"], _brute_force, [
        {"t": _at(7, 11, 20), "user": "dana.analyst", "ip": "203.0.113.50", "country": "NL", "n": 30, "duration": 300},
        {"t": _at(9, 14, 5), "user": "grace.hr", "ip": "203.0.113.51", "country": "NL", "n": 18, "duration": 240}]),
    ScenarioDef("SCN-PASSWORD-SPRAY", "Password spraying", "A few attempts against many accounts from one external IP.",
                ["T1110"], ["R-T1110-001"], _spray, [
        {"t": _at(7, 15, 40), "ip": "203.0.113.61", "country": "SG", "duration": 480,
         "users": ["bob.dev", "dana.analyst", "erin.ops", "frank.fin", "grace.hr", "heidi.data", "ivan.eng", "judy.sales", "alice.admin", "carol.secops"]},
        {"t": _at(9, 3, 30), "ip": "203.0.113.62", "country": "SG", "duration": 420,
         "users": ["bob.dev", "dana.analyst", "erin.ops", "frank.fin", "grace.hr", "heidi.data", "ivan.eng", "judy.sales"]}]),
    ScenarioDef("SCN-VALID-ACCOUNT", "Valid account from a new origin", "Login without MFA, off-hours, from a never-seen IP and country, followed by light activity.",
                ["T1078"], ["R-T1078-001"], _valid_account, [
        {"t": _at(8, 3, 10), "user": "judy.sales", "ip": "203.0.113.90", "country": "SG"},
        {"t": _at(9, 4, 20), "user": "erin.ops", "ip": "203.0.113.91", "country": "SG"}]),
    ScenarioDef("SCN-ACCOUNT-DISCOVERY", "Account and role enumeration", "A regular user suddenly enumerates users, roles, groups and keys.",
                ["T1087"], ["R-T1087-001"], _discovery, [
        {"t": _at(7, 13, 30), "user": "heidi.data", "ip": home_ip("heidi.data"), "n": 16, "duration": 180},
        {"t": _at(9, 10, 15), "user": "bob.dev", "ip": corp_ip("bob.dev"), "n": 12, "duration": 120}]),
    ScenarioDef("SCN-PRIVILEGE-ESCALATION", "Self privilege escalation", "A non-privileged user grants itself administrative access.",
                ["T1098"], ["R-T1098-001"], _priv_esc, [
        {"t": _at(8, 16, 20), "user": "frank.fin", "ip": home_ip("frank.fin"), "variant": "policy"},
        {"t": _at(9, 13, 40), "user": "grace.hr", "ip": home_ip("grace.hr"), "variant": "group"}]),
    ScenarioDef("SCN-EXFIL-BULK-DOWNLOAD", "Bulk download (exfiltration proxy)", "Large volume of storage downloads in minutes. Destination is not visible: volume heuristic only.",
                ["T1567"], ["R-T1567-001"], _exfil, [
        {"t": _at(8, 12, 10), "user": "grace.hr", "ip": "203.0.113.120", "n": 55, "duration": 480, "size": 22_000_000},
        {"t": _at(7, 17, 30), "user": "bob.dev", "ip": home_ip("bob.dev"), "n": 40, "duration": 360, "size": 25_000_000}]),
    ScenarioDef("SCN-FULL-CHAIN", "Multi-stage compromise", "Brute force -> valid account -> discovery -> privilege escalation -> bulk download.",
                ["T1110", "T1078", "T1087", "T1098", "T1567"],
                ["R-T1110-001", "R-T1078-001", "R-T1087-001", "R-T1098-001", "R-T1567-001"], _full_chain, [
        {"t": _at(8, 2, 0), "user": "ivan.eng", "ip": "203.0.113.77", "country": "SG"}]),
]


# ------------------------------------------------------------------------------------------------
# Extended scenarios (opt-in via ``generate_lab_dataset(seed, extended=True)``).
#
# They are appended AFTER every original scenario and use the same RNG stream, so the original dataset
# of a seed is byte-identical with or without them. They are reported separately from the original
# benchmark. Each stealthy scenario avoids the volumetric thresholds of the rules on purpose; the benign
# "twins" below behave like the novelty-based scenarios and exist so that ML sensitivity is paid for with
# measurable false positives instead of being evaluated only on favourable cases.
# ------------------------------------------------------------------------------------------------
def _svc_etl_compromise(w: _World, t0: datetime, p: dict) -> None:
    """Stolen svc-etl credentials used from an external host: same action and same bucket prefix as the
    legitimate job, but a different origin, time of day and volume."""
    step = p["duration"] / p["n"]
    for i in range(p["n"]):
        w.api(t0 + timedelta(seconds=i * step), "svc-etl", p["ip"], "storage", "GetObject",
              params={"bucketName": "corp-data", "key": f"reports/{w.rng.randint(1, 500)}.csv"}, bytes_out=p["size"],
              ua=ATTACK_UA, utype="ServiceAccount", country=p["country"])


def _svc_inventory_compromise(w: _World, t0: datetime, p: dict) -> None:
    step = p["duration"] / p["n"]
    for i in range(p["n"]):
        w.api(t0 + timedelta(seconds=i * step), "svc-inventory", p["ip"], "iam", p["actions"][i % len(p["actions"])],
              ua=ATTACK_UA, utype="ServiceAccount", country=p["country"])


def _svc_inventory_persistence(w: _World, t0: datetime, p: dict) -> None:
    w.api(t0, "svc-inventory", p["ip"], "iam", "CreateAccessKey", params={"userName": p["target"]},
          ua=ATTACK_UA, utype="ServiceAccount", country=p["country"])


def _stealth_single_action(w: _World, t0: datetime, p: dict) -> None:
    """One isolated, low-volume action inside an otherwise ordinary session (no burst of any kind)."""
    sid = w.sid()
    w.auth(t0, p["user"], p["ip"], True, mfa=True, session=sid)
    w.api(t0 + timedelta(seconds=45), p["user"], p["ip"], "compute", "DescribeInstances", session=sid)
    w.api(t0 + timedelta(seconds=120), p["user"], p["ip"], p["service"], p["action"], params=p["params"], session=sid)


def _stealth_slow_discovery(w: _World, t0: datetime, p: dict) -> None:
    """Low-and-slow enumeration: one listing call every few minutes, below every burst threshold."""
    for i in range(p["n"]):
        w.api(t0 + timedelta(seconds=i * p["gap"]), p["user"], p["ip"], "iam", DISCOVERY_CYCLE[i % len(DISCOVERY_CYCLE)], session=p["sid"])


def _stealth_slow_exfil(w: _World, t0: datetime, p: dict) -> None:
    """Slow collection from a bucket the identity has never touched: volume per window stays small."""
    for i in range(p["n"]):
        w.api(t0 + timedelta(seconds=i * p["gap"]), p["user"], p["ip"], "storage", "GetObject",
              params={"bucketName": p["bucket"], "key": f"payroll/{w.rng.randint(1, 80)}.xlsx"}, bytes_out=p["size"])


def _stealth_new_origin(w: _World, t0: datetime, p: dict) -> None:
    """Login from a never-seen IP in the usual country, MFA satisfied (e.g. stolen session/token), then ordinary calls."""
    sid = w.sid()
    w.auth(t0, p["user"], p["ip"], True, country="US", mfa=True, ua=ATTACK_UA, session=sid)
    for i in range(3):
        w.api(t0 + timedelta(seconds=60 * (i + 1)), p["user"], p["ip"], "storage", "ListObjects", params={"bucketName": "corp-data"},
              ua=ATTACK_UA, session=sid)


EXTENDED_SCENARIOS: list[ScenarioDef] = [
    ScenarioDef("SCN-SVC-ETL-COMPROMISE", "Compromised ETL service account", "svc-etl credentials used from an external IP in the afternoon, bulk download of report objects (same action and bucket prefix as the legitimate job).",
                ["T1567"], ["R-T1567-001"], _svc_etl_compromise, [
        {"t": _at(8, 14, 20), "user": "svc-etl", "ip": "203.0.113.140", "country": "SG", "n": 50, "duration": 420, "size": 20_000_000}], group="extended"),
    ScenarioDef("SCN-SVC-INVENTORY-COMPROMISE", "Compromised inventory service account", "svc-inventory credentials used to enumerate identities: (1) from an external IP with extra actions, (2) from the legitimate host but off-schedule and at 3x volume.",
                ["T1087"], ["R-T1087-001"], _svc_inventory_compromise, [
        {"t": _at(8, 15, 10), "user": "svc-inventory", "ip": "203.0.113.141", "country": "SG", "n": 14, "duration": 100, "actions": DISCOVERY_CYCLE},
        {"t": _at(9, 10, 40), "user": "svc-inventory", "ip": SERVICE_IPS["svc-inventory"], "country": "US", "n": 40, "duration": 200, "actions": DISCOVERY_CYCLE[:4]}], group="extended"),
    ScenarioDef("SCN-SVC-INVENTORY-PERSISTENCE", "Compromised service account creates an access key", "svc-inventory creates an access key for an administrator from an external IP.",
                ["T1098"], ["R-T1098-001"], _svc_inventory_persistence, [
        {"t": _at(9, 16, 20), "user": "svc-inventory", "ip": "203.0.113.142", "country": "SG", "target": "alice.admin"}], group="extended"),
    ScenarioDef("SCN-STEALTH-SINGLE-ACTION-IAM", "Isolated IAM write by an ordinary user", "One CreateAccessKey for another user inside a normal business-hours session from the usual network.",
                ["T1098"], ["R-T1098-001"], _stealth_single_action, [
        {"t": _at(7, 14, 10), "user": "erin.ops", "ip": corp_ip("erin.ops"), "service": "iam", "action": "CreateAccessKey", "params": {"userName": "bob.dev"}}], group="extended"),
    ScenarioDef("SCN-STEALTH-SINGLE-ACTION-DISCOVERY", "Isolated sensitive enumeration call", "One GetAccountAuthorizationDetails call by a regular user: far below the burst rule.",
                ["T1087"], [], _stealth_single_action, [
        {"t": _at(8, 11, 30), "user": "judy.sales", "ip": corp_ip("judy.sales"), "service": "iam", "action": "GetAccountAuthorizationDetails", "params": None}], group="extended"),
    ScenarioDef("SCN-STEALTH-SLOW-DISCOVERY", "Low-and-slow account enumeration", "One listing call every 7 minutes for about two hours (below the 8-calls/10-min rule).",
                ["T1087"], [], _stealth_slow_discovery, [
        {"t": _at(9, 13, 0), "user": "heidi.data", "ip": home_ip("heidi.data"), "n": 18, "gap": 420, "sid": "sess-slowdiscovery01"}], group="extended"),
    ScenarioDef("SCN-STEALTH-SLOW-EXFIL", "Slow collection from a never-used bucket", "30 MB every 6 minutes for three hours from a bucket the user never touched (below the volume rule).",
                ["T1567"], [], _stealth_slow_exfil, [
        {"t": _at(9, 8, 30), "user": "judy.sales", "ip": home_ip("judy.sales"), "bucket": "hr-confidential", "n": 30, "gap": 360, "size": 30_000_000}], group="extended"),
    ScenarioDef("SCN-STEALTH-NEW-ORIGIN", "Token reuse from a new IP in the usual country", "Business-hours login from a never-seen IP, same country, MFA satisfied, ordinary calls.",
                ["T1078"], [], _stealth_new_origin, [
        {"t": _at(8, 10, 5), "user": "ivan.eng", "ip": "203.0.113.95"}], group="extended"),
]


def _benign_extended_cases(w: _World) -> None:
    """Legitimate but novel behaviour: the benign twins of the stealth scenarios."""
    # frank.fin lists a newly created finance bucket once (novel resource, business hours, usual network).
    t, sid = _at(8, 9, 20), w.sid()
    w.auth(t, "frank.fin", corp_ip("frank.fin"), True, mfa=True, session=sid)
    w.api(t + timedelta(seconds=50), "frank.fin", corp_ip("frank.fin"), "storage", "ListObjects", params={"bucketName": "finance-archive"}, session=sid)
    # dana.analyst logs in from a new device/IP in the usual country with MFA (same shape as the stealth new-origin case).
    t, sid = _at(9, 11, 45), w.sid()
    w.auth(t, "dana.analyst", "203.0.113.96", True, country="US", mfa=True, session=sid)
    for i in range(3):
        w.api(t + timedelta(seconds=60 * (i + 1)), "dana.analyst", "203.0.113.96", "storage", "ListObjects", params={"bucketName": "corp-data"}, session=sid)


def scenario_catalog(extended: bool = True) -> list[dict[str, Any]]:
    return [
        {"scenario_id": s.scenario_id, "name": s.name, "description": s.description, "techniques": s.techniques,
         "expected_rules": s.expected_rules, "instances": len(s.instances), "group": s.group}
        for s in (SCENARIOS + EXTENDED_SCENARIOS if extended else SCENARIOS)
    ]


def generate_lab_dataset(seed: int = 42, *, extended: bool = False) -> LabDataset:
    """``extended=False`` reproduces the original benchmark exactly; ``extended=True`` appends the extra scenarios."""
    w = _World(seed)
    for day in range(BASELINE_DAYS):
        _benign_day(w, day)
    baseline = w.take()
    for day in range(BASELINE_DAYS, BASELINE_DAYS + EVAL_DAYS):
        _benign_day(w, day)
    _benign_eval_cases(w)
    truth: list[GroundTruthInstance] = []
    for sc in SCENARIOS + EXTENDED_SCENARIOS:
        if sc.group == "extended":
            if not extended:
                break
            if not any(t.group == "extended" for t in truth):
                _benign_extended_cases(w)  # after every original draw: the original dataset is unchanged
        for k, params in enumerate(sc.instances, 1):
            w.begin()
            sc.builder(w, params["t"], params)
            cap = w.end()
            truth.append(
                GroundTruthInstance(
                    scenario_id=sc.scenario_id, instance_id=f"{sc.scenario_id}#{k}", techniques=sc.techniques,
                    start=min(c[2] for c in cap), end=max(c[2] for c in cap),
                    users=sorted({params["user"]} if "user" in params else set(params["users"])), ips=[params["ip"]],
                    events=[(c[0], c[1]) for c in cap], group=sc.group,
                )
            )
    evaluation = w.take()
    return LabDataset(seed=seed, baseline=baseline, evaluation=evaluation, truth=truth, eval_start=LAB_BASE + timedelta(days=BASELINE_DAYS), late_native_ids=set(w.late_ids))
