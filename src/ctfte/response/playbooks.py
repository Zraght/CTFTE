"""Response playbook catalogue. Steps are RECOMMENDATIONS ONLY: CTFTE never executes them."""
from __future__ import annotations

from dataclasses import asdict, dataclass

LOW, MEDIUM, HIGH = "low", "medium", "high"


@dataclass(frozen=True)
class StepTemplate:
    title: str
    description: str
    category: str  # investigation | containment | eradication | recovery | governance
    risk: str  # operational risk of performing the step
    reversible: bool
    requires_approval: bool


PLAYBOOKS: dict[str, dict] = {
    "PB-GENERAL": {
        "name": "General incident handling",
        "steps": [
            StepTemplate("Preserve evidence", "Run evidence preservation and generate a signed manifest before any containment that may alter logs or state.", "investigation", LOW, True, False),
            StepTemplate("Assign an incident owner", "Assign an analyst and record the triage verdict (true / false positive) in the incident.", "governance", LOW, True, False),
        ],
    },
    "PB-BRUTE-FORCE": {
        "name": "Brute force / password spraying (T1110)",
        "steps": [
            StepTemplate("Check for a successful login from the source", "Query authentication logs for successes from the attacking IP(s) or against the targeted accounts after the burst.", "investigation", LOW, True, False),
            StepTemplate("Apply rate limiting on the identity provider", "Throttle or add CAPTCHA/lockout policy for the targeted accounts and source ranges.", "containment", LOW, True, True),
            StepTemplate("Temporarily block the source IP(s)", "Add a time-boxed deny rule at the WAF / IdP network policy. Confirm the IP is not shared infrastructure first.", "containment", MEDIUM, True, True),
            StepTemplate("Enforce phishing-resistant MFA for targeted accounts", "Require MFA enrolment/re-enrolment for accounts that were targeted.", "eradication", MEDIUM, True, True),
        ],
    },
    "PB-CREDENTIAL-COMPROMISE": {
        "name": "Possible credential compromise (T1078)",
        "steps": [
            StepTemplate("Confirm the login with the account owner", "Contact the owner out-of-band to confirm whether the login and subsequent activity were legitimate.", "investigation", LOW, True, False),
            StepTemplate("Revoke active sessions and tokens", "Invalidate sessions, refresh tokens and temporary credentials of the account.", "containment", MEDIUM, True, True),
            StepTemplate("Rotate credentials and access keys", "Reset the password, rotate API access keys and re-register MFA devices.", "eradication", HIGH, False, True),
            StepTemplate("Review all activity since first suspicious login", "Use the incident timeline to enumerate API calls, data access and IAM changes made by the account.", "investigation", LOW, True, False),
        ],
    },
    "PB-ACCOUNT-DISCOVERY": {
        "name": "Account discovery (T1087)",
        "steps": [
            StepTemplate("Identify the principal and its origin", "Determine whether the enumeration came from an expected automation (service account) or an interactive/unknown source.", "investigation", LOW, True, False),
            StepTemplate("Restrict identity-listing permissions", "Remove or scope IAM list/read permissions that are not required by the principal's role.", "containment", MEDIUM, True, True),
            StepTemplate("Watch for follow-on activity", "Increase monitoring for privilege changes and data access by the same principal and IP.", "investigation", LOW, True, False),
        ],
    },
    "PB-PRIVILEGE-CHANGE": {
        "name": "Suspicious privilege change (T1098)",
        "steps": [
            StepTemplate("Validate against change management", "Check whether a change ticket authorises the modification and who requested it.", "investigation", LOW, True, False),
            StepTemplate("Review and revert the permission change", "If unauthorised, detach the policy / remove group membership / delete the new access key in a controlled way, recording the previous state first.", "eradication", HIGH, True, True),
            StepTemplate("Audit persistence mechanisms", "List access keys, login profiles, trust policies and MFA devices of the affected identities for additional changes.", "investigation", LOW, True, False),
        ],
    },
    "PB-EXFILTRATION": {
        "name": "Possible data exfiltration (T1567)",
        "steps": [
            StepTemplate("Scope the data accessed", "Enumerate buckets, objects and volume accessed in the window; classify data sensitivity.", "investigation", LOW, True, False),
            StepTemplate("Restrict the principal's storage access", "Temporarily apply a deny policy or remove storage read permissions for the principal.", "containment", HIGH, True, True),
            StepTemplate("Review egress and destination", "Correlate with network/proxy/DLP telemetry to identify the destination service. CTFTE cannot see it.", "investigation", LOW, True, False),
            StepTemplate("Assess notification obligations", "Engage legal/privacy owners if regulated data may be affected.", "governance", LOW, True, False),
        ],
    },
}

TECHNIQUE_PLAYBOOK = {
    "T1110": "PB-BRUTE-FORCE", "T1078": "PB-CREDENTIAL-COMPROMISE", "T1087": "PB-ACCOUNT-DISCOVERY",
    "T1098": "PB-PRIVILEGE-CHANGE", "T1567": "PB-EXFILTRATION",
}


def recommend_steps(technique_ids: list[str]) -> list[dict]:
    """Ordered, de-duplicated step list for the techniques seen in an incident."""
    ids = ["PB-GENERAL"] + [TECHNIQUE_PLAYBOOK[t] for t in technique_ids if t in TECHNIQUE_PLAYBOOK]
    steps: list[dict] = []
    for pb_id in dict.fromkeys(ids):
        for n, tpl in enumerate(PLAYBOOKS[pb_id]["steps"], 1):
            steps.append(
                {
                    "step_id": f"{pb_id}.{n}", "playbook_id": pb_id, "playbook": PLAYBOOKS[pb_id]["name"], **asdict(tpl),
                    "status": "recommended", "decided_by": None, "decided_at": None, "notes": None,
                }
            )
    return steps
