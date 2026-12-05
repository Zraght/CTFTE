"""T1098 - Account Manipulation: sensitive IAM changes, with authorised-change awareness."""
from __future__ import annotations

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import (
    ADMIN_GROUP_NAMES,
    ADMIN_POLICY_MARKERS,
    PRIVILEGE_ACTION_SEVERITY,
    Severity,
    bump_severity,
)
from ctfte.detection.rules.base import Rule
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection


class PrivilegeChangeRule(Rule):
    rule_id = "R-T1098-001"
    name = "Sensitive identity or privilege change"
    technique_id = "T1098"
    description = (
        "A successful IAM change that can grant access or weaken controls (policy attachment, access-key "
        "creation, group membership, MFA removal...). Changes covered by an authorised change window are "
        "still reported, but marked and down-rated."
    )

    def evaluate(self, df: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig) -> list[Detection]:
        sel = df[df["event_action"].isin(PRIVILEGE_ACTION_SEVERITY.keys()) & df["event_outcome"].eq("success")]
        out: list[Detection] = []
        for _, r in sel.iterrows():
            actor, action = str(r["user_name"]), str(r["event_action"])
            target = r["target_user"] if isinstance(r["target_user"], str) else None
            params = (r["attributes"] or {}).get("request", {}) if isinstance(r["attributes"], dict) else {}
            sev = PRIVILEGE_ACTION_SEVERITY[action]
            conf = 0.60
            facts: dict[str, object] = {"action": action, "actor": actor, "target_user": target}
            policy = str(params.get("policyArn") or params.get("policyName") or "")
            admin_policy = any(m in policy for m in ADMIN_POLICY_MARKERS)
            admin_group = str(params.get("groupName", "")).lower() in ADMIN_GROUP_NAMES
            if admin_policy:
                sev, conf = Severity.CRITICAL, conf + 0.10
                facts["administrative_policy"] = policy
            if admin_group:
                sev, conf = bump_severity(sev), conf + 0.10
                facts["administrative_group"] = params.get("groupName")
            if not ctx.is_privileged(actor):
                sev, conf = bump_severity(sev), conf + 0.10
                facts["actor_not_privileged"] = True
            if target and target == actor:
                conf += 0.10
                facts["self_target"] = True
            change = ctx.find_authorized_change(actor, action, target, r["timestamp"].to_pydatetime())
            if change:
                sev, conf = Severity.LOW, 0.20
                facts["authorized_change_ticket"] = change.ticket
            ip = r["source_ip"] if isinstance(r["source_ip"], str) else None
            out.append(
                self.build(
                    df.loc[[r.name]], name=f"{action} by {actor}" + (f" on {target}" if target else ""),
                    severity=sev, confidence=conf, entity_key=f"user:{actor}", users=[actor] + ([target] if target and target != actor else []),
                    ips=[ip] if ip else [], authorized=change is not None,
                    description="Sensitive identity/privilege change." + (" Covered by an authorised change window." if change else ""),
                    conditions=facts,
                )
            )
        return out
