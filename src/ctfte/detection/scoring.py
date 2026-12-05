"""Risk Score methodology (documented in docs/scoring.md)."""
from __future__ import annotations

from typing import Any

from ctfte.config import DetectionConfig
from ctfte.constants import SEVERITY_WEIGHT
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection

W_SEVERITY, W_ASSET, W_PRIVILEGE, W_CONFIDENCE = 0.25, 0.25, 0.15, 0.35
BONUS_OFF_HOURS, BONUS_UNTRUSTED_ORIGIN, BONUS_RELATED = 0.05, 0.05, 0.05
AUTHORIZED_FACTOR = 0.35


def priority_for(risk: float) -> str:
    return "P1" if risk >= 80 else "P2" if risk >= 60 else "P3" if risk >= 45 else "P4"


def compute_risk(
    det: Detection, ctx: EntityContext, cfg: DetectionConfig, *, related: int, baseline_consistent: bool,
    profile_conformant: bool = False,
) -> tuple[float, dict[str, Any]]:
    """Risk Score (0-100): operational priority, NOT a probability.

    base = 0.25*severity + 0.25*asset_criticality + 0.15*identity_privilege + 0.35*threat_confidence
    + context bonuses (off-hours, untrusted origin, related signals), then multiplicative modifiers
    (authorised change, baseline-consistent behaviour, service-account profile conformance).
    """
    sev = SEVERITY_WEIGHT[str(det.severity)]
    asset = max((ctx.asset_criticality_for(s) for s in det.services), default=ctx.default_asset_criticality)
    priv = max((ctx.identity_privilege(u) for u in det.users), default=0.3)
    conf = det.threat_confidence
    base = W_SEVERITY * sev + W_ASSET * asset + W_PRIVILEGE * priv + W_CONFIDENCE * conf
    bonuses: dict[str, float] = {}
    h = det.trigger_time.hour
    if not (cfg.business_hours_start <= h < cfg.business_hours_end):
        bonuses["off_hours"] = BONUS_OFF_HOURS
    if det.ips and any(not ctx.is_trusted_ip(ip) for ip in det.ips):
        bonuses["untrusted_origin"] = BONUS_UNTRUSTED_ORIGIN
    if related > 0:
        bonuses["related_signals"] = BONUS_RELATED * min(related, 2)
    adj = base + sum(bonuses.values())
    factors: dict[str, float] = {}
    if det.authorized_change:
        adj *= AUTHORIZED_FACTOR
        factors["authorized_change"] = AUTHORIZED_FACTOR
    if baseline_consistent:
        adj *= cfg.baseline_consistent_factor
        factors["baseline_consistent_behaviour"] = cfg.baseline_consistent_factor
    if profile_conformant:
        adj *= cfg.profile_conformant_risk_factor
        factors["service_profile_conformant"] = cfg.profile_conformant_risk_factor
    risk = round(100.0 * min(max(adj, 0.0), 1.0), 1)
    return risk, {
        "components": {
            "severity": {"value": sev, "weight": W_SEVERITY}, "asset_criticality": {"value": asset, "weight": W_ASSET},
            "identity_privilege": {"value": priv, "weight": W_PRIVILEGE}, "threat_confidence": {"value": round(conf, 4), "weight": W_CONFIDENCE},
        },
        "base": round(base, 4), "bonuses": bonuses, "multipliers": factors, "risk_score": risk,
    }
