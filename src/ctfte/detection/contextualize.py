"""Service-account contextualisation of rule detections (single, central place; no per-rule exceptions).

For every rule detection whose *actor* is a service account with a configured profile, the detection is
assessed against that profile (see ``domain.service_profiles``). The detection is never dropped: the
assessment is recorded in ``explanation["service_profile"]`` and only Threat Confidence / severity move.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import bump_severity
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection, noisy_or
from ctfte.domain.service_profiles import DEFAULT_BEHAVIOR, TECHNIQUE_BEHAVIOR, Observation, assess


def _actor(det: Detection) -> str | None:
    """The acting identity: only detections keyed to ``user:<name>`` describe that user's own behaviour.

    Detections keyed to an IP (brute force / spraying) describe an attack AGAINST accounts, so a service
    account that is merely a victim never gains leniency from its profile.
    """
    if det.entity_key.startswith("user:"):
        return det.entity_key[5:].lower()
    return None


def _observation(det: Detection, rows: pd.DataFrame, runs_in_day: int) -> Observation:
    resources = tuple(str(r) for r in rows["target_resource"].dropna())
    return Observation(
        behavior=TECHNIQUE_BEHAVIOR.get(det.technique_id or "", DEFAULT_BEHAVIOR),
        start=rows["timestamp"].min().to_pydatetime(), end=rows["timestamp"].max().to_pydatetime(),
        services=frozenset(str(s) for s in rows["cloud_service"].dropna()),
        actions=frozenset(str(a) for a in rows["event_action"].dropna()),
        resources=resources, source_ips=tuple(str(i) for i in rows["source_ip"].dropna()),
        n_events=len(rows), n_bytes=int(rows["bytes_out"].fillna(0).sum()), runs_in_day=runs_in_day,
    )


def contextualize_service_accounts(
    detections: Iterable[Detection], frame: pd.DataFrame, ctx: EntityContext, cfg: DetectionConfig
) -> None:
    """Mutates the rule detections in place (confidence, severity, explanation, ``profile_conformant``)."""
    dets = [d for d in detections if d.source == "rule" and (a := _actor(d)) and ctx.is_service(a)]
    if not dets:
        return
    by_uid = frame.set_index("event_uid", drop=False)
    runs: Counter[tuple[str, str, str]] = Counter(
        (d.rule_id or "", _actor(d) or "", d.first_seen.date().isoformat()) for d in dets
    )
    for d in dets:
        actor = _actor(d) or ""
        profile = ctx.profile_for(actor)
        if profile is None:
            if d.technique_id == "T1087" and ctx.is_discovery_allowlisted(actor):
                _apply_legacy_allowlist(d, cfg)
            continue
        rows = by_uid.loc[[u for u in d.event_uids if u in by_uid.index]]
        if rows.empty:
            continue
        result = assess(profile, _observation(d, rows, runs[(d.rule_id or "", actor, d.first_seen.date().isoformat())]))
        original = d.base_confidence
        n_dev = len(result.deviations)
        if result.conformant:
            d.profile_conformant = True
            d.base_confidence = original * cfg.profile_counter_evidence_factor
        elif n_dev:
            evidence = min(0.9, cfg.profile_deviation_evidence * n_dev)
            d.base_confidence = min(0.99, noisy_or([original, evidence]))
            if n_dev >= cfg.profile_severity_bump_deviations:
                d.severity = bump_severity(d.severity)
        d.explanation["service_profile"] = {
            **result.to_dict(), "rule_confidence_before_profile": round(original, 4),
            "rule_confidence_after_profile": round(d.base_confidence, 4),
            "effect": "counter_evidence" if result.conformant else ("deviation_evidence" if n_dev else "none"),
        }


def _apply_legacy_allowlist(d: Detection, cfg: DetectionConfig) -> None:
    """Deprecated blanket allowlist: the detection is still created and traced, but treated as conformant."""
    original = d.base_confidence
    d.profile_conformant = True
    d.base_confidence = original * cfg.profile_counter_evidence_factor
    d.explanation["service_profile"] = {
        "type": "legacy_discovery_allowlist", "account": _actor(d), "conformant": True,
        "note": "deprecated blanket allowlist (no expected-behaviour profile): replace by a service profile",
        "rule_confidence_before_profile": round(original, 4), "rule_confidence_after_profile": round(d.base_confidence, 4),
        "effect": "counter_evidence",
    }
