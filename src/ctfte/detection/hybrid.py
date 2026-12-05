"""Hybrid fusion: combines rule detections and ML signals into scored, explainable alerts."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.constants import ANOMALY_RULE_ID, Severity
from ctfte.detection.ml.anomaly import AnomalyModel
from ctfte.detection.scoring import compute_risk
from ctfte.domain.context import EntityContext
from ctfte.domain.detections import Detection, make_detection_key, noisy_or


def make_ml_signals(scored: pd.DataFrame, model: AnomalyModel, cfg: DetectionConfig, max_signals: int = 200) -> list[Detection]:
    """One signal per (user, bucket) whose Anomaly Score reaches the ML threshold."""
    if scored is None or scored.empty:
        return []
    flagged = scored[scored["anomaly_score"] >= cfg.ml_alert_threshold].sort_values("anomaly_score", ascending=False).head(max_signals)
    if flagged.empty:
        return []
    explanations = model.explain(flagged)
    out: list[Detection] = []
    for (_, r), expl in zip(flagged.iterrows(), explanations, strict=True):
        score = float(r["anomaly_score"])
        user = str(r["user_name"])
        out.append(
            Detection(
                detection_key=make_detection_key(ANOMALY_RULE_ID, user, r["bucket_start"].isoformat()),
                source="ml", rule_id=ANOMALY_RULE_ID,
                name=f"Behavioural anomaly for {user} ({r['bucket_start'].strftime('%Y-%m-%d %H:%M')} UTC)",
                severity=Severity.HIGH if score >= 0.999 else Severity.MEDIUM,
                first_seen=r["first_ts"].to_pydatetime(), last_seen=r["last_ts"].to_pydatetime(),
                trigger_time=r["bucket_end"].to_pydatetime(),  # a bucket can only be scored once it closes
                event_uids=list(r["event_uids"]), entity_key=f"mluser:{user}", users=[user], ips=list(r["ips"]),
                services=list(r["services"]), anomaly_score=score,
                base_confidence=cfg.ml_corroboration_weight * score,
                description="Activity in this time bucket is far outside the learned baseline.",
                explanation={
                    "type": "ml", "model": "IsolationForest", "anomaly_score": round(score, 6),
                    "bucket_start": r["bucket_start"].isoformat(), "shap": expl,
                },
            )
        )
    return out


def _related_counts(dets: list[Detection], ctx: EntityContext, gap_s: int) -> dict[str, int]:
    """Number of OTHER rule-based signals (distinct rules) around the same user/untrusted IP in the gap window."""
    index: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, d in enumerate(dets):
        for u in d.users:
            index[("u", u)].append(i)
        for ip in d.ips:
            if not ctx.is_trusted_ip(ip):
                index[("i", ip)].append(i)
    gap = timedelta(seconds=gap_s)
    out: dict[str, int] = {}
    for i, d in enumerate(dets):
        cand: set[int] = set()
        for u in d.users:
            cand.update(index[("u", u)])
        for ip in d.ips:
            if not ctx.is_trusted_ip(ip):
                cand.update(index[("i", ip)])
        ids = set()
        for j in cand:
            o = dets[j]
            if j == i or o.source != "rule" or o.rule_id == d.rule_id:
                continue
            if o.first_seen <= d.last_seen + gap and d.first_seen <= o.last_seen + gap:
                ids.add(o.rule_id)
        out[d.detection_key] = len(ids)
    return out


def _unit_anomaly(scored: pd.DataFrame | None, users: list[str], start, end) -> float | None:
    if scored is None or scored.empty or not users:
        return None
    sel = scored[scored["user_name"].isin(users) & (scored["bucket_start"] <= end) & (scored["bucket_end"] >= start)]
    return float(sel["anomaly_score"].max()) if not sel.empty else None


def fuse(
    rule_dets: list[Detection], ml_signals: list[Detection], scored: pd.DataFrame | None, ctx: EntityContext,
    cfg: DetectionConfig, *, model_present: bool,
) -> list[Detection]:
    """Score every signal and decide which become alerts.

    * Rule detections: Threat Confidence = noisy-OR(rule confidence, ML corroboration); ML corroboration
      is 0.6 * Anomaly Score when the bucket is anomalous. When a model exists and the behaviour is
      typical of the baseline (Anomaly Score < 0.5) the Risk Score is damped (x0.6).
    * ML-only signals become alerts only if their Risk Score reaches the threshold; ML signals that
      corroborate a rule detection are merged into it (not alerted twice).
    * Alert decision: Risk Score >= hybrid_risk_threshold.
    """
    all_dets = rule_dets + ml_signals
    related = _related_counts(all_dets, ctx, cfg.correlation_gap_s)
    bucket = timedelta(minutes=cfg.bucket_minutes)
    ml_by_user: dict[str, list[Detection]] = defaultdict(list)
    for m in ml_signals:
        for u in m.users:
            ml_by_user[u].append(m)
    merged: set[str] = set()

    for d in rule_dets:
        corroborating = [
            m for u in d.users for m in ml_by_user.get(u, [])
            if m.first_seen <= d.last_seen + bucket and d.first_seen <= m.last_seen + bucket
        ]
        anomaly = _unit_anomaly(scored, d.users, pd.Timestamp(d.first_seen), pd.Timestamp(d.last_seen)) if model_present else None
        ml_strength = cfg.ml_corroboration_weight * anomaly if anomaly is not None and anomaly >= cfg.ml_alert_threshold else 0.0
        d.anomaly_score = anomaly
        d.threat_confidence = noisy_or([d.base_confidence, ml_strength])
        baseline_consistent = model_present and anomaly is not None and anomaly < cfg.baseline_consistent_below
        # A declared service-account profile damps unless the ML model finds the behaviour beyond anything seen in training.
        profile_damped = d.profile_conformant and not (anomaly is not None and anomaly >= cfg.profile_ml_override_anomaly)
        d.risk_score, d.risk_breakdown = compute_risk(
            d, ctx, cfg, related=related.get(d.detection_key, 0), baseline_consistent=baseline_consistent,
            profile_conformant=profile_damped,
        )
        d.is_alert = d.risk_score >= cfg.hybrid_risk_threshold
        if d.is_alert:
            d.suppressed_reason = None
        elif d.authorized_change:
            d.suppressed_reason = "authorized_change"
        elif profile_damped:
            d.suppressed_reason = "service_profile_conformant"
        else:
            d.suppressed_reason = "risk_below_threshold"
        ml_keys = sorted({m.detection_key for m in corroborating})
        merged.update(ml_keys)
        d.explanation["fusion"] = {
            "rule_confidence": round(d.base_confidence, 4), "ml_corroboration_strength": round(ml_strength, 4),
            "ml_corroborating_signals": ml_keys, "anomaly_score": None if anomaly is None else round(anomaly, 4),
            "baseline_consistent": bool(baseline_consistent), "service_profile_conformant": bool(profile_damped),
            "related_rule_signals": related.get(d.detection_key, 0),
            "alert_threshold": cfg.hybrid_risk_threshold,
            "summary": _summary(d, ml_strength, baseline_consistent, profile_damped),
        }

    for m in ml_signals:
        m.threat_confidence = noisy_or([m.base_confidence])
        m.risk_score, m.risk_breakdown = compute_risk(m, ctx, cfg, related=related.get(m.detection_key, 0), baseline_consistent=False)
        if m.detection_key in merged:
            m.is_alert, m.suppressed_reason = False, "merged_into_rule_detection"
        else:
            m.is_alert = m.risk_score >= cfg.hybrid_risk_threshold
            m.suppressed_reason = None if m.is_alert else "risk_below_threshold"
        m.explanation["fusion"] = {"standalone_ml_signal": m.detection_key not in merged, "alert_threshold": cfg.hybrid_risk_threshold}
    return rule_dets + ml_signals


def _summary(d: Detection, ml_strength: float, baseline_consistent: bool, profile_damped: bool = False) -> str:
    parts = [f"rule {d.rule_id} fired (confidence {d.base_confidence:.2f})"]
    if ml_strength > 0:
        parts.append(f"ML corroborated (+{ml_strength:.2f} evidence, anomaly {d.anomaly_score:.3f})")
    if baseline_consistent:
        parts.append("behaviour typical of baseline: risk damped")
    if profile_damped:
        parts.append("matches the service-account profile on every checked dimension: confidence and risk damped")
    elif d.explanation.get("service_profile", {}).get("deviations"):
        parts.append(f"service-account profile deviations: {', '.join(d.explanation['service_profile']['deviations'])}")
    if d.authorized_change:
        parts.append("covered by an authorised change: risk damped")
    parts.append(f"risk {d.risk_score} -> {'ALERT' if d.is_alert else 'not alerted'}")
    return "; ".join(parts)
