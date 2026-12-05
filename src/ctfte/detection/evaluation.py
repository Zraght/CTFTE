"""Experimental comparison: rules-only vs ML-only vs hybrid, against synthetic ground truth.

Evaluation unit = (user, time bucket) restricted to the evaluation period. A unit is *malicious* if it
contains any ground-truth malicious event and *flagged* if any alert of the configuration cites an event
inside it. Instance-level recall and detection latency are computed per scenario instance.

Calibration (Threat Confidence) is evaluated over EVERY evaluation unit - true negatives and false
negatives included - and not only over the alerts that happened to be emitted (the earlier methodology
excluded units without alerts, which hides every miss and every correctly quiet unit). The unit-level
Threat Confidence is the noisy-OR of the Threat Confidence of all non-merged detections that cite the
unit (0 when nothing cites it).
"""
from __future__ import annotations

import statistics
from datetime import datetime
from typing import Any

import pandas as pd

from ctfte.config import DetectionConfig
from ctfte.detection.calibration import calibration_metrics
from ctfte.detection.pipeline import PipelineResult
from ctfte.domain.detections import Detection, noisy_or
from ctfte.synthetic.generator import GroundTruthInstance
from ctfte.utils import iso


def _metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    fpr = fp / (fp + tn) if fp + tn else None
    rnd = lambda v: None if v is None else round(v, 4)  # noqa: E731
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": rnd(p), "recall": rnd(r), "f1": rnd(f1), "false_positive_rate": rnd(fpr)}


def _eval_frame(df: pd.DataFrame, truth: list[GroundTruthInstance], eval_start: datetime, cfg: DetectionConfig):
    ev = df[df["timestamp"] >= pd.Timestamp(eval_start)].copy()
    ev["unit"] = ev["user_name"] + "|" + ev["timestamp"].dt.floor(f"{cfg.bucket_minutes}min").astype(str)
    mal_keys = {k for inst in truth for k in inst.events}
    ev["malicious"] = [(st, nid) in mal_keys for st, nid in zip(ev["source_type"], ev["native_id"], strict=True)]
    key_uid = {(st, nid): uid for st, nid, uid in zip(df["source_type"], df["native_id"], df["event_uid"], strict=True)}
    return ev, mal_keys, key_uid


def _unit_techniques(ev: pd.DataFrame, truth: list[GroundTruthInstance], key_uid: dict) -> dict[str, set[str]]:
    uid_unit = dict(zip(ev["event_uid"], ev["unit"], strict=True))
    out: dict[str, set[str]] = {}
    for t in truth:
        for k in t.events:
            u = uid_unit.get(key_uid.get(k, ""))
            if u:
                out.setdefault(u, set()).update(t.techniques)
    return out


def build_unit_table(
    df: pd.DataFrame, truth: list[GroundTruthInstance], result: PipelineResult, eval_start: datetime, cfg: DetectionConfig,
) -> pd.DataFrame:
    """One row per evaluation unit: label, per-configuration flags and unit-level Threat Confidence."""
    ev, _, key_uid = _eval_frame(df, truth, eval_start, cfg)
    uid_unit = dict(zip(ev["event_uid"], ev["unit"], strict=True))
    units = ev.groupby("unit").agg(user_name=("user_name", "first"), malicious=("malicious", "any")).reset_index()
    techs = _unit_techniques(ev, truth, key_uid)

    def flagged(dets: list[Detection]) -> set[str]:
        return {uid_unit[u] for a in dets for u in a.event_uids if u in uid_unit}

    confs: dict[str, list[float]] = {}
    for d in result.all_detections:
        if d.suppressed_reason == "merged_into_rule_detection":
            continue  # its evidence is already inside the rule detection it corroborates (no double counting)
        for u in {uid_unit[x] for x in d.event_uids if x in uid_unit}:
            confs.setdefault(u, []).append(d.threat_confidence)
    units["flag_rules_only"] = units["unit"].isin(flagged(result.rule_detections))
    units["flag_ml_only"] = units["unit"].isin(flagged(result.ml_signals))
    units["flag_hybrid"] = units["unit"].isin(flagged(result.alerts))
    units["threat_confidence"] = units["unit"].map(lambda u: noisy_or(confs.get(u, [])))
    units["techniques"] = units["unit"].map(lambda u: sorted(techs.get(u, set())))
    return units


def evaluate_pipeline(
    df: pd.DataFrame, truth: list[GroundTruthInstance], result: PipelineResult, eval_start: datetime, cfg: DetectionConfig,
    *, model_available: bool,
) -> dict[str, Any]:
    ev, mal_keys, key_uid = _eval_frame(df, truth, eval_start, cfg)
    unit_mal = ev.groupby("unit")["malicious"].any()
    uid_unit = dict(zip(ev["event_uid"], ev["unit"], strict=True))
    mal_uids = {key_uid[k] for k in mal_keys if k in key_uid}
    units_tbl = build_unit_table(df, truth, result, eval_start, cfg)

    configs: dict[str, list[Detection] | None] = {
        "rules_only": result.rule_detections,
        "ml_only": result.ml_signals if model_available else None,
        "hybrid": result.alerts if model_available else None,
    }
    out: dict[str, Any] = {}
    per_instance: dict[str, dict[str, Any]] = {
        t.instance_id: {"scenario_id": t.scenario_id, "techniques": t.techniques, "group": t.group, "start": iso(t.start), "configs": {}}
        for t in truth
    }
    for name, alerts in configs.items():
        if alerts is None:
            out[name] = {"available": False, "reason": "no trained anomaly model"}
            continue
        in_eval = [a for a in alerts if any(u in uid_unit for u in a.event_uids)]
        flagged = {uid_unit[u] for a in in_eval for u in a.event_uids if u in uid_unit}
        tp = sum(1 for u in flagged if unit_mal.get(u, False))
        fp = len(flagged) - tp
        fn = int(unit_mal.sum()) - tp
        tn = len(unit_mal) - tp - fp - fn
        latencies = []
        detected = 0
        for t in truth:
            uids = {key_uid[k] for k in t.events if k in key_uid}
            hits = [a for a in in_eval if uids & set(a.event_uids)]
            info: dict[str, Any] = {"detected": bool(hits)}
            if hits:
                detected += 1
                lat = max(0.0, (min(a.trigger_time for a in hits) - t.start).total_seconds())
                latencies.append(lat)
                info.update(latency_seconds=round(lat, 1), rules=sorted({a.rule_id for a in hits if a.rule_id}),
                            techniques=sorted({a.technique_id for a in hits if a.technique_id}))
            per_instance[t.instance_id]["configs"][name] = info
        alert_tp = sum(1 for a in in_eval if set(a.event_uids) & mal_uids)
        out[name] = {
            "available": True, "unit_metrics": _metrics(tp, fp, fn, tn),
            "alerts": len(in_eval), "alerts_matching_attacks": alert_tp, "alerts_not_matching_attacks": len(in_eval) - alert_tp,
            "instances_detected": f"{detected}/{len(truth)}", "instance_recall": round(detected / len(truth), 4) if truth else None,
            "detection_latency_seconds": {
                "mean": round(statistics.mean(latencies), 1) if latencies else None,
                "median": round(statistics.median(latencies), 1) if latencies else None,
            },
        }
    # per-technique and per-scenario-group breakdowns (instances AND malicious units)
    flag_cols = {"rules_only": "flag_rules_only", "ml_only": "flag_ml_only", "hybrid": "flag_hybrid"}
    techs: dict[str, dict[str, Any]] = {}
    for t in truth:
        for tech in t.techniques:
            row = techs.setdefault(tech, {"instances": 0, **{n: 0 for n in configs}})
            row["instances"] += 1
            for n in configs:
                if per_instance[t.instance_id]["configs"].get(n, {}).get("detected"):
                    row[n] += 1
    per_technique: dict[str, dict[str, Any]] = {}
    for tech in sorted(techs):
        sel = units_tbl[units_tbl["malicious"] & units_tbl["techniques"].map(lambda ts, tech=tech: tech in ts)]
        per_technique[tech] = {
            "instances": techs[tech]["instances"], "malicious_units": int(len(sel)),
            **{n: {"instances_detected": techs[tech][n], "units_flagged": int(sel[c].sum()),
                   "unit_recall": round(float(sel[c].mean()), 4) if len(sel) else None}
               for n, c in flag_cols.items() if configs[n] is not None},
        }
    groups: dict[str, dict[str, Any]] = {}
    for t in truth:
        g = groups.setdefault(t.group, {"instances": 0, **{n: 0 for n in configs}})
        g["instances"] += 1
        for n in configs:
            if per_instance[t.instance_id]["configs"].get(n, {}).get("detected"):
                g[n] += 1
    # Threat Confidence: reliability over ALL evaluation units (TN and FN included), raw / uncalibrated
    calibration: dict[str, Any] = {"available": False}
    if model_available:
        cal = calibration_metrics(units_tbl["threat_confidence"].to_numpy(), units_tbl["malicious"].to_numpy().astype(int))
        # the earlier methodology (alerts only), kept ONLY so that it can be compared with the published baseline
        hy = [a for a in result.alerts if any(u in uid_unit for u in a.event_uids)]
        legacy = [(a.threat_confidence - (1 if set(a.event_uids) & mal_uids else 0)) ** 2 for a in hy]
        calibration = {
            "available": True, "population": "all evaluation units (user, bucket), including units without any alert",
            **cal, "legacy_alerts_only_brier": round(sum(legacy) / len(legacy), 4) if legacy else None,
            "legacy_alerts_only_n": len(legacy),
            "note": "Raw Threat Confidence is an uncalibrated heuristic. See the calibration experiment for calibrated results.",
        }
    return {
        "units": {"total": int(len(unit_mal)), "malicious": int(unit_mal.sum()), "benign": int((~unit_mal).sum())},
        "instances": len(truth), "bucket_minutes": cfg.bucket_minutes,
        "thresholds": {"ml_alert_threshold": cfg.ml_alert_threshold, "hybrid_risk_threshold": cfg.hybrid_risk_threshold},
        "configurations": out, "per_technique_instances_detected": techs, "per_technique": per_technique,
        "per_group_instances_detected": groups, "per_instance": per_instance, "calibration": calibration,
        "limitations": [
            "Synthetic, small and generated by the same authors as the detectors: results demonstrate the method, not real-world performance.",
            "ML is trained on a synthetic benign baseline and is evaluated on the same simulated environment.",
            "Unit-level metrics treat every (user, 15-minute) bucket as one sample; they are sensitive to bucket size.",
            "ML latency includes waiting for the bucket to close; rule latency is the time the condition was first met.",
            "rules_only counts every raw rule firing; contextual damping (authorised change, service profile, baseline) is applied by the hybrid Risk Score.",
        ],
    }


def render_markdown(report: dict[str, Any]) -> str:
    L = ["# CTFTE evaluation report", "", f"Seed: {report.get('seed')}  |  Generated: {report.get('generated_at')}", ""]
    u = report["units"]
    L += [f"Evaluation units: {u['total']} (malicious {u['malicious']}, benign {u['benign']}); scenario instances: {report['instances']}.", "",
          "| Configuration | Precision | Recall | F1 | FPR | Instances detected | Latency mean/median (s) |", "|---|---|---|---|---|---|---|"]
    for name, c in report["configurations"].items():
        if not c["available"]:
            L.append(f"| {name} | n/a | n/a | n/a | n/a | n/a | n/a |")
            continue
        m, lat = c["unit_metrics"], c["detection_latency_seconds"]
        L.append(f"| {name} | {m['precision']} | {m['recall']} | {m['f1']} | {m['false_positive_rate']} | {c['instances_detected']} | {lat['mean']} / {lat['median']} |")
    L += ["", "## Per technique (instances detected)", "", "| Technique | Instances | rules_only | ml_only | hybrid |", "|---|---|---|---|---|"]
    for t, r in sorted(report["per_technique_instances_detected"].items()):
        L.append(f"| {t} | {r['instances']} | {r['rules_only']} | {r['ml_only']} | {r['hybrid']} |")
    L += ["", "## Per instance", "", "| Instance | Rules | ML | Hybrid |", "|---|---|---|---|"]
    for iid, r in report["per_instance"].items():
        cell = lambda n, r=r: ("yes" if r["configs"].get(n, {}).get("detected") else "no") if n in r["configs"] else "n/a"  # noqa: E731
        L.append(f"| {iid} | {cell('rules_only')} | {cell('ml_only')} | {cell('hybrid')} |")
    L += ["", "## Per technique (units)", "", "| Technique | Malicious units | rules_only recall | ml_only recall | hybrid recall |", "|---|---|---|---|---|"]
    for t, r in report.get("per_technique", {}).items():
        g = lambda n, r=r: r.get(n, {}).get("unit_recall", "n/a")  # noqa: E731
        L.append(f"| {t} | {r['malicious_units']} | {g('rules_only')} | {g('ml_only')} | {g('hybrid')} |")
    cal = report["calibration"]
    if cal.get("available"):
        L += ["", "## Threat Confidence reliability (raw, all evaluation units)", "",
              f"Population: {cal['population']}. n={cal['n']}, positives={cal['positives']}.", "",
              "| Bin | Units | Mean predicted | Observed fraction |", "|---|---|---|---|"]
        L += [f"| {b['bin']} | {b['count']} | {b['mean_predicted'] if b['count'] else '-'} | {b['observed_fraction'] if b['count'] else '-'} |" for b in cal["bins"]]
        L += ["", f"Brier score (all units): {cal['brier_score']}; ECE: {cal['ece']}; ROC-AUC: {cal['roc_auc']}. "
              f"Legacy alerts-only Brier (old methodology, n={cal['legacy_alerts_only_n']}): {cal['legacy_alerts_only_brier']}. {cal['note']}"]
    L += ["", "## Limitations", ""] + [f"- {x}" for x in report["limitations"]] + [""]
    return "\n".join(L)
