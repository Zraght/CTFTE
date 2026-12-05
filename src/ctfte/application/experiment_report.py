"""Full reproducible experiment behind ``ctfte lab-evaluate``.

Sections: headline benchmark (seed 42, original scenarios) with an ablation that isolates each change;
extended scenarios (per MITRE technique); robustness over held-out seeds; Threat Confidence calibration.
Model selection (validation seeds) is a separate command: ``ctfte lab-select-model``.
"""
from __future__ import annotations

import json
import statistics
from pathlib import Path
from typing import Any

from ctfte.application.calibration_experiment import run_calibration_experiment
from ctfte.application.experiment import ROBUSTNESS_SEEDS, TEST_SEEDS, run_seed
from ctfte.config import Settings
from ctfte.domain.context import EntityContext
from ctfte.synthetic.generator import build_lab_context
from ctfte.utils import iso, utcnow


def _core(report: dict[str, Any]) -> dict[str, Any]:
    c = report["configurations"]
    return {
        "hybrid": {**c["hybrid"]["unit_metrics"], "instances_detected": c["hybrid"]["instances_detected"],
                   "alerts": c["hybrid"]["alerts"], "alerts_not_matching_attacks": c["hybrid"]["alerts_not_matching_attacks"]},
        "ml_only": {**c["ml_only"]["unit_metrics"], "instances_detected": c["ml_only"]["instances_detected"]},
        "rules_only": {**c["rules_only"]["unit_metrics"], "instances_detected": c["rules_only"]["instances_detected"]},
        "brier_all_units": report["calibration"]["brier_score"], "ece_all_units": report["calibration"]["ece"],
        "brier_legacy_alerts_only": report["calibration"]["legacy_alerts_only_brier"],
    }


def _without_profiles(ctx: EntityContext) -> EntityContext:
    return EntityContext.model_validate({**ctx.model_dump(mode="json"), "service_profiles": []})


def run_full_experiment(settings: Settings, out_dir: Path | None = None) -> dict[str, Any]:
    cfg = settings.detection
    ctx = build_lab_context()
    seed = TEST_SEEDS[0]
    final = run_seed(seed, cfg, extended=False, context=ctx)
    ablation = {
        "A_baseline_reproduction (legacy ML, no service profiles)": _core(run_seed(seed, cfg, feature_set="legacy", context=_without_profiles(ctx)).report),
        "B_plus_service_profiles (legacy ML)": _core(run_seed(seed, cfg, feature_set="legacy", context=ctx).report),
        f"C_plus_new_ML ({cfg.ml_feature_set}) = this version": _core(final.report),
    }
    ext = run_seed(seed, cfg, extended=True, context=ctx)
    ext_legacy = run_seed(seed, cfg, extended=True, feature_set="legacy", context=ctx)
    robustness = {}
    for s in ROBUSTNESS_SEEDS:
        r = run_seed(s, cfg, extended=False, context=ctx).report
        robustness[str(s)] = _core(r)
    spread = {
        f"{cfgname}.{metric}": {
            "mean": round(statistics.mean(v[cfgname][metric] for v in robustness.values()), 4),
            "min": round(min(v[cfgname][metric] for v in robustness.values()), 4),
            "max": round(max(v[cfgname][metric] for v in robustness.values()), 4),
        }
        for cfgname, metric in (("hybrid", "precision"), ("hybrid", "recall"), ("hybrid", "false_positive_rate"),
                                ("hybrid", "f1"), ("ml_only", "recall"), ("ml_only", "false_positive_rate"))
    }
    ext_rob: dict[str, dict[str, int]] = {}
    for s in ROBUSTNESS_SEEDS:  # extended scenarios on held-out worlds: where does each approach succeed?
        new_r = run_seed(s, cfg, extended=True, context=ctx).report
        old_r = run_seed(s, cfg, extended=True, feature_set="legacy", context=ctx).report
        for iid, inst in new_r["per_instance"].items():
            if inst["group"] != "extended":
                continue
            row = ext_rob.setdefault(inst["scenario_id"], {"instances": 0, "rules_only": 0, "ml_only_legacy": 0, "ml_only": 0, "hybrid": 0})
            row["instances"] += 1
            row["rules_only"] += inst["configs"]["rules_only"]["detected"]
            row["ml_only"] += inst["configs"]["ml_only"]["detected"]
            row["hybrid"] += inst["configs"]["hybrid"]["detected"]
            row["ml_only_legacy"] += old_r["per_instance"][iid]["configs"]["ml_only"]["detected"]
    cal_report, calibrator, svg = run_calibration_experiment(cfg, ctx)

    report = dict(final.report)  # primary report keeps the single-seed shape (configurations, per_technique, ...)
    report.update(
        seed=seed, generated_at=iso(utcnow()),
        model={"algorithm": "IsolationForest", "feature_set": final.model.feature_set, "n_features": len(final.model.feature_names),
               "baseline_buckets": final.model.n_samples, "alert_percentile_threshold": cfg.ml_alert_threshold},
        experiment={
            "ablation_seed_42_original": ablation,
            "extended_scenarios_seed_42": {"report": ext.report, "legacy_ml_report": ext_legacy.report},
            "robustness_original_scenarios": robustness, "robustness_seeds": list(ROBUSTNESS_SEEDS), "spread": spread,
            "extended_scenarios_robustness_seeds": ext_rob,
            "calibration": cal_report,
        },
    )
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "calibrator.json").write_text(json.dumps(calibrator.to_dict(), indent=2), encoding="utf-8")
        (out_dir / "reliability_diagram.svg").write_text(svg, encoding="utf-8")
    return report


def _row(name: str, c: dict[str, Any]) -> str:
    h, m = c["hybrid"], c["ml_only"]
    return (f"| {name} | {h['precision']} | {h['recall']} | {h['f1']} | {h['false_positive_rate']} | {h['alerts_not_matching_attacks']} "
            f"| {m['recall']} | {m['false_positive_rate']} | {c['brier_all_units']} | {c['ece_all_units']} |")


def render_experiment_markdown(report: dict[str, Any]) -> str:
    from ctfte.detection.evaluation import render_markdown

    ex = report["experiment"]
    L = [render_markdown(report), "", "# Experiment protocol results", "",
         "## Ablation on the headline benchmark (seed 42, original 13 scenario instances)", "",
         "| Variant | Hybrid P | Hybrid R | Hybrid F1 | Hybrid FPR | Hybrid non-attack alerts | ML-only R | ML-only FPR | Brier (all units) | ECE (all units) |",
         "|---|---|---|---|---|---|---|---|---|---|"]
    L += [_row(k, v) for k, v in ex["ablation_seed_42_original"].items()]
    L += ["", "Row A reproduces the published baseline (alert-only Brier "
          f"{ex['ablation_seed_42_original'][next(iter(ex['ablation_seed_42_original']))]['brier_legacy_alerts_only']}); "
          "Brier/ECE in the table use the corrected all-units methodology and are therefore not comparable with the old 0.2144.", ""]
    L += ["## Robustness: held-out seeds " + str(ex["robustness_seeds"]) + " (original scenarios; never used for any decision)", "",
          "| Metric | mean | min | max |", "|---|---|---|---|"]
    L += [f"| {k} | {v['mean']} | {v['min']} | {v['max']} |" for k, v in ex["spread"].items()]
    e = ex["extended_scenarios_seed_42"]
    L += ["", "## Extended scenarios (seed 42): service-account compromise and stealthy techniques", "",
          "| Technique | Instances | rules_only | ml_only (legacy model) | ml_only (this version) | hybrid |", "|---|---|---|---|---|---|"]
    for t, r in e["report"]["per_technique"].items():
        lg = e["legacy_ml_report"]["per_technique"][t]["ml_only"]["instances_detected"]
        L.append(f"| {t} | {r['instances']} | {r['rules_only']['instances_detected']} | {lg} | {r['ml_only']['instances_detected']} | {r['hybrid']['instances_detected']} |")
    L += ["", "| Extended instance | Rules | ML (legacy) | ML (this version) | Hybrid |", "|---|---|---|---|---|"]
    for iid, r in e["report"]["per_instance"].items():
        if r["group"] != "extended":
            continue
        cell = lambda rep, n, iid=iid: "yes" if rep["per_instance"][iid]["configs"][n]["detected"] else "no"  # noqa: E731
        L.append(f"| {iid} | {cell(e['report'], 'rules_only')} | {cell(e['legacy_ml_report'], 'ml_only')} | {cell(e['report'], 'ml_only')} | {cell(e['report'], 'hybrid')} |")
    ec = e["report"]["configurations"]
    L += ["", f"Extended set, unit level: hybrid FPR {ec['hybrid']['unit_metrics']['false_positive_rate']}, ML-only FPR {ec['ml_only']['unit_metrics']['false_positive_rate']} "
          "(the benign twins of the stealth scenarios are part of the benign units).", ""]
    L += ["", "## Extended scenarios on the held-out robustness seeds (detected instances / instances)", "",
          "| Scenario | Instances | rules_only | ml_only (legacy) | ml_only (this version) | hybrid |", "|---|---|---|---|---|---|"]
    L += [f"| {k} | {v['instances']} | {v['rules_only']} | {v['ml_only_legacy']} | {v['ml_only']} | {v['hybrid']} |"
          for k, v in ex["extended_scenarios_robustness_seeds"].items()]
    cal = ex["calibration"]
    L += ["## Threat Confidence calibration (train / calibration / test separated)", ""]
    for sname in ("original", "extended"):
        c = cal[sname]
        L += [f"**{sname} scenario mix** - calibration set n={c['calibration_set']['n']} (positives {c['calibration_set']['positives']}); "
              f"selected: `{c['selection'].get('selected')}`; CV Brier {c['selection'].get('cv_brier')}", "",
              "| Test set | Brier before | Brier after | ECE before | ECE after | ROC-AUC |", "|---|---|---|---|---|---|"]
        for n, t in c["test"].items():
            L.append(f"| {n} | {t['before']['brier_score']} | {t['after']['brier_score']} | {t['before']['ece']} | {t['after']['ece']} | {t['before']['roc_auc']} |")
        L.append("")
    x = cal["cross_application_extended_calibrator_on_original"]
    L += [f"Prevalence-shift check: the extended-mix calibrator applied to the original set gives Brier {x['before']['brier_score']} -> {x['after']['brier_score']}, "
          f"ECE {x['before']['ece']} -> {x['after']['ece']} (worse): {x['note']}.", "", f"> {cal['claim']}", ""]
    return "\n".join(L)
