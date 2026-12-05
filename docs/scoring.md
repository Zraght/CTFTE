# Scoring methodology

Three different numbers, never mixed:

## 1. Anomaly Score (0-1) - "how unusual?"

Per (user, 15-min bucket). An Isolation Forest is trained on a benign baseline. The default feature set is `compact` (8 behavioural features: most surprising attribute, action rarity, transition rarity, hour-of-day surprise, volume z-score, inter-event gap, `log1p(bytes)`, event count; see `ml-methodology.md`); the original 19 volumetric features remain available as `legacy`. The raw model score is converted to the **empirical percentile against the training baseline**: `score = P(baseline_raw <= bucket_raw)`. 0.99 = more unusual than 99% of baseline buckets. It says nothing about intent. Buckets with score >= `ml_alert_threshold` (default 0.99) become ML signals.

## 2. Threat Confidence (0-1) - "how solid is the threat hypothesis?"

`confidence = 1 - (1 - rule_confidence) * (1 - ml_strength)` (noisy-OR), with `ml_strength = 0.6 * anomaly_score` when the corroborating bucket is above the ML threshold, else 0. Rule confidence is defined per rule (see `detection/rules/*.py`, e.g. brute force 0.60, spraying 0.70, success after failures 0.85, bulk download 0.70, new-origin login 0.40 + 0.15 per extra risk point). When a service-account profile is available, conformance multiplies the rule confidence by 0.35 (counter-evidence) and deviations add noisy-OR evidence (`service-profiles.md`). **It is an uncalibrated heuristic**, not a probability: `calibration.md` evaluates it over all evaluation units and shows what calibration can and cannot do; the engine does not expose a probability field.

## 3. Risk Score (0-100) - "how urgently should a human look?"

```
base = 0.25*severity + 0.25*asset_criticality + 0.15*identity_privilege + 0.35*threat_confidence
     + 0.05 off-hours (UTC) + 0.05 untrusted origin IP + 0.05*min(related rule signals, 2)
risk = 100 * clamp( base * authorised_change(0.35) * baseline_consistent(0.6) * service_profile_conformant(0.6), 0, 1)
```

- severity weights: info .10, low .30, medium .50, high .75, critical .95
- asset criticality from context (`iam` .9, `storage` .7, `compute` .6, `identity` .5, default .4)
- identity privilege: privileged 1.0, service account .6, regular .3
- `authorised_change` applies when the change matches a ticketed window in the context
- `baseline_consistent` applies when a model exists and the bucket's Anomaly Score < 0.5 (behaviour typical of the learned baseline)
- `service_profile_conformant` applies when the actor is a service account whose declared profile the detection matches on every checked dimension, unless the ML finds the bucket more anomalous than every training bucket (Anomaly Score >= `profile_ml_override_anomaly`, 1.0)

**Alert decision (hybrid)**: Risk Score >= `hybrid_risk_threshold` (default 45). ML signals that corroborate a rule detection are merged into it; standalone ML signals alert only if their own risk reaches the threshold.

**Priority bands**: P1 >= 80, P2 >= 60, P3 >= 45, P4 otherwise.

**Incident score**: `min(100, max alert risk + 5 per additional technique + 3 if the same user had an earlier incident)`; severity = highest alert severity, raised one level when >= 3 techniques are chained; incident confidence = noisy-OR over alert confidences (capped at 0.99).

## Explainability

| Source | Explanation |
|---|---|
| Rule | rule id/name, technique, `conditions_met` (thresholds and observed values), supporting event ids |
| ML | top-5 feature attributions per bucket with value and baseline median; SHAP TreeExplainer, or an explicit standardised-deviation fallback if SHAP fails (the `method` field says which) |
| Hybrid | `fusion` block: rule confidence, ML corroboration strength, corroborating signals, baseline-consistency, related signals, threshold and a one-line summary; `risk_breakdown` lists every component |

SHAP is an interpretation aid for a given prediction; it is not evidence that an alert is correct.

## Calibration policy

No score is presented as a probability. Threat Confidence is evaluated over **every** evaluation unit (Brier score, Expected Calibration Error, reliability diagrams) and may be mapped through a Platt or isotonic calibrator fitted on data independent of training and test; the mechanism is chosen by data volume and the result is reported with its population limits (`calibration.md`). The supervised classifier module refuses to train unless there are >= 50 positives, >= 200 negatives and a minority ratio >= 2%.
