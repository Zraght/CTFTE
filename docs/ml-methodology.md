# Machine-learning methodology

## What changed and why

The original model aggregated per (user, 15-minute) bucket 19 **volumetric** features and reached ML-only
Recall 0.0526 in the lab: isolated or low-volume techniques (one `CreateAccessKey`, a slow listing, a download
from a never-used bucket) produce no volumetric anomaly. The new representation asks a different question:
*how surprising is this behaviour given what this identity (and the population) did during training?*

The model stays an unsupervised **Isolation Forest** (no extra model, no extra dependency); the alert
threshold stays at **percentile 0.99** of the training baseline.

## Features (`detection/ml/features.py`, `reference.py`)

All behavioural features are computed against a frozen, train-only `BehaviorReference` (counts per identity of
actions, services, resource roots, targets, IPs, countries and hours; population counts per service/action and
action transitions). Surprise = `-log((count + 0.5) / (total + 0.5 * vocabulary))`.

| Group | Features |
|---|---|
| Rarity by identity / by service | `n_unseen_actions`, `frac_unseen_events`, `max_action_surprise`, `mean_action_surprise`, `max_pop_rarity` (rarity of the operation within its cloud service, all identities) |
| Novelty of resources and origin | `max_service_surprise`, `max_resource_surprise` (bucket/application level), `max_target_surprise`, `max_ip_surprise`, `max_country_surprise`, and `max_attr_surprise` (the most surprising of them) |
| Sequence / order | `max_bigram_surprise`, `mean_bigram_surprise`, `n_unseen_bigrams` over consecutive actions of an identity (a pause > 30 min starts a new sequence) |
| Temporal shape | `gap_mean_log`, `gap_min_log`, `gap_cv` (burstiness), `span_log`, `hour_surprise` (hour of activity vs. the identity's habit) |
| Change vs. history | `volume_z` (bucket size vs. the identity's own buckets), `novel_share` |
| Complementary window (60 min, trailing, causal) | `h_log_events`, `h_distinct_actions`, `h_unseen_actions`, `h_discovery`, `h_priv_changes`, `h_novel_share`, `h_max_resource_surprise` |

Action tokens include the outcome (`login:failure` is not `login:success`).

**Why surprise values instead of 0/1 "never seen" counters:** an Isolation Forest chooses split values between
the minimum and maximum of a feature *in the training data*. A feature that is constant in training (a
"never-seen IP" counter is always 0 in a clean baseline) can never be split, so novelty would be invisible.
A continuous surprise has variance in training, and an unseen value lands beyond its range. (`test_novelty_features_have_variance_in_training` guards this.)

## Leakage control

* The reference is **fitted on the training frame only** and frozen; scoring never updates it (tested).
* Training features use **leave-one-bucket-out** counts: the bucket's own events are removed from the history
  used to describe it. Otherwise every training event would be "seen" by construction (tested).
* Each seed is an independent synthetic world; the model of a seed is trained on that seed's benign baseline only.
* Seeds have disjoint roles (`application/experiment.py`, asserted at import and in tests):

| Role | Seeds | Used for |
|---|---|---|
| validation | 101, 102, 103 | choosing the feature set |
| calibration | 201-204 | fitting the Threat Confidence calibrator |
| test | 42 | headline benchmark (the original baseline experiment) |
| robustness | 301-303 | spread only; never used for a decision |

## Selection rule (declared before looking at test data)

`ctfte lab-select-model` evaluates every feature set on the validation seeds (original + extended scenarios):
admissible = mean benign-unit FPR <= 0.03; best mean instance recall wins; candidates within 0.02 are tied and
the smaller feature set wins. Fixed (not tuned): Isolation Forest, 200 trees, `max_samples` 256, alert
percentile 0.99.

| Feature set | n | Instance recall (mean+-std) | Unit recall | Benign-unit FPR | Admissible |
|---|---|---|---|---|---|
| legacy (original) | 19 | 0.106 +- 0.043 | 0.041 | 0.0146 | yes |
| rarity_only (no volume at all) | 21 | 0.591 +- 0.064 | 0.482 | 0.0163 | yes |
| behavioral | 40 | 0.561 +- 0.057 | 0.369 | 0.0155 | yes |
| behavioral_ctx (+60 min window) | 47 | 0.576 +- 0.057 | 0.415 | 0.0132 | yes |
| **compact (selected)** | 8 | 0.712 +- 0.057 | 0.456 | 0.0157 | yes |
| compact_ctx (+60 min window) | 11 | 0.773 +- 0.037 | 0.846 | 0.0311 | **no** (FPR > 0.03) |

Findings: (1) rarity/novelty features multiply recall by ~5-7 at comparable FPR; (2) *fewer* features is
better - with ~50 features an anomaly that is extreme in one or two of them is diluted in the forest;
(3) the trailing 60-minute window raises unit recall a lot but also doubles the FPR (it smears an anomaly
over neighbouring buckets), so the rule rejects it. It is a documented trade-off, not a free gain.

`compact` = `max_attr_surprise, max_action_surprise, max_bigram_surprise, hour_surprise, volume_z,
gap_mean_log, log_bytes, n_events`: one summary per behavioural family plus two volumes (volume remains
useful for brute force and bulk download; it is just no longer the only signal).

## Explainability

SHAP `TreeExplainer` (with the existing standardised-deviation fallback) explains each ML signal with the
feature values and the baseline medians. SHAP interprets a prediction; it does not prove it correct.

## Known limits

* Synthetic world: users have narrow repertoires and the detectors share an author with the generator;
  novelty is easy to see here and will be noisier in real environments (new hires, new tools, deployments).
* Novelty is relative to the frozen training history: legitimate drift appears as anomaly until the model is
  retrained (periodic retraining, with human review of the baseline, is required).
* A poisoned baseline (attacker activity during training) teaches the model that the attack is normal.
* Some stealth techniques are **not** detected (see experimental results): a single enumeration call by a
  user who sometimes lists things, or a login from a new IP with MFA - indistinguishable from the benign
  "new device" twin scenario that is part of the lab.
* Percentile 0.99 means "more unusual than 99% of training buckets"; a recurring job that is >1% of the
  training mass can land above it.
* Pickle serialisation of models: see `security.md`.
