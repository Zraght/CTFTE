# Experimental results

Everything below was produced by `ctfte lab-evaluate` (full output, JSON and the reliability diagram in
[`results/`](results/)) and `ctfte lab-select-model`. The lab is **synthetic, small and written by the same authors as
the detectors**: it demonstrates the method; it is not a measurement of real-world performance and nothing here is
"validated in production". Re-run on your machine to reproduce (everything is seeded).

## 1. Original baseline (before this version) - do not read as results of the new version

Reported by the previous version on the original 13-instance benchmark (seed 42):

| Configuration | Precision | Recall | F1 | FPR | Instances | Brier (alerts only) |
|---|---|---|---|---|---|---|
| Hybrid | 0.6786 | 1.0000 | 0.8085 | 0.1731 | 13/13 | 0.2144 |
| ML-only | - | 0.0526 | - | - | 2/13 | - |

It was reproduced exactly before any change (row A below). Its 18 false-positive units included 12 x `svc-inventory`
(T1087) and 3 x `svc-etl` (T1567), all P2.

## 2. After the improvements - headline benchmark (seed 42, original scenarios, test set)

Same 13 scenario instances, same 142 units (38 malicious), same datasets and thresholds as the baseline.
Each row adds one change:

| Variant | Hybrid P | Hybrid R | Hybrid F1 | Hybrid FPR | Non-attack alerts | ML-only R | ML-only FPR |
|---|---|---|---|---|---|---|---|
| A. baseline reproduction (legacy ML, no service profiles) | 0.6786 | 1.0 | 0.8085 | 0.1731 | 18 | 0.0526 | 0.0096 |
| B. + service-account profiles | 0.9268 | 1.0 | 0.9620 | 0.0288 | 3 | 0.0526 | 0.0096 |
| C. + behavioural ML (`compact`) = **this version** | **0.9500** | **1.0** | **0.9744** | **0.0192** | 2 | **0.3158** | 0.0096 |

* Hybrid Recall stays at **1.0000** and 13/13 instances are detected; FPR 0.1731 -> 0.0192; Precision 0.6786 -> 0.95 (the
  non-attack alerts went from 18 to 2).
* Almost all of the hybrid gain comes from the service profiles (A -> B). The new ML adds a little on the hybrid
  (B -> C: one fewer false-positive unit, because baseline-typical buckets no longer corroborate a rule) but its
  main effect is on ML-only: unit Recall 0.0526 -> 0.3158 (instances 2/13 -> 10/13) at the same FPR (0.0096) and with the
  0.99 threshold unchanged. ML-only precision 0.9231.
* The 2 remaining non-attack hybrid alerts are `AttachUserPolicy` by `alice.admin` on `heidi.data` (a privileged but
  legitimate change without a ticketed window - the T1098 rule fires and the ML sees nothing unusual) and the
  "forgetful user" login after 5 failures. They are the lab's designed hard benign cases and are **not** addressed by
  this version: the honest limit of the rules.
* Not comparable with 0.2144: the corrected calibration metric uses all units (section 5).

### Robustness (held-out seeds 301-303, never used for any decision; original scenarios)

| Metric | mean | min | max |
|---|---|---|---|
| Hybrid precision | 0.920 | 0.905 | 0.927 |
| Hybrid recall | 1.000 | 1.000 | 1.000 |
| Hybrid FPR | 0.033 | 0.030 | 0.037 |
| Hybrid F1 | 0.958 | 0.950 | 0.962 |
| ML-only recall | 0.667 | 0.553 | 0.842 |
| ML-only FPR | 0.030 | 0.010 | 0.061 |

Seed 42 is a *harder* world for ML-only than the held-out seeds (0.316 vs 0.553-0.842), and ML-only FPR on
other seeds reaches 6%: the small-sample spread is large. Quote ranges, not a single number.

## 3. Per MITRE technique (seed 42 + extended scenarios, instances detected)

| Technique | Instances | rules only | ML-only (legacy model) | ML-only (this version) | Hybrid |
|---|---|---|---|---|---|
| T1078 Valid Accounts | 4 | 3 | 1 | 1 | 3 |
| T1087 Account Discovery | 7 | 5 | 1 | 4 | 5 |
| T1098 Account Manipulation | 5 | 5 | 1 | 4 | 5 |
| T1110 Brute Force | 5 | 5 | 2 | 4 | 5 |
| T1567 Exfiltration over Web Service | 5 | 4 | 1 | 4 | 4 |

## 4. Extended scenarios: service-account compromise and stealthy techniques

Added **after** all original scenarios (the original dataset of each seed is byte-identical with or without them),
reported separately, and paired with *benign twins* (a legitimate first access to a new bucket; a legitimate login from a
new device with MFA) so that sensitivity is paid for in measurable false positives.

Held-out seeds 301-303 (detected instances / instances):

| Scenario | Instances | rules only | ML-only (legacy) | ML-only (new) | Hybrid |
|---|---|---|---|---|---|
| SCN-SVC-ETL-COMPROMISE | 3 | 3 | 0 | 3 | 3 |
| SCN-SVC-INVENTORY-COMPROMISE | 6 | 6 | 0 | 3 | 6 |
| SCN-SVC-INVENTORY-PERSISTENCE | 3 | 3 | 0 | 3 | 3 |
| SCN-STEALTH-SINGLE-ACTION-IAM | 3 | 3 | 1 | 2 | 3 |
| SCN-STEALTH-SINGLE-ACTION-DISCOVERY | 3 | 0 | 0 | 0 | 0 |
| SCN-STEALTH-SLOW-DISCOVERY | 3 | 0 | 0 | 2 | 2 |
| SCN-STEALTH-SLOW-EXFIL | 3 | 0 | 0 | 2 | 2 |
| SCN-STEALTH-NEW-ORIGIN | 3 | 0 | 0 | 0 | 0 |

* All service-account compromises alert in the hybrid with explained profile deviations.
* Where rules are blind by design (slow discovery, slow exfiltration) the new ML finds 2 of 3 instances and the
  legacy model finds none; that is the real gain on stealthy behaviour.
* **Not detected by anything:** a single `GetAccountAuthorizationDetails` call, and token reuse from a new IP in the usual
  country with MFA. The latter is deliberately indistinguishable from its benign twin; flagging it would flag the
  twin. On seed 42 (test) none of the four rule-evading stealth scenarios was detected (they were on validation
  seeds), which illustrates how seed-dependent these results are.
* Extended-set hybrid FPR on seed 42: 0.019 (ML-only 0.0095).

## 5. Threat Confidence calibration

Methodology correction: all evaluation units (true negatives and false negatives included), see [calibration.md](calibration.md).

| Test set | Brier raw -> calibrated | ECE raw -> calibrated | ROC-AUC |
|---|---|---|---|
| seed 42, original scenarios | 0.0258 -> 0.0158 | 0.0614 -> 0.0308 | 0.9965 |
| seed 42, extended scenarios | 0.1517 -> 0.1309 | 0.1841 -> 0.0881 | 0.7978 |
| seeds 301-303 pooled (extended) | 0.1397 -> 0.1257 | 0.1559 -> 0.0699 | 0.8262 |

Alert-only Brier (the old methodology, for comparability): 0.2144 (baseline) -> 0.1194 (+ profiles) -> 0.0727 (this
version). All-units Brier of the unchanged baseline system: 0.0722. A calibrator fitted on a different class prevalence
makes things worse (0.0258 -> 0.0429): calibration is population-specific.

## 6. Methodological changes (summary)

1. Service-account profiles replace the empty `discovery_allowlist` (declarative, multi-dimensional, no blanket exclusion).
2. ML features: rarity, novelty, sequence, temporal, change; train-only reference with leave-one-bucket-out; feature set chosen on validation seeds.
3. Disjoint seed roles: validation / calibration / test / robustness.
4. Calibration evaluated on all units; Platt/isotonic chosen by a volume-aware rule; before/after on independent data.
5. Extended scenarios and benign twins added without altering the original benchmark.
6. One design decision revised from validation evidence: the ML can override a service profile only when it is more anomalous than all training buckets (see service-profiles.md).

## 7. Known limitations

* Synthetic data, one author, small samples (hundreds of units, tens of instances); wide seed-to-seed spread.
* ML novelty depends on the frozen training history; drift and poisoning are not handled (retrain with reviewed baselines).
* Profiles cannot detect a perfect mimic and depend on correct operator declarations.
* The remaining hybrid false positives (privileged policy attachment without a ticket, forgetful user) are unresolved.
* Percentile thresholds and unit-level metrics depend on bucket size (15 min).
* Calibrated probabilities are valid only for the synthetic population they were fitted on.
* MITRE coverage is limited to T1078, T1087, T1098, T1110 and T1567 as implemented and tested; nothing here claims to
  detect all ATT&CK techniques.
