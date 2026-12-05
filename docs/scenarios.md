# Laboratory scenarios and evaluation

All telemetry is synthetic and reproducible: `generate_lab_dataset(seed)` builds a 7-day benign **baseline** (training only) followed by a 3-day **evaluation period** containing benign hard cases and attack instances. Native event ids are sequential, so the same seed gives identical telemetry. Ground truth is stored outside the telemetry (`GroundTruthInstance`). IPs use RFC 5737 documentation ranges.

## Environment

10 human users (2 privileged), 3 service accounts. Corporate network `198.51.100.0/24` (trusted); home IPs `192.0.2.x`; attackers `203.0.113.x`. Business hours 07-19 UTC.

## Attack scenarios (expected vs observed)

| Scenario | Technique | Instances | Behaviour | Expected rule(s) |
|---|---|---|---|---|
| `SCN-BRUTE-FORCE` | T1110 | 2 | 30 / 18 failures from one IP against one account | `R-T1110-001` |
| `SCN-PASSWORD-SPRAY` | T1110 | 2 | 2 attempts each against 10 / 8 accounts | `R-T1110-001` (spraying) |
| `SCN-VALID-ACCOUNT` | T1078 | 2 | login without MFA, off-hours, new IP and country | `R-T1078-001` (anomalous origin) |
| `SCN-ACCOUNT-DISCOVERY` | T1087 | 2 | 16 / 12 identity-listing calls by a regular user | `R-T1087-001` |
| `SCN-PRIVILEGE-ESCALATION` | T1098 | 2 | self-attach AdministratorAccess + access key; self-add to `admins` | `R-T1098-001` |
| `SCN-EXFIL-BULK-DOWNLOAD` | T1567 (proxy) | 2 | 1.2 GB / 1.0 GB downloaded in minutes | `R-T1567-001` |
| `SCN-FULL-CHAIN` | T1110, T1078, T1087, T1098, T1567 | 1 | brute force -> login -> discovery -> escalation -> bulk download | all five, one incident |

**Observed** results are not stored in the repository: run `ctfte lab-evaluate` (or `POST /v1/lab/evaluate`) to produce `evaluation.json/.md` with per-instance detection for each configuration.

## Benign hard cases (to expose false positives)

| Case | Why it is hard | What should happen |
|---|---|---|
| Ordinary typos (1-3 failures) in baseline | below thresholds | no alert |
| Legitimate travel (new IP + country, business hours, MFA) | scores 3 risk points -> rule fires (low) | hybrid risk should stay under the alert threshold |
| Authorised change `CHG-1042` (admin attaches AdministratorAccess to `erin.ops`) | critical-looking change | rule fires, marked `authorized_change`, down-rated |
| Forgetful user: 5 failures then success from corporate IP | matches "success after failures" | likely still alerts: a documented FP |
| Nightly `svc-etl` download above the exfil threshold | volume rule fires | ML baseline knows it -> risk damped |
| `svc-inventory` hourly-ish enumeration | discovery rule fires | ML baseline knows it -> risk damped |

## Extended scenarios (opt-in: `generate_lab_dataset(seed, extended=True)`)

Appended after the originals and reported separately (see `experimental-results.md`).

| Scenario | Technique | Behaviour | Rules expected to fire |
|---|---|---|---|
| SCN-SVC-ETL-COMPROMISE | T1567 | stolen `svc-etl` key from an external IP, 1 GB in the afternoon | R-T1567-001 + profile deviations |
| SCN-SVC-INVENTORY-COMPROMISE | T1087 | (1) external IP with extra actions; (2) legitimate host, off schedule, 3x volume | R-T1087-001 + profile deviations |
| SCN-SVC-INVENTORY-PERSISTENCE | T1098 | `svc-inventory` creates an access key from an external IP | R-T1098-001 + profile deviations |
| SCN-STEALTH-SINGLE-ACTION-IAM | T1098 | one `CreateAccessKey` in a normal session | R-T1098-001 |
| SCN-STEALTH-SINGLE-ACTION-DISCOVERY | T1087 | one `GetAccountAuthorizationDetails` call | none (below the burst rule) |
| SCN-STEALTH-SLOW-DISCOVERY | T1087 | one listing call every 7 minutes for ~2 hours | none |
| SCN-STEALTH-SLOW-EXFIL | T1567 | 30 MB every 6 minutes from a bucket never used by the user | none |
| SCN-STEALTH-NEW-ORIGIN | T1078 | new IP, usual country, MFA satisfied, ordinary calls | none |

Benign twins in the same set: first-ever listing of a new bucket by `frank.fin`, and a login by `dana.analyst` from a new device in the usual country with MFA.

## Evaluation method

- **Unit** = (user, 15-minute bucket) in the evaluation period. *Malicious* if it holds any ground-truth malicious event; *flagged* if any alert of the configuration cites an event inside it. Confusion matrix -> precision, recall, F1, false-positive rate.
- **Instance level**: an attack instance is detected if any alert shares an event with it. **Detection latency** = first alert trigger time - instance start (rules: when the condition was first met; ML: bucket end, because a bucket can only be scored once closed).
- **Configurations**: *rules only* (all rule detections), *ML only* (buckets above `ml_alert_threshold`), *hybrid* (fused alerts with Risk Score >= threshold).
- Also reported: per-technique coverage (instances and units), per-instance matrix, and the Threat Confidence reliability table, Brier score and ECE over **all** evaluation units.
- `ctfte lab-evaluate` runs the full protocol (ablation, held-out seeds, extended scenarios, calibration); `--quick` runs one seed. Seed roles are in `ml-methodology.md`.

## Limitations of the experiment

Small and synthetic; generator and detectors share an author; ML trained and tested on the same simulated world; metrics depend on bucket size; ML-only is expected to miss password spraying because units are per user (a documented design limit). Treat results as a demonstration of the method.

## Late-event demo

`deliver_late=true` withholds the privilege-escalation events of `SCN-FULL-CHAIN`, analyses, then delivers them late. The incident gains the T1098 signal and a revision with reason `late_event_reprocessing`.
