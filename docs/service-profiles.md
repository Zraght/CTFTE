# Service-account behaviour profiles

Service accounts are non-human identities whose legitimate behaviour is narrow and predictable. They used
to be the main source of P2 false positives (`svc-inventory` enumeration -> T1087, `svc-etl` bulk download
-> T1567) because rules cannot know that "this account always does this, from this host, at this time".

A **profile** states that expectation as configuration. A detection made for the account is compared with
its profile, dimension by dimension, and the outcome is *evidence*, never an exclusion.

## What a profile declares

| Field | Meaning |
|---|---|
| `account` | identity (case-insensitive); must also be listed in `service_accounts` |
| `allowed_services` | cloud services the account may use (`iam`, `storage`, ...) |
| `allowed_actions` | fnmatch globs of API actions (a bare `*` is rejected: it is not an expectation) |
| `resources` | fnmatch globs on the target resource (`bucket/key`) |
| `allowed_ip_ranges` | CIDRs the account is expected to come from |
| `activity_windows` + `schedule_tolerance_s` | recurring UTC windows (`days`, `start`, `end`; wraps midnight) |
| `limits.<behaviour>` | per **run** size (`max_events`, `max_bytes`, `max_distinct_actions`) and `max_runs_per_day`; behaviour classes: `discovery` (T1087), `download` (T1567), `iam_change` (T1098), `default` |
| `exceptions[]` | ticketed, time-boxed relaxation of named dimensions (`ticket`, `start`, `end`, `relax`, `extra_ip_ranges`, ...) |
| `owner`, `description` | accountability / documentation |

Profiles live in the context file (`CTFTE_CONTEXT_FILE`, see `config/lab_context.json`) under
`service_profiles`. Everything is validated when the file is loaded (CIDRs, HH:MM, unknown accounts,
duplicates). An empty list for `allowed_ip_ranges`, `activity_windows` or `resources` means *not declared*:
that dimension is not checked and gives no evidence of conformance.

## How a detection is assessed

`detection/contextualize.py` (one central place - no per-rule exceptions) runs after the rules. It applies
only to rule detections whose **actor** is the service account (`entity_key == user:<account>`); a service
account that is merely the *victim* of brute force or spraying never benefits from its profile.

| Outcome | Effect |
|---|---|
| every checked dimension conforms (and at least one was verifiable) | Threat Confidence x `profile_counter_evidence_factor` (0.35); Risk Score x `profile_conformant_risk_factor` (0.6) unless the ML overrides; detection is kept with `suppressed_reason = service_profile_conformant` |
| >= 1 dimension deviates | confidence = noisy-OR(rule confidence, 0.25 per deviating dimension, capped 0.9); with >= 2 deviations severity is raised one level; the detection explanation lists the deviations |
| no profile for the account | unchanged behaviour: **no leniency without a declared profile** |

Every detection carries `explanation.service_profile` with each dimension's `expected`, `observed` and
status (`conforms` / `deviation` / `not_declared`), the exceptions applied, and the confidence before and
after the profile. The original rule signal (conditions, event ids, MITRE reference) is untouched.

**ML override.** The ML model can still veto the profile: if the bucket's Anomaly Score is >=
`profile_ml_override_anomaly` (1.0 = more anomalous than every bucket seen in training) the damping is
not applied. This value was chosen on the *validation* seeds: at 0.99 about 2% of legitimate recurring
service runs (3/150) were re-alerted because a nightly job is more than 1% of the training mass, so the
99th percentile cuts through it; at 1.0 it was 1/150, and all 12 service-compromise instances alerted
either way because their profile deviations already carry them.

## The lab profiles

| Account | Declared expectation (derived from the documented legitimate jobs in the generator) |
|---|---|
| `svc-etl` | `storage` / `GetObject` on `corp-data/reports/*` from `198.51.100.203`, 02:00-04:00 UTC, <= 60 objects and <= 800 MiB per run, <= 2 runs/day |
| `svc-inventory` | `iam` / `ListUsers, ListRoles, ListGroups, ListAccessKeys` from `198.51.100.201`, minutes 00-30 of hours 0, 6, 12, 18, <= 20 calls and 4 distinct actions per run, <= 6 runs/day |
| `svc-backup` | `storage` / `GetObject` on `corp-data/reports/*` from `198.51.100.202`, 00:30-02:00 UTC, <= 40 objects and <= 300 MiB per run |

They were written from the benign jobs, not from the attack scenarios, and are part of the lab context
(`build_lab_service_profiles()`, mirrored in `config/lab_context.json`; a test keeps both identical).
Limits carry headroom over the observed job (e.g. 800 MiB vs ~620 MiB); picking them is an operator
decision and the evaluation is sensitive to it.

### Compromise scenarios (extended set)

| Scenario | What changes versus the profile | Outcome |
|---|---|---|
| `SCN-SVC-ETL-COMPROMISE` | external IP, afternoon, 1 GB (same action and bucket prefix) | alert; deviations `origin, schedule, volume` |
| `SCN-SVC-INVENTORY-COMPROMISE` #1 | external IP, extra actions, off schedule, volume | alert; `actions, origin, schedule, volume` |
| `SCN-SVC-INVENTORY-COMPROMISE` #2 | legitimate host, but off schedule and 3x volume | alert; `schedule, volume` (origin conforms) |
| `SCN-SVC-INVENTORY-PERSISTENCE` | `CreateAccessKey` from an external IP | alert; `actions, origin, schedule` |

## Limitations

* **Perfect mimicry is invisible to a profile.** An attacker who reuses the legitimate host, schedule,
  actions, resources and volumes is conformant by construction (a test documents this). Only other signals
  (ML, correlation, out-of-band controls) can help.
* A profile is only as good as the operator's declaration; stale profiles create false negatives (too
  broad) or false positives (too narrow). Review them with the service owner; use ticketed `exceptions`
  for planned changes instead of widening the profile.
* `discovery_allowlist` is **deprecated**: it is still honoured, but entries no longer disappear silently -
  the detection is created, traced (`legacy_discovery_allowlist`) and damped like a conformant one, and a
  warning is logged at load. Migrate to profiles.
* Profiles are not learned automatically. (Suggesting a draft profile from a baseline is a roadmap item;
  it must always be reviewed by a human.)
