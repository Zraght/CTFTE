# Module guide

| Module | Responsibility | Key points |
|---|---|---|
| `config.py` | validated settings; `DetectionConfig` tunables | production guards; env + Docker secrets |
| `constants.py` | enums, RBAC matrix, MITRE catalogue (implemented techniques only), action vocabularies | single source of truth |
| `ingestion/schemas.py` | strict, sanitising input models | control chars removed, IP parsing, nested/size caps, tz-aware times |
| `ingestion/normalizer.py` | source adapters -> `NormalizedEvent` | add a source = add schema + adapter |
| `ingestion/service.py` | batch ingestion | idempotency, watermark lateness, atomic insert, custody entry |
| `detection/history.py` | frame preparation | per-user first-seen IP/country flags (needs `new_login_min_history` prior logins) |
| `detection/rules/*` | one class per rule | `burst_episodes` rolling-window helper; explanations in `conditions_met` |
| `detection/ml/features.py` | (user, bucket) features | 19 legacy volumetric + behavioural groups; named feature sets |
| `detection/ml/reference.py` | train-only behaviour reference (rarity/novelty/sequence statistics) | leave-one-bucket-out for training |
| `detection/contextualize.py` | service-account profile assessment of rule detections | `domain/service_profiles.py` holds the declarative model |
| `detection/calibration.py` | Brier, ECE, reliability tables/SVG, Platt/isotonic calibrators + selection rule | JSON calibrators, no pickle |
| `detection/ml/anomaly.py` | Isolation Forest, percentile scoring, SHAP, (de)serialisation | persistence goes through `application/model_store.py` |
| `detection/ml/supervised.py` | label-adequacy gate + trainer | not used by the default pipeline |
| `detection/hybrid.py`, `scoring.py` | fusion, Risk Score | see scoring.md |
| `detection/pipeline.py` | pure `run_detection(df, ctx, cfg, model)` | shared by API and lab |
| `detection/evaluation.py` | rules vs ML vs hybrid metrics | unit and instance level |
| `incidents/correlation.py` | entity-chaining + union-find clustering; incident summary scores | trusted IPs do not link users |
| `incidents/service.py` | create/update/merge, revisions, triage transitions | stable id from earliest detection |
| `incidents/timeline.py` | evidence + context events + detection markers | |
| `forensics/custody.py` | hash-chained log | retry on concurrent tip |
| `forensics/evidence.py` | preserve / verify / access | raw hash checked before copy |
| `forensics/signing.py`, `manifest.py` | Ed25519 signing and manifest lifecycle | embedded public key |
| `forensics/report.py` | Markdown / JSON report | integrity-gated; untrusted text escaped |
| `response/*` | playbook catalogue and runs | advisory read-only; high-risk approvals admin-only |
| `synthetic/generator.py` | lab world, scenarios, ground truth | seeded |
| `security/*` | API keys, audit, rate limit (backend protocol), client-IP resolution, body-size limit, secret policy | see `security.md` |
| `infrastructure/db/*` | ORM models, repositories, sessions, immutability triggers, Alembic migrations (`migrations/`, `migrate.py`) | PostgreSQL or SQLite |
| `application/*` | orchestration (`AnalysisService`, `ModelService`, lab, `Services`) | |
| `application/model_store.py` | confined, permission-checked, HMAC-signed model artifacts | |
| `application/experiment.py`, `model_selection.py`, `calibration_experiment.py`, `experiment_report.py` | seed roles, feature-set selection, calibration experiment, full report | `ctfte lab-evaluate`, `lab-select-model` |
| `api/*` | app factory, middleware, routers | |
| `cli.py` | `serve`, `init-db`, `db-upgrade`, `db-stamp`, `db-current`, `create-api-key`, `lab-*`, `lab-select-model`, `verify-custody` | |

## Adding a rule

Subclass `Rule` (`detection/rules/base.py`), implement `evaluate(df, ctx, cfg)` returning `self.build(...)` detections with `conditions_met`, register it in `rules/__init__.py`, add the technique to `MITRE_CATALOG` only if the rule truly implements it, add a scenario and a test.

## Adding a telemetry source

Add a validation model in `ingestion/schemas.py`, an adapter in `ingestion/normalizer.py`, register both, document the schema in `data-model.md`.
