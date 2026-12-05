🌐 Versión en español [README.es.md](README.es.md)

# CTFTE — Cloud Threat Detection, Forensics & Triage Engine

**An explainable cloud threat detection, digital forensics, and triage engine built with Python, FastAPI, Machine Learning, and PostgreSQL.**

CTFTE was born out of a very real problem: cloud environments generate enormous amounts of identity and API activity, but individual log entries rarely tell the whole story on their own. A suspicious authentication, an unusual API call, or an unexpected permission change may seem harmless in isolation. However, when these signals are connected, they can reveal a much larger security incident.

I built CTFTE to explore how these scattered signals can be transformed into meaningful detections, correlated incidents, and verifiable forensic evidence.

The project combines deterministic detection rules with behavioral machine learning, contextual risk assessment, incident correlation, and digital evidence preservation. The goal is not simply to generate alerts, but to make those alerts understandable, traceable, and useful for investigation.

> **Project status: v0.2.0 — Functional portfolio project.** The system has been evaluated using reproducible synthetic security telemetry. It has not been validated in a production cloud environment, and its detection coverage is limited to the documented and tested scenarios and conditions.

---

## What CTFTE does

CTFTE processes cloud identity and API activity through a modular detection and investigation pipeline:

1. Ingests and validates security telemetry.
2. Normalizes events into a common schema inspired by ECS and OCSF.
3. Detects suspicious activity using deterministic rules and behavioral ML.
4. Combines detection signals into contextual threat assessments.
5. Correlates related events into incidents and reconstructs their timelines.
6. Preserves forensic evidence and verifies its integrity.
7. Generates response recommendations requiring explicit analyst authorization.

The project is designed as a specialized defensive security engine, not as a replacement for a commercial SIEM or a complete SOC platform.

## Key capabilities

| Capability | Implementation |
|---|---|
| Telemetry ingestion | Validated REST ingestion with size limits and idempotency |
| Event normalization | Common event representation inspired by ECS/OCSF |
| Rule-based detection | Deterministic rules mapped to MITRE ATT&CK |
| Behavioral detection | Isolation Forest with rarity, novelty, sequence, and temporal features |
| Hybrid detection | Contextual fusion of rule-based and ML signals |
| Service-account analysis | Configurable behavioral profiles and deviation detection |
| Threat assessment | Separate Anomaly Score, Threat Confidence, and Risk Score |
| Incident management | Event correlation, timelines, revisions, and analyst triage |
| Digital forensics | SHA-256 evidence hashes, signed manifests, and hash-chained custody logs |
| Response recommendations | Advisory and human-approved playbooks |
| Experimental evaluation | Reproducible scenarios, ground truth, and detection metrics |

## Detection approach

CTFTE uses three complementary detection mechanisms.

### 1. Deterministic detection

Rule-based detection identifies specific patterns associated with documented attack techniques.

The implemented detection rules cover:

| MITRE ATT&CK | Technique | Detection focus |
|---|---|---|
| T1110 | Brute Force | Authentication failure bursts and password spraying patterns |
| T1078 | Valid Accounts | Successful authentication following suspicious failures and contextual anomalies |
| T1087 | Account Discovery | Unusual bursts of identity and account enumeration |
| T1098 | Account Manipulation | Sensitive IAM and permission changes |
| T1567 | Exfiltration Over Web Service | Bulk storage-download volume heuristics |

Detection coverage is deliberately limited to these implemented techniques. In particular, T1567 is treated as a volume-based heuristic because the destination service cannot be independently confirmed using the available telemetry.

### 2. Behavioral machine learning

The ML component uses Isolation Forest to identify deviations from learned behavioral references.

Rather than relying exclusively on event volume, the feature engineering process considers:

- Behavioral rarity.
- New actions and resources.
- Sequence patterns.
- Temporal characteristics.
- Changes relative to the training baseline.
- Contextual behavioral features.

A supervised classification gate is also available, but it is only activated when sufficient labeled data is available. The default detection pipeline is unsupervised.

SHAP explanations are supported for compatible tree-based models, with an explicit fallback when SHAP cannot be used.

### 3. Hybrid detection and contextual scoring

The hybrid engine combines deterministic and ML signals to improve detection coverage and contextual relevance.

It maintains three separate scores:

- **Anomaly Score:** Measures how unusual a behavior is compared with its reference baseline. It is not an attack probability.
- **Threat Confidence:** Represents the strength of the available evidence supporting a threat hypothesis. Calibration is evaluated experimentally, but the operational score is not exposed as a calibrated probability.
- **Risk Score:** Estimates operational priority based on detection severity, asset criticality, identity privileges, confidence, and contextual factors.

Keeping these scores separate prevents unusual behavior, evidence strength, and operational urgency from being treated as interchangeable concepts.

## Service-account behavioral profiles

Legitimate service accounts often perform activities that resemble suspicious behavior. A scheduled ETL process may download large amounts of data, while an inventory service may enumerate accounts or resources.

Simply excluding these identities from detection would create blind spots.

CTFTE uses declarative service-account profiles to describe expected behavior, including:

- Authorized cloud services and actions.
- Expected resources.
- Trusted IP ranges.
- Activity schedules.
- Event and download-volume limits.
- Ticketed operational exceptions.

The engine evaluates deviations from these expectations rather than applying blanket exclusions.

Compliant activity can be contextualized without losing traceability, while unexpected origins, schedules, resources, or volumes can contribute to a detection.

See [`docs/service-profiles.md`](docs/service-profiles.md).

## Incident correlation and digital forensics

Individual detections become more useful when they can be investigated as part of a larger sequence.

The Incident Correlation Engine connects related events using identity, source IP, session context, cloud services, resources, and temporal relationships.

It supports:

- Incident creation and event correlation.
- Timeline reconstruction.
- Incident revisions when late events arrive.
- Analyst triage, verdicts, and investigation notes.
- Traceability of changes to previously identified incidents.

### Evidence integrity and chain of custody

Forensic evidence is handled separately from normalized and derived data.

The preservation process includes:

- Original evidence identification.
- SHA-256 hashing.
- Ed25519-signed evidence manifests.
- Hash-chained custody records.
- Access and transformation history.
- Integrity verification before report generation.

These controls provide verifiable evidence of integrity and traceability from documented acquisition. They do not independently prove the authenticity of the original source.

## Response and playbooks

CTFTE generates response recommendations based on incident type and context.

The supported operating modes are:

- **Advisory:** Recommendations are generated for analyst review.
- **Human-approved:** An analyst reviews and explicitly authorizes the proposed action.

The current implementation does not execute automated containment or remediation actions. This is intentional: response recommendations should remain auditable and subject to human control.

## Architecture

CTFTE is implemented as a **modular monolith** with clear boundaries between business logic, detection components, application orchestration, and infrastructure.

```text
                    Cloud Security Telemetry
                              |
                              v
                    Ingestion & Validation
                              |
                              v
                    Event Normalization
                              |
                    +---------+---------+
                    |                   |
                    v                   v
              Detection Rules      Behavioral ML
                    |                   |
                    +---------+---------+
                              |
                              v
                       Hybrid Fusion
                              |
                              v
                    Contextual Scoring
                              |
                              v
                    Incident Correlation
                              |
                    +---------+---------+
                    |                   |
                    v                   v
              Digital Forensics    Analyst Triage
                    |                   |
                    +---------+---------+
                              |
                              v
                  Response Recommendations
```

The codebase separates the following responsibilities:

- `domain/`: Core entities, normalized events, detection models, and business concepts.
- `ingestion/`: Input validation, normalization, idempotency, and late-event handling.
- `detection/`: Rules, ML, hybrid fusion, scoring, contextualization, and calibration.
- `incidents/`: Correlation, timelines, revisions, and triage.
- `forensics/`: Evidence preservation, signing, custody, and reports.
- `response/`: Playbook definitions and controlled response workflows.
- `synthetic/`: Reproducible security telemetry and attack scenarios.
- `security/`: Authentication, authorization, auditing, rate limiting, and security controls.
- `infrastructure/`: Database models, repositories, and migrations.
- `application/`: Use cases, orchestration, experiments, and model lifecycle.
- `api/`: FastAPI application and REST endpoints.

For architectural decisions and module responsibilities, see [`docs/architecture.md`](docs/architecture.md) and [`docs/modules.md`](docs/modules.md).

## Technology stack

| Area | Technology |
|---|---|
| Language | Python 3.11+ |
| API framework | FastAPI |
| Data validation | Pydantic v2 |
| Database | PostgreSQL |
| ORM and persistence | SQLAlchemy 2 |
| Database migrations | Alembic |
| Data processing | Pandas, NumPy |
| Machine Learning | Scikit-learn, Isolation Forest |
| Explainability | SHAP |
| Cryptographic operations | SHA-256, Ed25519, HMAC |
| API server | Uvicorn |
| Containers | Docker and Docker Compose |
| Testing | Pytest, HTTPX |
| Code quality | Ruff |

The project deliberately starts with a modular monolith. Distributed infrastructure, message brokers, and microservices have not been introduced without a demonstrated need.

## Getting started

### Requirements

- Ubuntu or another compatible Linux environment.
- Python 3.11 or newer.
- pip and Python virtual environment support.
- Docker and Docker Compose (for containerized deployment).

The project has been developed and tested in WSL2 with Ubuntu.

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/CTFTE.git
cd CTFTE
```

Replace `YOUR_USERNAME` with your GitHub username.

### 2. Create a virtual environment

```bash
python -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -e ".[dev]"
```

### 4. Generate local development secrets

```bash
make dev-env
```

This creates a local `.env` file with randomly generated secrets. The script refuses to overwrite an existing file.

Do not commit `.env` or real credentials to version control.

### 5. Start the API

```bash
ctfte serve --reload
```

The API documentation is available at:

`http://127.0.0.1:8000/docs`

The default development configuration uses SQLite. PostgreSQL is available for containerized deployment.

## Running the laboratory

CTFTE includes a reproducible synthetic security laboratory.

### End-to-end demonstration

```bash
ctfte lab-demo --out out/demo
```

This command demonstrates the main processing lifecycle, including telemetry ingestion, model training, detection, incident correlation, late-event processing, evidence preservation, manifest generation, and reporting.

### Full experimental evaluation

```bash
ctfte lab-evaluate --out reports
```

The full evaluation protocol includes ablation comparisons, held-out seeds, extended scenarios, and calibration experiments.

For a quicker single-seed evaluation:

```bash
ctfte lab-evaluate --quick --out reports
```

### ML feature selection

```bash
ctfte lab-select-model --out reports
```

### Generate synthetic telemetry

```bash
ctfte lab-generate --out out/lab
```

The laboratory generates synthetic datasets and corresponding ground-truth information. It does not require access to a real cloud account.

## Database migrations

The project uses Alembic to manage database schema evolution.

```bash
ctfte db-upgrade
```

For an existing installation created before Alembic was introduced, follow the one-time migration procedure documented in the project instructions:

```bash
ctfte db-stamp
ctfte db-upgrade
```

To inspect the current revision:

```bash
ctfte db-current
```

For production deployments, run migrations using a privileged database role and keep the application's database role restricted to the permissions it needs.

## Docker deployment

Generate local secrets:

```bash
python scripts/generate_secrets.py
```

Build and start the services:

```bash
docker compose up --build -d
```

Check application readiness:

```bash
curl http://127.0.0.1:8000/health/ready
```

The Docker configuration uses mounted secrets, a non-root application container, a read-only filesystem, and a PostgreSQL service that is not directly exposed to the host.

Production mode applies stricter configuration requirements and disables development documentation and laboratory endpoints.

See [`docs/deployment-cloud.md`](docs/deployment-cloud.md) for deployment details.

## API overview

The REST API is protected by API key authentication and role-based access control.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health/ready` | Application readiness |
| `POST` | `/v1/ingest/events` | Ingest normalized security event inputs |
| `GET` | `/v1/incidents` | List and filter incidents |
| `GET` | `/v1/incidents/{id}/timeline` | Retrieve an incident timeline |
| `GET` | `/v1/incidents/{id}/revisions` | Inspect incident revisions |
| `POST` | `/v1/incidents/{id}/evidence/preserve` | Preserve forensic evidence |
| `POST` | `/v1/incidents/{id}/manifest` | Generate a signed evidence manifest |
| `POST` | `/v1/incidents/{id}/evidence/verify` | Verify evidence integrity |
| `GET` | `/v1/incidents/{id}/report` | Generate an investigation report |
| `POST` | `/v1/incidents/{id}/playbook-runs` | Create a controlled playbook run |

All protected requests require the `X-API-Key` header.

The API supports four roles:

- `viewer`
- `ingestor`
- `analyst`
- `admin`

The development OpenAPI interface provides complete endpoint schemas and request examples.

## Experimental results

All reported results are generated by the reproducible synthetic laboratory. The figures below compare the original benchmark with the improvements introduced in v0.2.0.

### Original benchmark — seed 42

| Configuration | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|
| Rules | See full report | See full report | See full report | See full report |
| ML-only, original baseline | — | 0.0526 | — | — |
| Hybrid, original baseline | 0.6786 | 1.0000 | 0.8085 | 0.1731 |
| Hybrid + service profiles | 0.9268 | 1.0000 | 0.9620 | 0.0288 |
| Hybrid + behavioral ML (v0.2.0) | 0.9500 | 1.0000 | 0.9744 | 0.0192 |

The improved configuration also raised ML-only Recall to **0.3158** on the original benchmark.

### Held-out evaluation

Across independent seeds 301–303:

- Hybrid Recall remained at 1.0.
- Hybrid FPR ranged from 0.030 to 0.037.
- ML-only Recall ranged from 0.55 to 0.84.
- ML-only FPR reached up to 0.061.

### Calibration

Using the corrected evaluation methodology across all evaluation units:

| Metric | Before calibration | After Platt calibration |
|---|---:|---:|
| ECE | 0.156 | 0.070 |
| Brier Score | 0.140 | 0.126 |

The original Brier Score of 0.2144 is not directly comparable because its calculation excluded evaluation units without emitted alerts.

These results demonstrate improvements within the synthetic experimental population. They should not be interpreted as production detection guarantees.

Full reports, methodology, and generated artifacts are available in [`docs/experimental-results.md`](docs/experimental-results.md) and [`docs/results/`](docs/results/).

## Security considerations and limitations

Security and evidence integrity are central design concerns, but the project has explicit limitations.

- **Synthetic telemetry:** Experimental results do not establish performance against real cloud workloads.
- **Limited detection coverage:** Only the documented MITRE ATT&CK techniques and implemented conditions are supported.
- **No production cloud connector:** The current version accepts documented event schemas and synthetic laboratory data; it does not integrate directly with AWS or Azure.
- **Behavioral baselines:** The ML baseline assumes benign training data and can be affected by poisoning or legitimate behavioral drift.
- **Service profiles:** Their effectiveness depends on accurate operator-defined expectations.
- **Stealth techniques:** Some isolated and evasive behaviors remain undetected, as documented in the experimental results.
- **Calibration transfer:** Calibration quality depends on the population and class distribution used during fitting.
- **T1567 limitations:** The current implementation uses download-volume heuristics and cannot independently confirm the destination service.
- **Forensic timestamps:** The system does not use an external trusted timestamp authority.
- **Operational scaling:** Rate limiting and analysis locking are currently process-local.
- **Model serialization:** Signed and confined model artifacts still use pickle-based serialization, which retains inherent security risks.
- **Security assurance:** The project has not undergone an independent penetration test.

These limitations are documented deliberately. They define the current scope rather than being hidden behind broad security claims.

## Project documentation

Additional technical material is available in the `docs/` directory:

| Document | Description |
|---|---|
| [Architecture](docs/architecture.md) | Architecture and component boundaries |
| [Data model](docs/data-model.md) | Event, incident, and evidence data structures |
| [Scenarios](docs/scenarios.md) | Synthetic scenarios and MITRE ATT&CK mapping |
| [Scoring](docs/scoring.md) | Detection fusion and scoring methodology |
| [Service profiles](docs/service-profiles.md) | Service-account behavioral policies |
| [ML methodology](docs/ml-methodology.md) | Feature engineering and model evaluation |
| [Calibration](docs/calibration.md) | Threat Confidence calibration experiments |
| [Security](docs/security.md) | Security controls and known limitations |
| [Experimental results](docs/experimental-results.md) | Full benchmark and evaluation analysis |
| [Deployment](docs/deployment-cloud.md) | Container and cloud deployment considerations |
| [Decisions](docs/decisions.md) | Architectural decisions and trade-offs |

## Project direction

The current version focuses on building a complete, testable detection and investigation workflow before introducing additional infrastructure.

Potential future extensions include real cloud telemetry adapters, shared rate-limiting infrastructure, safer model serialization, stronger evidence storage guarantees, expanded behavioral detection, and additional operational observability.

These are future directions, not capabilities claimed by the current implementation.

## License

This project is distributed under the MIT License. See [`LICENSE`](LICENSE).

---

**Built as a hands-on exploration of cloud security engineering, behavioral threat detection, backend architecture, and digital forensics.**