# Architecture

CTFTE is a **modular monolith**: one deployable, strict internal boundaries. Splitting into services is deferred until measured load or team boundaries justify it.

## Layers and dependency rule

```
api (FastAPI routers, deps, middleware)           presentation
  -> application (analysis, models, lab, Services container)
      -> ingestion | detection | incidents | forensics | response | synthetic      domain services
          -> domain (NormalizedEvent, Detection, EntityContext) + constants/config
      infrastructure (db models/session/repositories, security) <- used by services via sessions/repositories
```

Rules: `domain` imports nothing from other layers; detection code is **pure** (DataFrame in, detections out, no I/O) which is why the lab can evaluate it in memory with the exact production code path; the API holds no business logic.

## Component diagram

```mermaid
flowchart LR
  T[Telemetry<br/>identity + cloud API] --> V[Validation & sanitisation]
  V --> N[Normalizer<br/>ECS/OCSF-inspired]
  N --> R[(raw_events<br/>append-only)]
  N --> E[(events)]
  E --> RU[Rule engine<br/>T1110 T1078 T1087 T1098 T1567]
  E --> F[Feature builder] --> ML[Isolation Forest + SHAP]
  RU --> H[Hybrid fusion<br/>Anomaly / Confidence / Risk]
  ML --> H
  H --> D[(detections)]
  H --> C[Correlation] --> I[(incidents + revisions)]
  I --> EV[Evidence preservation] --> EI[(evidence_items<br/>append-only)]
  EV --> M[Signed manifest<br/>Ed25519] --> MF[(evidence_manifests)]
  EV --> CU[(custody_log<br/>hash chain)]
  I --> P[Playbooks<br/>advisory / human-approved]
  MF --> RP[Verified report]
```

## Processing flow

1. **Ingest** (`ingestion/service.py`): per event - size check, schema validation (control characters stripped, IPs parsed, nested depth/size bounded), normalisation, dedup key `sha256(source|type|native id)`. Duplicates (in batch or stored) are counted, not stored. Each event is compared with the **source watermark** (max stored timestamp of that source): older events are *out-of-order*; older by more than the threshold they are *late*. Raw + normalised rows are inserted in one transaction (savepoint fallback for concurrent duplicate inserts). A custody entry records the batch hash.
2. **Analyse** (`application/analysis.py`): load events (with lookback for history), run the pure pipeline (rules -> **service-account profile contextualisation** -> ML scoring against the train-only behaviour reference -> hybrid fusion and Risk Score), upsert detections by stable identity, correlate alerts, create/update/merge incidents with revisions. Re-running is safe; analysis is triggered after ingestion (`analyze=true`) so **late events update existing incidents** (revision reason `late_event_reprocessing`).
3. **Investigate**: timeline, revisions, triage updates.
4. **Preserve**: copy raw originals, normalised derivatives (linked via `derived_from` + `transformation`), detection snapshots, timeline and incident snapshots into immutable evidence items; sign a manifest; log in the custody chain.
5. **Report**: refuses unless evidence hashes, custody chain and manifest signature verify.
6. **Respond**: advisory recommendations; human-approved decisions are recorded, never executed.

## Security architecture

- Telemetry is untrusted: strict schemas, caps, sanitisation, Markdown escaping in reports, parameterised SQL only.
- AuthN: random API keys (`ctfte_...`), stored as HMAC-SHA256(pepper, key); shown once; expiry and revocation supported.
- AuthZ: permission-based RBAC (`constants.ROLE_PERMISSIONS`); denials are audited.
- Audit: `audit_log` (append-only) for auth failures and administrative/analyst actions; `custody_log` for evidence.
- Integrity: DB triggers block UPDATE/DELETE on `raw_events`, `evidence_items`, `evidence_manifests`, `custody_log`, `audit_log`; custody entries are hash-chained; manifests are Ed25519-signed.
- Hardening: security headers, byte-counting body limit, per-IP rate limiting with failed-authentication throttling, generic 500s, docs/lab disabled in production, production secret-quality guards, log redaction, signed ML artifacts with confined paths. Details and residual risks: `security.md`.
- Consistency: transactional batches, unique constraints as the last line of idempotency, savepoints, per-process analysis lock.

## Failure handling

Validation errors reject single events (reported with index and reasons) without failing the batch. Database errors roll back the batch. SHAP failures fall back to a documented standardised-deviation explanation. Model files are loaded only after path confinement, permission, SHA-256 and HMAC-signature checks (an integrity failure fails closed and is logged).
