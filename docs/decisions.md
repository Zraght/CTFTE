# Architectural decisions

| # | Decision | Rationale / trade-off |
|---|---|---|
| 1 | Modular monolith | single deployable, easy to reason about and test; boundaries by package; split only on demonstrated need |
| 2 | Pandas (not Polars) | ubiquitous, sufficient for the data sizes in scope; windows implemented with NumPy cumulative sums |
| 3 | scikit-learn only (no PyOD) | Isolation Forest covers the need and is SHAP-compatible; no extra dependency |
| 4 | Isolation Forest + percentile Anomaly Score | raw scores are not interpretable; the percentile against the benign baseline is, and its threshold has a direct meaning (fraction of baseline flagged) |
| 5 | Unsupervised by default; classifier gated | no real labelled attack data exists; a gate prevents training misleading models |
| 6 | Noisy-OR for Threat Confidence | transparent, monotonic combination of independent evidence; explicitly *not* a probability |
| 7 | Risk Score is a documented linear score with multipliers | analysts can read and audit every component; weights are constants in one module |
| 8 | ML as corroboration and baseline check inside the hybrid | ML adds evidence to rules and damps rules for baseline-typical behaviour (service accounts), instead of running as a separate noisy alert stream |
| 9 | Late event = older than the *source watermark* by a threshold | works for historical replays, unlike wall-clock lateness; ingestion lag is still available (`ingested_at`) |
| 10 | Detections matched by (rule, entity, overlapping time) on upsert | late events extend an episode and must update, not duplicate, the detection |
| 11 | Incident id derived from the earliest detection; merges keep the oldest | stable ids and a visible merge trail |
| 12 | Raw JSON stored as canonical TEXT | exact bytes are hashed; JSONB would reorder keys |
| 13 | Append-only via DB triggers | protection holds even against application bugs; limitation: a DB superuser can drop triggers |
| 14 | Hash-chained custody log | tamper evidence without external infrastructure; RFC 3161 timestamping is on the roadmap |
| 15 | Ed25519 signatures (not HMAC) for manifests | verifiable by third parties with the public key |
| 16 | API keys + RBAC (no OIDC) | minimal, auditable, enough for a service API; OIDC/SSO is a roadmap item |
| 17 | Alembic migrations (initial revision = the pre-existing schema); `create_all` stays for dev/tests | existing installs adopt it with `ctfte db-stamp`; the migration is frozen (no app imports) |
| 18 | SQLite allowed outside production | zero-setup local runs and tests; production guard forces PostgreSQL |
| 19 | Services commit explicitly | avoids dependency-exit timing issues with FastAPI response lifecycle |
| 20 | In-memory rate limiter behind a `RateLimitBackend` protocol; analysis lock per process | no mandatory infrastructure; per-process limitation documented, shared backend pluggable |
| 21 | T1567 implemented as a volume heuristic and documented as such | the telemetry has no destination visibility; claiming more would be misleading |
| 22 | Evaluation at (user, bucket) unit level plus instance-level recall | one comparable basis for rules, ML and hybrid; limitations stated |
| 23 | Service-account profiles as declarative config, assessed centrally | no scattered exceptions, no blanket exclusion; conformance is counter-evidence, deviation is evidence; detections are never dropped |
| 24 | ML can override a profile only when more anomalous than every training bucket | at 0.99 a recurring job (>1% of training mass) was re-alerted ~2% of the time on validation seeds |
| 25 | Behavioural features as surprise values against a train-only reference with leave-one-bucket-out | Isolation Forest cannot split constant features; training events must not explain themselves |
| 26 | Compact feature set selected on validation seeds by a declared rule | fewer features avoid dilution; the 60-minute window was rejected for doubling FPR |
| 27 | Seeds have disjoint roles (validation, calibration, test, robustness) | no leakage between model selection, calibration and reporting |
| 28 | Calibration evaluated on all units; Platt by default, isotonic only with >= 1000 samples and clear gain | small data must not get a flexible calibrator; identity (no claim) when data is insufficient |
| 29 | Model artifacts signed with an HMAC sub-key derived from the signing seed, plus path confinement | a hash stored next to the artifact proves nothing against a writer; pickle risk documented, not removed |
| 30 | Body limit by counting bytes in ASGI, response replaced by 413 | FastAPI swallows read errors as 400/422; Content-Length is only a hint |
| 31 | Extended scenarios and benign twins appended after the originals | the published benchmark stays comparable; sensitivity is paid for in false positives |
