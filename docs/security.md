# Security of the engine itself

CTFTE treats incoming telemetry as untrusted and protects its own secrets, API, models and evidence.
This document lists the controls, how to configure them and - just as important - what is **not** covered.

## 1. Secrets (`security/secrets_policy.py`, `config.py`)

* **No usable default credentials.** `.env.example` contains no secret values; the old example
  bootstrap key and the constant development pepper no longer exist.
* **Known example values are rejected in every environment except `test`**
  (`dev-bootstrap-admin-key-change-me-...`, `changeme`, `password`, ...), so a copied example can never silently
  become the real credential.
* **Production** (`CTFTE_ENV=production`) additionally requires: pepper and signing key present; secrets >= 32
  characters with enough distinct characters and Shannon entropy (>= 3 bits/char) and no placeholder fragments;
  the Ed25519 seed must be 32 non-degenerate bytes; PostgreSQL (SQLite refused); rate limiting enabled.
  Startup fails with a message that never contains the secret value.
* **Development** without a pepper/signing key: a random per-installation secret is generated once under
  `CTFTE_DATA_DIR` (mode 0600). `make dev-env` creates a `.env` with fresh random secrets and refuses to overwrite one.
* **Logs:** a redaction filter masks API keys (`ctfte_...`), `X-API-Key`/`Authorization` values, passwords in
  database URLs and every configured secret value, in messages and in exception text.
* Never commit `.env` (it is git/docker-ignored). The repository snapshot you received contained a `.env`
  with the old example key: it was removed, and the application would refuse to start with it.

## 2. API protection (`api/app.py`, `security/body_limit.py`)

* **Body size** is enforced on the bytes actually received (pure ASGI middleware): `Content-Length` is only
  a fast pre-check, chunked bodies and lying lengths are counted and cut off, and the response is 413 whatever the
  framework would have answered (FastAPI turns body-read errors into 400/422).
* Batch size (`CTFTE_MAX_BATCH_EVENTS`), per-event size and nesting/sanitising are enforced by the ingestion
  models; query parameters are bounded; pydantic validates every body; validation errors do not echo the input.
* Errors are returned as `{"error": {code, message, request_id}}`; unexpected exceptions return a generic 500 and are logged
  server-side with the request id; no stack traces or internal paths in responses.
* **Authentication/authorisation:** API keys (hashed with a pepper), RBAC matrix in `constants.py`
  (`viewer`, `analyst`, `ingestor`, `admin`), every denial is audited. Lab endpoints are refused in production.
* **Failed authentications are throttled per client IP** (`CTFTE_AUTH_FAILURE_LIMIT_PER_MINUTE`, default 20), not per
  presented key, so rotating guesses cannot evade the limit; while locked out even a valid key receives 429.

## 3. Rate limiting (`security/rate_limit.py`) - read the limitations

Implemented: sliding window per client IP and per API key, accurate `Retry-After`, `RateLimit-*` headers,
LRU-bounded memory, thread-safe. A `RateLimitBackend` protocol allows plugging a shared store.

Limitations of the bundled in-memory backend:

* **Per process.** With N workers/replicas the effective limit is up to N x the configured value and a restart
  resets the counters. Run a single worker or enforce the global quota at the gateway / with a shared backend.
  A warning is logged at start-up in production.
* Identity = client IP. Behind a reverse proxy every client shares the proxy's address unless
  `CTFTE_TRUSTED_PROXIES` lists the proxy CIDRs; `X-Forwarded-For` is read right-to-left and **only** when the
  TCP peer is a trusted proxy (otherwise it is ignored, so it cannot be spoofed).
* Under an identity flood the limiter evicts the oldest identities (bounded memory): it degrades towards
  "allow", it never fails closed or exhausts memory.
* No Redis (or any other infrastructure) was added: a single-node lab does not justify it. A shared backend
  is an additive change behind the protocol.

## 4. ML model artifacts (`application/model_store.py`)

**joblib uses pickle, and loading a pickle executes arbitrary code chosen by whoever wrote it.** This is
inherent to the format and cannot be fully removed while models are scikit-learn objects.

Controls before any deserialisation:

1. **Confinement:** the file name from the registry must be a plain `*.joblib` name that resolves inside
   `<data_dir>/models`, be a regular file and not a symlink.
2. **Permissions:** production refuses group/world-writable files or directory and files owned by another user
   (development warns; WSL on `/mnt/c` reports permissive modes everywhere).
3. **Single read:** the file is read once and the verified bytes are the bytes that are deserialised (no TOCTOU).
4. **Hash** equals the registry value (detects corruption).
5. **Authenticity:** a detached manifest holds an HMAC-SHA256 over (model id, sha256, format, feature set), keyed
   with a sub-key derived (HKDF, purpose-separated) from the evidence-signing seed. That seed lives in the secret
   manager, not in the database or data directory. A hash alone is **not** accepted as proof: an attacker who can
   write the artifact, the manifest and the registry row still cannot forge the HMAC (tested). The manifest is bound to
   the registry id, so it cannot be replayed for another model.

Unsigned models (trained by a previous version) are refused; retrain them. For a one-off local migration
`CTFTE_ALLOW_UNSIGNED_MODELS=true` allows them **outside production only**.

**Residual risk:** anyone holding the signing seed, or able to execute code as the service user, can produce a
valid malicious artifact; a compromised training pipeline signs whatever it trains; the model directory must stay
private to the service account. Treat models as code. If this is unacceptable, replace the model format
(e.g. ONNX or a restricted tree format) - a non-trivial change deliberately left out of scope.

## 5. Database and evidence

* Append-only triggers (PostgreSQL and SQLite) on `raw_events`, `evidence_items`, `evidence_manifests`,
  `custody_log`, `audit_log`; hash-chained custody log; Ed25519-signed manifests; integrity verified before reports.
  A database superuser can still drop the triggers (documented in `decisions.md`).
* **Alembic migrations** (`ctfte db-upgrade`) create the same schema, including the triggers; see the README. Run the application with a DML-only role and migrations with a privileged one.

## 6. What is NOT claimed

No external penetration test, no formal threat model sign-off, no production validation. Dependency scanning
(`pip-audit`) is recommended in CI but not enforced here. TLS termination, network policy, secret rotation and
backup/restore are deployment responsibilities (`deployment-cloud.md`). OIDC/SSO is not implemented.
