# Changelog

## 0.2.0

**Detection quality** (synthetic lab; see docs/experimental-results.md)
- Service-account behaviour profiles (`domain/service_profiles.py`, `detection/contextualize.py`): declarative, multi-dimensional, ticketed exceptions, deviations raise confidence/severity; `discovery_allowlist` deprecated and no longer silent.
- Behavioural ML features (rarity, novelty, sequence, temporal, change, optional 60-minute window) against a train-only reference with leave-one-bucket-out; feature set selected on validation seeds (`ctfte lab-select-model`).
- Threat Confidence calibration evaluated over all units (Brier, ECE, reliability SVG, Platt/isotonic selection) with disjoint train/calibration/test seeds.
- Extended scenarios (service-account compromise, stealth techniques, benign twins) appended without altering the original benchmark.
- `ctfte lab-evaluate` now runs the full protocol (`--quick` for the old single-seed run).

**Security**
- No default credentials; known example secrets rejected; production secret-quality policy; per-install random dev secrets; log redaction.
- Body limit by counted bytes; per-IP failed-authentication throttling; bounded, backend-pluggable rate limiter; trusted-proxy client IP resolution.
- ML artifacts: confined paths, permission checks, single-read verification, HMAC-signed manifests (key derived from the signing seed). **Models trained by 0.1.x are unsigned and are refused: retrain them** (or set `CTFTE_ALLOW_UNSIGNED_MODELS=true` outside production for a one-off migration).
- Alembic migrations (`ctfte db-upgrade`, `db-stamp`, `db-current`); existing installs run `ctfte db-stamp` once.

**Other**
- New dependency: `alembic`. No dependency removed.
- Fixes found while testing: rate-limiter custom backend ignored when empty; null `target_resource` column broke string handling in feature code.
- `.env` removed from the repository snapshot (it contained the old example admin key).
