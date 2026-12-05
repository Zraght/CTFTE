# Cloud deployment preparation (AWS / Azure)

**Scope note:** this repository contains **no** Terraform/Bicep, no provider SDK calls and no real cloud log connectors. This guide describes how the existing container and configuration map onto managed services. Nothing here has been deployed or tested.

## What is already deployment-ready

- Stateless API container (non-root, read-only filesystem, `/health/live` and `/health/ready`).
- All configuration via environment variables; secrets via env or files in `/run/secrets`.
- PostgreSQL required in production (the app refuses to start otherwise).
- Structured JSON logs with request ids (`CTFTE_LOG_JSON=true`).
- `CTFTE_ENV=production` disables `/docs` and lab endpoints and enforces secret requirements.

## Mapping

| Need | AWS | Azure |
|---|---|---|
| Run the container | ECS Fargate (or App Runner) behind an ALB | Azure Container Apps |
| PostgreSQL | RDS for PostgreSQL (private subnets, encryption at rest, backups) | Azure Database for PostgreSQL Flexible Server |
| Secrets | Secrets Manager injected as env/ECS secrets | Key Vault references in Container Apps |
| Image registry | ECR | ACR |
| TLS / WAF / extra rate limiting | ALB + ACM + AWS WAF | Front Door / App Gateway + WAF |
| Logs & metrics | CloudWatch Logs | Log Analytics |
| Network | private subnets, security group allowing only ALB -> app -> DB | VNet integration, private endpoints |
| Evidence archive (future) | S3 Object Lock (WORM) | Blob immutable storage |

## Required secrets

`CTFTE_API_KEY_PEPPER` (>= 32 random chars), `CTFTE_EVIDENCE_SIGNING_KEY_B64` (32 random bytes, base64; **back it up**: it verifies past manifests and it also derives the key that authenticates ML model artifacts - losing or rotating it invalidates stored models), `CTFTE_DB_PASSWORD`, optionally `CTFTE_BOOTSTRAP_ADMIN_KEY` (use once to create real keys, then remove). Production refuses weak, short, low-entropy or known example values (`security.md`).

## Checklist

1. Build and scan the image; push to the registry.
2. Provision PostgreSQL privately; create a least-privilege DB role. Run `ctfte db-upgrade` (Alembic) as a job with a privileged role and the app with a DML-only role. Installations created before Alembic: `ctfte db-stamp` once, then `db-upgrade`.
3. Store secrets in the secret manager; inject as environment variables.
4. Run a **single API worker per instance** or enforce the quota at the gateway / plug a shared `RateLimitBackend` (limiter and analysis lock are per process). Set `CTFTE_TRUSTED_PROXIES` to your load balancer CIDRs so client IPs are correct. Run analysis-heavy workloads on one instance if scaling out.
5. Mount a persistent volume for `CTFTE_DATA_DIR` (model artifacts) or retrain on start; the models directory must be writable only by the service user (production refuses loose permissions). Models are pickles: see `security.md`.
6. Terminate TLS at the load balancer; do not expose PostgreSQL.
7. Create API keys per integration with the minimum role (`ingestor` for shippers).
8. Alert on `/health/ready` failures; ship JSON logs to the platform log service.
9. Schedule backups and test restores; the custody log chain must be restored whole.

## Telemetry sources

To feed real logs, write an adapter that maps your export format to the *CTFTE Identity Auth v1* or *Cloud API v1* schemas and posts to `/v1/ingest/events` with an `ingestor` key. Only authorised logs should be sent; the lab uses synthetic data.
