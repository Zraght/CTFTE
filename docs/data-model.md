# Data model

## Normalised event (ECS/OCSF-inspired; *not* conformant)

Stored flat in `events`; `GET /v1/events/{uid}` returns an ECS-style nested view.

| Field | ECS-like name | Notes |
|---|---|---|
| `event_uid` | `event.uid` | `evt_` + first 32 hex of dedup key |
| `dedup_key` | - | sha256(`source_name`\|`source_type`\|native id); unique |
| `native_id` | `event.id` | id given by the source |
| `timestamp` | `@timestamp` | occurrence time, UTC |
| `ingested_at` | `event.ingested` | processing time, UTC |
| `source_type`, `source_name` | `event.dataset`, `event.provider` | `identity_auth` / `cloud_api` |
| `event_category` | `event.category` | authentication, iam, storage, compute, api |
| `event_action` | `event.action` | `login` or the API name |
| `event_outcome` | `event.outcome` | success / failure |
| `cloud_provider/service/region` | `cloud.*` | `generic`; service from `eventSource` |
| `user_name`, `user_type`, `target_user` | `user.name`, `user.type`, `user.target.name` | lower-cased |
| `source_ip`, `source_country` | `source.ip`, `source.geo.country_iso_code` | invalid IPs become null |
| `user_agent`, `session_id`, `mfa_used` | `user_agent.original`, `session.id` | |
| `error_code`, `failure_reason` | `error.code`, `error.message` | |
| `bytes_out`, `target_resource`, `attributes` | `ctfte.*` | request parameters (bounded) |
| `is_late`, `lateness_seconds` | `ctfte.late` | late = older than the source watermark by > threshold |

## Source schemas (raw input)

- **CTFTE Identity Auth v1**: `event_id, event_time (tz required), user, source_ip, user_agent, result (success|failure), failure_reason, mfa_used, application, session_id, geo_country, auth_method`.
- **CTFTE Cloud API v1** (field names inspired by CloudTrail): `eventID, eventTime, eventSource, eventName, region, userIdentity{type,userName,arn,principalId}, sourceIPAddress, sourceCountry, userAgent, sessionId, errorCode, requestParameters, bytesOut, mfaAuthenticated`.

These are CTFTE's own documented schemas; no cloud provider integration is implemented.

## Tables

| Table | Purpose | Mutability |
|---|---|---|
| `raw_events` | original record as canonical JSON text + `raw_sha256` | **append-only** |
| `events` | normalised events (derived), FK to raw | insert-only in practice |
| `detections` | rule/ML signals with scores, explanation, evidence event ids | upserted (derived) |
| `incidents`, `incident_revisions` | correlated incidents and every change to them | revisions are insert-only |
| `evidence_items` | preserved copies with SHA-256, provenance (`derived_from`, `transformation`) | **append-only** |
| `evidence_manifests` | signed manifests (versioned) | **append-only** |
| `custody_log` | hash-chained chain-of-custody | **append-only** |
| `audit_log` | administrative / security audit | **append-only** |
| `playbook_runs` | advisory / human-approved runs and step decisions | mutable (decisions) |
| `api_keys` | hashed keys, roles, expiry | mutable (revocation) |
| `ml_models` | model registry with artifact SHA-256 | insert + active flag |

## Evidence kinds

`raw_event` (original) -> `normalized_event` (derived, `transformation = normalize:<source>@ctfte-event-1.0`); `detection_snapshot`; `timeline_snapshot`; `incident_snapshot`. Unique on `(incident_id, kind, source_ref, sha256)`, so preserving twice adds nothing; changed content (e.g. re-scored detection) adds a new item and keeps the old one.

## Custody entry

`entry_hash = sha256(canonical_json({prev_hash, timestamp, action, actor, role, incident_id, evidence_id, detail}))`, `prev_hash` of the first entry is 64 zeros. Actions: `ingest_batch`, `evidence_preserved`, `evidence_accessed`, `integrity_verified`, `manifest_generated`, `manifest_accessed`, `report_generated`.

## Manifest

JSON (canonical) with incident id/revision, generator, algorithms, `signing_key_id`, one entry per evidence item (id, kind, source_ref, sha256, size, acquired_at/by, derived_from, transformation) and `items_root_sha256`. Signed with Ed25519; the public key is embedded so third parties can verify without access to CTFTE. See [examples.md](examples.md).
