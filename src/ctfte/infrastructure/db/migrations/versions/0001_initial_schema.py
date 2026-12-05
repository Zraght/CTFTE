"""initial schema (identical to the schema created by ``Base.metadata.create_all`` before Alembic existed)

Revision ID: 0001
Revises:
Create Date: 2026-12-03

Existing installations created by the application already have these tables: do NOT run this migration
on them, mark them instead with ``ctfte db-stamp`` (``alembic stamp 0001``). The migration is frozen on
purpose (no imports from application code) so that later model changes can never rewrite history.
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


IMMUTABLE_TABLES = ["raw_events", "evidence_items", "evidence_manifests", "custody_log", "audit_log"]
JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table('api_keys',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=128), nullable=False),
    sa.Column('role', sa.String(length=16), nullable=False),
    sa.Column('key_hash', sa.String(length=64), nullable=False),
    sa.Column('key_prefix', sa.String(length=16), nullable=False),
    sa.Column('active', sa.Boolean(), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('created_by', sa.String(length=128), nullable=False),
    sa.Column('expires_at', sa.DateTime(), nullable=True),
    sa.Column('last_used_at', sa.DateTime(), nullable=True),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('name')
    )
    op.create_index(op.f('ix_api_keys_key_hash'), 'api_keys', ['key_hash'], unique=True)
    op.create_table('audit_log',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('timestamp', sa.DateTime(), nullable=False),
    sa.Column('actor', sa.String(length=128), nullable=False),
    sa.Column('role', sa.String(length=32), nullable=True),
    sa.Column('action', sa.String(length=64), nullable=False),
    sa.Column('resource', sa.String(length=256), nullable=True),
    sa.Column('outcome', sa.String(length=16), nullable=False),
    sa.Column('source_ip', sa.String(length=64), nullable=True),
    sa.Column('request_id', sa.String(length=64), nullable=True),
    sa.Column('detail', JSONType, nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_audit_log_action'), 'audit_log', ['action'], unique=False)
    op.create_index(op.f('ix_audit_log_timestamp'), 'audit_log', ['timestamp'], unique=False)
    op.create_table('custody_log',
    sa.Column('seq', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('timestamp', sa.DateTime(), nullable=False),
    sa.Column('action', sa.String(length=64), nullable=False),
    sa.Column('actor', sa.String(length=128), nullable=False),
    sa.Column('role', sa.String(length=32), nullable=True),
    sa.Column('incident_id', sa.String(length=32), nullable=True),
    sa.Column('evidence_id', sa.String(length=32), nullable=True),
    sa.Column('detail', sa.Text(), nullable=False),
    sa.Column('prev_hash', sa.String(length=64), nullable=False),
    sa.Column('entry_hash', sa.String(length=64), nullable=False),
    sa.PrimaryKeyConstraint('seq'),
    sa.UniqueConstraint('entry_hash'),
    sa.UniqueConstraint('prev_hash')
    )
    op.create_index(op.f('ix_custody_log_action'), 'custody_log', ['action'], unique=False)
    op.create_index(op.f('ix_custody_log_incident_id'), 'custody_log', ['incident_id'], unique=False)
    op.create_table('detections',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('source', sa.String(length=16), nullable=False),
    sa.Column('rule_id', sa.String(length=64), nullable=True),
    sa.Column('name', sa.String(length=256), nullable=False),
    sa.Column('technique_id', sa.String(length=16), nullable=True),
    sa.Column('tactic', sa.String(length=256), nullable=True),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('entity_key', sa.String(length=300), nullable=False),
    sa.Column('entity_user', sa.String(length=256), nullable=True),
    sa.Column('entity_ip', sa.String(length=64), nullable=True),
    sa.Column('users', JSONType, nullable=False),
    sa.Column('ips', JSONType, nullable=False),
    sa.Column('services', JSONType, nullable=False),
    sa.Column('first_seen', sa.DateTime(), nullable=False),
    sa.Column('last_seen', sa.DateTime(), nullable=False),
    sa.Column('trigger_time', sa.DateTime(), nullable=False),
    sa.Column('event_uids', JSONType, nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('explanation', JSONType, nullable=False),
    sa.Column('base_confidence', sa.Float(), nullable=False),
    sa.Column('anomaly_score', sa.Float(), nullable=True),
    sa.Column('threat_confidence', sa.Float(), nullable=False),
    sa.Column('risk_score', sa.Float(), nullable=False),
    sa.Column('risk_breakdown', JSONType, nullable=False),
    sa.Column('is_alert', sa.Boolean(), nullable=False),
    sa.Column('suppressed_reason', sa.String(length=64), nullable=True),
    sa.Column('authorized_change', sa.Boolean(), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_detections_entity_ip'), 'detections', ['entity_ip'], unique=False)
    op.create_index(op.f('ix_detections_entity_key'), 'detections', ['entity_key'], unique=False)
    op.create_index(op.f('ix_detections_entity_user'), 'detections', ['entity_user'], unique=False)
    op.create_index(op.f('ix_detections_first_seen'), 'detections', ['first_seen'], unique=False)
    op.create_index(op.f('ix_detections_is_alert'), 'detections', ['is_alert'], unique=False)
    op.create_index(op.f('ix_detections_risk_score'), 'detections', ['risk_score'], unique=False)
    op.create_index(op.f('ix_detections_rule_id'), 'detections', ['rule_id'], unique=False)
    op.create_index(op.f('ix_detections_source'), 'detections', ['source'], unique=False)
    op.create_table('incidents',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('title', sa.String(length=512), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('verdict', sa.String(length=32), nullable=False),
    sa.Column('analyst_notes', sa.Text(), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('priority', sa.String(length=2), nullable=False),
    sa.Column('risk_score', sa.Float(), nullable=False),
    sa.Column('threat_confidence', sa.Float(), nullable=False),
    sa.Column('anomaly_score', sa.Float(), nullable=True),
    sa.Column('techniques', JSONType, nullable=False),
    sa.Column('users', JSONType, nullable=False),
    sa.Column('ips', JSONType, nullable=False),
    sa.Column('services', JSONType, nullable=False),
    sa.Column('detection_ids', JSONType, nullable=False),
    sa.Column('start_time', sa.DateTime(), nullable=False),
    sa.Column('end_time', sa.DateTime(), nullable=False),
    sa.Column('summary', sa.Text(), nullable=False),
    sa.Column('revision', sa.Integer(), nullable=False),
    sa.Column('merged_into', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_incidents_risk_score'), 'incidents', ['risk_score'], unique=False)
    op.create_index(op.f('ix_incidents_start_time'), 'incidents', ['start_time'], unique=False)
    op.create_index(op.f('ix_incidents_status'), 'incidents', ['status'], unique=False)
    op.create_table('ml_models',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=128), nullable=False),
    sa.Column('path', sa.String(length=512), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('trained_at', sa.DateTime(), nullable=False),
    sa.Column('trained_by', sa.String(length=128), nullable=False),
    sa.Column('n_samples', sa.Integer(), nullable=False),
    sa.Column('feature_names', JSONType, nullable=False),
    sa.Column('params', JSONType, nullable=False),
    sa.Column('active', sa.Boolean(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('raw_events',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('dedup_key', sa.String(length=64), nullable=False),
    sa.Column('source_type', sa.String(length=32), nullable=False),
    sa.Column('source_name', sa.String(length=128), nullable=False),
    sa.Column('batch_id', sa.String(length=32), nullable=False),
    sa.Column('received_at', sa.DateTime(), nullable=False),
    sa.Column('raw_json', sa.Text(), nullable=False),
    sa.Column('raw_sha256', sa.String(length=64), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_raw_events_batch_id'), 'raw_events', ['batch_id'], unique=False)
    op.create_index(op.f('ix_raw_events_dedup_key'), 'raw_events', ['dedup_key'], unique=True)
    op.create_table('events',
    sa.Column('event_uid', sa.String(length=40), nullable=False),
    sa.Column('dedup_key', sa.String(length=64), nullable=False),
    sa.Column('native_id', sa.String(length=128), nullable=False),
    sa.Column('timestamp', sa.DateTime(), nullable=False),
    sa.Column('ingested_at', sa.DateTime(), nullable=False),
    sa.Column('source_type', sa.String(length=32), nullable=False),
    sa.Column('source_name', sa.String(length=128), nullable=False),
    sa.Column('event_category', sa.String(length=32), nullable=False),
    sa.Column('event_action', sa.String(length=128), nullable=False),
    sa.Column('event_outcome', sa.String(length=16), nullable=False),
    sa.Column('cloud_provider', sa.String(length=32), nullable=False),
    sa.Column('cloud_service', sa.String(length=64), nullable=False),
    sa.Column('cloud_region', sa.String(length=64), nullable=True),
    sa.Column('user_name', sa.String(length=256), nullable=False),
    sa.Column('user_type', sa.String(length=64), nullable=True),
    sa.Column('source_ip', sa.String(length=64), nullable=True),
    sa.Column('source_country', sa.String(length=2), nullable=True),
    sa.Column('user_agent', sa.String(length=512), nullable=True),
    sa.Column('session_id', sa.String(length=128), nullable=True),
    sa.Column('mfa_used', sa.Boolean(), nullable=True),
    sa.Column('target_user', sa.String(length=256), nullable=True),
    sa.Column('target_resource', sa.String(length=512), nullable=True),
    sa.Column('error_code', sa.String(length=128), nullable=True),
    sa.Column('failure_reason', sa.String(length=128), nullable=True),
    sa.Column('bytes_out', sa.BigInteger(), nullable=False),
    sa.Column('attributes', JSONType, nullable=False),
    sa.Column('is_late', sa.Boolean(), nullable=False),
    sa.Column('lateness_seconds', sa.Integer(), nullable=False),
    sa.Column('raw_event_id', sa.String(length=32), nullable=False),
    sa.ForeignKeyConstraint(['raw_event_id'], ['raw_events.id'], ),
    sa.PrimaryKeyConstraint('event_uid'),
    sa.UniqueConstraint('dedup_key')
    )
    op.create_index(op.f('ix_events_event_action'), 'events', ['event_action'], unique=False)
    op.create_index(op.f('ix_events_raw_event_id'), 'events', ['raw_event_id'], unique=False)
    op.create_index(op.f('ix_events_source_ip'), 'events', ['source_ip'], unique=False)
    op.create_index('ix_events_source_ts', 'events', ['source_name', 'timestamp'], unique=False)
    op.create_index(op.f('ix_events_timestamp'), 'events', ['timestamp'], unique=False)
    op.create_index(op.f('ix_events_user_name'), 'events', ['user_name'], unique=False)
    op.create_table('evidence_items',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('incident_id', sa.String(length=32), nullable=False),
    sa.Column('kind', sa.String(length=32), nullable=False),
    sa.Column('source_ref', sa.String(length=128), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('size_bytes', sa.Integer(), nullable=False),
    sa.Column('content', sa.Text(), nullable=False),
    sa.Column('acquired_at', sa.DateTime(), nullable=False),
    sa.Column('acquired_by', sa.String(length=128), nullable=False),
    sa.Column('derived_from', sa.String(length=32), nullable=True),
    sa.Column('transformation', sa.String(length=128), nullable=True),
    sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('incident_id', 'kind', 'source_ref', 'sha256')
    )
    op.create_index(op.f('ix_evidence_items_incident_id'), 'evidence_items', ['incident_id'], unique=False)
    op.create_table('evidence_manifests',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('incident_id', sa.String(length=32), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('content', sa.Text(), nullable=False),
    sa.Column('content_sha256', sa.String(length=64), nullable=False),
    sa.Column('signature_b64', sa.Text(), nullable=False),
    sa.Column('signature_algorithm', sa.String(length=32), nullable=False),
    sa.Column('signing_key_id', sa.String(length=32), nullable=False),
    sa.Column('public_key_b64', sa.Text(), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('created_by', sa.String(length=128), nullable=False),
    sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('incident_id', 'version')
    )
    op.create_index(op.f('ix_evidence_manifests_incident_id'), 'evidence_manifests', ['incident_id'], unique=False)
    op.create_table('incident_revisions',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('incident_id', sa.String(length=32), nullable=False),
    sa.Column('revision', sa.Integer(), nullable=False),
    sa.Column('reason', sa.String(length=64), nullable=False),
    sa.Column('actor', sa.String(length=128), nullable=False),
    sa.Column('changes', JSONType, nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('incident_id', 'revision')
    )
    op.create_index(op.f('ix_incident_revisions_incident_id'), 'incident_revisions', ['incident_id'], unique=False)
    op.create_table('playbook_runs',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('incident_id', sa.String(length=32), nullable=False),
    sa.Column('mode', sa.String(length=16), nullable=False),
    sa.Column('steps', JSONType, nullable=False),
    sa.Column('created_by', sa.String(length=128), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('incident_id', 'mode')
    )
    op.create_index(op.f('ix_playbook_runs_incident_id'), 'playbook_runs', ['incident_id'], unique=False)

    _install_append_only_triggers()


def _install_append_only_triggers() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    if dialect == "postgresql":
        op.execute(
            "CREATE OR REPLACE FUNCTION ctfte_block_mutation() RETURNS trigger AS $$ "
            "BEGIN RAISE EXCEPTION 'append-only table: UPDATE and DELETE are not allowed'; END; $$ LANGUAGE plpgsql"
        )
        for table in IMMUTABLE_TABLES:
            op.execute(f"DROP TRIGGER IF EXISTS {table}_immutable ON {table}")
            op.execute(
                f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
                "FOR EACH ROW EXECUTE FUNCTION ctfte_block_mutation()"
            )
    elif dialect == "sqlite":
        for table in IMMUTABLE_TABLES:
            for verb in ("UPDATE", "DELETE"):
                op.execute(
                    f"CREATE TRIGGER IF NOT EXISTS {table}_no_{verb.lower()} BEFORE {verb} ON {table} "
                    "BEGIN SELECT RAISE(ABORT, 'append-only table'); END"
                )


def downgrade() -> None:
    _drop_append_only_triggers()
    op.drop_index(op.f('ix_playbook_runs_incident_id'), table_name='playbook_runs')
    op.drop_table('playbook_runs')
    op.drop_index(op.f('ix_incident_revisions_incident_id'), table_name='incident_revisions')
    op.drop_table('incident_revisions')
    op.drop_index(op.f('ix_evidence_manifests_incident_id'), table_name='evidence_manifests')
    op.drop_table('evidence_manifests')
    op.drop_index(op.f('ix_evidence_items_incident_id'), table_name='evidence_items')
    op.drop_table('evidence_items')
    op.drop_index(op.f('ix_events_user_name'), table_name='events')
    op.drop_index(op.f('ix_events_timestamp'), table_name='events')
    op.drop_index('ix_events_source_ts', table_name='events')
    op.drop_index(op.f('ix_events_source_ip'), table_name='events')
    op.drop_index(op.f('ix_events_raw_event_id'), table_name='events')
    op.drop_index(op.f('ix_events_event_action'), table_name='events')
    op.drop_table('events')
    op.drop_index(op.f('ix_raw_events_dedup_key'), table_name='raw_events')
    op.drop_index(op.f('ix_raw_events_batch_id'), table_name='raw_events')
    op.drop_table('raw_events')
    op.drop_table('ml_models')
    op.drop_index(op.f('ix_incidents_status'), table_name='incidents')
    op.drop_index(op.f('ix_incidents_start_time'), table_name='incidents')
    op.drop_index(op.f('ix_incidents_risk_score'), table_name='incidents')
    op.drop_table('incidents')
    op.drop_index(op.f('ix_detections_source'), table_name='detections')
    op.drop_index(op.f('ix_detections_rule_id'), table_name='detections')
    op.drop_index(op.f('ix_detections_risk_score'), table_name='detections')
    op.drop_index(op.f('ix_detections_is_alert'), table_name='detections')
    op.drop_index(op.f('ix_detections_first_seen'), table_name='detections')
    op.drop_index(op.f('ix_detections_entity_user'), table_name='detections')
    op.drop_index(op.f('ix_detections_entity_key'), table_name='detections')
    op.drop_index(op.f('ix_detections_entity_ip'), table_name='detections')
    op.drop_table('detections')
    op.drop_index(op.f('ix_custody_log_incident_id'), table_name='custody_log')
    op.drop_index(op.f('ix_custody_log_action'), table_name='custody_log')
    op.drop_table('custody_log')
    op.drop_index(op.f('ix_audit_log_timestamp'), table_name='audit_log')
    op.drop_index(op.f('ix_audit_log_action'), table_name='audit_log')
    op.drop_table('audit_log')
    op.drop_index(op.f('ix_api_keys_key_hash'), table_name='api_keys')
    op.drop_table('api_keys')


def _drop_append_only_triggers() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        for table in IMMUTABLE_TABLES:
            op.execute(f"DROP TRIGGER IF EXISTS {table}_immutable ON {table}")
        op.execute("DROP FUNCTION IF EXISTS ctfte_block_mutation()")
    elif dialect == "sqlite":
        for table in IMMUTABLE_TABLES:
            for verb in ("update", "delete"):
                op.execute(f"DROP TRIGGER IF EXISTS {table}_no_{verb}")
