"""Database-level append-only enforcement for evidence-grade tables."""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Engine

from ctfte.infrastructure.db.models import IMMUTABLE_TABLES


def install_immutability_triggers(engine: Engine) -> None:
    """Install idempotent triggers that reject UPDATE/DELETE on append-only tables."""
    dialect = engine.dialect.name
    with engine.begin() as conn:
        if dialect == "postgresql":
            conn.execute(
                text(
                    "CREATE OR REPLACE FUNCTION ctfte_block_mutation() RETURNS trigger AS $$ "
                    "BEGIN RAISE EXCEPTION 'append-only table: UPDATE and DELETE are not allowed'; END; "
                    "$$ LANGUAGE plpgsql"
                )
            )
            for table in IMMUTABLE_TABLES:
                conn.execute(text(f"DROP TRIGGER IF EXISTS {table}_immutable ON {table}"))
                conn.execute(
                    text(
                        f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
                        "FOR EACH ROW EXECUTE FUNCTION ctfte_block_mutation()"
                    )
                )
        elif dialect == "sqlite":
            for table in IMMUTABLE_TABLES:
                for op in ("UPDATE", "DELETE"):
                    conn.execute(
                        text(
                            f"CREATE TRIGGER IF NOT EXISTS {table}_no_{op.lower()} BEFORE {op} ON {table} "
                            "BEGIN SELECT RAISE(ABORT, 'append-only table'); END"
                        )
                    )
