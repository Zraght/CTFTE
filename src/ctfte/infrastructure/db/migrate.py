"""Programmatic Alembic helpers (used by the ``ctfte db-*`` commands and the tests)."""
from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
INITIAL_REVISION = "0001"


def alembic_config(engine: Engine | None = None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.set_main_option("file_template", "%%(rev)s_%%(slug)s")
    if engine is not None:
        cfg.attributes["sqlalchemy_url"] = engine.url
    return cfg


def upgrade(engine: Engine | None = None, revision: str = "head") -> None:
    command.upgrade(alembic_config(engine), revision)


def stamp(engine: Engine | None = None, revision: str = INITIAL_REVISION) -> None:
    """Mark an existing (create_all-created) database as being at ``revision`` without running it."""
    command.stamp(alembic_config(engine), revision)


def current(engine: Engine | None = None) -> None:
    command.current(alembic_config(engine), verbose=True)
